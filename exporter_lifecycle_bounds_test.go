// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/managedwriter"
	"google.golang.org/api/option"

	bqi "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/offload"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
)

type lifecycleBlockingAppender struct {
	started     chan struct{}
	release     chan struct{}
	startedOnce sync.Once
	releaseOnce sync.Once

	mu          sync.Mutex
	hasDeadline bool
	entryCtxErr error
	cancelErr   error
}

func newLifecycleBlockingAppender() *lifecycleBlockingAppender {
	return &lifecycleBlockingAppender{
		started: make(chan struct{}),
		release: make(chan struct{}),
	}
}

func (b *lifecycleBlockingAppender) Append(context.Context, [][]byte) bqi.AppendOutcome {
	return bqi.AppendOutcome{}
}

func (b *lifecycleBlockingAppender) Close() error {
	return b.CloseContext(context.Background())
}

func (b *lifecycleBlockingAppender) CloseContext(ctx context.Context) error {
	b.mu.Lock()
	_, b.hasDeadline = ctx.Deadline()
	b.entryCtxErr = ctx.Err()
	b.mu.Unlock()
	b.startedOnce.Do(func() { close(b.started) })

	select {
	case <-ctx.Done():
		b.mu.Lock()
		b.cancelErr = ctx.Err()
		b.mu.Unlock()
		return ctx.Err()
	case <-b.release:
		return nil
	}
}

func (b *lifecycleBlockingAppender) unblock() {
	b.releaseOnce.Do(func() { close(b.release) })
}

func (b *lifecycleBlockingAppender) snapshot() (hasDeadline bool, entryCtxErr, cancelErr error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.hasDeadline, b.entryCtxErr, b.cancelErr
}

type lifecycleRecordingCloser struct {
	closed atomic.Int32
}

func (c *lifecycleRecordingCloser) Close() error {
	c.closed.Add(1)
	return nil
}

type lifecycleNopAppender struct{}

func (lifecycleNopAppender) Append(context.Context, [][]byte) bqi.AppendOutcome {
	return bqi.AppendOutcome{}
}

func (lifecycleNopAppender) Close() error { return nil }

func (lifecycleNopAppender) CloseContext(context.Context) error { return nil }

func lifecycleWaitClosed(t *testing.T, ch <-chan struct{}, timeout time.Duration, label string) bool {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
		return true
	case <-timer.C:
		t.Errorf("timed out waiting for %s", label)
		return false
	}
}

func TestStartFailureRollbackBoundsShutdown(t *testing.T) {
	t.Run("stalled writer close times out and preserves start error", func(t *testing.T) {
		cfg := validConfig()
		cfg.Endpoint.WithoutAuthentication = true
		cfg.Offload.Enabled = true
		cfg.Offload.Bucket = "test-offload-bucket"

		origWriter, origBlob := newManagedWriterClient, newBlobStore
		t.Cleanup(func() {
			newManagedWriterClient, newBlobStore = origWriter, origBlob
		})

		startErr := errors.New("simulated offload setup failure")
		blockingWriter := newLifecycleBlockingAppender()
		t.Cleanup(blockingWriter.unblock)

		exp := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
		exp.teardownTimeout = 40 * time.Millisecond

		newManagedWriterClient = func(context.Context, string, ...option.ClientOption) (*managedwriter.Client, error) {
			return nil, nil
		}
		newBlobStore = func(context.Context, ...option.ClientOption) (offload.BlobStore, error) {
			exp.writerMu.Lock()
			prev := exp.writer
			exp.writer = blockingWriter
			exp.writerMu.Unlock()
			if prev != nil {
				closeCtx, closeCancel := context.WithTimeout(context.Background(), 2*time.Second)
				_ = prev.CloseContext(closeCtx)
				closeCancel()
			}
			return nil, startErr
		}

		done := make(chan error, 1)
		exited := make(chan struct{})
		go func() {
			defer close(exited)
			done <- exp.start(context.Background(), nil)
		}()
		t.Cleanup(func() {
			blockingWriter.unblock()
			lifecycleWaitClosed(t, exited, 2*time.Second, "start() rollback goroutine")
		})

		timer := time.NewTimer(500 * time.Millisecond)
		defer timer.Stop()
		var err error
		select {
		case err = <-done:
		case <-timer.C:
			t.Fatal("start() rollback blocked past bounded teardown timeout")
		}

		if !errors.Is(err, startErr) {
			t.Fatalf("start() error = %v, want original error %v", err, startErr)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("start() error = %v, want joined %v", err, context.DeadlineExceeded)
		}
		hasDeadline, entryCtxErr, cancelErr := blockingWriter.snapshot()
		if !hasDeadline {
			t.Fatal("rollback CloseContext received context without deadline")
		}
		if entryCtxErr != nil {
			t.Fatalf("rollback CloseContext entry ctx.Err() = %v, want nil", entryCtxErr)
		}
		if !errors.Is(cancelErr, context.DeadlineExceeded) {
			t.Fatalf("rollback CloseContext cancelErr = %v, want %v", cancelErr, context.DeadlineExceeded)
		}
		if exp.lifetimeCtx.Err() != context.Canceled {
			t.Fatalf("lifetimeCtx.Err() = %v, want %v", exp.lifetimeCtx.Err(), context.Canceled)
		}
		if exp.activeWriter() != nil {
			t.Fatal("expected primary writer to be detached after rollback")
		}
		exp.destReadyMu.Lock()
		destClosed := exp.destClosed
		exp.destReadyMu.Unlock()
		if !destClosed {
			t.Fatal("expected destClosed to be true after rollback")
		}
	})

	t.Run("canceled start context still receives fresh bounded rollback context", func(t *testing.T) {
		cfg := validConfig()
		cfg.Endpoint.WithoutAuthentication = true
		cfg.Offload.Enabled = true
		cfg.Offload.Bucket = "test-offload-bucket"

		origWriter, origBlob := newManagedWriterClient, newBlobStore
		t.Cleanup(func() {
			newManagedWriterClient, newBlobStore = origWriter, origBlob
		})

		startErr := errors.New("offload failed under canceled startup context")
		observerWriter := newLifecycleBlockingAppender()
		observerWriter.unblock()

		exp := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
		exp.teardownTimeout = 200 * time.Millisecond

		newManagedWriterClient = func(context.Context, string, ...option.ClientOption) (*managedwriter.Client, error) {
			return nil, nil
		}
		newBlobStore = func(context.Context, ...option.ClientOption) (offload.BlobStore, error) {
			exp.writerMu.Lock()
			prev := exp.writer
			exp.writer = observerWriter
			exp.writerMu.Unlock()
			if prev != nil {
				closeCtx, closeCancel := context.WithTimeout(context.Background(), 2*time.Second)
				_ = prev.CloseContext(closeCtx)
				closeCancel()
			}
			return nil, startErr
		}

		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()

		err := exp.start(canceledCtx, nil)
		if !errors.Is(err, startErr) {
			t.Fatalf("start() error = %v, want %v", err, startErr)
		}
		if errors.Is(err, context.Canceled) {
			t.Fatalf("start() error = %v, rollback should not inherit canceled startup ctx", err)
		}
		hasDeadline, entryCtxErr, _ := observerWriter.snapshot()
		if !hasDeadline {
			t.Fatal("rollback CloseContext received context without deadline")
		}
		if entryCtxErr != nil {
			t.Fatalf("rollback CloseContext entry ctx.Err() = %v, want fresh non-canceled ctx", entryCtxErr)
		}
	})

	t.Run("stalled quarantine close wait group is bounded on rollback", func(t *testing.T) {
		cfg := validConfig()
		cfg.Endpoint.WithoutAuthentication = true
		cfg.Offload.Enabled = true
		cfg.Offload.Bucket = "test-offload-bucket"

		origWriter, origBlob := newManagedWriterClient, newBlobStore
		t.Cleanup(func() {
			newManagedWriterClient, newBlobStore = origWriter, origBlob
		})

		startErr := errors.New("simulated offload setup failure")
		exp := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
		exp.teardownTimeout = 40 * time.Millisecond
		exp.quarantineCloseWG.Add(1)
		var wgOnce sync.Once
		releaseWG := func() { wgOnce.Do(exp.quarantineCloseWG.Done) }
		t.Cleanup(releaseWG)

		newManagedWriterClient = func(context.Context, string, ...option.ClientOption) (*managedwriter.Client, error) {
			return nil, nil
		}
		newBlobStore = func(context.Context, ...option.ClientOption) (offload.BlobStore, error) {
			return nil, startErr
		}

		done := make(chan error, 1)
		exited := make(chan struct{})
		go func() {
			defer close(exited)
			done <- exp.start(context.Background(), nil)
		}()
		t.Cleanup(func() {
			releaseWG()
			lifecycleWaitClosed(t, exited, 2*time.Second, "start() quarantineCloseWG rollback goroutine")
		})

		timer := time.NewTimer(500 * time.Millisecond)
		defer timer.Stop()
		var err error
		select {
		case err = <-done:
		case <-timer.C:
			t.Fatal("start() rollback blocked indefinitely on quarantineCloseWG")
		}

		if !errors.Is(err, startErr) {
			t.Fatalf("start() error = %v, want original error %v", err, startErr)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("start() error = %v, want joined %v", err, context.DeadlineExceeded)
		}
	})
}

func TestAcquireQuarantineRaceClosedBoundsTeardown(t *testing.T) {
	t.Parallel()

	cfg := validConfig()
	exp := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
	exp.teardownTimeout = 40 * time.Millisecond

	blockingWriter := newLifecycleBlockingAppender()
	t.Cleanup(blockingWriter.unblock)
	closer := &lifecycleRecordingCloser{}
	var cancelCalls atomic.Int32

	dialEntered := make(chan struct{})
	allowDialReturn := make(chan struct{})
	var allowOnce sync.Once
	releaseDial := func() { allowOnce.Do(func() { close(allowDialReturn) }) }
	t.Cleanup(releaseDial)

	exp.quarantineFactory = func(context.Context) (*quarantineHandle, error) {
		close(dialEntered)
		<-allowDialReturn
		return &quarantineHandle{
			writer:       blockingWriter,
			client:       closer,
			clientCancel: func() { cancelCalls.Add(1) },
		}, nil
	}

	type acquireResult struct {
		w   rowAppender
		rel func()
		err error
	}
	done := make(chan acquireResult, 1)
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		w, rel, err := exp.acquireQuarantine(context.Background())
		done <- acquireResult{w: w, rel: rel, err: err}
	}()
	t.Cleanup(func() {
		releaseDial()
		blockingWriter.unblock()
		lifecycleWaitClosed(t, exited, 2*time.Second, "acquireQuarantine goroutine")
	})

	if !lifecycleWaitClosed(t, dialEntered, 2*time.Second, "quarantineFactory entry") {
		t.FailNow()
	}

	exp.writerMu.Lock()
	exp.quarantineClosed = true
	exp.writerMu.Unlock()
	releaseDial()

	timer := time.NewTimer(500 * time.Millisecond)
	defer timer.Stop()
	var res acquireResult
	select {
	case res = <-done:
	case <-timer.C:
		t.Fatal("acquireQuarantine lost-race teardown (quarantineClosed) blocked past bounded timeout")
	}

	if res.err != nil || res.w != nil || res.rel != nil {
		t.Fatalf("acquireQuarantine = (%v, %v, %v), want (nil, nil, nil)", res.w, res.rel != nil, res.err)
	}
	hasDeadline, entryCtxErr, cancelErr := blockingWriter.snapshot()
	if !hasDeadline {
		t.Fatal("quarantineClosed teardown CloseContext received context without deadline")
	}
	if entryCtxErr != nil {
		t.Fatalf("quarantineClosed teardown entry ctx.Err() = %v, want nil", entryCtxErr)
	}
	if !errors.Is(cancelErr, context.DeadlineExceeded) {
		t.Fatalf("quarantineClosed teardown cancelErr = %v, want %v", cancelErr, context.DeadlineExceeded)
	}
	if cancelCalls.Load() == 0 {
		t.Fatal("expected clientCancel to be called on lost-race teardown")
	}
	if closer.closed.Load() != 1 {
		t.Fatalf("client Close calls = %d, want 1", closer.closed.Load())
	}
}

func TestAcquireQuarantineRaceExistingBoundsTeardown(t *testing.T) {
	t.Parallel()

	cfg := validConfig()
	exp := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
	exp.teardownTimeout = 40 * time.Millisecond

	winner := lifecycleNopAppender{}
	blockingWriter := newLifecycleBlockingAppender()
	t.Cleanup(blockingWriter.unblock)
	closer := &lifecycleRecordingCloser{}
	var cancelCalls atomic.Int32

	dialEntered := make(chan struct{})
	allowDialReturn := make(chan struct{})
	var allowOnce sync.Once
	releaseDial := func() { allowOnce.Do(func() { close(allowDialReturn) }) }
	t.Cleanup(releaseDial)

	exp.quarantineFactory = func(context.Context) (*quarantineHandle, error) {
		close(dialEntered)
		<-allowDialReturn
		return &quarantineHandle{
			writer:       blockingWriter,
			client:       closer,
			clientCancel: func() { cancelCalls.Add(1) },
		}, nil
	}

	type acquireResult struct {
		w   rowAppender
		rel func()
		err error
	}
	done := make(chan acquireResult, 1)
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		w, rel, err := exp.acquireQuarantine(context.Background())
		done <- acquireResult{w: w, rel: rel, err: err}
	}()
	t.Cleanup(func() {
		releaseDial()
		blockingWriter.unblock()
		lifecycleWaitClosed(t, exited, 2*time.Second, "acquireQuarantine goroutine")
	})

	if !lifecycleWaitClosed(t, dialEntered, 2*time.Second, "quarantineFactory entry") {
		t.FailNow()
	}

	exp.writerMu.Lock()
	exp.quarantine = winner
	exp.writerMu.Unlock()
	releaseDial()

	timer := time.NewTimer(500 * time.Millisecond)
	defer timer.Stop()
	var res acquireResult
	select {
	case res = <-done:
	case <-timer.C:
		t.Fatal("acquireQuarantine lost-race teardown (existing quarantine) blocked past bounded timeout")
	}

	if res.err != nil {
		t.Fatalf("acquireQuarantine unexpected error: %v", res.err)
	}
	if res.w != winner {
		t.Fatalf("acquireQuarantine writer = %#v, want existing winner %#v", res.w, winner)
	}
	if res.rel == nil {
		t.Fatal("acquireQuarantine returned nil release func")
	}
	res.rel()

	hasDeadline, entryCtxErr, cancelErr := blockingWriter.snapshot()
	if !hasDeadline {
		t.Fatal("existing-quarantine teardown CloseContext received context without deadline")
	}
	if entryCtxErr != nil {
		t.Fatalf("existing-quarantine teardown entry ctx.Err() = %v, want nil", entryCtxErr)
	}
	if !errors.Is(cancelErr, context.DeadlineExceeded) {
		t.Fatalf("existing-quarantine teardown cancelErr = %v, want %v", cancelErr, context.DeadlineExceeded)
	}
	if cancelCalls.Load() == 0 {
		t.Fatal("expected clientCancel to be called on lost-race teardown")
	}
	if closer.closed.Load() != 1 {
		t.Fatalf("client Close calls = %d, want 1", closer.closed.Load())
	}
}

func TestCloseQuarantineHandleUsesInternalTeardownTimeout(t *testing.T) {
	t.Parallel()

	var nilExp *signalExporter
	if got := nilExp.internalTeardownTimeout(); got != quarantineInterruptTeardownTimeout {
		t.Fatalf("nil internalTeardownTimeout() = %v, want %v", got, quarantineInterruptTeardownTimeout)
	}
	if got := (&signalExporter{}).internalTeardownTimeout(); got != quarantineInterruptTeardownTimeout {
		t.Fatalf("default internalTeardownTimeout() = %v, want %v", got, quarantineInterruptTeardownTimeout)
	}
	if got := (&signalExporter{teardownTimeout: -time.Second}).internalTeardownTimeout(); got != quarantineInterruptTeardownTimeout {
		t.Fatalf("negative internalTeardownTimeout() = %v, want %v", got, quarantineInterruptTeardownTimeout)
	}

	cfg := validConfig()
	exp := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
	exp.teardownTimeout = 40 * time.Millisecond

	blockingWriter := newLifecycleBlockingAppender()
	t.Cleanup(blockingWriter.unblock)
	closer := &lifecycleRecordingCloser{}
	var cancelCalls atomic.Int32

	qh := &quarantineHandle{
		writer:          blockingWriter,
		client:          closer,
		clientCancel:    func() { cancelCalls.Add(1) },
		teardownTracked: true,
	}
	exp.quarantineCloseWG.Add(1)

	exited := make(chan struct{})
	go func() {
		defer close(exited)
		exp.closeQuarantineHandle(qh)
	}()
	t.Cleanup(func() {
		blockingWriter.unblock()
		lifecycleWaitClosed(t, exited, 2*time.Second, "closeQuarantineHandle goroutine")
	})

	if !lifecycleWaitClosed(t, exited, 500*time.Millisecond, "bounded closeQuarantineHandle") {
		t.FailNow()
	}

	wgDone := make(chan struct{})
	go func() {
		exp.quarantineCloseWG.Wait()
		close(wgDone)
	}()
	if !lifecycleWaitClosed(t, wgDone, 500*time.Millisecond, "quarantineCloseWG.Wait") {
		t.FailNow()
	}

	hasDeadline, entryCtxErr, cancelErr := blockingWriter.snapshot()
	if !hasDeadline {
		t.Fatal("closeQuarantineHandle CloseContext received context without deadline")
	}
	if entryCtxErr != nil {
		t.Fatalf("closeQuarantineHandle entry ctx.Err() = %v, want nil", entryCtxErr)
	}
	if !errors.Is(cancelErr, context.DeadlineExceeded) {
		t.Fatalf("closeQuarantineHandle cancelErr = %v, want %v", cancelErr, context.DeadlineExceeded)
	}
	if cancelCalls.Load() == 0 {
		t.Fatal("expected clientCancel to be called on closeQuarantineHandle")
	}
	if closer.closed.Load() != 1 {
		t.Fatalf("client Close calls = %d, want 1", closer.closed.Load())
	}
}
