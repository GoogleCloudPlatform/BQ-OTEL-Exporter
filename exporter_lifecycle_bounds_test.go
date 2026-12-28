// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/managedwriter"
	"go.uber.org/goleak"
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
		baseline := append([]goleak.Option{goleak.IgnoreCurrent()}, integrationGoleakOptions()...)
		t.Cleanup(func() { goleak.VerifyNone(t, baseline...) })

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

		timer := time.NewTimer(2 * time.Second)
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
		if strings.Contains(err.Error(), "waiting for routed destination preparation probes to stop") {
			t.Fatalf("start() error = %v, unexpected spurious routed probe drain timeout with zero pending probes", err)
		}
		if strings.Contains(err.Error(), "waiting for interrupted quarantine transports to close") {
			t.Fatalf("start() error = %v, unexpected spurious quarantine drain timeout with zero pending closes", err)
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
		baseline := append([]goleak.Option{goleak.IgnoreCurrent()}, integrationGoleakOptions()...)
		t.Cleanup(func() { goleak.VerifyNone(t, baseline...) })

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
		baseline := append([]goleak.Option{goleak.IgnoreCurrent()}, integrationGoleakOptions()...)
		t.Cleanup(func() { goleak.VerifyNone(t, baseline...) })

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

		timer := time.NewTimer(2 * time.Second)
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
		if !strings.Contains(err.Error(), "waiting for interrupted quarantine transports to close") {
			t.Fatalf("start() error = %v, want quarantine drain timeout error", err)
		}
		if strings.Contains(err.Error(), "waiting for routed destination preparation probes to stop") {
			t.Fatalf("start() error = %v, unexpected spurious routed probe drain timeout", err)
		}
	})
}

func TestShutdownExpiredContextDrainSemantics(t *testing.T) {
	t.Run("expired ctx during writer close with zero pending work omits spurious drain errors", func(t *testing.T) {
		baseline := append([]goleak.Option{goleak.IgnoreCurrent()}, integrationGoleakOptions()...)
		t.Cleanup(func() { goleak.VerifyNone(t, baseline...) })

		cfg := validConfig()
		exp := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
		blockingWriter := newLifecycleBlockingAppender()
		t.Cleanup(blockingWriter.unblock)
		exp.writer = blockingWriter

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		err := exp.shutdownStatus(ctx, false)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("shutdownStatus() error = %v, want writer %v", err, context.DeadlineExceeded)
		}
		if strings.Contains(err.Error(), "waiting for routed destination preparation probes to stop") {
			t.Fatalf("shutdownStatus() error = %v, unexpected spurious probe drain timeout", err)
		}
		if strings.Contains(err.Error(), "waiting for interrupted quarantine transports to close") {
			t.Fatalf("shutdownStatus() error = %v, unexpected spurious quarantine drain timeout", err)
		}
	})

	t.Run("already expired ctx after completed wait group work returns nil", func(t *testing.T) {
		baseline := append([]goleak.Option{goleak.IgnoreCurrent()}, integrationGoleakOptions()...)
		t.Cleanup(func() { goleak.VerifyNone(t, baseline...) })

		cfg := validConfig()
		exp := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
		exp.destPrepareWG.Add(1)
		exp.destPrepareWG.Done()
		exp.quarantineCloseWG.Add(1)
		exp.quarantineCloseWG.Done()

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := exp.shutdownStatus(ctx, false); err != nil {
			t.Fatalf("shutdownStatus(canceled ctx, 0 pending work) = %v, want nil", err)
		}
	})

	t.Run("expired ctx with active dest prepare probe reports probe drain timeout", func(t *testing.T) {
		baseline := append([]goleak.Option{goleak.IgnoreCurrent()}, integrationGoleakOptions()...)
		t.Cleanup(func() { goleak.VerifyNone(t, baseline...) })

		cfg := validConfig()
		exp := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
		exp.destPrepareWG.Add(1)
		var once sync.Once
		release := func() { once.Do(exp.destPrepareWG.Done) }
		t.Cleanup(release)

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		err := exp.shutdownStatus(ctx, false)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("shutdownStatus() error = %v, want %v", err, context.DeadlineExceeded)
		}
		if !strings.Contains(err.Error(), "waiting for routed destination preparation probes to stop") {
			t.Fatalf("shutdownStatus() error = %v, want probe drain timeout message", err)
		}
		if strings.Contains(err.Error(), "waiting for interrupted quarantine transports to close") {
			t.Fatalf("shutdownStatus() error = %v, unexpected spurious quarantine drain timeout", err)
		}
		release()
	})

	t.Run("expired ctx with active quarantine close reports quarantine drain timeout", func(t *testing.T) {
		baseline := append([]goleak.Option{goleak.IgnoreCurrent()}, integrationGoleakOptions()...)
		t.Cleanup(func() { goleak.VerifyNone(t, baseline...) })

		cfg := validConfig()
		exp := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
		exp.quarantineCloseWG.Add(1)
		var once sync.Once
		release := func() { once.Do(exp.quarantineCloseWG.Done) }
		t.Cleanup(release)

		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		err := exp.shutdownStatus(ctx, false)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("shutdownStatus() error = %v, want %v", err, context.DeadlineExceeded)
		}
		if !strings.Contains(err.Error(), "waiting for interrupted quarantine transports to close") {
			t.Fatalf("shutdownStatus() error = %v, want quarantine drain timeout message", err)
		}
		if strings.Contains(err.Error(), "waiting for routed destination preparation probes to stop") {
			t.Fatalf("shutdownStatus() error = %v, unexpected spurious probe drain timeout", err)
		}
		release()
	})
}

type hookDoneContext struct {
	context.Context
	onDone func() <-chan struct{}
}

func (c *hookDoneContext) Done() <-chan struct{} {
	return c.onDone()
}

func awaitWatchdogErrCh(
	errCh <-chan error,
	watchdogTimeout time.Duration,
	drainTimeout time.Duration,
	onTimeout func(),
) (err error, timedOut bool, drained bool, drainErr error) {
	watchdog := time.NewTimer(watchdogTimeout)
	defer watchdog.Stop()
	select {
	case err = <-errCh:
		return err, false, true, nil
	case <-watchdog.C:
		if onTimeout != nil {
			onTimeout()
		}
		drainTimer := time.NewTimer(drainTimeout)
		defer drainTimer.Stop()
		select {
		case drainErr = <-errCh:
			return nil, true, true, drainErr
		case <-drainTimer.C:
			return nil, true, false, nil
		}
	}
}

func TestAwaitWatchdogErrCh(t *testing.T) {
	baseline := append([]goleak.Option{goleak.IgnoreCurrent()}, integrationGoleakOptions()...)
	t.Cleanup(func() { goleak.VerifyNone(t, baseline...) })

	t.Run("delivers_before_watchdog", func(t *testing.T) {
		wantErr := errors.New("pre-watchdog err")
		errCh := make(chan error, 1)
		errCh <- wantErr
		called := false
		err, timedOut, drained, drainErr := awaitWatchdogErrCh(
			errCh, 2*time.Second, 2*time.Second, func() { called = true },
		)
		if !errors.Is(err, wantErr) || timedOut || !drained || drainErr != nil || called {
			t.Fatalf(
				"got (err=%v, timedOut=%v, drained=%v, drainErr=%v, called=%v), want (%v, false, true, nil, false)",
				err, timedOut, drained, drainErr, called, wantErr,
			)
		}
	})

	t.Run("drains_after_watchdog_release", func(t *testing.T) {
		errCh := make(chan error, 1)
		sent := make(chan struct{})
		var (
			releaseMu    sync.Mutex
			releaseTimer *time.Timer
		)
		t.Cleanup(func() {
			releaseMu.Lock()
			timer := releaseTimer
			releaseMu.Unlock()
			if timer != nil && !timer.Stop() {
				<-sent
			}
		})

		err, timedOut, drained, drainErr := awaitWatchdogErrCh(
			errCh, 10*time.Millisecond, time.Second, func() {
				releaseMu.Lock()
				releaseTimer = time.AfterFunc(20*time.Millisecond, func() {
					defer close(sent)
					errCh <- context.Canceled
				})
				releaseMu.Unlock()
			},
		)
		if err != nil || !timedOut || !drained || !errors.Is(drainErr, context.Canceled) {
			t.Fatalf(
				"got (err=%v, timedOut=%v, drained=%v, drainErr=%v), want (nil, true, true, context.Canceled)",
				err, timedOut, drained, drainErr,
			)
		}
		if !lifecycleWaitClosed(t, sent, time.Second, "delayed watchdog drain sender") {
			t.FailNow()
		}
	})

	t.Run("bounds_blocked_errCh_after_watchdog", func(t *testing.T) {
		errCh := make(chan error)
		called := false
		start := time.Now()
		err, timedOut, drained, drainErr := awaitWatchdogErrCh(
			errCh, 10*time.Millisecond, 15*time.Millisecond, func() { called = true },
		)
		elapsed := time.Since(start)
		if err != nil || !timedOut || drained || drainErr != nil || !called {
			t.Fatalf(
				"got (err=%v, timedOut=%v, drained=%v, drainErr=%v, called=%v), want (nil, true, false, nil, true)",
				err, timedOut, drained, drainErr, called,
			)
		}
		if elapsed >= time.Second {
			t.Fatalf("bounded drain took %v, want prompt return well under 1s", elapsed)
		}
	})
}

func TestTrackedWaitGroupWaitContextPostExpirationPendingRecheck(t *testing.T) {
	baseline := append([]goleak.Option{goleak.IgnoreCurrent()}, integrationGoleakOptions()...)
	t.Cleanup(func() { goleak.VerifyNone(t, baseline...) })

	var (
		wg             trackedWaitGroup
		wgDoneReleased atomic.Bool
		releaseDone    = make(chan struct{})
		releaseOnce    sync.Once
		cancelCh       = make(chan struct{})
	)
	close(cancelCh)
	wg.Add(1)

	releaseWorker := func() {
		releaseOnce.Do(func() {
			wgDoneReleased.Store(true)
			wg.wg.Done()
			close(releaseDone)
		})
	}

	var helperStarted atomic.Bool
	helperExited := make(chan struct{})
	t.Cleanup(func() {
		releaseWorker()
		if helperStarted.Load() {
			lifecycleWaitClosed(t, helperExited, 2*time.Second, "WaitContext pending-recheck releaser goroutine")
		}
	})

	// Enter WaitContext with pending == 1 so it takes the goroutine/select path.
	// On the first ctx.Done() evaluation inside the select, simulate a worker
	// paused between pending.Add(-1) and wg.Done() while ctx is already canceled:
	// pending drops to 0 immediately, while wg.Done() completes 30ms later. The
	// post-expiration recheck in WaitContext must observe pending == 0, wait on
	// <-done until wg.Done() finishes, and return nil instead of ctx.Err().
	var hookOnce sync.Once
	canceledBase, cancel := context.WithCancel(context.Background())
	cancel()
	hookCtx := &hookDoneContext{
		Context: canceledBase,
		onDone: func() <-chan struct{} {
			hookOnce.Do(func() {
				wg.pending.Add(-1)
				helperStarted.Store(true)
				go func() {
					defer close(helperExited)
					timer := time.NewTimer(30 * time.Millisecond)
					defer timer.Stop()
					<-timer.C
					releaseWorker()
				}()
			})
			return cancelCh
		},
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- wg.WaitContext(hookCtx)
	}()

	err, timedOut, drained, drainErr := awaitWatchdogErrCh(
		errCh, 2*time.Second, 2*time.Second, releaseWorker,
	)
	if timedOut {
		if drained {
			t.Fatalf("WaitContext stalled past 2s watchdog (abortErr=%v)", drainErr)
		}
		t.Fatal("WaitContext stalled past 2s watchdog and did not drain within 2s after release")
	}
	if err != nil {
		t.Fatalf("WaitContext() = %v, want nil when pending reaches 0 before wg.Done() completes", err)
	}
	if !wgDoneReleased.Load() {
		t.Fatal("WaitContext() returned nil before underlying wg.Done() completed")
	}
	if !lifecycleWaitClosed(t, releaseDone, 2*time.Second, "underlying wg.Done() release") {
		t.FailNow()
	}
	if !lifecycleWaitClosed(t, helperExited, 2*time.Second, "WaitContext pending-recheck releaser goroutine") {
		t.FailNow()
	}
}

// TestTrackedWaitGroupConcurrentDoneWaitHandoff verifies that Done decrements
// pending before releasing Wait/WaitContext. Detecting a reversed Done order
// on plain runs relies on concurrent scheduling (caught with high probability
// at GOMAXPROCS >= 2 and under -race); at GOMAXPROCS == 1 valid code still
// runs and passes cleanly.
func TestTrackedWaitGroupConcurrentDoneWaitHandoff(t *testing.T) {
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	t.Run("after Wait", func(t *testing.T) {
		baseline := append([]goleak.Option{goleak.IgnoreCurrent()}, integrationGoleakOptions()...)
		t.Cleanup(func() { goleak.VerifyNone(t, baseline...) })

		const iterations = 40000
		var (
			wg        trackedWaitGroup
			gate      atomic.Int64
			stop      atomic.Bool
			workerOut = make(chan struct{})
		)
		go func() {
			defer close(workerOut)
			for i := int64(1); i <= iterations; i++ {
				for gate.Load() < i {
					if stop.Load() {
						return
					}
					runtime.Gosched()
				}
				if stop.Load() {
					return
				}
				wg.Done()
			}
		}()
		t.Cleanup(func() {
			stop.Store(true)
			lifecycleWaitClosed(t, workerOut, 2*time.Second, "trackedWaitGroup Wait handoff worker")
		})

		for i := int64(1); i <= iterations; i++ {
			wg.Add(1)
			gate.Store(i)
			wg.Wait()
			if pending := wg.pending.Load(); pending != 0 {
				t.Fatalf("iter %d: pending = %d immediately after Wait(), want 0", i, pending)
			}
			if err := wg.WaitContext(canceledCtx); err != nil {
				t.Fatalf("iter %d: WaitContext(canceled) after Wait() = %v, want nil", i, err)
			}
		}
		if !lifecycleWaitClosed(t, workerOut, 2*time.Second, "trackedWaitGroup Wait handoff worker") {
			t.FailNow()
		}
	})

	t.Run("after WaitContext", func(t *testing.T) {
		baseline := append([]goleak.Option{goleak.IgnoreCurrent()}, integrationGoleakOptions()...)
		t.Cleanup(func() { goleak.VerifyNone(t, baseline...) })

		res := runTrackedWaitGroupWaitContextHandoff(t, trackedWaitGroupHandoffOpts{
			iterations:      8000,
			watchdogTimeout: 10 * time.Second,
			drainTimeout:    2 * time.Second,
		})
		if res.timedOut {
			if res.drained {
				t.Fatalf("WaitContext handoff loop stalled past 10s watchdog (abortErr=%v)", res.drainErr)
			}
			t.Fatal("WaitContext handoff loop stalled past 10s watchdog and did not drain within 2s after stop")
		}
		if res.err != nil {
			t.Fatal(res.err)
		}
	})

	t.Run("after WaitContext watchdog aborts slow worker cleanly", func(t *testing.T) {
		baseline := append([]goleak.Option{goleak.IgnoreCurrent()}, integrationGoleakOptions()...)
		t.Cleanup(func() { goleak.VerifyNone(t, baseline...) })

		var (
			releaseWorker = make(chan struct{})
			releaseOnce   sync.Once
			doneCalls     atomic.Int64
		)
		unblockWorker := func() { releaseOnce.Do(func() { close(releaseWorker) }) }
		t.Cleanup(unblockWorker)

		res := runTrackedWaitGroupWaitContextHandoff(t, trackedWaitGroupHandoffOpts{
			iterations:      2,
			watchdogTimeout: 15 * time.Millisecond,
			drainTimeout:    2 * time.Second,
			beforeDone: func(int64) {
				<-releaseWorker
				doneCalls.Add(1)
			},
			afterWorkerStop: unblockWorker,
		})
		if !res.timedOut || !res.drained || !errors.Is(res.drainErr, context.Canceled) {
			t.Fatalf(
				"got (err=%v, timedOut=%v, drained=%v, drainErr=%v), want (nil, true, true, context.Canceled)",
				res.err, res.timedOut, res.drained, res.drainErr,
			)
		}
		if !strings.Contains(res.drainErr.Error(), "WaitContext(loopCtx)") {
			t.Fatalf("drainErr = %q, want WaitContext(loopCtx) abort", res.drainErr)
		}
		if got := doneCalls.Load(); got != 1 {
			t.Fatalf("worker Done calls = %d, want 1", got)
		}
		if pending := res.finalPending; pending != 0 {
			t.Fatalf("final pending = %d, want 0", pending)
		}
	})

	t.Run("after WaitContext watchdog aborts dropped Done and drains published gate", func(t *testing.T) {
		baseline := append([]goleak.Option{goleak.IgnoreCurrent()}, integrationGoleakOptions()...)
		t.Cleanup(func() { goleak.VerifyNone(t, baseline...) })

		var (
			workerInSpin      = make(chan struct{})
			workerInSpinOnce  sync.Once
			releaseWorker     = make(chan struct{})
			releaseOnce       sync.Once
			doneCalls         atomic.Int64
			doneAtWatchdogEnd atomic.Int64
		)
		markWorkerInSpin := func() { workerInSpinOnce.Do(func() { close(workerInSpin) }) }
		unblockWorker := func() { releaseOnce.Do(func() { close(releaseWorker) }) }
		t.Cleanup(unblockWorker)

		res := runTrackedWaitGroupWaitContextHandoff(t, trackedWaitGroupHandoffOpts{
			iterations:      2,
			watchdogTimeout: 15 * time.Millisecond,
			drainTimeout:    2 * time.Second,
			beforeFirstPublish: func(ctx context.Context) {
				select {
				case <-workerInSpin:
				case <-ctx.Done():
				}
			},
			inGateWait: func(iter int64) {
				if iter == 1 {
					markWorkerInSpin()
					<-releaseWorker
				}
			},
			beforeDone: func(int64) {
				doneCalls.Add(1)
			},
			afterWorkerStop: func() {
				doneAtWatchdogEnd.Store(doneCalls.Load())
				unblockWorker()
			},
		})
		if !res.timedOut || !res.drained || !errors.Is(res.drainErr, context.Canceled) {
			t.Fatalf(
				"got (err=%v, timedOut=%v, drained=%v, drainErr=%v), want (nil, true, true, context.Canceled)",
				res.err, res.timedOut, res.drained, res.drainErr,
			)
		}
		if !strings.Contains(res.drainErr.Error(), "WaitContext(loopCtx)") {
			t.Fatalf("drainErr = %q, want WaitContext(loopCtx) abort", res.drainErr)
		}
		if got := doneAtWatchdogEnd.Load(); got != 0 {
			t.Fatalf("worker Done calls before release = %d, want 0", got)
		}
		if got := doneCalls.Load(); got != 1 {
			t.Fatalf("worker Done calls after draining published gate = %d, want 1", got)
		}
		if pending := res.finalPending; pending != 0 {
			t.Fatalf("final pending = %d, want 0", pending)
		}
	})
}

type trackedWaitGroupHandoffOpts struct {
	iterations         int64
	watchdogTimeout    time.Duration
	drainTimeout       time.Duration
	beforeFirstPublish func(ctx context.Context)
	inGateWait         func(iter int64)
	beforeDone         func(iter int64)
	afterWorkerStop    func()
}

type trackedWaitGroupHandoffResult struct {
	err          error
	timedOut     bool
	drained      bool
	drainErr     error
	finalPending int64
}

func runTrackedWaitGroupWaitContextHandoff(
	t *testing.T,
	opts trackedWaitGroupHandoffOpts,
) trackedWaitGroupHandoffResult {
	t.Helper()

	canceledCtx, cancelCanceled := context.WithCancel(context.Background())
	cancelCanceled()

	var (
		wg                 trackedWaitGroup
		gate               atomic.Int64
		workerStop         atomic.Bool
		workerOut          = make(chan struct{})
		firstGatePublished = make(chan struct{})
		firstGateOnce      sync.Once
	)
	loopCtx, stopLoop := context.WithCancel(context.Background())

	go func() {
		defer close(workerOut)
		for i := int64(1); i <= opts.iterations; i++ {
			for gate.Load() < i {
				if opts.inGateWait != nil {
					opts.inGateWait(i)
				}
				if workerStop.Load() {
					// Re-check gate after observing workerStop so any Add(1)
					// published before loop exit still gets its matching Done().
					if gate.Load() >= i {
						break
					}
					return
				}
				runtime.Gosched()
			}
			if opts.beforeDone != nil {
				opts.beforeDone(i)
			}
			wg.Done()
		}
	}()

	loopErr := make(chan error, 1)
	loopOut := make(chan struct{})
	go func() {
		defer close(loopOut)
		for i := int64(1); i <= opts.iterations; i++ {
			if err := loopCtx.Err(); err != nil {
				loopErr <- fmt.Errorf("iter %d: stopped before completion: %w", i, err)
				return
			}
			if i == 1 && opts.beforeFirstPublish != nil {
				opts.beforeFirstPublish(loopCtx)
				if err := loopCtx.Err(); err != nil {
					loopErr <- fmt.Errorf("iter %d: stopped before completion: %w", i, err)
					return
				}
			}
			wg.Add(1)
			gate.Store(i)
			if i == 1 {
				firstGateOnce.Do(func() { close(firstGatePublished) })
			}
			if err := wg.WaitContext(loopCtx); err != nil {
				loopErr <- fmt.Errorf("iter %d: WaitContext(loopCtx) = %w, want nil", i, err)
				return
			}
			if pending := wg.pending.Load(); pending != 0 {
				loopErr <- fmt.Errorf(
					"iter %d: pending = %d immediately after WaitContext, want 0",
					i, pending,
				)
				return
			}
			if err := wg.WaitContext(canceledCtx); err != nil {
				loopErr <- fmt.Errorf(
					"iter %d: WaitContext(canceled) after WaitContext = %w, want nil",
					i, err,
				)
				return
			}
		}
		loopErr <- nil
	}()

	var cleanupOnce sync.Once
	shutdownAll := func() {
		cleanupOnce.Do(func() {
			stopLoop()
			lifecycleWaitClosed(t, loopOut, 2*time.Second, "trackedWaitGroup WaitContext handoff loop")
			workerStop.Store(true)
			if opts.afterWorkerStop != nil {
				opts.afterWorkerStop()
			}
			lifecycleWaitClosed(t, workerOut, 2*time.Second, "trackedWaitGroup WaitContext handoff worker")
		})
	}
	t.Cleanup(shutdownAll)

	if opts.iterations >= 1 {
		if !lifecycleWaitClosed(
			t, firstGatePublished, opts.drainTimeout, "trackedWaitGroup WaitContext first gate publication",
		) {
			t.FailNow()
		}
	}

	err, timedOut, drained, drainErr := awaitWatchdogErrCh(
		loopErr, opts.watchdogTimeout, opts.drainTimeout, stopLoop,
	)
	shutdownAll()

	return trackedWaitGroupHandoffResult{
		err:          err,
		timedOut:     timedOut,
		drained:      drained,
		drainErr:     drainErr,
		finalPending: wg.pending.Load(),
	}
}

func TestAcquireQuarantineRaceClosedBoundsTeardown(t *testing.T) {
	baseline := append([]goleak.Option{goleak.IgnoreCurrent()}, integrationGoleakOptions()...)
	t.Cleanup(func() { goleak.VerifyNone(t, baseline...) })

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

	timer := time.NewTimer(2 * time.Second)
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
	baseline := append([]goleak.Option{goleak.IgnoreCurrent()}, integrationGoleakOptions()...)
	t.Cleanup(func() { goleak.VerifyNone(t, baseline...) })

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

	timer := time.NewTimer(2 * time.Second)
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
	baseline := append([]goleak.Option{goleak.IgnoreCurrent()}, integrationGoleakOptions()...)
	t.Cleanup(func() { goleak.VerifyNone(t, baseline...) })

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

	if !lifecycleWaitClosed(t, exited, 2*time.Second, "bounded closeQuarantineHandle") {
		t.FailNow()
	}

	wgDone := make(chan struct{})
	go func() {
		exp.quarantineCloseWG.Wait()
		close(wgDone)
	}()
	if !lifecycleWaitClosed(t, wgDone, 2*time.Second, "quarantineCloseWG.Wait") {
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
