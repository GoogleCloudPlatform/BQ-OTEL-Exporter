// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componentstatus"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.uber.org/goleak"
	"go.uber.org/zap"

	bqi "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/metadata"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/offload"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

type shutdownTestBlobStore struct {
	writeFn func(ctx context.Context, bucket, object, contentType string, data []byte) (string, error)
	closed  atomic.Bool
}

func (s *shutdownTestBlobStore) WriteObject(ctx context.Context, bucket, object, contentType string, data []byte) (string, error) {
	return s.writeFn(ctx, bucket, object, contentType, data)
}

func (s *shutdownTestBlobStore) Close() error {
	s.closed.Store(true)
	return nil
}

type shutdownTestAppender struct {
	appendFn func(ctx context.Context, rows [][]byte) bqi.AppendOutcome
	appends  atomic.Int32
	closed   atomic.Int32
}

func (a *shutdownTestAppender) Append(ctx context.Context, rows [][]byte) bqi.AppendOutcome {
	a.appends.Add(1)
	if a.appendFn != nil {
		return a.appendFn(ctx, rows)
	}
	return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
}

func (a *shutdownTestAppender) Close() error {
	return a.CloseContext(context.Background())
}

func (a *shutdownTestAppender) CloseContext(context.Context) error {
	a.closed.Add(1)
	return nil
}

func tlsConfigNil(e *signalExporter) bool {
	cfg, _ := e.cachedTLSConfig()
	return cfg == nil
}

func TestShutdownWaitsForInFlightQuarantineReconnectDial(t *testing.T) {
	t.Run("cancels_dial_and_waits_for_lost_race_teardown_before_auth_and_tls_cleanup", func(t *testing.T) {
		baseline := append([]goleak.Option{goleak.IgnoreCurrent()}, integrationGoleakOptions()...)
		t.Cleanup(func() { goleak.VerifyNone(t, baseline...) })

		cfg := validConfig()
		cfg.Quarantine.Enabled = true
		exp := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
		exp.teardownTimeout = 200 * time.Millisecond

		exp.tlsMu.Lock()
		exp.tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		exp.tlsMu.Unlock()

		var (
			authCleaned                  atomic.Bool
			closerClosedAtAuthCleanup    atomic.Int32
			dialSawAuthCleanedAfterAbort atomic.Bool
			dialSawNilTLSAfterAbort      atomic.Bool
			dialSawCtxCanceled           atomic.Bool
			clientCancelCalls            atomic.Int32
		)
		closer := &lifecycleRecordingCloser{}
		exp.authCleanup = []func(){
			func() {
				closerClosedAtAuthCleanup.Store(closer.closed.Load())
				authCleaned.Store(true)
			},
		}

		dialEntered := make(chan struct{})
		dialCanceled := make(chan struct{})
		releaseDial := make(chan struct{})
		var releaseOnce sync.Once
		unblockDial := func() { releaseOnce.Do(func() { close(releaseDial) }) }
		t.Cleanup(unblockDial)

		exp.quarantineFactory = func(dialCtx context.Context) (*quarantineHandle, error) {
			close(dialEntered)
			<-dialCtx.Done()
			dialSawCtxCanceled.Store(errors.Is(dialCtx.Err(), context.Canceled))
			close(dialCanceled)
			<-releaseDial
			dialSawAuthCleanedAfterAbort.Store(authCleaned.Load())
			dialSawNilTLSAfterAbort.Store(tlsConfigNil(exp))
			return &quarantineHandle{
				writer:       lifecycleNopAppender{},
				client:       closer,
				clientCancel: func() { clientCancelCalls.Add(1) },
			}, nil
		}

		acquireDone := make(chan error, 1)
		acquireExited := make(chan struct{})
		go func() {
			defer close(acquireExited)
			q, rel, err := exp.acquireQuarantine(context.Background())
			if rel != nil {
				rel()
			}
			if q != nil {
				acquireDone <- errors.New("expected nil quarantine writer after shutdown closed quarantine")
				return
			}
			acquireDone <- err
		}()
		t.Cleanup(func() {
			unblockDial()
			lifecycleWaitClosed(t, acquireExited, 2*time.Second, "acquireQuarantine goroutine")
		})

		if !lifecycleWaitClosed(t, dialEntered, 2*time.Second, "quarantineFactory entry") {
			t.FailNow()
		}

		shutdownDone := make(chan error, 1)
		shutdownExited := make(chan struct{})
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		go func() {
			defer close(shutdownExited)
			shutdownDone <- exp.shutdownStatus(shutdownCtx, false)
		}()
		t.Cleanup(func() {
			unblockDial()
			lifecycleWaitClosed(t, shutdownExited, 2*time.Second, "shutdownStatus goroutine")
		})

		if !lifecycleWaitClosed(t, dialCanceled, 2*time.Second, "dialCtx cancellation on shutdown") {
			t.FailNow()
		}

		select {
		case err := <-shutdownDone:
			t.Fatalf("shutdownStatus returned early (%v) while acquireQuarantine dial was still active", err)
		default:
		}

		unblockDial()

		if err := exporterTestWaitRecv(t, acquireDone, 2*time.Second, "acquireQuarantine result"); err != nil {
			t.Fatalf("acquireQuarantine() error = %v, want nil", err)
		}
		if err := exporterTestWaitRecv(t, shutdownDone, 2*time.Second, "shutdownStatus result"); err != nil {
			t.Fatalf("shutdownStatus() error = %v, want nil", err)
		}
		if !dialSawCtxCanceled.Load() {
			t.Fatal("expected acquireQuarantine dialCtx to be canceled by shutdownStatus")
		}
		if dialSawAuthCleanedAfterAbort.Load() || dialSawNilTLSAfterAbort.Load() {
			t.Fatalf("dial observed torn-down state before exiting: authCleaned=%v nilTLS=%v",
				dialSawAuthCleanedAfterAbort.Load(), dialSawNilTLSAfterAbort.Load())
		}
		if closerClosedAtAuthCleanup.Load() != 1 {
			t.Fatalf("quarantine closer closed count when authCleanup ran = %d, want 1",
				closerClosedAtAuthCleanup.Load())
		}
		if closer.closed.Load() != 1 {
			t.Fatalf("quarantine closer closed count = %d, want 1", closer.closed.Load())
		}
		if clientCancelCalls.Load() == 0 {
			t.Fatal("expected lost-race quarantine handle clientCancel to be called")
		}
		if !authCleaned.Load() || !tlsConfigNil(exp) {
			t.Fatalf("post-shutdown cleanup incomplete: authCleaned=%v tlsNil=%v",
				authCleaned.Load(), tlsConfigNil(exp))
		}
	})

	t.Run("bounded_shutdown_timeout_returns_promptly_on_stuck_dial", func(t *testing.T) {
		baseline := append([]goleak.Option{goleak.IgnoreCurrent()}, integrationGoleakOptions()...)
		t.Cleanup(func() { goleak.VerifyNone(t, baseline...) })

		cfg := validConfig()
		cfg.Quarantine.Enabled = true
		exp := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())

		dialEntered := make(chan struct{})
		releaseDial := make(chan struct{})
		var releaseOnce sync.Once
		unblockDial := func() { releaseOnce.Do(func() { close(releaseDial) }) }
		t.Cleanup(unblockDial)

		exp.quarantineFactory = func(context.Context) (*quarantineHandle, error) {
			close(dialEntered)
			<-releaseDial
			return nil, context.Canceled
		}

		acquireExited := make(chan struct{})
		go func() {
			defer close(acquireExited)
			_, rel, _ := exp.acquireQuarantine(context.Background())
			if rel != nil {
				rel()
			}
		}()
		t.Cleanup(func() {
			unblockDial()
			lifecycleWaitClosed(t, acquireExited, 2*time.Second, "stuck dial goroutine")
		})

		if !lifecycleWaitClosed(t, dialEntered, 2*time.Second, "stuck dial entry") {
			t.FailNow()
		}

		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer shutdownCancel()
		start := time.Now()
		err := exp.shutdownStatus(shutdownCtx, false)
		elapsed := time.Since(start)

		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("shutdownStatus() error = %v, want %v", err, context.DeadlineExceeded)
		}
		if !strings.Contains(err.Error(), "waiting for active quarantine operations to stop") {
			t.Fatalf("shutdownStatus() error = %v, want active quarantine drain timeout message", err)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("shutdownStatus() blocked for %v past 40ms timeout", elapsed)
		}
	})
}

func TestShutdownWaitsForActiveQuarantineWorkBeforeTeardown(t *testing.T) {
	t.Run("cancels_detached_qCtx_and_drains_buildRows_offload_before_closing_client_offloader_and_auth", func(t *testing.T) {
		baseline := append([]goleak.Option{goleak.IgnoreCurrent()}, integrationGoleakOptions()...)
		t.Cleanup(func() { goleak.VerifyNone(t, baseline...) })

		cfg := validConfig()
		cfg.Quarantine.Enabled = true
		cfg.Quarantine.Timeout = 10 * time.Second
		cfg.Offload.Enabled = true
		cfg.Offload.Bucket = "test-quarantine-bucket"
		cfg.Offload.MinBytes = 64

		exp := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
		qEnc, err := protoenc.New(schema.QuarantineTableSchema())
		if err != nil {
			t.Fatalf("protoenc.New: %v", err)
		}
		exp.quarantineEnc = qEnc
		exp.tlsMu.Lock()
		exp.tlsConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		exp.tlsMu.Unlock()

		qWriter := &shutdownTestAppender{}
		qCloser := &lifecycleRecordingCloser{}
		var qClientCanceled atomic.Bool
		qh := &quarantineHandle{
			writer:       qWriter,
			client:       qCloser,
			clientCancel: func() { qClientCanceled.Store(true) },
		}
		exp.quarantineHandle = qh
		exp.quarantine = qh.writer
		exp.quarantineClient = qh.client

		var (
			authCleaned               atomic.Bool
			qCloserAtAuthCleanup      atomic.Int32
			storeClosedAtAuthCleanup  atomic.Bool
			offloadSawCtxCanceled     atomic.Bool
			offloadSawStoreClosed     atomic.Bool
			offloadSawNilStore        atomic.Bool
			offloadSawQWriterClosed   atomic.Bool
			offloadSawQCloserClosed   atomic.Bool
			offloadSawQClientCanceled atomic.Bool
			offloadSawAuthCleaned     atomic.Bool
			offloadSawNilTLS          atomic.Bool
			offloadEntered            = make(chan struct{})
			offloadObservedCancel     = make(chan struct{})
			releaseOffload            = make(chan struct{})
			releaseOnce               sync.Once
		)
		unblockOffload := func() { releaseOnce.Do(func() { close(releaseOffload) }) }
		t.Cleanup(unblockOffload)

		var store *shutdownTestBlobStore
		store = &shutdownTestBlobStore{
			writeFn: func(qCtx context.Context, _, _, _ string, _ []byte) (string, error) {
				close(offloadEntered)
				<-qCtx.Done()
				offloadSawCtxCanceled.Store(errors.Is(qCtx.Err(), context.Canceled))
				close(offloadObservedCancel)
				<-releaseOffload
				offloadSawStoreClosed.Store(store.closed.Load())
				offloadSawNilStore.Store(exp.offloader.Store() == nil)
				offloadSawQWriterClosed.Store(qWriter.closed.Load() > 0)
				offloadSawQCloserClosed.Store(qCloser.closed.Load() > 0)
				offloadSawQClientCanceled.Store(qClientCanceled.Load())
				offloadSawAuthCleaned.Store(authCleaned.Load())
				offloadSawNilTLS.Store(tlsConfigNil(exp))
				return "", qCtx.Err()
			},
		}
		off, err := offload.New(store, offload.Options{
			Bucket:         cfg.Offload.Bucket,
			MinBytes:       cfg.Offload.MinBytes,
			MaxObjectBytes: cfg.Offload.MaxObjectBytes,
		})
		if err != nil {
			t.Fatalf("offload.New: %v", err)
		}
		exp.offloader = off

		exp.authCleanup = []func(){
			func() {
				qCloserAtAuthCleanup.Store(qCloser.closed.Load())
				storeClosedAtAuthCleanup.Store(store.closed.Load())
				authCleaned.Store(true)
			},
		}

		// Use an already-canceled caller context to prove quarantineContext
		// still detaches from caller cancellation while canceling on shutdown.
		callerCtx, callerCancel := context.WithCancel(context.Background())
		callerCancel()

		payload := bytes.Repeat([]byte("a"), 256)
		workExited := make(chan struct{})
		go func() {
			defer close(workExited)
			exp.quarantineOrRecordDetached(
				callerCtx,
				[]transform.Rejection{{Index: 0, Reason: transform.ReasonRowBytes}},
				nil,
				nil,
				nil,
				"",
				"op-quarantine-drain",
				func(_ []transform.QuarantineEntry, qOpts transform.Options) []transform.Row {
					_ = exp.offloader.OffloadQuarantine(qOpts.Context, schema.SignalSpans, payload)
					return []transform.Row{{
						"ingest_time":   int64(1_700_000_000_000_000),
						"signal":        schema.SignalSpans,
						"error_code":    "ROW_BYTES",
						"error_message": "oversize row",
						"raw_payload":   "{}",
					}}
				},
			)
		}()
		t.Cleanup(func() {
			unblockOffload()
			lifecycleWaitClosed(t, workExited, 2*time.Second, "quarantineOrRecordDetached goroutine")
		})

		if !lifecycleWaitClosed(t, offloadEntered, 2*time.Second, "OffloadQuarantine entry") {
			t.FailNow()
		}

		shutdownDone := make(chan error, 1)
		shutdownExited := make(chan struct{})
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		go func() {
			defer close(shutdownExited)
			shutdownDone <- exp.shutdownStatus(shutdownCtx, false)
		}()
		t.Cleanup(func() {
			unblockOffload()
			lifecycleWaitClosed(t, shutdownExited, 2*time.Second, "shutdownStatus goroutine")
		})

		if !lifecycleWaitClosed(t, offloadObservedCancel, 2*time.Second, "OffloadQuarantine qCtx cancellation") {
			t.FailNow()
		}

		select {
		case err := <-shutdownDone:
			t.Fatalf("shutdownStatus returned early (%v) while quarantineOrRecordDetached was active", err)
		default:
		}

		unblockOffload()

		if !lifecycleWaitClosed(t, workExited, 2*time.Second, "quarantineOrRecordDetached exit") {
			t.FailNow()
		}
		if err := exporterTestWaitRecv(t, shutdownDone, 2*time.Second, "shutdownStatus result"); err != nil {
			t.Fatalf("shutdownStatus() error = %v, want nil", err)
		}

		if !offloadSawCtxCanceled.Load() {
			t.Fatal("expected quarantine qCtx to be canceled when shutdownStatus began")
		}
		if offloadSawStoreClosed.Load() || offloadSawNilStore.Load() ||
			offloadSawQWriterClosed.Load() || offloadSawQCloserClosed.Load() ||
			offloadSawQClientCanceled.Load() || offloadSawAuthCleaned.Load() || offloadSawNilTLS.Load() {
			t.Fatalf(
				"active OffloadQuarantine observed premature teardown: storeClosed=%v nilStore=%v qWriterClosed=%v qCloserClosed=%v qClientCanceled=%v authCleaned=%v nilTLS=%v",
				offloadSawStoreClosed.Load(), offloadSawNilStore.Load(),
				offloadSawQWriterClosed.Load(), offloadSawQCloserClosed.Load(),
				offloadSawQClientCanceled.Load(), offloadSawAuthCleaned.Load(), offloadSawNilTLS.Load(),
			)
		}
		if qWriter.appends.Load() != 0 {
			t.Fatalf("quarantine writer Append calls after qCtx cancel = %d, want 0", qWriter.appends.Load())
		}
		if qCloserAtAuthCleanup.Load() != 1 || !storeClosedAtAuthCleanup.Load() {
			t.Fatalf("teardown ordering violated at authCleanup: qCloserClosed=%d storeClosed=%v",
				qCloserAtAuthCleanup.Load(), storeClosedAtAuthCleanup.Load())
		}
		if qWriter.closed.Load() != 1 || qCloser.closed.Load() != 1 || !qClientCanceled.Load() || !store.closed.Load() || exp.offloader.Store() != nil || !authCleaned.Load() || !tlsConfigNil(exp) {
			t.Fatalf("incomplete post-shutdown teardown: qWriterClosed=%d qCloserClosed=%d qClientCanceled=%v storeClosed=%v nilStore=%v authCleaned=%v nilTLS=%v",
				qWriter.closed.Load(), qCloser.closed.Load(), qClientCanceled.Load(),
				store.closed.Load(), exp.offloader.Store() == nil, authCleaned.Load(), tlsConfigNil(exp))
		}
	})

	t.Run("cancels_deadline_ctx_in_quarantineRows_and_waits_for_append_before_close", func(t *testing.T) {
		baseline := append([]goleak.Option{goleak.IgnoreCurrent()}, integrationGoleakOptions()...)
		t.Cleanup(func() { goleak.VerifyNone(t, baseline...) })

		cfg := validConfig()
		cfg.Quarantine.Enabled = true
		exp := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
		qEnc, err := protoenc.New(schema.QuarantineTableSchema())
		if err != nil {
			t.Fatalf("protoenc.New: %v", err)
		}
		exp.quarantineEnc = qEnc

		appendEntered := make(chan struct{})
		appendCanceled := make(chan struct{})
		releaseAppend := make(chan struct{})
		var releaseOnce sync.Once
		unblockAppend := func() { releaseOnce.Do(func() { close(releaseAppend) }) }
		t.Cleanup(unblockAppend)

		var (
			appendSawCtxCanceled    atomic.Bool
			appendSawCloserClosed   atomic.Bool
			appendSawClientCanceled atomic.Bool
			qClientCanceled         atomic.Bool
		)
		qCloser := &lifecycleRecordingCloser{}
		qWriter := &shutdownTestAppender{
			appendFn: func(qCtx context.Context, _ [][]byte) bqi.AppendOutcome {
				close(appendEntered)
				<-qCtx.Done()
				appendSawCtxCanceled.Store(errors.Is(qCtx.Err(), context.Canceled))
				close(appendCanceled)
				<-releaseAppend
				appendSawCloserClosed.Store(qCloser.closed.Load() > 0)
				appendSawClientCanceled.Store(qClientCanceled.Load())
				return bqi.AppendOutcome{Err: qCtx.Err(), Verdict: bqi.Classify(qCtx.Err())}
			},
		}
		qh := &quarantineHandle{
			writer:       qWriter,
			client:       qCloser,
			clientCancel: func() { qClientCanceled.Store(true) },
		}
		exp.quarantineHandle = qh
		exp.quarantine = qh.writer
		exp.quarantineClient = qh.client

		row := transform.Row{
			"ingest_time":   int64(1_700_000_000_000_000),
			"signal":        schema.SignalSpans,
			"error_code":    "ROW_ERROR",
			"error_message": "bad row",
			"raw_payload":   "{}",
		}

		// Supply a caller context that already has a generous deadline so
		// quarantineRows exercises the hasDeadline shutdown-linking branch.
		reqCtx, reqCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer reqCancel()

		rowsExited := make(chan struct{})
		go func() {
			defer close(rowsExited)
			exp.quarantineRows(reqCtx, []transform.Row{row}, "op-deadline-rows")
		}()
		t.Cleanup(func() {
			unblockAppend()
			lifecycleWaitClosed(t, rowsExited, 2*time.Second, "quarantineRows goroutine")
		})

		if !lifecycleWaitClosed(t, appendEntered, 2*time.Second, "quarantineRows Append entry") {
			t.FailNow()
		}

		shutdownDone := make(chan error, 1)
		shutdownExited := make(chan struct{})
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutdownCancel()
		go func() {
			defer close(shutdownExited)
			shutdownDone <- exp.shutdownStatus(shutdownCtx, false)
		}()
		t.Cleanup(func() {
			unblockAppend()
			lifecycleWaitClosed(t, shutdownExited, 2*time.Second, "shutdownStatus goroutine")
		})

		if !lifecycleWaitClosed(t, appendCanceled, 2*time.Second, "quarantineRows qCtx cancellation") {
			t.FailNow()
		}

		unblockAppend()

		if !lifecycleWaitClosed(t, rowsExited, 2*time.Second, "quarantineRows exit") {
			t.FailNow()
		}
		if err := exporterTestWaitRecv(t, shutdownDone, 2*time.Second, "shutdownStatus result"); err != nil {
			t.Fatalf("shutdownStatus() error = %v, want nil", err)
		}
		if !appendSawCtxCanceled.Load() {
			t.Fatal("expected deadline-bearing quarantineRows ctx to cancel on shutdown")
		}
		if appendSawCloserClosed.Load() || appendSawClientCanceled.Load() {
			t.Fatalf("quarantineRows Append observed closed client before release: closerClosed=%v clientCanceled=%v",
				appendSawCloserClosed.Load(), appendSawClientCanceled.Load())
		}
		if qWriter.closed.Load() != 1 || qCloser.closed.Load() != 1 {
			t.Fatalf("post-shutdown quarantine handle close counts = (writer=%d, client=%d), want (1, 1)",
				qWriter.closed.Load(), qCloser.closed.Load())
		}
	})

	t.Run("bounded_shutdown_timeout_returns_promptly_on_stuck_quarantine_work", func(t *testing.T) {
		baseline := append([]goleak.Option{goleak.IgnoreCurrent()}, integrationGoleakOptions()...)
		t.Cleanup(func() { goleak.VerifyNone(t, baseline...) })

		cfg := validConfig()
		cfg.Quarantine.Enabled = true
		cfg.Quarantine.Timeout = 10 * time.Second
		exp := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
		qEnc, err := protoenc.New(schema.QuarantineTableSchema())
		if err != nil {
			t.Fatalf("protoenc.New: %v", err)
		}
		exp.quarantineEnc = qEnc

		qWriter := &shutdownTestAppender{}
		qCloser := &lifecycleRecordingCloser{}
		qh := &quarantineHandle{
			writer: qWriter,
			client: qCloser,
		}
		exp.quarantineHandle = qh
		exp.quarantine = qh.writer
		exp.quarantineClient = qh.client

		buildEntered := make(chan struct{})
		releaseBuild := make(chan struct{})
		var releaseOnce sync.Once
		unblockBuild := func() { releaseOnce.Do(func() { close(releaseBuild) }) }
		t.Cleanup(unblockBuild)

		workExited := make(chan struct{})
		go func() {
			defer close(workExited)
			exp.quarantineOrRecordDetached(
				context.Background(),
				[]transform.Rejection{{Index: 0, Reason: transform.ReasonRowBytes}},
				nil,
				nil,
				nil,
				"",
				"op-stuck-quarantine",
				func([]transform.QuarantineEntry, transform.Options) []transform.Row {
					close(buildEntered)
					<-releaseBuild
					return nil
				},
			)
		}()
		t.Cleanup(func() {
			unblockBuild()
			lifecycleWaitClosed(t, workExited, 2*time.Second, "stuck quarantineOrRecordDetached goroutine")
		})

		if !lifecycleWaitClosed(t, buildEntered, 2*time.Second, "stuck buildRows entry") {
			t.FailNow()
		}

		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
		defer shutdownCancel()
		start := time.Now()
		err = exp.shutdownStatus(shutdownCtx, false)
		elapsed := time.Since(start)

		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("shutdownStatus() error = %v, want %v", err, context.DeadlineExceeded)
		}
		if !strings.Contains(err.Error(), "waiting for active quarantine operations to stop") {
			t.Fatalf("shutdownStatus() error = %v, want active quarantine drain timeout message", err)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("shutdownStatus() blocked for %v past 40ms timeout", elapsed)
		}
	})
}

func TestAppendEncodedWithMixedRowErrorsAndPermanentTelemetry(t *testing.T) {
	newExporterWithTelemetry := func(t *testing.T, routed bool) (*signalExporter, *syncStatusHost, *sdkmetric.ManualReader) {
		t.Helper()
		reader := sdkmetric.NewManualReader()
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		rootTestShutdownCleanup(t, "meter provider Shutdown", mp.Shutdown)
		tel, err := metadata.NewTelemetry(mp)
		if err != nil {
			t.Fatalf("NewTelemetry: %v", err)
		}
		var cfg *Config
		if routed {
			cfg = routingTestConfig(false, false)
		} else {
			cfg = validConfig()
		}
		se := newSignalExporter(component.TelemetrySettings{
			Logger:        zap.NewNop(),
			MeterProvider: mp,
		}, cfg, cfg.Traces.Table, schema.SpansTableSchema())
		se.tel = tel
		host := &syncStatusHost{}
		se.host = host
		return se, host, reader
	}

	permErr := errors.New("sub-request permanent invalid argument")
	permVerdict := bqi.Verdict{
		Class:          bqi.Permanent,
		Owner:          bqi.OwnerExporter,
		Label:          bqi.LabelInvalidArgument,
		StreamRecreate: false,
	}

	t.Run("static_mode_mixed_row_errors_and_permanent_records_retry_and_recoverable_status", func(t *testing.T) {
		se, host, reader := newExporterWithTelemetry(t, false)
		w := &shutdownTestAppender{
			appendFn: func(context.Context, [][]byte) bqi.AppendOutcome {
				return bqi.AppendOutcome{
					RowErrors: []bqi.RowError{{Index: 0, Code: "INVALID_VALUE", Message: "bad row 0"}},
					Err:       permErr,
					Verdict:   permVerdict,
				}
			},
		}

		dec := se.appendEncodedWith(
			context.Background(), w, se.tableID(), "",
			[][]byte{[]byte("r0"), []byte("r1")}, []int{0, 1}, "op-mixed-static",
		)
		if dec.permanent {
			t.Fatal("appendEncodedWith() returned permanent=true, want retryable decision when RowErrors is non-empty")
		}
		if !errors.Is(dec.err, permErr) {
			t.Fatalf("appendEncodedWith() err = %v, want %v", dec.err, permErr)
		}
		if !slices.Equal(dec.retryableIndices, []int{1}) {
			t.Fatalf("retryableIndices = %v, want [1]", dec.retryableIndices)
		}
		if len(dec.rowErrors) != 1 || dec.rowErrors[0].Index != 0 {
			t.Fatalf("rowErrors = %+v, want 1 entry at index 0", dec.rowErrors)
		}
		if got := host.statuses(); !slices.Equal(got, []componentstatus.Status{componentstatus.StatusRecoverableError}) {
			t.Fatalf("componentstatus events = %v, want [StatusRecoverableError]", got)
		}
		if got := metricInt64SumOrZero(t, reader, "otelcol_exporter_bigquery_retries"); got != 1 {
			t.Fatalf("otelcol_exporter_bigquery_retries = %d, want 1", got)
		}
	})

	t.Run("static_mode_all_rows_in_row_errors_with_permanent_err_omits_retry_and_permanent_status", func(t *testing.T) {
		se, host, reader := newExporterWithTelemetry(t, false)
		w := &shutdownTestAppender{
			appendFn: func(context.Context, [][]byte) bqi.AppendOutcome {
				return bqi.AppendOutcome{
					RowErrors: []bqi.RowError{{Index: 0, Code: "INVALID_VALUE", Message: "bad row 0"}},
					Err:       permErr,
					Verdict:   permVerdict,
				}
			},
		}

		dec := se.appendEncodedWith(
			context.Background(), w, se.tableID(), "",
			[][]byte{[]byte("r0")}, []int{0}, "op-mixed-no-retryable",
		)
		if dec.permanent || dec.err != nil || len(dec.retryableIndices) != 0 {
			t.Fatalf("appendEncodedWith() = (permanent=%v, err=%v, retryable=%v), want (false, nil, [])",
				dec.permanent, dec.err, dec.retryableIndices)
		}
		if len(dec.rowErrors) != 1 {
			t.Fatalf("rowErrors = %d, want 1", len(dec.rowErrors))
		}
		if got := host.statuses(); !slices.Equal(got, []componentstatus.Status{componentstatus.StatusRecoverableError}) {
			t.Fatalf("componentstatus events = %v, want [StatusRecoverableError]", got)
		}
		if got := metricInt64SumOrZero(t, reader, "otelcol_exporter_bigquery_retries"); got != 0 {
			t.Fatalf("otelcol_exporter_bigquery_retries = %d, want 0 when no retryable rows remain", got)
		}
	})

	t.Run("static_mode_pure_permanent_without_row_errors_keeps_permanent_status_and_zero_retries", func(t *testing.T) {
		se, host, reader := newExporterWithTelemetry(t, false)
		w := &shutdownTestAppender{
			appendFn: func(context.Context, [][]byte) bqi.AppendOutcome {
				return bqi.AppendOutcome{
					Err:     permErr,
					Verdict: permVerdict,
				}
			},
		}

		dec := se.appendEncodedWith(
			context.Background(), w, se.tableID(), "",
			[][]byte{[]byte("r0"), []byte("r1")}, []int{0, 1}, "op-pure-permanent",
		)
		if !dec.permanent || !errors.Is(dec.err, permErr) {
			t.Fatalf("appendEncodedWith() = (permanent=%v, err=%v), want (true, %v)", dec.permanent, dec.err, permErr)
		}
		if got := host.statuses(); !slices.Equal(got, []componentstatus.Status{componentstatus.StatusPermanentError}) {
			t.Fatalf("componentstatus events = %v, want [StatusPermanentError]", got)
		}
		if got := metricInt64SumOrZero(t, reader, "otelcol_exporter_bigquery_retries"); got != 0 {
			t.Fatalf("otelcol_exporter_bigquery_retries = %d, want 0", got)
		}
	})

	t.Run("routed_mode_mixed_row_errors_and_permanent_records_retry_and_recoverable_status", func(t *testing.T) {
		se, host, reader := newExporterWithTelemetry(t, true)
		w := &shutdownTestAppender{
			appendFn: func(context.Context, [][]byte) bqi.AppendOutcome {
				return bqi.AppendOutcome{
					RowErrors: []bqi.RowError{{Index: 0, Code: "INVALID_VALUE", Message: "bad row 0"}},
					Err:       permErr,
					Verdict:   permVerdict,
				}
			},
		}

		dec := se.appendEncodedWith(
			context.Background(), w, "tenant-a-proj.otel_a.spans_a", "tenant-a",
			[][]byte{[]byte("r0"), []byte("r1")}, []int{0, 1}, "op-mixed-routed",
		)
		if dec.permanent || !errors.Is(dec.err, permErr) || !slices.Equal(dec.retryableIndices, []int{1}) {
			t.Fatalf("appendEncodedWith() = (permanent=%v, err=%v, retryable=%v), want (false, %v, [1])",
				dec.permanent, dec.err, dec.retryableIndices, permErr)
		}
		if got := host.statuses(); !slices.Equal(got, []componentstatus.Status{componentstatus.StatusRecoverableError}) {
			t.Fatalf("componentstatus events = %v, want [StatusRecoverableError]", got)
		}
		if got := metricInt64SumOrZero(t, reader, "otelcol_exporter_bigquery_retries"); got != 1 {
			t.Fatalf("otelcol_exporter_bigquery_retries = %d, want 1", got)
		}
	})
}
