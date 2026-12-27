// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	bqi "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/metadata"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
)

// rootTestShutdownWithTimeout invokes fn synchronously with a context bounded
// by timeout. Bounding relies on fn honoring ctx cancellation; if shutCtx
// expires, a nil return is normalized to shutCtx.Err() and a non-timeout error
// wraps shutCtx.Err() so deadline expiration is never masked.
func rootTestShutdownWithTimeout(fn func(context.Context) error, timeout time.Duration) error {
	shutCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	err := fn(shutCtx)
	if ctxErr := shutCtx.Err(); ctxErr != nil {
		if err == nil {
			return ctxErr
		}
		if !errors.Is(err, ctxErr) {
			return fmt.Errorf("%w: %w", ctxErr, err)
		}
	}
	return err
}

func rootTestRunBoundedShutdown(t *testing.T, desc string, fn func(context.Context) error) {
	t.Helper()
	if err := rootTestShutdownWithTimeout(fn, exporterTestWaitTimeout); errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("%s timed out after %v: %v", desc, exporterTestWaitTimeout, err)
	}
}

func rootTestShutdownCleanup(t *testing.T, desc string, fn func(context.Context) error) {
	t.Helper()
	t.Cleanup(func() {
		t.Helper()
		rootTestRunBoundedShutdown(t, desc, fn)
	})
}

func rootTestShutdownCheckedCleanup(t *testing.T, desc string, fn func(context.Context) error) {
	t.Helper()
	t.Cleanup(func() {
		t.Helper()
		if err := rootTestShutdownWithTimeout(fn, exporterTestWaitTimeout); err != nil {
			t.Errorf("%s: %v", desc, err)
		}
	})
}

func rootTestSleepContext(ctx context.Context, d time.Duration) bool {
	if ctx.Err() != nil {
		return false
	}
	if d <= 0 {
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func TestWriterObserverRecordsThroughTelemetry(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	rootTestShutdownCleanup(t, "meter provider Shutdown", provider.Shutdown)
	tel, err := metadata.NewTelemetry(provider)
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	var primaryObs bqi.Observer = newWriterObserver(tel, schema.SignalSpans, metadata.StreamRolePrimary)
	primaryObs.RecordInflightRequests(ctx, 2)
	primaryObs.RecordUnresolvedResults(ctx, 3)
	primaryObs.RecordAppendResultWait(ctx, 2*time.Second)
	primaryObs.RecordTimeoutAfterDispatch(ctx)
	primaryObs.RecordStreamRetirement(ctx)
	primaryObs.RecordBackpressureLevel(ctx, schema.SignalSpans, "otel_spans", 0.5)
	primaryObs.RecordEffectiveRequestBytes(ctx, schema.SignalSpans, "otel_spans", 1024)
	primaryObs.RecordBackpressureEvent(ctx, schema.SignalSpans, "otel_spans", "throttle")

	var quarantineObs bqi.Observer = newWriterObserver(tel, schema.SignalLogs, metadata.StreamRoleQuarantine)
	quarantineObs.RecordInflightRequests(ctx, 4)
	quarantineObs.RecordUnresolvedResults(ctx, 5)
	quarantineObs.RecordAppendResultWait(ctx, 3*time.Second)
	quarantineObs.RecordTimeoutAfterDispatch(ctx)
	quarantineObs.RecordStreamRetirement(ctx)

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &rm); err != nil {
		t.Fatal(err)
	}
	type pointKey struct {
		name       string
		signal     string
		streamRole string
	}
	got := map[pointKey]float64{}
	hasStreamRole := map[string]bool{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			record := func(attrs attribute.Set, val float64, add bool) {
				sig, _ := attrs.Value(metadata.AttrSignal)
				role, roleOK := attrs.Value(metadata.AttrStreamRole)
				if roleOK {
					hasStreamRole[m.Name] = true
				}
				k := pointKey{name: m.Name, signal: sig.AsString(), streamRole: role.AsString()}
				if add {
					got[k] += val
				} else {
					got[k] = val
				}
			}
			switch data := m.Data.(type) {
			case metricdata.Sum[int64]:
				for _, dp := range data.DataPoints {
					record(dp.Attributes, float64(dp.Value), true)
				}
			case metricdata.Gauge[int64]:
				for _, dp := range data.DataPoints {
					record(dp.Attributes, float64(dp.Value), false)
				}
			case metricdata.Gauge[float64]:
				for _, dp := range data.DataPoints {
					record(dp.Attributes, dp.Value, false)
				}
			case metricdata.Histogram[float64]:
				for _, dp := range data.DataPoints {
					record(dp.Attributes, dp.Sum, true)
				}
			}
		}
	}
	for k, want := range map[pointKey]float64{
		{name: "otelcol_exporter_bigquery_inflight_requests", signal: schema.SignalSpans, streamRole: metadata.StreamRolePrimary}:         2,
		{name: "otelcol_exporter_bigquery_inflight_requests", signal: schema.SignalLogs, streamRole: metadata.StreamRoleQuarantine}:       4,
		{name: "otelcol_exporter_bigquery_unresolved_results", signal: schema.SignalSpans, streamRole: metadata.StreamRolePrimary}:        3,
		{name: "otelcol_exporter_bigquery_unresolved_results", signal: schema.SignalLogs, streamRole: metadata.StreamRoleQuarantine}:      5,
		{name: "otelcol_exporter_bigquery_append_result_wait", signal: schema.SignalSpans, streamRole: metadata.StreamRolePrimary}:        2,
		{name: "otelcol_exporter_bigquery_append_result_wait", signal: schema.SignalLogs, streamRole: metadata.StreamRoleQuarantine}:      3,
		{name: "otelcol_exporter_bigquery_timeouts_after_dispatch", signal: schema.SignalSpans, streamRole: metadata.StreamRolePrimary}:   1,
		{name: "otelcol_exporter_bigquery_timeouts_after_dispatch", signal: schema.SignalLogs, streamRole: metadata.StreamRoleQuarantine}: 1,
		{name: "otelcol_exporter_bigquery_stream_retirements", signal: schema.SignalSpans, streamRole: metadata.StreamRolePrimary}:        1,
		{name: "otelcol_exporter_bigquery_stream_retirements", signal: schema.SignalLogs, streamRole: metadata.StreamRoleQuarantine}:      1,
		{name: "otelcol_exporter_bigquery_backpressure_level", signal: schema.SignalSpans, streamRole: ""}:                                0.5,
		{name: "otelcol_exporter_bigquery_effective_request_bytes", signal: schema.SignalSpans, streamRole: ""}:                           1024,
		{name: "otelcol_exporter_bigquery_backpressure_events", signal: schema.SignalSpans, streamRole: ""}:                               1,
	} {
		if v, ok := got[k]; !ok || v != want {
			t.Errorf("%+v = %v (recorded %v), want %v", k, v, ok, want)
		}
	}
	for _, nonLifecycle := range []string{
		"otelcol_exporter_bigquery_backpressure_level",
		"otelcol_exporter_bigquery_effective_request_bytes",
		"otelcol_exporter_bigquery_backpressure_events",
	} {
		if hasStreamRole[nonLifecycle] {
			t.Errorf("%s emitted unexpected %s attribute", nonLifecycle, metadata.AttrStreamRole)
		}
	}

	// A nil Telemetry records nothing, and its observer must not panic.
	nilObs := newWriterObserver(nil, schema.SignalSpans, metadata.StreamRolePrimary)
	nilObs.RecordInflightRequests(ctx, 1)
	nilObs.RecordUnresolvedResults(ctx, 1)
	nilObs.RecordAppendResultWait(ctx, time.Second)
	nilObs.RecordTimeoutAfterDispatch(ctx)
	nilObs.RecordStreamRetirement(ctx)
	nilObs.RecordBackpressureLevel(ctx, schema.SignalSpans, "otel_spans", 1)
	nilObs.RecordEffectiveRequestBytes(ctx, schema.SignalSpans, "otel_spans", 1)
	nilObs.RecordBackpressureEvent(ctx, schema.SignalSpans, "otel_spans", "recovery")
}

func TestRootTestShutdownWithTimeout(t *testing.T) {
	t.Run("returns nil when shutdown completes within timeout", func(t *testing.T) {
		if err := rootTestShutdownWithTimeout(func(context.Context) error { return nil }, time.Second); err != nil {
			t.Fatalf("rootTestShutdownWithTimeout = %v, want nil", err)
		}
	})

	t.Run("returns non-timeout error before deadline expiry", func(t *testing.T) {
		inner := errors.New("flush failed")
		err := rootTestShutdownWithTimeout(func(context.Context) error { return inner }, time.Second)
		if !errors.Is(err, inner) || errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("rootTestShutdownWithTimeout = %v, want %v without DeadlineExceeded", err, inner)
		}
	})

	t.Run("normalizes nil return after deadline expiry", func(t *testing.T) {
		err := rootTestShutdownWithTimeout(func(ctx context.Context) error {
			<-ctx.Done()
			return nil
		}, 20*time.Millisecond)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("rootTestShutdownWithTimeout = %v, want context.DeadlineExceeded", err)
		}
	})

	t.Run("preserves deadline alongside non-timeout shutdown error", func(t *testing.T) {
		inner := errors.New("flush failed")
		err := rootTestShutdownWithTimeout(func(ctx context.Context) error {
			<-ctx.Done()
			return inner
		}, 20*time.Millisecond)
		if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, inner) {
			t.Fatalf("rootTestShutdownWithTimeout = %v, want both DeadlineExceeded and %v", err, inner)
		}
	})

	t.Run("returns wrapped context error without double-wrapping", func(t *testing.T) {
		var wrapped error
		err := rootTestShutdownWithTimeout(func(ctx context.Context) error {
			<-ctx.Done()
			wrapped = fmt.Errorf("flush: %w", ctx.Err())
			return wrapped
		}, 20*time.Millisecond)
		if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, wrapped) || err.Error() != wrapped.Error() || strings.Count(err.Error(), context.DeadlineExceeded.Error()) != 1 {
			t.Fatalf("rootTestShutdownWithTimeout = %v, want unwrapped %v", err, wrapped)
		}
	})
}

func TestRootTestSleepContext(t *testing.T) {
	t.Run("completes after requested delay", func(t *testing.T) {
		const delay = 20 * time.Millisecond
		start := time.Now()
		if !rootTestSleepContext(context.Background(), delay) {
			t.Fatal("rootTestSleepContext = false, want true")
		}
		if elapsed := time.Since(start); elapsed < delay/2 {
			t.Fatalf("rootTestSleepContext returned after %v, want >= %v", elapsed, delay/2)
		}
	})

	t.Run("returns false immediately on already canceled context", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if rootTestSleepContext(ctx, 0) {
			t.Fatal("rootTestSleepContext(canceled, 0) = true, want false")
		}
		start := time.Now()
		if rootTestSleepContext(ctx, 2*time.Second) {
			t.Fatal("rootTestSleepContext(canceled, 2s) = true, want false")
		}
		if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
			t.Fatalf("rootTestSleepContext(canceled, 2s) took %v, want immediate return", elapsed)
		}
	})

	t.Run("aborts promptly when context cancels mid-sleep", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cancelTimer := time.AfterFunc(15*time.Millisecond, cancel)
		defer cancelTimer.Stop()
		start := time.Now()
		if rootTestSleepContext(ctx, 2*time.Second) {
			t.Fatal("rootTestSleepContext = true, want false on mid-sleep cancel")
		}
		if elapsed := time.Since(start); elapsed >= time.Second {
			t.Fatalf("rootTestSleepContext took %v after mid-sleep cancel, want < 1s", elapsed)
		}
	})
}
