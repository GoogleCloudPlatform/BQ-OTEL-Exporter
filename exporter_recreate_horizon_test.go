// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"context"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/config/configretry"
	"go.opentelemetry.io/collector/consumer/consumererror"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/zap"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
)

// The writer's retry horizon sits inside exporterhelper's retry budget, so
// the attempt that finds an outage past it still has budget left to route
// the batch to quarantine before the retry sender gives up on it.
func TestWriterRetryHorizonFromRetryConfig(t *testing.T) {
	tests := map[string]struct {
		cfg  configretry.BackOffConfig
		want time.Duration
	}{
		"default budget keeps a 30s margin": {
			configretry.BackOffConfig{Enabled: true, MaxElapsedTime: 900 * time.Second}, 870 * time.Second,
		},
		"budget just over a minute keeps the margin": {
			configretry.BackOffConfig{Enabled: true, MaxElapsedTime: 61 * time.Second}, 31 * time.Second,
		},
		"one-minute budget is used whole": {
			configretry.BackOffConfig{Enabled: true, MaxElapsedTime: 60 * time.Second}, 60 * time.Second,
		},
		"short budget is used whole": {
			configretry.BackOffConfig{Enabled: true, MaxElapsedTime: 30 * time.Second}, 30 * time.Second,
		},
		"retries disabled have no horizon": {
			configretry.BackOffConfig{Enabled: false, MaxElapsedTime: 900 * time.Second}, 0,
		},
		"unlimited budget has no horizon": {
			configretry.BackOffConfig{Enabled: true, MaxElapsedTime: 0}, 0,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if got := writerRetryHorizon(tc.cfg); got != tc.want {
				t.Fatalf("writerRetryHorizon(enabled=%v, max_elapsed_time=%v) = %v, want %v",
					tc.cfg.Enabled, tc.cfg.MaxElapsedTime, got, tc.want)
			}
		})
	}
}

// horizonClock is the virtual clock the exporter hands its writers in the
// horizon test, so a fifteen-minute outage runs in milliseconds.
type horizonClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *horizonClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *horizonClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// A schema mismatch that outlives the retry horizon must not exhaust
// exporterhelper's retry budget and drop the batch unrecorded. Inside the
// horizon the batch goes back for retry with nothing quarantined; the first
// attempt at the horizon quarantines the rows and returns a permanent error.
func TestPushQuarantinesRowsWhenStreamOutageOutlivesRetryHorizon(t *testing.T) {
	srv := bqfake.NewServer(t)
	wireFakeHooks(t, srv)

	cfg := validConfig()
	cfg.Project = "my-project"
	cfg.Dataset = "otel"
	cfg.Location = "US"
	cfg.AutoCreate.Dataset = true
	cfg.AutoCreate.Tables = true
	cfg.Quarantine.Enabled = true
	horizon := writerRetryHorizon(cfg.BackOffConfig)
	if horizon <= 0 {
		t.Fatalf("default retry configuration derives horizon %v, want a finite horizon", horizon)
	}

	settings := component.TelemetrySettings{
		Logger:        zap.NewNop(),
		MeterProvider: noop.NewMeterProvider(),
		Resource:      pcommon.NewResource(),
	}
	tracesExp, err := newTracesExporter(settings, cfg)
	if err != nil {
		t.Fatalf("newTracesExporter: %v", err)
	}
	clock := &horizonClock{now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	tracesExp.writerNow = clock.Now
	ctx := context.Background()
	if err := tracesExp.start(ctx, nil); err != nil {
		t.Fatalf("tracesExporter.start: %v", err)
	}
	t.Cleanup(func() { _ = tracesExp.shutdown(context.Background()) })

	const spans = 3
	mismatch := bqfake.Fault{Mode: bqfake.FaultInvalidArgument, Table: "otel_spans", Message: "schema mismatch: extra field"}
	srv.EnqueueFault(mismatch, mismatch, mismatch)

	for _, step := range []struct {
		name    string
		advance time.Duration
	}{
		{"outage start", 0},
		{"one second inside the horizon", horizon - time.Second},
	} {
		clock.Advance(step.advance)
		err := tracesExp.pushTraceData(ctx, newTestTraces(spans))
		if err == nil || consumererror.IsPermanent(err) {
			t.Fatalf("%s: push error = %v, want a retryable error", step.name, err)
		}
		if n := srv.RowCount("otel_quarantine"); n != 0 {
			t.Fatalf("%s: %d quarantine rows, want none inside the retry horizon", step.name, n)
		}
	}

	clock.Advance(time.Second)
	err = tracesExp.pushTraceData(ctx, newTestTraces(spans))
	if !consumererror.IsPermanent(err) {
		t.Fatalf("at the horizon: push error = %v, want a permanent error", err)
	}
	if n := srv.RowCount("otel_quarantine"); n != spans {
		t.Fatalf("at the horizon: %d quarantine rows, want %d", n, spans)
	}
}
