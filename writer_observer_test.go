// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"context"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	bqi "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/metadata"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
)

func TestWriterObserverRecordsThroughTelemetry(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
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
