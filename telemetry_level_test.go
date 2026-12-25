// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"context"
	"testing"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/config/configtelemetry"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.uber.org/zap"

	bqi "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/metadata"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
)

func collectMetricsByName(t *testing.T, reader *sdkmetric.ManualReader) map[string]metricdata.Metrics {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("collect metrics: %v", err)
	}
	out := make(map[string]metricdata.Metrics)
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			out[m.Name] = m
		}
	}
	return out
}

func newSimpleTestLogs(n int) plog.Logs {
	ld := plog.NewLogs()
	sl := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
	for i := 0; i < n; i++ {
		lr := sl.LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000 + int64(i)))
		lr.Body().SetStr("hello")
		if i == 0 {
			lr.Attributes().PutStr("password", "secret")
		}
	}
	return ld
}

func newSimpleTestMetrics(n int) pmetric.Metrics {
	md := pmetric.NewMetrics()
	sm := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty()
	m := sm.Metrics().AppendEmpty()
	m.SetName("test.counter")
	g := m.SetEmptyGauge()
	for i := 0; i < n; i++ {
		dp := g.DataPoints().AppendEmpty()
		dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000 + int64(i)))
		dp.SetDoubleValue(float64(i + 1))
		if i == 0 {
			dp.Attributes().PutStr("password", "secret")
		}
	}
	return md
}

func newRedactedTestTraces(n int) ptrace.Traces {
	td := newTestTraces(n)
	td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().PutStr("password", "secret")
	return td
}

func TestExporterTelemetryLevelsEndToEnd(t *testing.T) {
	const (
		metricAckRows          = "otelcol_exporter_bigquery_acknowledged_rows"
		metricAppendBytes      = "otelcol_exporter_bigquery_append_bytes"
		metricRedactedValues   = "otelcol_exporter_bigquery_redacted_values"
		metricTransformDur     = "otelcol_exporter_bigquery_transform_duration"
		metricOffloadDedupHits = "otelcol_exporter_bigquery_offload_dedup_hits"
	)

	levels := []struct {
		level        configtelemetry.Level
		wantBasic    bool
		wantNormal   bool
		wantDetailed bool
	}{
		{level: configtelemetry.LevelNone, wantBasic: false, wantNormal: false, wantDetailed: false},
		{level: configtelemetry.LevelBasic, wantBasic: true, wantNormal: false, wantDetailed: false},
		{level: configtelemetry.LevelNormal, wantBasic: true, wantNormal: true, wantDetailed: false},
		{level: configtelemetry.LevelDetailed, wantBasic: true, wantNormal: true, wantDetailed: true},
	}

	signals := []struct {
		name string
		run  func(t *testing.T, set component.TelemetrySettings, cfg *Config, level configtelemetry.Level)
	}{
		{
			name: schema.SignalSpans,
			run: func(t *testing.T, set component.TelemetrySettings, cfg *Config, level configtelemetry.Level) {
				exp, err := newTracesExporterWithLevel(set, cfg, level)
				if err != nil {
					t.Fatal(err)
				}
				enc, err := protoenc.New(schema.SpansTableSchema())
				if err != nil {
					t.Fatal(err)
				}
				exp.enc = enc
				exp.writer = &fakeAppender{outcome: bqi.AppendOutcome{AcknowledgedRows: 2}}
				if err := exp.pushTraceData(context.Background(), newRedactedTestTraces(2)); err != nil {
					t.Fatalf("pushTraceData: %v", err)
				}
			},
		},
		{
			name: schema.SignalLogs,
			run: func(t *testing.T, set component.TelemetrySettings, cfg *Config, level configtelemetry.Level) {
				exp, err := newLogsExporterWithLevel(set, cfg, level)
				if err != nil {
					t.Fatal(err)
				}
				enc, err := protoenc.New(schema.LogsTableSchema())
				if err != nil {
					t.Fatal(err)
				}
				exp.enc = enc
				exp.writer = &fakeAppender{outcome: bqi.AppendOutcome{AcknowledgedRows: 2}}
				if err := exp.pushLogData(context.Background(), newSimpleTestLogs(2)); err != nil {
					t.Fatalf("pushLogData: %v", err)
				}
			},
		},
		{
			name: schema.SignalMetrics,
			run: func(t *testing.T, set component.TelemetrySettings, cfg *Config, level configtelemetry.Level) {
				exp, err := newMetricsExporterWithLevel(set, cfg, level)
				if err != nil {
					t.Fatal(err)
				}
				enc, err := protoenc.New(schema.MetricsTableSchema())
				if err != nil {
					t.Fatal(err)
				}
				exp.enc = enc
				exp.writer = &fakeAppender{outcome: bqi.AppendOutcome{AcknowledgedRows: 2}}
				if err := exp.pushMetricsData(context.Background(), newSimpleTestMetrics(2)); err != nil {
					t.Fatalf("pushMetricsData: %v", err)
				}
			},
		},
	}

	for _, sig := range signals {
		for _, tc := range levels {
			t.Run(sig.name+"/"+tc.level.String(), func(t *testing.T) {
				reader := sdkmetric.NewManualReader()
				mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
				rootTestShutdownCleanup(t, "meter provider Shutdown", mp.Shutdown)

				set := component.TelemetrySettings{
					Logger:        zap.NewNop(),
					MeterProvider: mp,
				}
				cfg := validConfig()
				cfg.Redaction.Enabled = true
				sig.run(t, set, cfg, tc.level)

				got := collectMetricsByName(t, reader)
				_, hasAck := got[metricAckRows]
				_, hasBytes := got[metricAppendBytes]
				redactedMetric, hasRedacted := got[metricRedactedValues]
				txMetric, hasTx := got[metricTransformDur]
				_, hasDedup := got[metricOffloadDedupHits]

				if hasAck != tc.wantBasic {
					t.Errorf("%s emitted=%t, want %t", metricAckRows, hasAck, tc.wantBasic)
				}
				if hasBytes != tc.wantBasic {
					t.Errorf("%s emitted=%t, want %t", metricAppendBytes, hasBytes, tc.wantBasic)
				}
				if hasRedacted != tc.wantNormal {
					t.Errorf("%s emitted=%t, want %t", metricRedactedValues, hasRedacted, tc.wantNormal)
				}
				if hasTx != tc.wantDetailed {
					t.Errorf("%s emitted=%t, want %t", metricTransformDur, hasTx, tc.wantDetailed)
				}
				if hasDedup {
					t.Errorf("%s unexpectedly emitted without offload enabled", metricOffloadDedupHits)
				}
				if tc.wantNormal {
					sum, ok := redactedMetric.Data.(metricdata.Sum[int64])
					if !ok || len(sum.DataPoints) != 1 {
						t.Fatalf("%s data = %#v, want 1 sum point", metricRedactedValues, redactedMetric.Data)
					}
					dp := sum.DataPoints[0]
					wantAttrs := attribute.NewSet(
						attribute.String(metadata.AttrSignal, sig.name),
						attribute.String(metadata.AttrMatchType, "key"),
					)
					if dp.Value < 1 || !dp.Attributes.Equals(&wantAttrs) {
						t.Errorf("%s point = %#v, want value>=1 attrs=%v", metricRedactedValues, dp, wantAttrs.ToSlice())
					}
				}
				if tc.wantDetailed {
					hist, ok := txMetric.Data.(metricdata.Histogram[float64])
					if !ok || len(hist.DataPoints) != 1 {
						t.Fatalf("%s data = %#v, want 1 histogram point", metricTransformDur, txMetric.Data)
					}
					dp := hist.DataPoints[0]
					wantAttrs := attribute.NewSet(attribute.String(metadata.AttrSignal, sig.name))
					if dp.Count != 1 || dp.Sum < 0 || !dp.Attributes.Equals(&wantAttrs) {
						t.Errorf("%s point = %#v, want count=1 sum>=0 attrs=%v", metricTransformDur, dp, wantAttrs.ToSlice())
					}
				}
			})
		}
	}
}

func TestExporterTransformDurationExcludesAppendRPCWait(t *testing.T) {
	const simulatedRPCWait = 80 * time.Millisecond

	signals := []struct {
		name string
		run  func(t *testing.T, set component.TelemetrySettings, cfg *Config)
	}{
		{
			name: schema.SignalSpans,
			run: func(t *testing.T, set component.TelemetrySettings, cfg *Config) {
				exp, err := newTracesExporter(set, cfg)
				if err != nil {
					t.Fatal(err)
				}
				enc, err := protoenc.New(schema.SpansTableSchema())
				if err != nil {
					t.Fatal(err)
				}
				exp.enc = enc
				obs := newWriterObserver(exp.tel, schema.SignalSpans, metadata.StreamRolePrimary)
				exp.writer = &fakeAppender{
					appendFn: func(ctx context.Context, rows [][]byte) bqi.AppendOutcome {
						start := time.Now()
						_ = rootTestSleepContext(ctx, simulatedRPCWait)
						obs.RecordAppendResultWait(ctx, time.Since(start))
						return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
					},
				}
				if err := exp.pushTraceData(t.Context(), newTestTraces(3)); err != nil {
					t.Fatalf("pushTraceData: %v", err)
				}
			},
		},
		{
			name: schema.SignalLogs,
			run: func(t *testing.T, set component.TelemetrySettings, cfg *Config) {
				exp, err := newLogsExporter(set, cfg)
				if err != nil {
					t.Fatal(err)
				}
				enc, err := protoenc.New(schema.LogsTableSchema())
				if err != nil {
					t.Fatal(err)
				}
				exp.enc = enc
				obs := newWriterObserver(exp.tel, schema.SignalLogs, metadata.StreamRolePrimary)
				exp.writer = &fakeAppender{
					appendFn: func(ctx context.Context, rows [][]byte) bqi.AppendOutcome {
						start := time.Now()
						_ = rootTestSleepContext(ctx, simulatedRPCWait)
						obs.RecordAppendResultWait(ctx, time.Since(start))
						return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
					},
				}
				if err := exp.pushLogData(t.Context(), newSimpleTestLogs(3)); err != nil {
					t.Fatalf("pushLogData: %v", err)
				}
			},
		},
		{
			name: schema.SignalMetrics,
			run: func(t *testing.T, set component.TelemetrySettings, cfg *Config) {
				exp, err := newMetricsExporter(set, cfg)
				if err != nil {
					t.Fatal(err)
				}
				enc, err := protoenc.New(schema.MetricsTableSchema())
				if err != nil {
					t.Fatal(err)
				}
				exp.enc = enc
				obs := newWriterObserver(exp.tel, schema.SignalMetrics, metadata.StreamRolePrimary)
				exp.writer = &fakeAppender{
					appendFn: func(ctx context.Context, rows [][]byte) bqi.AppendOutcome {
						start := time.Now()
						_ = rootTestSleepContext(ctx, simulatedRPCWait)
						obs.RecordAppendResultWait(ctx, time.Since(start))
						return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
					},
				}
				if err := exp.pushMetricsData(t.Context(), newSimpleTestMetrics(3)); err != nil {
					t.Fatalf("pushMetricsData: %v", err)
				}
			},
		},
	}

	for _, sig := range signals {
		t.Run(sig.name, func(t *testing.T) {
			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			rootTestShutdownCleanup(t, "meter provider Shutdown", mp.Shutdown)

			set := component.TelemetrySettings{
				Logger:        zap.NewNop(),
				MeterProvider: mp,
			}
			sig.run(t, set, validConfig())

			got := collectMetricsByName(t, reader)
			txHist, ok := got["otelcol_exporter_bigquery_transform_duration"].Data.(metricdata.Histogram[float64])
			if !ok || len(txHist.DataPoints) != 1 {
				t.Fatalf("transform_duration missing or malformed: %#v", got["otelcol_exporter_bigquery_transform_duration"])
			}
			waitHist, ok := got["otelcol_exporter_bigquery_append_result_wait"].Data.(metricdata.Histogram[float64])
			if !ok || len(waitHist.DataPoints) != 1 {
				t.Fatalf("append_result_wait missing or malformed: %#v", got["otelcol_exporter_bigquery_append_result_wait"])
			}
			txSum := txHist.DataPoints[0].Sum
			waitSum := waitHist.DataPoints[0].Sum
			if waitSum < 0.06 {
				t.Errorf("append_result_wait sum = %v s, want >= 0.06 s", waitSum)
			}
			if txSum >= waitSum {
				t.Errorf("transform_duration (%v s) must exclude AppendRows RPC wait (%v s)", txSum, waitSum)
			}
		})
	}
}

func TestExporterTelemetryViewsSDKFiltering(t *testing.T) {
	for _, tc := range []struct {
		level        configtelemetry.Level
		wantAck      bool
		wantNormal   bool
		wantDetailed bool
	}{
		{level: configtelemetry.LevelNone, wantAck: false, wantNormal: false, wantDetailed: false},
		{level: configtelemetry.LevelBasic, wantAck: true, wantNormal: false, wantDetailed: false},
		{level: configtelemetry.LevelNormal, wantAck: true, wantNormal: true, wantDetailed: false},
		{level: configtelemetry.LevelDetailed, wantAck: true, wantNormal: true, wantDetailed: true},
	} {
		t.Run(tc.level.String(), func(t *testing.T) {
			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(
				sdkmetric.WithReader(reader),
				sdkmetric.WithView(metadata.TelemetryViews(tc.level)...),
			)
			rootTestShutdownCleanup(t, "meter provider Shutdown", mp.Shutdown)

			set := component.TelemetrySettings{
				Logger:        zap.NewNop(),
				MeterProvider: mp,
			}
			cfg := validConfig()
			cfg.Redaction.Enabled = true
			exp, err := newTracesExporter(set, cfg)
			if err != nil {
				t.Fatal(err)
			}
			enc, err := protoenc.New(schema.SpansTableSchema())
			if err != nil {
				t.Fatal(err)
			}
			exp.enc = enc
			exp.writer = &fakeAppender{outcome: bqi.AppendOutcome{AcknowledgedRows: 1}}

			if err := exp.pushTraceData(context.Background(), newRedactedTestTraces(1)); err != nil {
				t.Fatalf("pushTraceData: %v", err)
			}
			got := collectMetricsByName(t, reader)
			if _, ok := got["otelcol_exporter_bigquery_acknowledged_rows"]; ok != tc.wantAck {
				t.Errorf("acknowledged_rows emitted=%t, want %t", ok, tc.wantAck)
			}
			if _, ok := got["otelcol_exporter_bigquery_redacted_values"]; ok != tc.wantNormal {
				t.Errorf("redacted_values emitted=%t, want %t", ok, tc.wantNormal)
			}
			if _, ok := got["otelcol_exporter_bigquery_transform_duration"]; ok != tc.wantDetailed {
				t.Errorf("transform_duration emitted=%t, want %t", ok, tc.wantDetailed)
			}
		})
	}
}
