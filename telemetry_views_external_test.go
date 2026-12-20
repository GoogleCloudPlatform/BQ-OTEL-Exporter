// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter_test

import (
	"context"
	"testing"

	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/config/configtelemetry"
	"go.opentelemetry.io/collector/exporter/exportertest"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
)

func TestTelemetryViewsExternalFactoryAndScopeIsolation(t *testing.T) {
	const (
		exporterScope  = "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
		foreignScope   = "example.com/unrelated-component"
		metricAck      = "otelcol_exporter_bigquery_acknowledged_rows"
		metricRedacted = "otelcol_exporter_bigquery_redacted_values"
		metricTxDur    = "otelcol_exporter_bigquery_transform_duration"
	)

	srv := bqfake.NewServer(t)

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
				sdkmetric.WithView(bigqueryexporter.TelemetryViews(tc.level)...),
			)
			t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

			factory := bigqueryexporter.NewFactory()
			cfg := factory.CreateDefaultConfig().(*bigqueryexporter.Config)
			cfg.Project = "ext-proj"
			cfg.Dataset = "ext_otel"
			cfg.Location = "US"
			cfg.AutoCreate.Dataset = true
			cfg.AutoCreate.Tables = true
			cfg.Endpoint.URL = srv.Addr()
			cfg.Endpoint.AdminURL = srv.RESTURL()
			cfg.Endpoint.Insecure = true
			cfg.Endpoint.WithoutAuthentication = true
			cfg.BackOffConfig.Enabled = false
			cfg.Redaction.Enabled = true

			set := exportertest.NewNopSettings(factory.Type())
			set.MeterProvider = mp

			ctx := context.Background()
			exp, err := factory.CreateTraces(ctx, set, cfg)
			if err != nil {
				t.Fatalf("CreateTraces: %v", err)
			}
			if err := exp.Start(ctx, componenttest.NewNopHost()); err != nil {
				t.Fatalf("Start: %v", err)
			}
			shutDown := false
			t.Cleanup(func() {
				if !shutDown {
					_ = exp.Shutdown(context.Background())
				}
			})

			td := ptrace.NewTraces()
			span := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
			span.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
			span.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 8})
			span.SetName("external-view-test")
			span.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
			span.SetEndTimestamp(pcommon.Timestamp(1_700_000_000_001_000_000))
			span.Attributes().PutStr("password", "secret")

			if err := exp.ConsumeTraces(ctx, td); err != nil {
				t.Fatalf("ConsumeTraces: %v", err)
			}
			// Drain the default sending_queue before collecting metrics so the
			// async export worker has completed its AppendRows call.
			shutDown = true
			if err := exp.Shutdown(ctx); err != nil {
				t.Fatalf("Shutdown: %v", err)
			}

			// Emit colliding metric names on an unrelated instrumentation scope
			// to verify TelemetryViews scopes its drop views strictly to this
			// exporter's ScopeName.
			foreignMeter := mp.Meter(foreignScope)
			foreignAck, err := foreignMeter.Int64Counter(metricAck)
			if err != nil {
				t.Fatalf("foreign Int64Counter: %v", err)
			}
			foreignAck.Add(ctx, 1)
			foreignRedacted, err := foreignMeter.Int64Counter(metricRedacted, metric.WithUnit("{value}"))
			if err != nil {
				t.Fatalf("foreign redacted Int64Counter: %v", err)
			}
			foreignRedacted.Add(ctx, 1)
			foreignTx, err := foreignMeter.Float64Histogram(metricTxDur, metric.WithUnit("s"))
			if err != nil {
				t.Fatalf("foreign Float64Histogram: %v", err)
			}
			foreignTx.Record(ctx, 0.25)

			var rm metricdata.ResourceMetrics
			if err := reader.Collect(ctx, &rm); err != nil {
				t.Fatalf("Collect: %v", err)
			}
			byScope := make(map[string]map[string]bool)
			for _, sm := range rm.ScopeMetrics {
				mset := byScope[sm.Scope.Name]
				if mset == nil {
					mset = make(map[string]bool)
					byScope[sm.Scope.Name] = mset
				}
				for _, m := range sm.Metrics {
					mset[m.Name] = true
				}
			}

			if got := byScope[exporterScope][metricAck]; got != tc.wantAck {
				t.Errorf("exporter %s emitted=%t, want %t", metricAck, got, tc.wantAck)
			}
			if got := byScope[exporterScope][metricRedacted]; got != tc.wantNormal {
				t.Errorf("exporter %s emitted=%t, want %t", metricRedacted, got, tc.wantNormal)
			}
			if got := byScope[exporterScope][metricTxDur]; got != tc.wantDetailed {
				t.Errorf("exporter %s emitted=%t, want %t", metricTxDur, got, tc.wantDetailed)
			}
			if !byScope[foreignScope][metricAck] {
				t.Errorf("foreign scope %s was unexpectedly dropped at %s", metricAck, tc.level)
			}
			if !byScope[foreignScope][metricRedacted] {
				t.Errorf("foreign scope %s was unexpectedly dropped at %s", metricRedacted, tc.level)
			}
			if !byScope[foreignScope][metricTxDur] {
				t.Errorf("foreign scope %s was unexpectedly dropped at %s", metricTxDur, tc.level)
			}
		})
	}
}
