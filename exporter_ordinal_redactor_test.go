// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/config/configopaque"
	"go.opentelemetry.io/collector/consumer/consumererror"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.uber.org/zap"

	bqi "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
)

func pseudonymizingRetryConfig() *Config {
	cfg := validConfig()
	cfg.Redaction.Enabled = true
	cfg.Redaction.BlockedKeys = []string{"secret"}
	cfg.Redaction.PseudonymizeKeys = []string{"user.id"}
	cfg.Redaction.HMACKey = configopaque.String("0123456789abcdef0123456789abcdef")
	return cfg
}

func TestPushLogsPartialRetryWithPseudonymizationNoDoubleRedaction(t *testing.T) {
	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(logs): %v", err)
	}
	logMD := testMessageDescriptorForSignal(t, "otel_logs_pseudonym_retry", logEnc.Descriptor())

	for _, path := range []struct {
		name      string
		streaming bool
	}{
		{name: "streaming", streaming: true},
		{name: "non_streaming", streaming: false},
	} {
		t.Run(path.name, func(t *testing.T) {
			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			rootTestShutdownCleanup(t, "meter provider Shutdown", mp.Shutdown)

			cfg := pseudonymizingRetryConfig()
			le, err := newLogsExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: mp}, cfg)
			if err != nil {
				t.Fatal(err)
			}
			le.enc = retryPeersEncoder(t, schema.SignalLogs, path.streaming)
			le.opts.Now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }
			le.opts.SynthesizeInsertID = true

			var attemptIDs [][]string
			app := &fakeAppender{
				appendFn: func(_ context.Context, rows [][]byte) bqi.AppendOutcome {
					attemptIDs = append(attemptIDs, decodeWireStringField(t, logMD, rows, "insert_id"))
					if len(attemptIDs) == 1 {
						// Record 0 acked, record 1 fails transiently (peer of record 0),
						// record 2 acked (distinct pseudonymized user.id).
						return retryPeersOutcome([2]int{0, 1}, [2]int{2, 3})
					}
					return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
				},
			}
			le.writer = app

			ld := plog.NewLogs()
			sl := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
			for _, rec := range []struct {
				secret string
				userID string
			}{
				{"secret-a", "alice"},
				{"secret-b", "alice"},
				{"secret-c", "bob"},
			} {
				lr := sl.LogRecords().AppendEmpty()
				lr.SetTimestamp(1_700_000_000_000_000_000)
				lr.Body().SetStr("auth event")
				lr.Attributes().PutStr("secret", rec.secret)
				lr.Attributes().PutStr("user.id", rec.userID)
			}

			err = le.pushLogData(context.Background(), ld)
			var lErr consumererror.Logs
			if !errors.As(err, &lErr) {
				t.Fatalf("attempt 1: expected consumererror.Logs, got %T: %v", err, err)
			}
			// 3 records * 2 redacted values each (secret + user.id) = 6 redacted values on attempt 1.
			// PreserveLogOrdinalPeersForContract must NOT redact ldForPeers a second time.
			if got := metricInt64Sum(t, reader, "otelcol_exporter_bigquery_redacted_values"); got != 6 {
				t.Fatalf("attempt 1 redacted_values = %d, want 6 (no double redaction during peer widening)", got)
			}
			retryBatch := lErr.Data()
			if retryBatch.LogRecordCount() != 2 {
				t.Fatalf("retry LogRecordCount = %d, want 2 (records 0 and 1, excluding distinct record 2)", retryBatch.LogRecordCount())
			}

			if err := le.pushLogData(context.Background(), retryBatch); err != nil {
				t.Fatalf("attempt 2: unexpected error: %v", err)
			}
			if !slices.Equal(attemptIDs[0][:2], attemptIDs[1]) {
				t.Fatalf("retry insert_ids = %v, want %v", attemptIDs[1], attemptIDs[0][:2])
			}
		})
	}
}

func TestPushMetricsPartialRetryWithPseudonymizationNoDoubleRedaction(t *testing.T) {
	metEnc, err := protoenc.New(schema.MetricsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(metrics): %v", err)
	}
	metMD := testMessageDescriptorForSignal(t, "otel_metrics_pseudonym_retry", metEnc.Descriptor())

	for _, path := range []struct {
		name      string
		streaming bool
	}{
		{name: "streaming", streaming: true},
		{name: "non_streaming", streaming: false},
	} {
		t.Run(path.name, func(t *testing.T) {
			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			rootTestShutdownCleanup(t, "meter provider Shutdown", mp.Shutdown)

			cfg := pseudonymizingRetryConfig()
			me, err := newMetricsExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: mp}, cfg)
			if err != nil {
				t.Fatal(err)
			}
			me.enc = retryPeersEncoder(t, schema.SignalMetrics, path.streaming)
			me.opts.Now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }

			var attemptFPs [][]string
			app := &fakeAppender{
				appendFn: func(_ context.Context, rows [][]byte) bqi.AppendOutcome {
					attemptFPs = append(attemptFPs, decodeWireStringField(t, metMD, rows, "point_fingerprint"))
					if len(attemptFPs) == 1 {
						return retryPeersOutcome([2]int{0, 1}, [2]int{2, 3})
					}
					return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
				},
			}
			me.writer = app

			md := pmetric.NewMetrics()
			m := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
			m.SetName("auth.attempts")
			dps := m.SetEmptyGauge().DataPoints()
			for _, pt := range []struct {
				secret string
				userID string
			}{
				{"secret-a", "alice"},
				{"secret-b", "alice"},
				{"secret-c", "bob"},
			} {
				dp := dps.AppendEmpty()
				dp.SetTimestamp(1_700_000_000_000_000_000)
				dp.SetIntValue(1)
				dp.Attributes().PutStr("secret", pt.secret)
				dp.Attributes().PutStr("user.id", pt.userID)
			}

			err = me.pushMetricsData(context.Background(), md)
			var mErr consumererror.Metrics
			if !errors.As(err, &mErr) {
				t.Fatalf("attempt 1: expected consumererror.Metrics, got %T: %v", err, err)
			}
			// 3 points * 2 redacted values each (secret + user.id) = 6 redacted values on attempt 1.
			// PreserveMetricOrdinalPeersForContract must NOT redact mdForPeers a second time.
			if got := metricInt64Sum(t, reader, "otelcol_exporter_bigquery_redacted_values"); got != 6 {
				t.Fatalf("attempt 1 redacted_values = %d, want 6 (no double redaction during peer widening)", got)
			}
			retryBatch := mErr.Data()
			if retryBatch.DataPointCount() != 2 {
				t.Fatalf("retry DataPointCount = %d, want 2 (points 0 and 1, excluding distinct point 2)", retryBatch.DataPointCount())
			}

			if err := me.pushMetricsData(context.Background(), retryBatch); err != nil {
				t.Fatalf("attempt 2: unexpected error: %v", err)
			}
			if !slices.Equal(attemptFPs[0][:2], attemptFPs[1]) {
				t.Fatalf("retry point_fingerprints = %v, want %v", attemptFPs[1], attemptFPs[0][:2])
			}
		})
	}
}
