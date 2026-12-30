// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer/consumererror"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"

	bqi "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

func testMessageDescriptorForSignal(t *testing.T, name string, dp *descriptorpb.DescriptorProto) protoreflect.MessageDescriptor {
	t.Helper()
	fd, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{
		Name:        proto.String(name + ".proto"),
		Package:     proto.String("bqoteltest"),
		Syntax:      proto.String("proto2"),
		MessageType: []*descriptorpb.DescriptorProto{dp},
	}, nil)
	if err != nil {
		t.Fatalf("protodesc.NewFile(%s): %v", name, err)
	}
	return fd.Messages().ByName(protoreflect.Name(dp.GetName()))
}

func decodeWireStringField(t *testing.T, md protoreflect.MessageDescriptor, rows [][]byte, field string) []string {
	t.Helper()
	fd := md.Fields().ByName(protoreflect.Name(field))
	if fd == nil {
		t.Fatalf("descriptor %s has no field %q", md.FullName(), field)
	}
	out := make([]string, len(rows))
	for i, raw := range rows {
		msg := dynamicpb.NewMessage(md)
		if err := proto.Unmarshal(raw, msg); err != nil {
			t.Fatalf("proto.Unmarshal(row %d): %v", i, err)
		}
		out[i] = msg.Get(fd).String()
	}
	return out
}

func assertWireLogOffloadedPayload(t *testing.T, md protoreflect.MessageDescriptor, rows [][]byte, wantBody, wantURI string) {
	t.Helper()
	bodyFD := md.Fields().ByName("body")
	refsFD := md.Fields().ByName("object_refs")
	if bodyFD == nil || refsFD == nil {
		t.Fatalf("descriptor %s missing body or object_refs field", md.FullName())
	}
	uriFD := refsFD.Message().Fields().ByName("uri")
	if uriFD == nil {
		t.Fatalf("descriptor %s object_refs missing uri field", md.FullName())
	}
	for i, raw := range rows {
		msg := dynamicpb.NewMessage(md)
		if err := proto.Unmarshal(raw, msg); err != nil {
			t.Fatalf("proto.Unmarshal(row %d): %v", i, err)
		}
		if gotBody := msg.Get(bodyFD).String(); gotBody != wantBody {
			t.Fatalf("row %d body = %q, want %q", i, gotBody, wantBody)
		}
		refs := msg.Get(refsFD).List()
		if refs.Len() != 1 {
			t.Fatalf("row %d object_refs len = %d, want 1", i, refs.Len())
		}
		if gotURI := refs.Get(0).Message().Get(uriFD).String(); gotURI != wantURI {
			t.Fatalf("row %d object_refs[0].uri = %q, want %q", i, gotURI, wantURI)
		}
	}
}

func buildOversizePeerMetrics(oversizeDesc string) pmetric.Metrics {
	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	rm.Resource().Attributes().PutStr("service.name", "row-bytes-svc")
	sm := rm.ScopeMetrics().AppendEmpty()
	for _, desc := range []string{oversizeDesc, "", ""} {
		m := sm.Metrics().AppendEmpty()
		m.SetName("req_count")
		m.SetUnit("1")
		m.SetDescription(desc)
		dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
		dp.SetTimestamp(retryPeersTime)
		dp.SetIntValue(1)
	}
	return md
}

func metricsDescriptions(md pmetric.Metrics) []string {
	var out []string
	for _, rm := range md.ResourceMetrics().All() {
		for _, sm := range rm.ScopeMetrics().All() {
			for _, m := range sm.Metrics().All() {
				out = append(out, m.Description())
			}
		}
	}
	return out
}

func buildIdenticalPeerLogs(n int) plog.Logs {
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "row-bytes-log-svc")
	sl := rl.ScopeLogs().AppendEmpty()
	for range n {
		lr := sl.LogRecords().AppendEmpty()
		lr.SetTimestamp(retryPeersTime)
		lr.Body().SetStr("identical-body")
	}
	return ld
}

type firstCallOversizeLogOffloader struct {
	targetService string
	calls         atomic.Int64
}

func (p *firstCallOversizeLogOffloader) OffloadSpan(_ context.Context, _ ptrace.Span, _ pcommon.Resource, _ pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	return nil, nil
}

func (p *firstCallOversizeLogOffloader) OffloadLog(_ context.Context, lr plog.LogRecord, res pcommon.Resource, _ pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	uri := "gs://b/short"
	if p.targetService == "" || retryPeersAttr(res.Attributes(), "service.name") == p.targetService {
		if p.calls.Add(1) == 1 {
			uri = "gs://b/" + strings.Repeat("long-segment/", 200) + "obj"
		}
	}
	lr.Body().SetStr("<offloaded>")
	return []transform.PayloadRef{{
		AttributePath: "body",
		ObjectRef:     transform.ObjectRef{URI: uri},
	}}, nil
}

// TestPushMetricsOversizeDroppedOrdinalPeerNotRetriedOrReQuarantined verifies
// that a metric data point permanently dropped for ReasonRowBytes is never
// resurrected into consumererror.NewMetrics retry payloads, never re-counted
// or re-quarantined across transient retries, and never shifts its surviving
// peers' point_fingerprint ordinals on either streaming or row-map paths.
func TestPushMetricsOversizeDroppedOrdinalPeerNotRetriedOrReQuarantined(t *testing.T) {
	metEnc, err := protoenc.New(schema.MetricsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(metrics): %v", err)
	}
	metMD := testMessageDescriptorForSignal(t, "otel_metrics_rowbytes_retry", metEnc.Descriptor())
	oversizeDesc := strings.Repeat("d", 3000)

	for _, path := range retryPeersRowPaths {
		t.Run(path.name, func(t *testing.T) {
			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			rootTestShutdownCleanup(t, "meter provider Shutdown", mp.Shutdown)

			cfg := validConfig()
			cfg.Write.MaxRowBytes = 2048
			cfg.Quarantine.Enabled = true
			me, err := newMetricsExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: mp}, cfg)
			if err != nil {
				t.Fatal(err)
			}
			me.enc = retryPeersEncoder(t, schema.SignalMetrics, path.streaming)
			me.opts.Now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }

			quarantined, qStream := withQuarantine(t, me.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 1})

			var (
				attempt    int
				attemptFPs [][]string
			)
			app := &fakeAppender{
				appendFn: func(_ context.Context, rows [][]byte) bqi.AppendOutcome {
					attempt++
					attemptFPs = append(attemptFPs, decodeWireStringField(t, metMD, rows, "point_fingerprint"))
					if attempt < 3 {
						transientErr := status.Error(codes.Unavailable, "transient stream reset")
						return bqi.AppendOutcome{
							Verdict: bqi.Classify(transientErr),
							Err:     transientErr,
						}
					}
					return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
				},
			}
			me.writer = app

			batch := buildOversizePeerMetrics(oversizeDesc)
			for i := 1; i <= 3; i++ {
				pushErr := me.pushMetricsData(context.Background(), batch)
				if i < 3 {
					var mErr consumererror.Metrics
					if !errors.As(pushErr, &mErr) {
						t.Fatalf("attempt %d: expected consumererror.Metrics, got %T: %v", i, pushErr, pushErr)
					}
					batch = mErr.Data()
					if batch.DataPointCount() != 2 {
						t.Fatalf("attempt %d: retry DataPointCount = %d, want 2 (oversize point 0 must not be retried)", i, batch.DataPointCount())
					}
					for _, desc := range metricsDescriptions(batch) {
						if desc == oversizeDesc {
							t.Fatalf("attempt %d: permanently dropped oversize point 0 was resurrected into retry payload", i)
						}
					}
				} else if pushErr != nil {
					t.Fatalf("attempt 3: unexpected error: %v", pushErr)
				}
			}

			if attempt != 3 {
				t.Fatalf("append attempts = %d, want 3", attempt)
			}
			if qStream.appended != 1 || len(quarantined.rows) != 1 {
				t.Fatalf("quarantine appends=%d rows=%d, want 1 append of 1 row", qStream.appended, len(quarantined.rows))
			}
			if got := column(quarantined.rows, "error_code"); !slices.Equal(got, []string{"OVERSIZE_ROW"}) {
				t.Fatalf("quarantine error_codes = %v, want [OVERSIZE_ROW]", got)
			}
			if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_rejected_rows", "reason", string(transform.ReasonRowBytes)); got != 1 {
				t.Fatalf("rejected_rows{reason=row_bytes} = %d, want 1", got)
			}
			if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_quarantined_rows", "reason", string(transform.ReasonRowBytes)); got != 1 {
				t.Fatalf("quarantined_rows{reason=row_bytes} = %d, want 1", got)
			}

			wantFPs := transform.ResolveMetricPointFingerprints(buildOversizePeerMetrics(oversizeDesc), me.opts)[0:2]
			for i, gotFPs := range attemptFPs {
				if len(gotFPs) != 2 {
					t.Fatalf("attempt %d sent %d rows, want 2", i+1, len(gotFPs))
				}
				if gotFPs[0] == gotFPs[1] {
					t.Fatalf("attempt %d surviving peers collided on fingerprint %q", i+1, gotFPs[0])
				}
				if !slices.Equal(gotFPs, wantFPs) {
					t.Fatalf("attempt %d point_fingerprints = %v, want ordinal-0/1 %v", i+1, gotFPs, wantFPs)
				}
			}
		})
	}
}

// TestPushMetricsOversizeDroppedMultiChunkPartialAckPreservesOrdinal verifies
// that when Point 0 is dropped via ReasonRowBytes, Point 1 is acknowledged in
// chunk 1 (ordinal 0), and Point 2 fails transiently in chunk 2 (ordinal 1),
// the retry payload carries [Point 1, Point 2] without Point 0 and reproduces
// the exact point_fingerprints for both surviving points.
func TestPushMetricsOversizeDroppedMultiChunkPartialAckPreservesOrdinal(t *testing.T) {
	metEnc, err := protoenc.New(schema.MetricsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(metrics): %v", err)
	}
	metMD := testMessageDescriptorForSignal(t, "otel_metrics_rowbytes_partial_ack", metEnc.Descriptor())
	oversizeDesc := strings.Repeat("d", 3000)

	for _, path := range retryPeersRowPaths {
		t.Run(path.name, func(t *testing.T) {
			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			rootTestShutdownCleanup(t, "meter provider Shutdown", mp.Shutdown)

			cfg := validConfig()
			cfg.Write.MaxRowBytes = 2048
			cfg.Quarantine.Enabled = true
			me, err := newMetricsExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: mp}, cfg)
			if err != nil {
				t.Fatal(err)
			}
			me.enc = retryPeersEncoder(t, schema.SignalMetrics, path.streaming)
			me.opts.Now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }

			quarantined, qStream := withQuarantine(t, me.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 1})

			var (
				attempt    int
				attemptFPs [][]string
			)
			app := &fakeAppender{
				appendFn: func(_ context.Context, rows [][]byte) bqi.AppendOutcome {
					attempt++
					attemptFPs = append(attemptFPs, decodeWireStringField(t, metMD, rows, "point_fingerprint"))
					if attempt == 1 {
						return retryPeersOutcome([2]int{0, 1})
					}
					return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
				},
			}
			me.writer = app

			err = me.pushMetricsData(context.Background(), buildOversizePeerMetrics(oversizeDesc))
			var mErr consumererror.Metrics
			if !errors.As(err, &mErr) {
				t.Fatalf("attempt 1: expected consumererror.Metrics, got %T: %v", err, err)
			}
			retryBatch := mErr.Data()
			if retryBatch.DataPointCount() != 2 {
				t.Fatalf("retry DataPointCount = %d, want 2 (Point 1 ordinal peer + Point 2 retryable, no Point 0)", retryBatch.DataPointCount())
			}
			for _, desc := range metricsDescriptions(retryBatch) {
				if desc == oversizeDesc {
					t.Fatal("oversize Point 0 resurrected into partial-ack retry payload")
				}
			}

			if err := me.pushMetricsData(context.Background(), retryBatch); err != nil {
				t.Fatalf("attempt 2: unexpected error: %v", err)
			}

			if qStream.appended != 1 || len(quarantined.rows) != 1 {
				t.Fatalf("quarantine appends=%d rows=%d, want 1 append of 1 row", qStream.appended, len(quarantined.rows))
			}
			if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_rejected_rows", "reason", string(transform.ReasonRowBytes)); got != 1 {
				t.Fatalf("rejected_rows{reason=row_bytes} = %d, want 1", got)
			}
			if len(attemptFPs) != 2 {
				t.Fatalf("attempts = %d, want 2", len(attemptFPs))
			}
			if !slices.Equal(attemptFPs[0], attemptFPs[1]) {
				t.Fatalf("point_fingerprints shifted across partial-ack retry: attempt1=%v attempt2=%v", attemptFPs[0], attemptFPs[1])
			}
		})
	}
}

// TestPushMetricsOversizeDroppedNonStreamingRedactionNoDoubleOnRedact verifies
// that reconciling non-streaming drop ordinals reuses the cached redacted copy
// and never fires Redactor.OnRedact a second time.
func TestPushMetricsOversizeDroppedNonStreamingRedactionNoDoubleOnRedact(t *testing.T) {
	metEnc, err := protoenc.New(schema.MetricsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(metrics): %v", err)
	}
	metMD := testMessageDescriptorForSignal(t, "otel_metrics_rowbytes_redact", metEnc.Descriptor())

	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	rootTestShutdownCleanup(t, "meter provider Shutdown", mp.Shutdown)

	cfg := retryPeersConfig()
	cfg.Write.MaxRowBytes = 2048
	me, err := newMetricsExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: mp}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	me.enc = retryPeersEncoder(t, schema.SignalMetrics, false)
	me.opts.Now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }

	var attemptFPs [][]string
	app := &fakeAppender{
		appendFn: func(_ context.Context, rows [][]byte) bqi.AppendOutcome {
			attemptFPs = append(attemptFPs, decodeWireStringField(t, metMD, rows, "point_fingerprint"))
			if len(attemptFPs) == 1 {
				return retryPeersOutcome([2]int{0, 1})
			}
			return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
		},
	}
	me.writer = app

	oversizeDesc := strings.Repeat("d", 3000)
	md := buildOversizePeerMetrics(oversizeDesc)
	for _, m := range md.ResourceMetrics().At(0).ScopeMetrics().At(0).Metrics().All() {
		m.Gauge().DataPoints().At(0).Attributes().PutStr("note", "token sk-live-secret123")
	}

	err = me.pushMetricsData(context.Background(), md)
	var mErr consumererror.Metrics
	if !errors.As(err, &mErr) {
		t.Fatalf("attempt 1: expected consumererror.Metrics, got %T: %v", err, err)
	}
	// Attempt 1 has 3 points, each with one redacted attribute = 3 redacted values
	// (reconcileMetricDropOrdinals and PreserveMetricOrdinalPeers must not re-fire OnRedact).
	if got := metricInt64Sum(t, reader, "otelcol_exporter_bigquery_redacted_values"); got != 3 {
		t.Fatalf("attempt 1 redacted_values = %d, want 3 (no double redaction during drop ordinal reconciliation)", got)
	}
	if err := me.pushMetricsData(context.Background(), mErr.Data()); err != nil {
		t.Fatalf("attempt 2: unexpected error: %v", err)
	}
	if !slices.Equal(attemptFPs[0], attemptFPs[1]) {
		t.Fatalf("redacted point_fingerprints shifted across retry: attempt1=%v attempt2=%v", attemptFPs[0], attemptFPs[1])
	}
}

// TestPushMetricsSerializationDroppedNonStreamingPreservesOrdinal verifies
// that a row dropped with ReasonSerialization on the non-streaming path also
// does not advance ordinals or re-enter the retry payload.
func TestPushMetricsSerializationDroppedNonStreamingPreservesOrdinal(t *testing.T) {
	metEnc, err := protoenc.New(schema.MetricsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(metrics): %v", err)
	}
	metMD := testMessageDescriptorForSignal(t, "otel_metrics_serial_drop", metEnc.Descriptor())

	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	rootTestShutdownCleanup(t, "meter provider Shutdown", mp.Shutdown)

	cfg := validConfig()
	cfg.Quarantine.Enabled = true
	me, err := newMetricsExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: mp}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	me.enc = faultyEncoder{
		next:        metEnc,
		key:         "metric_description",
		fail:        "FAIL_SERIALIZE",
		oversize:    "NEVER_HIT",
		maxRowBytes: cfg.Write.MaxRowBytes,
	}
	me.opts.Now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }

	quarantined, qStream := withQuarantine(t, me.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 1})

	var attemptFPs [][]string
	app := &fakeAppender{
		appendFn: func(_ context.Context, rows [][]byte) bqi.AppendOutcome {
			attemptFPs = append(attemptFPs, decodeWireStringField(t, metMD, rows, "point_fingerprint"))
			if len(attemptFPs) == 1 {
				return retryPeersOutcome([2]int{0, 1})
			}
			return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
		},
	}
	me.writer = app

	err = me.pushMetricsData(context.Background(), buildOversizePeerMetrics("FAIL_SERIALIZE"))
	var mErr consumererror.Metrics
	if !errors.As(err, &mErr) {
		t.Fatalf("attempt 1: expected consumererror.Metrics, got %T: %v", err, err)
	}
	if mErr.Data().DataPointCount() != 2 {
		t.Fatalf("retry DataPointCount = %d, want 2", mErr.Data().DataPointCount())
	}
	if err := me.pushMetricsData(context.Background(), mErr.Data()); err != nil {
		t.Fatalf("attempt 2: unexpected error: %v", err)
	}

	if qStream.appended != 1 || len(quarantined.rows) != 1 {
		t.Fatalf("quarantine appends=%d rows=%d, want 1 append of 1 row", qStream.appended, len(quarantined.rows))
	}
	if got := column(quarantined.rows, "error_code"); !slices.Equal(got, []string{"SERIALIZATION"}) {
		t.Fatalf("quarantine error_codes = %v, want [SERIALIZATION]", got)
	}
	if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_rejected_rows", "reason", string(transform.ReasonSerialization)); got != 1 {
		t.Fatalf("rejected_rows{reason=serialization} = %d, want 1", got)
	}
	if !slices.Equal(attemptFPs[0], attemptFPs[1]) {
		t.Fatalf("point_fingerprints shifted across serialization-drop retry: attempt1=%v attempt2=%v", attemptFPs[0], attemptFPs[1])
	}
}

// TestPushLogsOversizeDroppedOrdinalPeerNotRetriedOrReQuarantined verifies
// that a log record permanently dropped for ReasonRowBytes is never
// resurrected into consumererror.NewLogs retry payloads, never re-counted or
// re-quarantined across transient retries, and never shifts surviving peers'
// synthesized insert_id ordinals on either streaming or row-map paths.
func TestPushLogsOversizeDroppedOrdinalPeerNotRetriedOrReQuarantined(t *testing.T) {
	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(logs): %v", err)
	}
	logMD := testMessageDescriptorForSignal(t, "otel_logs_rowbytes_retry", logEnc.Descriptor())

	for _, path := range retryPeersRowPaths {
		t.Run(path.name, func(t *testing.T) {
			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			rootTestShutdownCleanup(t, "meter provider Shutdown", mp.Shutdown)

			cfg := validConfig()
			cfg.Write.MaxRowBytes = 2048
			cfg.Quarantine.Enabled = true
			le, err := newLogsExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: mp}, cfg)
			if err != nil {
				t.Fatal(err)
			}
			le.enc = retryPeersEncoder(t, schema.SignalLogs, path.streaming)
			le.opts.Now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }
			le.opts.SynthesizeInsertID = true
			le.opts.PayloadOffloader = &firstCallOversizeLogOffloader{}

			quarantined, qStream := withQuarantine(t, le.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 1})

			var (
				attempt    int
				attemptIDs [][]string
			)
			app := &fakeAppender{
				appendFn: func(_ context.Context, rows [][]byte) bqi.AppendOutcome {
					attempt++
					attemptIDs = append(attemptIDs, decodeWireStringField(t, logMD, rows, "insert_id"))
					assertWireLogOffloadedPayload(t, logMD, rows, `"<offloaded>"`, "gs://b/short")
					if attempt < 3 {
						transientErr := status.Error(codes.Unavailable, "transient stream reset")
						return bqi.AppendOutcome{
							Verdict: bqi.Classify(transientErr),
							Err:     transientErr,
						}
					}
					return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
				},
			}
			le.writer = app

			batch := buildIdenticalPeerLogs(3)
			for i := 1; i <= 3; i++ {
				pushErr := le.pushLogData(context.Background(), batch)
				if i < 3 {
					var lErr consumererror.Logs
					if !errors.As(pushErr, &lErr) {
						t.Fatalf("attempt %d: expected consumererror.Logs, got %T: %v", i, pushErr, pushErr)
					}
					batch = lErr.Data()
					if batch.LogRecordCount() != 2 {
						t.Fatalf("attempt %d: retry LogRecordCount = %d, want 2 (oversize record 0 must not be retried)", i, batch.LogRecordCount())
					}
				} else if pushErr != nil {
					t.Fatalf("attempt 3: unexpected error: %v", pushErr)
				}
			}

			if attempt != 3 {
				t.Fatalf("append attempts = %d, want 3", attempt)
			}
			if qStream.appended != 1 || len(quarantined.rows) != 1 {
				t.Fatalf("quarantine appends=%d rows=%d, want 1 append of 1 row", qStream.appended, len(quarantined.rows))
			}
			if got := column(quarantined.rows, "error_code"); !slices.Equal(got, []string{"OVERSIZE_ROW"}) {
				t.Fatalf("quarantine error_codes = %v, want [OVERSIZE_ROW]", got)
			}
			if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_rejected_rows", "reason", string(transform.ReasonRowBytes)); got != 1 {
				t.Fatalf("rejected_rows{reason=row_bytes} = %d, want 1", got)
			}
			if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_quarantined_rows", "reason", string(transform.ReasonRowBytes)); got != 1 {
				t.Fatalf("quarantined_rows{reason=row_bytes} = %d, want 1", got)
			}

			wantIDs := transform.ResolveLogInsertIDs(buildIdenticalPeerLogs(2), le.opts)
			for i, gotIDs := range attemptIDs {
				if len(gotIDs) != 2 {
					t.Fatalf("attempt %d sent %d rows, want 2", i+1, len(gotIDs))
				}
				if gotIDs[0] == gotIDs[1] {
					t.Fatalf("attempt %d surviving peers collided on insert_id %q", i+1, gotIDs[0])
				}
				if !slices.Equal(gotIDs, wantIDs) {
					t.Fatalf("attempt %d insert_ids = %v, want ordinal-0/1 %v", i+1, gotIDs, wantIDs)
				}
			}
		})
	}
}

// TestPushLogsOversizeDroppedMultiChunkPartialAckPreservesOrdinal verifies
// that when Record 0 is dropped via ReasonRowBytes, Record 1 is acknowledged
// in chunk 1 (ordinal 0), and Record 2 fails transiently in chunk 2 (ordinal 1),
// the retry payload carries [Record 1, Record 2] without Record 0 and
// reproduces the exact synthesized insert_ids on retry.
func TestPushLogsOversizeDroppedMultiChunkPartialAckPreservesOrdinal(t *testing.T) {
	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(logs): %v", err)
	}
	logMD := testMessageDescriptorForSignal(t, "otel_logs_rowbytes_partial_ack", logEnc.Descriptor())

	for _, path := range retryPeersRowPaths {
		t.Run(path.name, func(t *testing.T) {
			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			rootTestShutdownCleanup(t, "meter provider Shutdown", mp.Shutdown)

			cfg := validConfig()
			cfg.Write.MaxRowBytes = 2048
			cfg.Quarantine.Enabled = true
			le, err := newLogsExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: mp}, cfg)
			if err != nil {
				t.Fatal(err)
			}
			le.enc = retryPeersEncoder(t, schema.SignalLogs, path.streaming)
			le.opts.Now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }
			le.opts.SynthesizeInsertID = true
			le.opts.PayloadOffloader = &firstCallOversizeLogOffloader{}

			quarantined, qStream := withQuarantine(t, le.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 1})

			var attemptIDs [][]string
			app := &fakeAppender{
				appendFn: func(_ context.Context, rows [][]byte) bqi.AppendOutcome {
					attemptIDs = append(attemptIDs, decodeWireStringField(t, logMD, rows, "insert_id"))
					assertWireLogOffloadedPayload(t, logMD, rows, `"<offloaded>"`, "gs://b/short")
					if len(attemptIDs) == 1 {
						return retryPeersOutcome([2]int{0, 1})
					}
					return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
				},
			}
			le.writer = app

			err = le.pushLogData(context.Background(), buildIdenticalPeerLogs(3))
			var lErr consumererror.Logs
			if !errors.As(err, &lErr) {
				t.Fatalf("attempt 1: expected consumererror.Logs, got %T: %v", err, err)
			}
			retryBatch := lErr.Data()
			if retryBatch.LogRecordCount() != 2 {
				t.Fatalf("retry LogRecordCount = %d, want 2 (Record 1 ordinal peer + Record 2 retryable, no Record 0)", retryBatch.LogRecordCount())
			}

			if err := le.pushLogData(context.Background(), retryBatch); err != nil {
				t.Fatalf("attempt 2: unexpected error: %v", err)
			}

			if qStream.appended != 1 || len(quarantined.rows) != 1 {
				t.Fatalf("quarantine appends=%d rows=%d, want 1 append of 1 row", qStream.appended, len(quarantined.rows))
			}
			if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_rejected_rows", "reason", string(transform.ReasonRowBytes)); got != 1 {
				t.Fatalf("rejected_rows{reason=row_bytes} = %d, want 1", got)
			}
			if len(attemptIDs) != 2 {
				t.Fatalf("attempts = %d, want 2", len(attemptIDs))
			}
			if !slices.Equal(attemptIDs[0], attemptIDs[1]) {
				t.Fatalf("insert_ids shifted across partial-ack retry: attempt1=%v attempt2=%v", attemptIDs[0], attemptIDs[1])
			}
		})
	}
}

type failOnceRowEncoder struct {
	next   rowEncoder
	failed atomic.Bool
}

func (e *failOnceRowEncoder) Encode(row transform.Row) ([]byte, error) {
	if e.failed.CompareAndSwap(false, true) {
		return nil, errors.New("synthetic serialization error")
	}
	return e.next.Encode(row)
}

// TestPushLogsSerializationDroppedNonStreamingPreservesOrdinal verifies that
// dropping a log record via ReasonSerialization on the non-streaming path
// reconciles surviving peers' insert_ids without advancing ordinals or
// double-firing Redactor.OnRedact.
func TestPushLogsSerializationDroppedNonStreamingPreservesOrdinal(t *testing.T) {
	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(logs): %v", err)
	}
	logMD := testMessageDescriptorForSignal(t, "otel_logs_serial_drop", logEnc.Descriptor())

	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	rootTestShutdownCleanup(t, "meter provider Shutdown", mp.Shutdown)

	cfg := retryPeersConfig()
	cfg.Quarantine.Enabled = true
	le, err := newLogsExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: mp}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	le.enc = &failOnceRowEncoder{next: logEnc}
	le.opts.Now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }
	le.opts.SynthesizeInsertID = true

	quarantined, qStream := withQuarantine(t, le.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 1})

	var attemptIDs [][]string
	app := &fakeAppender{
		appendFn: func(_ context.Context, rows [][]byte) bqi.AppendOutcome {
			attemptIDs = append(attemptIDs, decodeWireStringField(t, logMD, rows, "insert_id"))
			if len(attemptIDs) == 1 {
				return retryPeersOutcome([2]int{0, 1})
			}
			return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
		},
	}
	le.writer = app

	ld := buildIdenticalPeerLogs(3)
	for _, lr := range ld.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().All() {
		lr.Attributes().PutStr("note", "token sk-live-secret123")
	}

	err = le.pushLogData(context.Background(), ld)
	var lErr consumererror.Logs
	if !errors.As(err, &lErr) {
		t.Fatalf("attempt 1: expected consumererror.Logs, got %T: %v", err, err)
	}
	if lErr.Data().LogRecordCount() != 2 {
		t.Fatalf("retry LogRecordCount = %d, want 2", lErr.Data().LogRecordCount())
	}
	if got := metricInt64Sum(t, reader, "otelcol_exporter_bigquery_redacted_values"); got != 3 {
		t.Fatalf("attempt 1 redacted_values = %d, want 3 (no double redaction during log drop ordinal reconciliation)", got)
	}
	if err := le.pushLogData(context.Background(), lErr.Data()); err != nil {
		t.Fatalf("attempt 2: unexpected error: %v", err)
	}

	if qStream.appended != 1 || len(quarantined.rows) != 1 {
		t.Fatalf("quarantine appends=%d rows=%d, want 1 append of 1 row", qStream.appended, len(quarantined.rows))
	}
	if got := column(quarantined.rows, "error_code"); !slices.Equal(got, []string{"SERIALIZATION"}) {
		t.Fatalf("quarantine error_codes = %v, want [SERIALIZATION]", got)
	}
	if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_rejected_rows", "reason", string(transform.ReasonSerialization)); got != 1 {
		t.Fatalf("rejected_rows{reason=serialization} = %d, want 1", got)
	}
	if !slices.Equal(attemptIDs[0], attemptIDs[1]) {
		t.Fatalf("insert_ids shifted across log serialization-drop retry: attempt1=%v attempt2=%v", attemptIDs[0], attemptIDs[1])
	}
}

type nthCallOversizeLogOffloader struct {
	dropCall int64
	calls    atomic.Int64
}

func (p *nthCallOversizeLogOffloader) OffloadSpan(_ context.Context, _ ptrace.Span, _ pcommon.Resource, _ pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	return nil, nil
}

func (p *nthCallOversizeLogOffloader) OffloadLog(_ context.Context, lr plog.LogRecord, _ pcommon.Resource, _ pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	n := p.calls.Add(1)
	uri := "gs://b/short"
	if n == p.dropCall {
		uri = "gs://b/" + strings.Repeat("long-segment/", 200) + "obj"
	}
	lr.Body().SetStr("<offloaded>")
	return []transform.PayloadRef{{
		AttributePath: "body",
		ObjectRef:     transform.ObjectRef{URI: uri},
	}}, nil
}

// TestPushMetricsAndLogsOversizeDroppedMiddlePeerPreservesDistinctOrdinals
// verifies that dropping a middle duplicate peer ([keep0, drop1, keep2]) leaves
// keep0 at ordinal 0 and assigns keep2 ordinal 1 (never colliding with keep0
// and never resurrecting drop1 on partial-ack retry).
func TestPushMetricsAndLogsOversizeDroppedMiddlePeerPreservesDistinctOrdinals(t *testing.T) {
	metEnc, err := protoenc.New(schema.MetricsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(metrics): %v", err)
	}
	metMD := testMessageDescriptorForSignal(t, "otel_metrics_middle_drop", metEnc.Descriptor())
	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(logs): %v", err)
	}
	logMD := testMessageDescriptorForSignal(t, "otel_logs_middle_drop", logEnc.Descriptor())
	oversizeDesc := strings.Repeat("d", 3000)

	for _, path := range retryPeersRowPaths {
		t.Run("metrics/"+path.name, func(t *testing.T) {
			cfg := validConfig()
			cfg.Write.MaxRowBytes = 2048
			cfg.Quarantine.Enabled = true
			me, err := newMetricsExporter(component.TelemetrySettings{Logger: zap.NewNop()}, cfg)
			if err != nil {
				t.Fatal(err)
			}
			me.enc = retryPeersEncoder(t, schema.SignalMetrics, path.streaming)
			me.opts.Now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }
			quarantined, qStream := withQuarantine(t, me.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 1})

			var attemptFPs [][]string
			me.writer = &fakeAppender{
				appendFn: func(_ context.Context, rows [][]byte) bqi.AppendOutcome {
					attemptFPs = append(attemptFPs, decodeWireStringField(t, metMD, rows, "point_fingerprint"))
					if len(attemptFPs) == 1 {
						return retryPeersOutcome([2]int{0, 1})
					}
					return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
				},
			}

			md := pmetric.NewMetrics()
			rm := md.ResourceMetrics().AppendEmpty()
			rm.Resource().Attributes().PutStr("service.name", "mid-drop-svc")
			sm := rm.ScopeMetrics().AppendEmpty()
			for _, desc := range []string{"", oversizeDesc, ""} {
				m := sm.Metrics().AppendEmpty()
				m.SetName("req_count")
				m.SetUnit("1")
				m.SetDescription(desc)
				dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
				dp.SetTimestamp(retryPeersTime)
				dp.SetIntValue(1)
			}

			err = me.pushMetricsData(context.Background(), md)
			var mErr consumererror.Metrics
			if !errors.As(err, &mErr) {
				t.Fatalf("attempt 1: expected consumererror.Metrics, got %T: %v", err, err)
			}
			if mErr.Data().DataPointCount() != 2 {
				t.Fatalf("retry DataPointCount = %d, want 2", mErr.Data().DataPointCount())
			}
			if err := me.pushMetricsData(context.Background(), mErr.Data()); err != nil {
				t.Fatalf("attempt 2: unexpected error: %v", err)
			}
			if qStream.appended != 1 || len(quarantined.rows) != 1 {
				t.Fatalf("quarantine appends=%d rows=%d, want 1 append of 1 row", qStream.appended, len(quarantined.rows))
			}
			if attemptFPs[0][0] == attemptFPs[0][1] {
				t.Fatalf("keep0 and keep2 collided on fingerprint %q after middle drop", attemptFPs[0][0])
			}
			if !slices.Equal(attemptFPs[0], attemptFPs[1]) {
				t.Fatalf("fingerprints shifted across middle-drop retry: attempt1=%v attempt2=%v", attemptFPs[0], attemptFPs[1])
			}
		})

		t.Run("logs/"+path.name, func(t *testing.T) {
			cfg := validConfig()
			cfg.Write.MaxRowBytes = 2048
			cfg.Quarantine.Enabled = true
			le, err := newLogsExporter(component.TelemetrySettings{Logger: zap.NewNop()}, cfg)
			if err != nil {
				t.Fatal(err)
			}
			le.enc = retryPeersEncoder(t, schema.SignalLogs, path.streaming)
			le.opts.Now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }
			le.opts.SynthesizeInsertID = true
			le.opts.PayloadOffloader = &nthCallOversizeLogOffloader{dropCall: 2}
			quarantined, qStream := withQuarantine(t, le.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 1})

			var attemptIDs [][]string
			le.writer = &fakeAppender{
				appendFn: func(_ context.Context, rows [][]byte) bqi.AppendOutcome {
					attemptIDs = append(attemptIDs, decodeWireStringField(t, logMD, rows, "insert_id"))
					assertWireLogOffloadedPayload(t, logMD, rows, `"<offloaded>"`, "gs://b/short")
					if len(attemptIDs) == 1 {
						return retryPeersOutcome([2]int{0, 1})
					}
					return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
				},
			}

			err = le.pushLogData(context.Background(), buildIdenticalPeerLogs(3))
			var lErr consumererror.Logs
			if !errors.As(err, &lErr) {
				t.Fatalf("attempt 1: expected consumererror.Logs, got %T: %v", err, err)
			}
			if lErr.Data().LogRecordCount() != 2 {
				t.Fatalf("retry LogRecordCount = %d, want 2", lErr.Data().LogRecordCount())
			}
			if err := le.pushLogData(context.Background(), lErr.Data()); err != nil {
				t.Fatalf("attempt 2: unexpected error: %v", err)
			}
			if qStream.appended != 1 || len(quarantined.rows) != 1 {
				t.Fatalf("quarantine appends=%d rows=%d, want 1 append of 1 row", qStream.appended, len(quarantined.rows))
			}
			if attemptIDs[0][0] == attemptIDs[0][1] {
				t.Fatalf("keep0 and keep2 collided on insert_id %q after middle drop", attemptIDs[0][0])
			}
			if !slices.Equal(attemptIDs[0], attemptIDs[1]) {
				t.Fatalf("insert_ids shifted across middle-drop retry: attempt1=%v attempt2=%v", attemptIDs[0], attemptIDs[1])
			}
		})
	}
}

// twoPassDropRowEncoder drops the first encoded row on the initial encodeRows
// pass and then drops the first re-encoded row during reconcile*DropOrdinals
// (either via serialization error or by exceeding maxRowBytes), forcing a
// second reconciliation pass via extraDropped.
type twoPassDropRowEncoder struct {
	next         rowEncoder
	idField      string
	pass2ID      string
	oversizeLen  int
	initialDone  atomic.Bool
	reconcileHit atomic.Bool
}

func (e *twoPassDropRowEncoder) Encode(row transform.Row) ([]byte, error) {
	if e.initialDone.CompareAndSwap(false, true) {
		if e.oversizeLen > 0 {
			return make([]byte, e.oversizeLen), nil
		}
		return nil, errors.New("synthetic pass-1 serialization error")
	}
	if id, _ := row[e.idField].(string); id == e.pass2ID && e.reconcileHit.CompareAndSwap(false, true) {
		if e.oversizeLen > 0 {
			return make([]byte, e.oversizeLen), nil
		}
		return nil, errors.New("synthetic pass-2 reconcile serialization error")
	}
	return e.next.Encode(row)
}

// TestReconcileDropOrdinalsTwoPassExtraDropped verifies that when
// reconcileMetricDropOrdinals or reconcileLogDropOrdinals drops an additional
// row during re-encoding (setting extraDropped=true), the second pass shifts
// remaining peers cleanly to ordinals 0..N-1, quarantines both dropped rows
// once, and preserves exact surviving identities across partial-ack retries.
func TestReconcileDropOrdinalsTwoPassExtraDropped(t *testing.T) {
	metEnc, err := protoenc.New(schema.MetricsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(metrics): %v", err)
	}
	metMD := testMessageDescriptorForSignal(t, "otel_metrics_reconcile_twopass", metEnc.Descriptor())
	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(logs): %v", err)
	}
	logMD := testMessageDescriptorForSignal(t, "otel_logs_reconcile_twopass", logEnc.Descriptor())

	modes := []struct {
		name      string
		oversize  bool
		reason    transform.Reason
		errorCode string
	}{
		{name: "serialization", oversize: false, reason: transform.ReasonSerialization, errorCode: "SERIALIZATION"},
		{name: "row_bytes", oversize: true, reason: transform.ReasonRowBytes, errorCode: "OVERSIZE_ROW"},
	}

	buildFourPeerMetrics := func() pmetric.Metrics {
		md := pmetric.NewMetrics()
		rm := md.ResourceMetrics().AppendEmpty()
		rm.Resource().Attributes().PutStr("service.name", "reconcile-twopass-svc")
		sm := rm.ScopeMetrics().AppendEmpty()
		for range 4 {
			m := sm.Metrics().AppendEmpty()
			m.SetName("req_count")
			m.SetUnit("1")
			dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
			dp.SetTimestamp(retryPeersTime)
			dp.SetIntValue(1)
		}
		return md
	}

	for _, mode := range modes {
		t.Run("metrics/"+mode.name, func(t *testing.T) {
			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			rootTestShutdownCleanup(t, "meter provider Shutdown", mp.Shutdown)

			cfg := validConfig()
			cfg.Write.MaxRowBytes = 2048
			cfg.Quarantine.Enabled = true
			me, err := newMetricsExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: mp}, cfg)
			if err != nil {
				t.Fatal(err)
			}
			me.opts.Now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }

			wantFPs := transform.ResolveMetricPointFingerprints(buildFourPeerMetrics(), me.opts)[:2]
			oversizeLen := 0
			if mode.oversize {
				oversizeLen = cfg.Write.MaxRowBytes + 1
			}
			enc := &twoPassDropRowEncoder{
				next:        metEnc,
				idField:     "point_fingerprint",
				pass2ID:     wantFPs[0],
				oversizeLen: oversizeLen,
			}
			me.enc = enc

			quarantined, qStream := withQuarantine(t, me.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 2})

			var attemptFPs [][]string
			me.writer = &fakeAppender{
				appendFn: func(_ context.Context, rows [][]byte) bqi.AppendOutcome {
					attemptFPs = append(attemptFPs, decodeWireStringField(t, metMD, rows, "point_fingerprint"))
					if len(attemptFPs) == 1 {
						return retryPeersOutcome([2]int{0, 1})
					}
					return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
				},
			}

			err = me.pushMetricsData(context.Background(), buildFourPeerMetrics())
			var mErr consumererror.Metrics
			if !errors.As(err, &mErr) {
				t.Fatalf("attempt 1: expected consumererror.Metrics, got %T: %v", err, err)
			}
			if !enc.reconcileHit.Load() {
				t.Fatal("expected pass-2 extraDropped trigger to fire during reconcileMetricDropOrdinals")
			}
			if mErr.Data().DataPointCount() != 2 {
				t.Fatalf("retry DataPointCount = %d, want 2 (dropped rows 0 and 1 must not be retried)", mErr.Data().DataPointCount())
			}
			if err := me.pushMetricsData(context.Background(), mErr.Data()); err != nil {
				t.Fatalf("attempt 2: unexpected error: %v", err)
			}

			if qStream.appended != 1 || len(quarantined.rows) != 2 {
				t.Fatalf("quarantine appends=%d rows=%d, want 1 append of 2 rows", qStream.appended, len(quarantined.rows))
			}
			if got := column(quarantined.rows, "error_code"); !slices.Equal(got, []string{mode.errorCode, mode.errorCode}) {
				t.Fatalf("quarantine error_codes = %v, want [%s %s]", got, mode.errorCode, mode.errorCode)
			}
			if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_rejected_rows", "reason", string(mode.reason)); got != 2 {
				t.Fatalf("rejected_rows{reason=%s} = %d, want 2", mode.reason, got)
			}
			if len(attemptFPs) != 2 || !slices.Equal(attemptFPs[0], wantFPs) || !slices.Equal(attemptFPs[1], wantFPs) {
				t.Fatalf("attempt point_fingerprints = %v, want both attempts to match ordinal-0/1 %v", attemptFPs, wantFPs)
			}
		})

		t.Run("logs/"+mode.name, func(t *testing.T) {
			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			rootTestShutdownCleanup(t, "meter provider Shutdown", mp.Shutdown)

			cfg := validConfig()
			cfg.Write.MaxRowBytes = 2048
			cfg.Quarantine.Enabled = true
			le, err := newLogsExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: mp}, cfg)
			if err != nil {
				t.Fatal(err)
			}
			le.opts.Now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }
			le.opts.SynthesizeInsertID = true

			wantIDs := transform.ResolveLogInsertIDs(buildIdenticalPeerLogs(2), le.opts)
			oversizeLen := 0
			if mode.oversize {
				oversizeLen = cfg.Write.MaxRowBytes + 1
			}
			enc := &twoPassDropRowEncoder{
				next:        logEnc,
				idField:     "insert_id",
				pass2ID:     wantIDs[0],
				oversizeLen: oversizeLen,
			}
			le.enc = enc

			quarantined, qStream := withQuarantine(t, le.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 2})

			var attemptIDs [][]string
			le.writer = &fakeAppender{
				appendFn: func(_ context.Context, rows [][]byte) bqi.AppendOutcome {
					attemptIDs = append(attemptIDs, decodeWireStringField(t, logMD, rows, "insert_id"))
					if len(attemptIDs) == 1 {
						return retryPeersOutcome([2]int{0, 1})
					}
					return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
				},
			}

			err = le.pushLogData(context.Background(), buildIdenticalPeerLogs(4))
			var lErr consumererror.Logs
			if !errors.As(err, &lErr) {
				t.Fatalf("attempt 1: expected consumererror.Logs, got %T: %v", err, err)
			}
			if !enc.reconcileHit.Load() {
				t.Fatal("expected pass-2 extraDropped trigger to fire during reconcileLogDropOrdinals")
			}
			if lErr.Data().LogRecordCount() != 2 {
				t.Fatalf("retry LogRecordCount = %d, want 2 (dropped rows 0 and 1 must not be retried)", lErr.Data().LogRecordCount())
			}
			if err := le.pushLogData(context.Background(), lErr.Data()); err != nil {
				t.Fatalf("attempt 2: unexpected error: %v", err)
			}

			if qStream.appended != 1 || len(quarantined.rows) != 2 {
				t.Fatalf("quarantine appends=%d rows=%d, want 1 append of 2 rows", qStream.appended, len(quarantined.rows))
			}
			if got := column(quarantined.rows, "error_code"); !slices.Equal(got, []string{mode.errorCode, mode.errorCode}) {
				t.Fatalf("quarantine error_codes = %v, want [%s %s]", got, mode.errorCode, mode.errorCode)
			}
			if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_rejected_rows", "reason", string(mode.reason)); got != 2 {
				t.Fatalf("rejected_rows{reason=%s} = %d, want 2", mode.reason, got)
			}
			if len(attemptIDs) != 2 || !slices.Equal(attemptIDs[0], wantIDs) || !slices.Equal(attemptIDs[1], wantIDs) {
				t.Fatalf("attempt insert_ids = %v, want both attempts to match ordinal-0/1 %v", attemptIDs, wantIDs)
			}
		})
	}
}

// TestPushRoutedOversizeDroppedPartialAckRetryPreservesOrdinal verifies that
// dynamic multi-destination routing (pushRoutedMetrics and pushRoutedLogs)
// drops oversize rows once without advancing surviving peers' ordinals, retries
// only the failing tenant's surviving peers (never the dropped row or already
// acknowledged sibling tenants), and reproduces identical fingerprints/insert_ids
// across both streaming wire rows and row maps.
func TestPushRoutedOversizeDroppedPartialAckRetryPreservesOrdinal(t *testing.T) {
	metEnc, err := protoenc.New(schema.MetricsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(metrics): %v", err)
	}
	metMD := testMessageDescriptorForSignal(t, "otel_metrics_routed_rowbytes", metEnc.Descriptor())
	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(logs): %v", err)
	}
	logMD := testMessageDescriptorForSignal(t, "otel_logs_routed_rowbytes", logEnc.Descriptor())

	oversizeDesc := strings.Repeat("d", 3000)
	destA := func(table string) bqi.DestinationKey {
		return bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: table}
	}
	destB := func(table string) bqi.DestinationKey {
		return bqi.DestinationKey{Project: "tenant-b-proj", Dataset: "otel_b", Table: table}
	}

	for _, path := range retryPeersRowPaths {
		t.Run("metrics/"+path.name, func(t *testing.T) {
			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			rootTestShutdownCleanup(t, "meter provider Shutdown", mp.Shutdown)

			cfg := routingTestConfig(true, false)
			cfg.Write.MaxRowBytes = 2048
			me, err := newMetricsExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: mp}, cfg)
			if err != nil {
				t.Fatal(err)
			}
			me.enc = retryPeersEncoder(t, schema.SignalMetrics, path.streaming)
			me.opts.Now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }

			quarantined, qStream := withQuarantine(t, me.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 1})

			keyA := destA("metrics_a")
			keyB := destB(cfg.Metrics.Table)
			var tenantAAttemptFPs [][]string
			router := newFakeSignalRouter()
			router.onAppend = func(_ context.Context, dest bqi.DestinationKey, rows [][]byte) bqi.AppendOutcome {
				if dest == keyA {
					tenantAAttemptFPs = append(tenantAAttemptFPs, decodeWireStringField(t, metMD, rows, "point_fingerprint"))
					if len(tenantAAttemptFPs) == 1 {
						return retryPeersOutcome([2]int{0, 1})
					}
				}
				return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
			}
			me.router = router
			me.destReady = map[bqi.DestinationKey]bool{keyA: true, keyB: true}

			md := pmetric.NewMetrics()
			rmA := md.ResourceMetrics().AppendEmpty()
			rmA.Resource().Attributes().PutStr("tenant.id", "tenant-a")
			rmA.Resource().Attributes().PutStr("service.name", "routed-svc-a")
			smA := rmA.ScopeMetrics().AppendEmpty()
			for _, desc := range []string{oversizeDesc, "", ""} {
				m := smA.Metrics().AppendEmpty()
				m.SetName("req_count")
				m.SetUnit("1")
				m.SetDescription(desc)
				dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
				dp.SetTimestamp(retryPeersTime)
				dp.SetIntValue(1)
			}
			rmB := md.ResourceMetrics().AppendEmpty()
			rmB.Resource().Attributes().PutStr("tenant.id", "tenant-b-proj.otel_b")
			rmB.Resource().Attributes().PutStr("service.name", "routed-svc-b")
			mB := rmB.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
			mB.SetName("req_count")
			mB.SetUnit("1")
			dpB := mB.SetEmptyGauge().DataPoints().AppendEmpty()
			dpB.SetTimestamp(retryPeersTime)
			dpB.SetIntValue(9)

			err = me.pushMetricsData(context.Background(), md)
			var mErr consumererror.Metrics
			if !errors.As(err, &mErr) {
				t.Fatalf("attempt 1: expected consumererror.Metrics, got %T: %v", err, err)
			}
			retryBatch := mErr.Data()
			if retryBatch.DataPointCount() != 2 {
				t.Fatalf("retry DataPointCount = %d, want 2 (only tenant-a surviving peers)", retryBatch.DataPointCount())
			}
			for _, desc := range metricsDescriptions(retryBatch) {
				if desc == oversizeDesc {
					t.Fatal("oversize point 0 resurrected into routed retry payload")
				}
			}

			if err := me.pushMetricsData(context.Background(), retryBatch); err != nil {
				t.Fatalf("attempt 2: unexpected error: %v", err)
			}

			if router.batchCount(keyB) != 1 || router.rowCount(keyB) != 1 {
				t.Fatalf("tenant-b batches=%d rows=%d, want 1 batch of 1 row (already acked)", router.batchCount(keyB), router.rowCount(keyB))
			}
			if qStream.appended != 1 || len(quarantined.rows) != 1 {
				t.Fatalf("quarantine appends=%d rows=%d, want 1 append of 1 row", qStream.appended, len(quarantined.rows))
			}
			if got := column(quarantined.rows, "error_code"); !slices.Equal(got, []string{"OVERSIZE_ROW"}) {
				t.Fatalf("quarantine error_codes = %v, want [OVERSIZE_ROW]", got)
			}
			if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_rejected_rows", "reason", string(transform.ReasonRowBytes)); got != 1 {
				t.Fatalf("rejected_rows{reason=row_bytes} = %d, want 1", got)
			}
			if len(tenantAAttemptFPs) != 2 || len(tenantAAttemptFPs[0]) != 2 || tenantAAttemptFPs[0][0] == tenantAAttemptFPs[0][1] {
				t.Fatalf("tenant-a attempt point_fingerprints = %v, want 2 attempts of 2 distinct fingerprints", tenantAAttemptFPs)
			}
			if !slices.Equal(tenantAAttemptFPs[0], tenantAAttemptFPs[1]) {
				t.Fatalf("routed point_fingerprints shifted across retry: attempt1=%v attempt2=%v", tenantAAttemptFPs[0], tenantAAttemptFPs[1])
			}
		})

		t.Run("logs/"+path.name, func(t *testing.T) {
			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			rootTestShutdownCleanup(t, "meter provider Shutdown", mp.Shutdown)

			cfg := routingTestConfig(true, false)
			cfg.Write.MaxRowBytes = 2048
			le, err := newLogsExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: mp}, cfg)
			if err != nil {
				t.Fatal(err)
			}
			le.enc = retryPeersEncoder(t, schema.SignalLogs, path.streaming)
			le.opts.Now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }
			le.opts.SynthesizeInsertID = true
			le.opts.PayloadOffloader = &firstCallOversizeLogOffloader{targetService: "routed-log-a"}

			quarantined, qStream := withQuarantine(t, le.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 1})

			keyA := destA("logs_a")
			keyB := destB(cfg.Logs.Table)
			var tenantAAttemptIDs [][]string
			router := newFakeSignalRouter()
			router.onAppend = func(_ context.Context, dest bqi.DestinationKey, rows [][]byte) bqi.AppendOutcome {
				if dest == keyA {
					tenantAAttemptIDs = append(tenantAAttemptIDs, decodeWireStringField(t, logMD, rows, "insert_id"))
					assertWireLogOffloadedPayload(t, logMD, rows, `"<offloaded>"`, "gs://b/short")
					if len(tenantAAttemptIDs) == 1 {
						return retryPeersOutcome([2]int{0, 1})
					}
				}
				return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
			}
			le.router = router
			le.destReady = map[bqi.DestinationKey]bool{keyA: true, keyB: true}

			ld := plog.NewLogs()
			rlA := ld.ResourceLogs().AppendEmpty()
			rlA.Resource().Attributes().PutStr("tenant.id", "tenant-a")
			rlA.Resource().Attributes().PutStr("service.name", "routed-log-a")
			slA := rlA.ScopeLogs().AppendEmpty()
			for range 3 {
				lr := slA.LogRecords().AppendEmpty()
				lr.SetTimestamp(retryPeersTime)
				lr.Body().SetStr("identical-body")
			}
			rlB := ld.ResourceLogs().AppendEmpty()
			rlB.Resource().Attributes().PutStr("tenant.id", "tenant-b-proj.otel_b")
			rlB.Resource().Attributes().PutStr("service.name", "routed-log-b")
			lrB := rlB.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
			lrB.SetTimestamp(retryPeersTime)
			lrB.Body().SetStr("tenant-b-ok")

			err = le.pushLogData(context.Background(), ld)
			var lErr consumererror.Logs
			if !errors.As(err, &lErr) {
				t.Fatalf("attempt 1: expected consumererror.Logs, got %T: %v", err, err)
			}
			retryBatch := lErr.Data()
			if retryBatch.LogRecordCount() != 2 {
				t.Fatalf("retry LogRecordCount = %d, want 2 (only tenant-a surviving peers)", retryBatch.LogRecordCount())
			}

			if err := le.pushLogData(context.Background(), retryBatch); err != nil {
				t.Fatalf("attempt 2: unexpected error: %v", err)
			}

			if router.batchCount(keyB) != 1 || router.rowCount(keyB) != 1 {
				t.Fatalf("tenant-b batches=%d rows=%d, want 1 batch of 1 row (already acked)", router.batchCount(keyB), router.rowCount(keyB))
			}
			if qStream.appended != 1 || len(quarantined.rows) != 1 {
				t.Fatalf("quarantine appends=%d rows=%d, want 1 append of 1 row", qStream.appended, len(quarantined.rows))
			}
			if got := column(quarantined.rows, "error_code"); !slices.Equal(got, []string{"OVERSIZE_ROW"}) {
				t.Fatalf("quarantine error_codes = %v, want [OVERSIZE_ROW]", got)
			}
			if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_rejected_rows", "reason", string(transform.ReasonRowBytes)); got != 1 {
				t.Fatalf("rejected_rows{reason=row_bytes} = %d, want 1", got)
			}
			if len(tenantAAttemptIDs) != 2 || len(tenantAAttemptIDs[0]) != 2 || tenantAAttemptIDs[0][0] == tenantAAttemptIDs[0][1] {
				t.Fatalf("tenant-a attempt insert_ids = %v, want 2 attempts of 2 distinct insert_ids", tenantAAttemptIDs)
			}
			if !slices.Equal(tenantAAttemptIDs[0], tenantAAttemptIDs[1]) {
				t.Fatalf("routed insert_ids shifted across retry: attempt1=%v attempt2=%v", tenantAAttemptIDs[0], tenantAAttemptIDs[1])
			}
		})
	}
}
