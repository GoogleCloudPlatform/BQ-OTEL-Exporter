// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer/consumererror"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	bqi "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/redact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

func TestZeroContentLeakageRedactionCanary(t *testing.T) {
	sentinels := []string{
		"SENTINEL_SECRET_KEY_99887766",
		"SENTINEL_PII_PROMPT_SSN_000_11_2222",
		"SENTINEL_BEARER_TOKEN_ABCDEF123456",
		"SENTINEL_EVENT_BODY_CREDIT_CARD_4111",
	}

	srv := bqfake.NewServer(t)
	wireFakeHooks(t, srv)

	core, recorded := observer.New(zapcore.DebugLevel)
	logger := zap.New(core)

	cfg := validConfig()
	cfg.Project = "canary-proj"
	cfg.Dataset = "canary_ds"
	cfg.AutoCreate.Dataset = true
	cfg.AutoCreate.Tables = true
	cfg.AutoCreate.CompanionViews = false
	// Set tight value limit so oversized sentinel strings trigger structural rejection logs.
	cfg.Limits.MaxValueBytes = 64

	settings := component.TelemetrySettings{
		Logger:        logger,
		MeterProvider: noop.NewMeterProvider(),
	}
	tracesExp, err := newTracesExporter(settings, cfg)
	if err != nil {
		t.Fatalf("newTracesExporter: %v", err)
	}
	logsExp, err := newLogsExporter(settings, cfg)
	if err != nil {
		t.Fatalf("newLogsExporter: %v", err)
	}

	ctx := context.Background()
	if err := tracesExp.start(ctx, nil); err != nil {
		t.Fatalf("tracesExp.start: %v", err)
	}
	rootTestShutdownCleanup(t, "tracesExporter shutdown", tracesExp.shutdown)
	if err := logsExp.start(ctx, nil); err != nil {
		t.Fatalf("logsExp.start: %v", err)
	}
	rootTestShutdownCleanup(t, "logsExporter shutdown", logsExp.shutdown)

	// Inject a server-side RowError whose raw server message echoes a sentinel field name,
	// plus a second span that triggers a client-side MaxValueBytes rejection.
	srv.EnqueueFault(bqfake.Fault{
		Mode:  bqfake.FaultRowErrors,
		Table: "otel_spans",
		RowErrors: []*storagepb.RowError{
			{
				Index:   0,
				Code:    storagepb.RowError_FIELDS_ERROR,
				Message: fmt.Sprintf("field %q contains invalid value %q", sentinels[0], sentinels[1]),
			},
		},
	})

	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "canary-svc")
	ss := rs.ScopeSpans().AppendEmpty()

	// Span 0: passes structural limits, hits server RowError containing sentinels.
	sp0 := ss.Spans().AppendEmpty()
	sp0.SetTraceID(pcommon.TraceID([16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 1}))
	sp0.SetSpanID(pcommon.SpanID([8]byte{1, 2, 3, 4, 5, 6, 7, 1}))
	sp0.SetName(sentinels[0])
	sp0.SetStartTimestamp(pcommon.NewTimestampFromTime(time.Unix(1700000000, 0)))
	sp0.SetEndTimestamp(pcommon.NewTimestampFromTime(time.Unix(1700000001, 0)))
	sp0.Attributes().PutStr(sentinels[0], sentinels[1])

	// Span 1: exceeds MaxValueBytes (64 bytes) with sentinel payload.
	sp1 := ss.Spans().AppendEmpty()
	sp1.SetTraceID(pcommon.TraceID([16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 2}))
	sp1.SetSpanID(pcommon.SpanID([8]byte{1, 2, 3, 4, 5, 6, 7, 2}))
	sp1.SetName("oversize-span")
	sp1.SetStartTimestamp(pcommon.NewTimestampFromTime(time.Unix(1700000000, 0)))
	sp1.SetEndTimestamp(pcommon.NewTimestampFromTime(time.Unix(1700000001, 0)))
	sp1.Attributes().PutStr(sentinels[2], strings.Repeat(sentinels[1], 4))

	traceErr := tracesExp.pushTraceData(ctx, td)

	// Log batch: one record with oversized body containing sentinel, one hitting server RowError.
	srv.EnqueueFault(bqfake.Fault{
		Mode:  bqfake.FaultRowErrors,
		Table: "otel_logs",
		RowErrors: []*storagepb.RowError{
			{
				Index:   0,
				Code:    storagepb.RowError_FIELDS_ERROR,
				Message: fmt.Sprintf("invalid body payload %q in column '%s'", sentinels[3], sentinels[2]),
			},
		},
	})

	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "canary-svc")
	sl := rl.ScopeLogs().AppendEmpty()

	lr0 := sl.LogRecords().AppendEmpty()
	lr0.SetTimestamp(pcommon.NewTimestampFromTime(time.Unix(1700000000, 0)))
	lr0.Body().SetStr(sentinels[3])
	lr0.Attributes().PutStr(sentinels[0], sentinels[2])

	lr1 := sl.LogRecords().AppendEmpty()
	lr1.SetTimestamp(pcommon.NewTimestampFromTime(time.Unix(1700000000, 0)))
	lr1.Body().SetStr(strings.Repeat(sentinels[3], 4))

	logErr := logsExp.pushLogData(ctx, ld)

	// Verify diagnostic logs were actually emitted.
	entries := recorded.All()
	if len(entries) == 0 {
		t.Fatal("expected diagnostic log entries to be emitted during rejection and row errors")
	}

	encoder := zapcore.NewJSONEncoder(zap.NewProductionEncoderConfig())
	for i, entry := range entries {
		buf, err := encoder.EncodeEntry(entry.Entry, entry.Context)
		if err != nil {
			t.Fatalf("EncodeEntry[%d]: %v", i, err)
		}
		serialized := buf.String()
		for _, s := range sentinels {
			if strings.Contains(serialized, s) {
				t.Fatalf("sentinel %q leaked into diagnostic log entry[%d]: %s", s, i, serialized)
			}
		}
	}

	for _, errVal := range []error{traceErr, logErr} {
		if errVal == nil {
			continue
		}
		errMsg := errVal.Error()
		for _, s := range sentinels {
			if strings.Contains(errMsg, s) {
				t.Fatalf("sentinel %q leaked into returned error string: %s", s, errMsg)
			}
		}
	}
}

func TestSignalExporterThreadsLimitsMaxNestingDepthToRedactor(t *testing.T) {
	cfg := validConfig()
	cfg.Redaction.Enabled = true
	cfg.Redaction.BlockedValuePatterns = []string{`sk-live-[a-z0-9-]+`}
	cfg.Limits.MaxNestingDepth = 5
	se := newSignalExporter(component.TelemetrySettings{Logger: zap.NewNop()}, cfg, cfg.Traces.Table, schema.SpansTableSchema())
	if se.startErr != nil {
		t.Fatalf("newSignalExporter startErr = %v", se.startErr)
	}
	if se.opts.Redactor == nil {
		t.Fatal("expected non-nil Redactor when redaction.enabled is true")
	}
	if got := se.opts.Redactor.MaxNestingDepth(); got != 5 {
		t.Fatalf("Redactor.MaxNestingDepth() = %d, want 5 (from limits.max_nesting_depth)", got)
	}

	// Verify end-to-end streaming encoding rejects depth=2000 with
	// ReasonNestingDepth and quarantines fail-closed: plant a deep leaf that
	// matches NO blocked key and NO value pattern so only the depth cap can
	// scrub it, and verify raw_payload contains neither that leaf nor > Max+1
	// nesting levels.
	enc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New: %v", err)
	}
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "svc")
	sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	sp.SetTraceID(pcommon.TraceID([16]byte{1}))
	sp.SetSpanID(pcommon.SpanID([8]byte{1}))
	sp.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	sp.SetEndTimestamp(pcommon.Timestamp(1_700_000_000_001_000_000))
	cur := sp.Attributes().PutEmpty("deep")
	for range 1999 {
		cur = cur.SetEmptyMap().PutEmpty("k")
	}
	const deepLeaf = "unpatterned-stream-depth-2000-sentinel"
	cur.SetStr(deepLeaf)

	encoded, kept, rejects, drops := transform.StreamSpanRows(td, se.opts, cfg.Write.MaxRowBytes, enc)
	if len(encoded) != 0 || len(kept) != 0 || len(drops) != 0 || len(rejects) != 1 || rejects[0].Reason != transform.ReasonNestingDepth {
		t.Fatalf("StreamSpanRows = (encoded=%d kept=%d drops=%d rejects=%+v), want 1 ReasonNestingDepth rejection",
			len(encoded), len(kept), len(drops), rejects)
	}
	qRows := transform.SpanQuarantineRows(td, []transform.QuarantineEntry{{Rejection: rejects[0]}}, se.opts)
	if len(qRows) != 1 {
		t.Fatalf("SpanQuarantineRows = %d, want 1", len(qRows))
	}
	payload, ok := qRows[0]["raw_payload"].(string)
	if !ok || payload == "" {
		t.Fatalf("quarantine row missing raw_payload: %#v", qRows[0])
	}
	if strings.Contains(payload, deepLeaf) {
		t.Fatalf("quarantine raw_payload leaked unpatterned deep leaf: %s", payload)
	}
	if !strings.Contains(payload, redact.DefaultMaskReplacement) {
		t.Fatalf("quarantine raw_payload missing redaction mask: %s", payload)
	}
	if gotDepth := otlpCanaryPayloadMaxAnyValueDepth(t, payload); gotDepth != cfg.Limits.MaxNestingDepth+1 {
		t.Fatalf("quarantine raw_payload max AnyValue depth = %d, want %d (Max+1)", gotDepth, cfg.Limits.MaxNestingDepth+1)
	}
}

func otlpCanaryPayloadMaxAnyValueDepth(t *testing.T, rawPayload string) int {
	t.Helper()
	var root any
	if err := json.Unmarshal([]byte(rawPayload), &root); err != nil {
		t.Fatalf("unmarshal quarantine raw_payload JSON: %v", err)
	}
	var anyDepth func(any) int
	anyDepth = func(v any) int {
		obj, ok := v.(map[string]any)
		if !ok {
			return 0
		}
		if kv, ok := obj["kvlistValue"].(map[string]any); ok {
			best := 1
			if vals, ok := kv["values"].([]any); ok {
				for _, item := range vals {
					if entry, ok := item.(map[string]any); ok {
						if d := 1 + anyDepth(entry["value"]); d > best {
							best = d
						}
					}
				}
			}
			return best
		}
		if arr, ok := obj["arrayValue"].(map[string]any); ok {
			best := 1
			if vals, ok := arr["values"].([]any); ok {
				for _, child := range vals {
					if d := 1 + anyDepth(child); d > best {
						best = d
					}
				}
			}
			return best
		}
		return 1
	}
	maxDepth := 0
	var walk func(any)
	walk = func(node any) {
		switch x := node.(type) {
		case map[string]any:
			if attrs, ok := x["attributes"].([]any); ok {
				for _, item := range attrs {
					if kv, ok := item.(map[string]any); ok {
						if d := anyDepth(kv["value"]); d > maxDepth {
							maxDepth = d
						}
					}
				}
			}
			for k, child := range x {
				if k == "attributes" {
					continue
				}
				walk(child)
			}
		case []any:
			for _, child := range x {
				walk(child)
			}
		}
	}
	walk(root)
	return maxDepth
}

func buildDeepCanaryValue(dst pcommon.Value, depth int, leaf string) {
	cur := dst
	for level := 1; level < depth; level++ {
		if level%2 == 0 {
			cur = cur.SetEmptySlice().AppendEmpty()
		} else {
			cur = cur.SetEmptyMap().PutEmpty("k")
		}
	}
	cur.SetStr(leaf)
}

func TestExporterRetrySubsetBoundedUnderBlockedKeyDepth5000(t *testing.T) {
	const (
		deepDepth  = 5000
		deepLeaf   = "retry-blocked-key-depth-5000-sentinel"
		stackLimit = 512 * 1024
		noteSecret = "sk-live-deadbeef1234"
	)

	tempErr := status.Error(codes.Unavailable, "transient append failure")
	newFailingAppender := func() *fakeAppender {
		return &fakeAppender{
			outcome: bqi.AppendOutcome{
				Verdict: bqi.Classify(tempErr),
				Err:     tempErr,
			},
		}
	}
	newConfig := func(maxDepth int) *Config {
		cfg := validConfig()
		cfg.Redaction.Enabled = true
		cfg.Redaction.BlockedValuePatterns = []string{`sk-live-[0-9a-f]+`}
		cfg.Limits.MaxNestingDepth = maxDepth
		return cfg
	}

	t.Run("blocked_key_depth_5000_retry_stays_bounded_under_small_stack", func(t *testing.T) {
		const maxDepth = 5
		cfg := newConfig(maxDepth)
		tel := component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()}

		te, err := newTracesExporter(tel, cfg)
		if err != nil {
			t.Fatal(err)
		}
		te.enc, err = protoenc.New(schema.SpansTableSchema())
		if err != nil {
			t.Fatal(err)
		}
		tApp := newFailingAppender()
		te.writer = tApp

		le, err := newLogsExporter(tel, cfg)
		if err != nil {
			t.Fatal(err)
		}
		le.enc, err = protoenc.New(schema.LogsTableSchema())
		if err != nil {
			t.Fatal(err)
		}
		lApp := newFailingAppender()
		le.writer = lApp

		me, err := newMetricsExporter(tel, cfg)
		if err != nil {
			t.Fatal(err)
		}
		me.enc, err = protoenc.New(schema.MetricsTableSchema())
		if err != nil {
			t.Fatal(err)
		}
		mApp := newFailingAppender()
		me.writer = mApp

		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", "svc")
		sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		sp.SetTraceID(pcommon.TraceID([16]byte{1}))
		sp.SetSpanID(pcommon.SpanID([8]byte{1}))
		sp.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		sp.SetEndTimestamp(pcommon.Timestamp(1_700_000_000_001_000_000))
		sp.Attributes().PutStr("note", noteSecret)
		buildDeepCanaryValue(sp.Attributes().PutEmpty("password"), deepDepth, deepLeaf)

		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", "svc")
		lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		lr.Body().SetStr("ok")
		lr.Attributes().PutStr("note", noteSecret)
		buildDeepCanaryValue(lr.Attributes().PutEmpty("password"), deepDepth, deepLeaf)

		md := pmetric.NewMetrics()
		rm := md.ResourceMetrics().AppendEmpty()
		rm.Resource().Attributes().PutStr("service.name", "svc")
		m := rm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		m.SetName("m")
		dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
		dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		dp.SetIntValue(7)
		dp.Attributes().PutStr("note", noteSecret)
		buildDeepCanaryValue(dp.Attributes().PutEmpty("password"), deepDepth, deepLeaf)

		type pushErrs struct {
			traceErr  error
			logErr    error
			metricErr error
		}

		prev := debug.SetMaxStack(stackLimit)
		defer debug.SetMaxStack(prev)

		resCh := make(chan pushErrs, 1)
		go func() {
			ctx := context.Background()
			resCh <- pushErrs{
				traceErr:  te.pushTraceData(ctx, td),
				logErr:    le.pushLogData(ctx, ld),
				metricErr: me.pushMetricsData(ctx, md),
			}
		}()
		res := <-resCh
		debug.SetMaxStack(prev)

		var tdErr consumererror.Traces
		if !errors.As(res.traceErr, &tdErr) {
			t.Fatalf("pushTraceData err = %v, want consumererror.Traces", res.traceErr)
		}
		tb, err := (&ptrace.JSONMarshaler{}).MarshalTraces(tdErr.Data())
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(tb), deepLeaf) {
			t.Fatalf("traces retry payload leaked depth-5000 leaf")
		}
		if got := otlpCanaryPayloadMaxAnyValueDepth(t, string(tb)); got != maxDepth+1 {
			t.Fatalf("traces retry payload max depth = %d, want %d", got, maxDepth+1)
		}
		if note, _ := tdErr.Data().ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("note"); note.Str() != noteSecret {
			t.Fatalf("traces retry note = %q, want unredacted original", note.Str())
		}

		var ldErr consumererror.Logs
		if !errors.As(res.logErr, &ldErr) {
			t.Fatalf("pushLogData err = %v, want consumererror.Logs", res.logErr)
		}
		lb, err := (&plog.JSONMarshaler{}).MarshalLogs(ldErr.Data())
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(lb), deepLeaf) {
			t.Fatalf("logs retry payload leaked depth-5000 leaf")
		}
		if got := otlpCanaryPayloadMaxAnyValueDepth(t, string(lb)); got != maxDepth+1 {
			t.Fatalf("logs retry payload max depth = %d, want %d", got, maxDepth+1)
		}
		if note, _ := ldErr.Data().ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Attributes().Get("note"); note.Str() != noteSecret {
			t.Fatalf("logs retry note = %q, want unredacted original", note.Str())
		}

		var mdErr consumererror.Metrics
		if !errors.As(res.metricErr, &mdErr) {
			t.Fatalf("pushMetricsData err = %v, want consumererror.Metrics", res.metricErr)
		}
		mb, err := (&pmetric.JSONMarshaler{}).MarshalMetrics(mdErr.Data())
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(mb), deepLeaf) {
			t.Fatalf("metrics retry payload leaked depth-5000 leaf")
		}
		if got := otlpCanaryPayloadMaxAnyValueDepth(t, string(mb)); got != maxDepth+1 {
			t.Fatalf("metrics retry payload max depth = %d, want %d", got, maxDepth+1)
		}
		if note, _ := mdErr.Data().ResourceMetrics().At(0).ScopeMetrics().At(0).Metrics().At(0).Gauge().DataPoints().At(0).Attributes().Get("note"); note.Str() != noteSecret {
			t.Fatalf("metrics retry note = %q, want unredacted original", note.Str())
		}

		// Replaying each bounded retry payload succeeds cleanly after the transient error clears.
		// Assert each fake appender receives exactly one additional Append call carrying 1 row
		// so a dropped replay returning nil cannot pass silently.
		if tApp.appended != 1 || lApp.appended != 1 || mApp.appended != 1 {
			t.Fatalf("pre-replay append counts = (traces=%d, logs=%d, metrics=%d), want (1, 1, 1)",
				tApp.appended, lApp.appended, mApp.appended)
		}
		ackAll := func(_ context.Context, rows [][]byte) bqi.AppendOutcome {
			return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
		}
		tApp.appendFn = ackAll
		lApp.appendFn = ackAll
		mApp.appendFn = ackAll
		tAppBefore, lAppBefore, mAppBefore := tApp.appended, lApp.appended, mApp.appended
		tApp.gotRows, lApp.gotRows, mApp.gotRows = 0, 0, 0

		if err := te.pushTraceData(context.Background(), tdErr.Data()); err != nil {
			t.Fatalf("traces retry replay failed: %v", err)
		}
		if tApp.appended != tAppBefore+1 || tApp.gotRows != 1 {
			t.Fatalf("traces retry replay appended calls=%d rows=%d, want calls=%d rows=1",
				tApp.appended, tApp.gotRows, tAppBefore+1)
		}
		if err := le.pushLogData(context.Background(), ldErr.Data()); err != nil {
			t.Fatalf("logs retry replay failed: %v", err)
		}
		if lApp.appended != lAppBefore+1 || lApp.gotRows != 1 {
			t.Fatalf("logs retry replay appended calls=%d rows=%d, want calls=%d rows=1",
				lApp.appended, lApp.gotRows, lAppBefore+1)
		}
		if err := me.pushMetricsData(context.Background(), mdErr.Data()); err != nil {
			t.Fatalf("metrics retry replay failed: %v", err)
		}
		if mApp.appended != mAppBefore+1 || mApp.gotRows != 1 {
			t.Fatalf("metrics retry replay appended calls=%d rows=%d, want calls=%d rows=1",
				mApp.appended, mApp.gotRows, mAppBefore+1)
		}
	})

	t.Run("custom_high_limits_depth_preserved_across_exporter_retries", func(t *testing.T) {
		const (
			maxDepth   = 20
			validDepth = 18
			validLeaf  = "valid-depth-18-retry-leaf"
		)
		cfg := newConfig(maxDepth)
		tel := component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()}

		te, err := newTracesExporter(tel, cfg)
		if err != nil {
			t.Fatal(err)
		}
		te.enc, err = protoenc.New(schema.SpansTableSchema())
		if err != nil {
			t.Fatal(err)
		}
		te.writer = newFailingAppender()

		le, err := newLogsExporter(tel, cfg)
		if err != nil {
			t.Fatal(err)
		}
		le.enc, err = protoenc.New(schema.LogsTableSchema())
		if err != nil {
			t.Fatal(err)
		}
		le.writer = newFailingAppender()

		me, err := newMetricsExporter(tel, cfg)
		if err != nil {
			t.Fatal(err)
		}
		me.enc, err = protoenc.New(schema.MetricsTableSchema())
		if err != nil {
			t.Fatal(err)
		}
		me.writer = newFailingAppender()

		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", "svc")
		sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		sp.SetTraceID(pcommon.TraceID([16]byte{1}))
		sp.SetSpanID(pcommon.SpanID([8]byte{1}))
		sp.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		sp.SetEndTimestamp(pcommon.Timestamp(1_700_000_000_001_000_000))
		buildDeepCanaryValue(sp.Attributes().PutEmpty("nested"), validDepth, validLeaf)

		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", "svc")
		lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		lr.Body().SetStr("ok")
		buildDeepCanaryValue(lr.Attributes().PutEmpty("nested"), validDepth, validLeaf)

		md := pmetric.NewMetrics()
		rm := md.ResourceMetrics().AppendEmpty()
		rm.Resource().Attributes().PutStr("service.name", "svc")
		m := rm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		m.SetName("m")
		dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
		dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		dp.SetIntValue(7)
		buildDeepCanaryValue(dp.Attributes().PutEmpty("nested"), validDepth, validLeaf)

		var tdErr consumererror.Traces
		if err := te.pushTraceData(context.Background(), td); !errors.As(err, &tdErr) {
			t.Fatalf("pushTraceData err = %v, want consumererror.Traces", err)
		}
		tb, err := (&ptrace.JSONMarshaler{}).MarshalTraces(tdErr.Data())
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(tb), validLeaf) || otlpCanaryPayloadMaxAnyValueDepth(t, string(tb)) != validDepth {
			t.Fatalf("traces retry truncated valid depth-%d attribute: %s", validDepth, tb)
		}

		var ldErr consumererror.Logs
		if err := le.pushLogData(context.Background(), ld); !errors.As(err, &ldErr) {
			t.Fatalf("pushLogData err = %v, want consumererror.Logs", err)
		}
		lb, err := (&plog.JSONMarshaler{}).MarshalLogs(ldErr.Data())
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(lb), validLeaf) || otlpCanaryPayloadMaxAnyValueDepth(t, string(lb)) != validDepth {
			t.Fatalf("logs retry truncated valid depth-%d attribute: %s", validDepth, lb)
		}

		var mdErr consumererror.Metrics
		if err := me.pushMetricsData(context.Background(), md); !errors.As(err, &mdErr) {
			t.Fatalf("pushMetricsData err = %v, want consumererror.Metrics", err)
		}
		mb, err := (&pmetric.JSONMarshaler{}).MarshalMetrics(mdErr.Data())
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(mb), validLeaf) || otlpCanaryPayloadMaxAnyValueDepth(t, string(mb)) != validDepth {
			t.Fatalf("metrics retry truncated valid depth-%d attribute: %s", validDepth, mb)
		}
	})
}

func TestPushMetricsPartialRetrySkipsDeepDroppedResourceWithRedactionDisabled(t *testing.T) {
	const (
		deepDepth  = 5000
		stackLimit = 512 * 1024
	)

	cfg := validConfig()
	cfg.Redaction.Enabled = false
	tel := component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()}

	me, err := newMetricsExporter(tel, cfg)
	if err != nil {
		t.Fatal(err)
	}
	me.enc, err = protoenc.New(schema.MetricsTableSchema())
	if err != nil {
		t.Fatal(err)
	}

	tempErr := status.Error(codes.Unavailable, "partial retry failure")
	app := &fakeAppender{
		outcome: bqi.AppendOutcome{
			AcknowledgedRows: 1,
			AckedRanges:      [][2]int{{0, 1}},
			Verdict:          bqi.Classify(tempErr),
			Err:              tempErr,
		},
	}
	me.writer = app

	// ResourceMetrics[0]: over-depth resource attribute dropped by StreamMetricRows.
	// ResourceMetrics[1]: two healthy data points, row 0 acked and row 1 retried
	// so PreserveMetricOrdinalPeersForContract runs with allCandidatesRetried == false.
	md := pmetric.NewMetrics()
	rm0 := md.ResourceMetrics().AppendEmpty()
	rm0.Resource().Attributes().PutStr("service.name", "bad-svc")
	buildDeepCanaryValue(rm0.Resource().Attributes().PutEmpty("deep"), deepDepth, "deep-leaf")
	m0 := rm0.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
	m0.SetName("dropped_metric")
	dp0 := m0.SetEmptyGauge().DataPoints().AppendEmpty()
	dp0.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	dp0.SetIntValue(1)

	rm1 := md.ResourceMetrics().AppendEmpty()
	rm1.Resource().Attributes().PutStr("service.name", "good-svc")
	m1 := rm1.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
	m1.SetName("healthy_metric")
	g1 := m1.SetEmptyGauge().DataPoints()
	dp1 := g1.AppendEmpty()
	dp1.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	dp1.SetIntValue(10)
	dp1.Attributes().PutStr("part", "acked")
	dp2 := g1.AppendEmpty()
	dp2.SetTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
	dp2.SetIntValue(20)
	dp2.Attributes().PutStr("part", "retried")

	prev := debug.SetMaxStack(stackLimit)
	defer debug.SetMaxStack(prev)

	errCh := make(chan error, 1)
	go func() {
		errCh <- me.pushMetricsData(context.Background(), md)
	}()
	pushErr := <-errCh
	debug.SetMaxStack(prev)

	var mdErr consumererror.Metrics
	if !errors.As(pushErr, &mdErr) {
		t.Fatalf("pushMetricsData err = %v, want consumererror.Metrics", pushErr)
	}
	if got := mdErr.Data().DataPointCount(); got != 1 {
		t.Fatalf("retry DataPointCount = %d, want 1", got)
	}
	if app.appended != 1 || app.gotRows != 2 {
		t.Fatalf("initial append calls=%d rows=%d, want calls=1 rows=2", app.appended, app.gotRows)
	}
	gotRM := mdErr.Data().ResourceMetrics().At(0)
	if svc, _ := gotRM.Resource().Attributes().Get("service.name"); svc.Str() != "good-svc" {
		t.Fatalf("retry resource service.name = %q, want good-svc", svc.Str())
	}
	gotDP := gotRM.ScopeMetrics().At(0).Metrics().At(0).Gauge().DataPoints().At(0)
	if part, _ := gotDP.Attributes().Get("part"); part.Str() != "retried" || gotDP.IntValue() != 20 {
		t.Fatalf("retry point = (part=%q, val=%d), want (retried, 20)", part.Str(), gotDP.IntValue())
	}
}
