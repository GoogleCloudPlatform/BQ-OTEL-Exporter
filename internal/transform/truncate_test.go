// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package transform

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
)

func TestLimitsValidateOnOversize(t *testing.T) {
	lim := DefaultLimits()
	if lim.OnOversize != OnOversizeReject {
		t.Fatalf("DefaultLimits().OnOversize = %q, want %q", lim.OnOversize, OnOversizeReject)
	}
	if err := lim.Validate(); err != nil {
		t.Fatalf("DefaultLimits().Validate() = %v", err)
	}
	for _, valid := range []string{"", OnOversizeReject, OnOversizeTruncate} {
		c := DefaultLimits()
		c.OnOversize = valid
		if err := c.Validate(); err != nil {
			t.Errorf("Validate(on_oversize=%q) = %v, want nil", valid, err)
		}
	}
	for _, bad := range []string{"drop", "TRUNCATE", "silent"} {
		c := DefaultLimits()
		c.OnOversize = bad
		if err := c.Validate(); err == nil {
			t.Errorf("Validate(on_oversize=%q) = nil, want error", bad)
		}
	}
}

func TestTruncateStringUTF8(t *testing.T) {
	cases := []struct {
		name     string
		in       string
		maxBytes int
		want     string
		wantCut  bool
	}{
		{name: "exact fit ascii", in: "hello", maxBytes: 5, want: "hello", wantCut: false},
		{name: "ascii cut", in: "hello world", maxBytes: 5, want: "hello", wantCut: true},
		{name: "2-byte rune boundary", in: "abécd", maxBytes: 3, want: "ab", wantCut: true},
		{name: "2-byte rune exact", in: "abécd", maxBytes: 4, want: "abé", wantCut: true},
		{name: "3-byte CJK boundary", in: "a中b", maxBytes: 3, want: "a", wantCut: true},
		{name: "3-byte CJK exact", in: "a中b", maxBytes: 4, want: "a中", wantCut: true},
		{name: "4-byte emoji split", in: "😀😀", maxBytes: 5, want: "😀", wantCut: true},
		{name: "4-byte emoji smaller than rune", in: "😀", maxBytes: 3, want: "", wantCut: true},
		{name: "invalid utf8 in prefix", in: "a\xff\xfe" + "bcdef", maxBytes: 5, want: "a\uFFFDb", wantCut: true},
		{name: "invalid utf8 fits replacement", in: "a\xffbcde", maxBytes: 6, want: "a\uFFFDbc", wantCut: true},
		{name: "zero max", in: "abc", maxBytes: 0, want: "", wantCut: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, cut := truncateStringUTF8(tc.in, tc.maxBytes)
			if cut != tc.wantCut {
				t.Errorf("cut = %v, want %v (got=%q)", cut, tc.wantCut, got)
			}
			if got != tc.want {
				t.Errorf("got = %q (%x), want %q (%x)", got, []byte(got), tc.want, []byte(tc.want))
			}
			if len(got) > tc.maxBytes {
				t.Errorf("len(got) = %d > maxBytes %d", len(got), tc.maxBytes)
			}
			if !utf8.ValidString(got) {
				t.Errorf("got %x is not valid UTF-8", []byte(got))
			}
		})
	}
}

func truncateOpts(maxValueBytes int) Options {
	lim := DefaultLimits()
	lim.MaxValueBytes = maxValueBytes
	lim.OnOversize = OnOversizeTruncate
	fixed := time.Date(2026, 8, 12, 12, 0, 0, 0, time.UTC)
	return Options{
		Limits:             lim,
		SynthesizeInsertID: true,
		Now:                func() time.Time { return fixed },
	}
}

func makeSpanForTruncateTest() ptrace.Traces {
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "checkout")
	rs.Resource().Attributes().PutStr("res.note", "ok")
	ss := rs.ScopeSpans().AppendEmpty()
	ss.Scope().SetName("tracer")
	sp := ss.Spans().AppendEmpty()
	sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
	sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 8})
	sp.SetName("GET /checkout")
	sp.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	sp.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
	return td
}

func TestSpanTruncateUTF8AndParity(t *testing.T) {
	td := makeSpanForTruncateTest()
	sp := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0)
	longAttr := "abc😀😀😀"
	longStatus := "status-中中中"
	longEvent := "ev-éééééé"
	sp.Attributes().PutStr("detail", longAttr)
	sp.Attributes().PutEmptyBytes("raw").FromRaw([]byte("0123456789abcdef"))
	sp.Status().SetMessage(longStatus)
	ev := sp.Events().AppendEmpty()
	ev.SetName(longEvent)
	ev.SetTimestamp(pcommon.Timestamp(1_700_000_000_500_000_000))
	ev.Attributes().PutStr("ev.msg", "xy😀😀")

	o := truncateOpts(10)
	rows, rejects := SpanRows(td, o)
	if len(rejects) != 0 {
		t.Fatalf("SpanRows rejects = %+v, want 0", rejects)
	}
	if len(rows) != 1 {
		t.Fatalf("len(rows) = %d, want 1", len(rows))
	}
	if got, ok := rows[0]["is_truncated"].(bool); !ok || !got {
		t.Fatalf("rows[0][is_truncated] = %#v, want true", rows[0]["is_truncated"])
	}

	// Verify caller pdata was NOT mutated.
	if got := sp.Attributes().AsRaw()["detail"]; got != longAttr {
		t.Fatalf("caller span attribute mutated: got %q, want %q", got, longAttr)
	}
	if got := sp.Status().Message(); got != longStatus {
		t.Fatalf("caller span status mutated: got %q, want %q", got, longStatus)
	}

	// Verify truncated fields respect <= 10 bytes and valid UTF-8.
	var attrs map[string]any
	if err := json.Unmarshal([]byte(rows[0]["attributes"].(string)), &attrs); err != nil {
		t.Fatalf("unmarshal attributes: %v", err)
	}
	detail := attrs["detail"].(string)
	if len(detail) > 10 || !utf8.ValidString(detail) || detail != "abc😀" {
		t.Errorf("detail = %q (len %d), want %q", detail, len(detail), "abc😀")
	}
	st := rows[0]["status"].(Row)
	stMsg := st["message"].(string)
	if len(stMsg) > 10 || !utf8.ValidString(stMsg) || stMsg != "status-中" {
		t.Errorf("status.message = %q (len %d), want %q", stMsg, len(stMsg), "status-中")
	}
	events := rows[0]["events"].([]Row)
	evName := events[0]["name"].(string)
	if len(evName) > 10 || !utf8.ValidString(evName) {
		t.Errorf("event.name = %q (len %d), want <=10 valid UTF-8", evName, len(evName))
	}

	// StreamSpanRows must agree on IsTruncated and truncated content.
	var spanSink captureWireSink
	encoded, _, sRejects, sDrops := StreamSpanRows(td, o, 0, &spanSink)
	if len(sRejects) != 0 || len(sDrops) != 0 || len(encoded) != 1 || len(spanSink.spans) != 1 {
		t.Fatalf("StreamSpanRows rejects=%+v drops=%+v encoded=%d captured=%d", sRejects, sDrops, len(encoded), len(spanSink.spans))
	}
	if !spanSink.spans[0].IsTruncated {
		t.Errorf("StreamSpanRows IsTruncated = false, want true")
	}
	if got := spanSink.spans[0].Span.Status().Message(); got != stMsg {
		t.Errorf("StreamSpanRows Span.Status().Message() = %q, want %q", got, stMsg)
	}

	// Untruncated span must leave is_truncated unset.
	tdClean := makeSpanForTruncateTest()
	oBig := truncateOpts(256)
	cleanRows, cleanRej := SpanRows(tdClean, oBig)
	if len(cleanRej) != 0 || len(cleanRows) != 1 {
		t.Fatalf("clean SpanRows rej=%+v len=%d", cleanRej, len(cleanRows))
	}
	if _, exists := cleanRows[0]["is_truncated"]; exists {
		t.Errorf("untruncated span set is_truncated = %#v, want omitted", cleanRows[0]["is_truncated"])
	}
	var cleanSink captureWireSink
	_, _, _, _ = StreamSpanRows(tdClean, oBig, 0, &cleanSink)
	if len(cleanSink.spans) != 1 || cleanSink.spans[0].IsTruncated {
		t.Errorf("untruncated StreamSpanRows IsTruncated = %+v, want false", cleanSink.spans)
	}
}

type captureWireSink struct {
	spans   []SpanWireInput
	logs    []LogWireInput
	metrics []MetricWireInput
}

func (c *captureWireSink) EncodeSpanResource(_ pcommon.Map, _ uint32) []byte             { return nil }
func (c *captureWireSink) EncodeSpanScope(_, _ string, _ pcommon.Map, _ uint32) []byte   { return nil }
func (c *captureWireSink) EncodeLogResource(_ pcommon.Map, _ uint32) []byte              { return nil }
func (c *captureWireSink) EncodeLogScope(_, _ string, _ pcommon.Map, _ uint32) []byte    { return nil }
func (c *captureWireSink) EncodeMetricResource(_ pcommon.Map, _ uint32) []byte           { return nil }
func (c *captureWireSink) EncodeMetricScope(_, _ string, _ pcommon.Map, _ uint32) []byte { return nil }
func (c *captureWireSink) EncodeSpanWire(in *SpanWireInput, _ int) ([]byte, int, bool) {
	c.spans = append(c.spans, *in)
	return []byte{1}, 1, false
}
func (c *captureWireSink) EncodeLogWire(in *LogWireInput, _ int) ([]byte, int, bool) {
	c.logs = append(c.logs, *in)
	return []byte{1}, 1, false
}
func (c *captureWireSink) EncodeMetricWire(in *MetricWireInput, _ int) ([]byte, int, bool) {
	c.metrics = append(c.metrics, *in)
	return []byte{1}, 1, false
}

func TestLogTruncateUTF8AndParity(t *testing.T) {
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "checkout")
	lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	origBody := "body-😀😀😀"
	lr.Body().SetStr(origBody)
	lr.Attributes().PutStr("k", "val-中中中")

	o := truncateOpts(10)
	rows, rejects := LogRows(ld, o)
	if len(rejects) != 0 || len(rows) != 1 {
		t.Fatalf("LogRows rejects=%+v len=%d", rejects, len(rows))
	}
	if got, ok := rows[0]["is_truncated"].(bool); !ok || !got {
		t.Fatalf("rows[0][is_truncated] = %#v, want true", rows[0]["is_truncated"])
	}
	if lr.Body().Str() != origBody {
		t.Fatalf("caller log body mutated: got %q, want %q", lr.Body().Str(), origBody)
	}
	var decodedBody string
	if err := json.Unmarshal([]byte(rows[0]["body"].(string)), &decodedBody); err != nil {
		t.Fatalf("unmarshal log body: %v", err)
	}
	if decodedBody != "body-😀" || len(decodedBody) > 10 || !utf8.ValidString(decodedBody) {
		t.Errorf("decodedBody = %q, want %q", decodedBody, "body-😀")
	}

	var logSink captureWireSink
	encoded, _, sRejects, sDrops := StreamLogRows(ld, o, 0, &logSink)
	if len(sRejects) != 0 || len(sDrops) != 0 || len(encoded) != 1 || len(logSink.logs) != 1 {
		t.Fatalf("StreamLogRows rejects=%+v drops=%+v len=%d", sRejects, sDrops, len(logSink.logs))
	}
	if !logSink.logs[0].IsTruncated {
		t.Errorf("StreamLogRows IsTruncated = false, want true")
	}
	if logSink.logs[0].InsertID != rows[0]["insert_id"] {
		t.Errorf("insert_id mismatch: stream=%q rows=%q", logSink.logs[0].InsertID, rows[0]["insert_id"])
	}
}

func TestMetricTruncateUTF8AndParity(t *testing.T) {
	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	rm.Resource().Attributes().PutStr("service.name", "checkout")
	m := rm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
	m.SetName("req.latency")
	m.SetDescription("desc-😀😀😀")
	m.SetUnit("ms-中中中")
	m.Metadata().PutStr("meta.key", "meta-😀😀😀")
	dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
	dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	dp.SetDoubleValue(42.5)
	dp.Attributes().PutStr("route", "/api/v1/😀😀😀")
	ex := dp.Exemplars().AppendEmpty()
	ex.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	ex.SetDoubleValue(42.5)
	ex.FilteredAttributes().PutStr("ex.tag", "ex-中中中中")

	o := truncateOpts(12)
	rows, rejects := MetricRows(md, o)
	if len(rejects) != 0 || len(rows) != 1 {
		t.Fatalf("MetricRows rejects=%+v len=%d", rejects, len(rows))
	}
	if got, ok := rows[0]["is_truncated"].(bool); !ok || !got {
		t.Fatalf("rows[0][is_truncated] = %#v, want true", rows[0]["is_truncated"])
	}
	if got := rows[0]["metric_description"].(string); got != "desc-😀" || len(got) > 12 {
		t.Errorf("metric_description = %q, want %q", got, "desc-😀")
	}
	if got := rows[0]["metric_unit"].(string); got != "ms-中中中" || len(got) > 12 {
		t.Errorf("metric_unit = %q, want %q", got, "ms-中中中")
	}
	if m.Description() != "desc-😀😀😀" {
		t.Fatalf("caller metric description mutated: %q", m.Description())
	}

	var metricSink captureWireSink
	encoded, _, sRejects, sDrops := StreamMetricRows(md, o, 0, &metricSink)
	if len(sRejects) != 0 || len(sDrops) != 0 || len(encoded) != 1 || len(metricSink.metrics) != 1 {
		t.Fatalf("StreamMetricRows rejects=%+v drops=%+v len=%d", sRejects, sDrops, len(metricSink.metrics))
	}
	if !metricSink.metrics[0].IsTruncated {
		t.Errorf("StreamMetricRows IsTruncated = false, want true")
	}
	if metricSink.metrics[0].PointFingerprint != rows[0]["point_fingerprint"] {
		t.Errorf("point_fingerprint mismatch: stream=%q rows=%q", metricSink.metrics[0].PointFingerprint, rows[0]["point_fingerprint"])
	}
}

type truncateTestOffloader struct {
	offloadKey string
}

func (s truncateTestOffloader) OffloadSpan(_ context.Context, sp ptrace.Span, _ pcommon.Resource, _ pcommon.InstrumentationScope) ([]PayloadRef, error) {
	v, ok := sp.Attributes().Get(s.offloadKey)
	if !ok || v.Type() != pcommon.ValueTypeStr || len(v.Str()) <= 16 {
		return nil, nil
	}
	v.SetStr("[offloaded]")
	return []PayloadRef{{ObjectRef: ObjectRef{URI: "gs://bucket/offloaded.json"}}}, nil
}

func (s truncateTestOffloader) OffloadLog(_ context.Context, lr plog.LogRecord, _ pcommon.Resource, _ pcommon.InstrumentationScope) ([]PayloadRef, error) {
	v, ok := lr.Attributes().Get(s.offloadKey)
	if !ok || v.Type() != pcommon.ValueTypeStr || len(v.Str()) <= 16 {
		return nil, nil
	}
	v.SetStr("[offloaded]")
	return []PayloadRef{{ObjectRef: ObjectRef{URI: "gs://bucket/offloaded.json"}}}, nil
}

func TestTruncateRunsAfterOffload(t *testing.T) {
	t.Run("offloaded attribute does not mark row truncated", func(t *testing.T) {
		td := makeSpanForTruncateTest()
		sp := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0)
		sp.Attributes().PutStr("gen_ai.prompt", strings.Repeat("p", 100))

		o := truncateOpts(20)
		o.PayloadOffloader = truncateTestOffloader{offloadKey: "gen_ai.prompt"}
		rows, rejects := SpanRows(td, o)
		if len(rejects) != 0 || len(rows) != 1 {
			t.Fatalf("SpanRows rejects=%+v len=%d", rejects, len(rows))
		}
		if _, exists := rows[0]["is_truncated"]; exists {
			t.Errorf("offloaded-only span must not be marked is_truncated, got %#v", rows[0]["is_truncated"])
		}
		refs := rows[0]["object_refs"].([]Row)
		if len(refs) != 1 || refs[0]["uri"] != "gs://bucket/offloaded.json" {
			t.Errorf("object_refs = %#v, want gs://bucket/offloaded.json", refs)
		}
	})

	t.Run("non-offloaded oversize attribute is truncated after offload", func(t *testing.T) {
		td := makeSpanForTruncateTest()
		sp := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0)
		sp.Attributes().PutStr("gen_ai.prompt", strings.Repeat("p", 100))
		sp.Attributes().PutStr("other.huge", strings.Repeat("x", 100))

		o := truncateOpts(20)
		o.PayloadOffloader = truncateTestOffloader{offloadKey: "gen_ai.prompt"}
		rows, rejects := SpanRows(td, o)
		if len(rejects) != 0 || len(rows) != 1 {
			t.Fatalf("SpanRows rejects=%+v len=%d", rejects, len(rows))
		}
		if got, ok := rows[0]["is_truncated"].(bool); !ok || !got {
			t.Errorf("is_truncated = %#v, want true", rows[0]["is_truncated"])
		}
		var attrs map[string]any
		if err := json.Unmarshal([]byte(rows[0]["attributes"].(string)), &attrs); err != nil {
			t.Fatal(err)
		}
		if attrs["gen_ai.prompt"] != "[offloaded]" {
			t.Errorf("gen_ai.prompt = %#v, want [offloaded]", attrs["gen_ai.prompt"])
		}
		if attrs["other.huge"] != strings.Repeat("x", 20) {
			t.Errorf("other.huge len = %d, want 20", len(attrs["other.huge"].(string)))
		}
	})
}

func TestTruncatePreservesNonTruncatableRejections(t *testing.T) {
	t.Run("missing trace_id still rejected", func(t *testing.T) {
		td := makeSpanForTruncateTest()
		td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).SetTraceID(pcommon.TraceID{})
		rows, rejects := SpanRows(td, truncateOpts(16))
		if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonInvalidID || rejects[0].FieldPath != "trace_id" {
			t.Fatalf("rows=%d rejects=%+v, want ReasonInvalidID(trace_id)", len(rows), rejects)
		}
	})

	t.Run("empty metric_name still rejected", func(t *testing.T) {
		md := pmetric.NewMetrics()
		m := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		m.SetName("")
		dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
		dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		rows, rejects := MetricRows(md, truncateOpts(16))
		if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonInvalidID || rejects[0].FieldPath != "metric_name" {
			t.Fatalf("rows=%d rejects=%+v, want ReasonInvalidID(metric_name)", len(rows), rejects)
		}
	})

	t.Run("attribute count limit still rejected", func(t *testing.T) {
		td := makeSpanForTruncateTest()
		sp := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0)
		sp.Attributes().PutStr("a", "1")
		sp.Attributes().PutStr("b", "2")
		o := truncateOpts(16)
		o.Limits.MaxAttributeCount = 1
		rows, rejects := SpanRows(td, o)
		if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonAttributeCount {
			t.Fatalf("rows=%d rejects=%+v, want ReasonAttributeCount", len(rows), rejects)
		}
	})

	t.Run("nesting depth limit still rejected", func(t *testing.T) {
		td := makeSpanForTruncateTest()
		sp := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0)
		m := sp.Attributes().PutEmptyMap("l1").PutEmptyMap("l2")
		m.PutStr("leaf", "v")
		o := truncateOpts(16)
		o.Limits.MaxNestingDepth = 1
		rows, rejects := SpanRows(td, o)
		if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonNestingDepth {
			t.Fatalf("rows=%d rejects=%+v, want ReasonNestingDepth", len(rows), rejects)
		}
	})

	t.Run("bytes value truncated cleanly", func(t *testing.T) {
		got, cut := truncateBytes([]byte("0123456789"), 4)
		if !cut || !bytes.Equal(got, []byte("0123")) {
			t.Fatalf("truncateBytes = (%q, %v), want (%q, true)", got, cut, "0123")
		}
	})
}

func TestTruncateMetricOrdinalPeersAndFingerprintResolvers(t *testing.T) {
	ts := pcommon.Timestamp(1_700_000_000_000_000_000)

	t.Run("oversize metrics sharing prefix keep distinct fingerprints and ordinal peers", func(t *testing.T) {
		md := pmetric.NewMetrics()
		rm := md.ResourceMetrics().AppendEmpty()
		rm.Resource().Attributes().PutStr("service.name", "checkout-service-oversize")
		sm := rm.ScopeMetrics().AppendEmpty()

		for _, suffix := range []string{"alpha", "beta"} {
			m := sm.Metrics().AppendEmpty()
			m.SetName("http.server.request.duration." + suffix)
			m.SetUnit("milliseconds." + suffix)
			dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
			dp.SetTimestamp(ts)
			dp.SetIntValue(42)
		}

		o := truncateOpts(12)
		rows, rejects := MetricRows(md, o)
		if len(rejects) != 0 || len(rows) != 2 {
			t.Fatalf("MetricRows rejects=%+v len=%d", rejects, len(rows))
		}
		fp0 := rows[0]["point_fingerprint"].(string)
		fp1 := rows[1]["point_fingerprint"].(string)
		if fp0 == "" || fp1 == "" || fp0 == fp1 {
			t.Fatalf("expected two distinct non-empty fingerprints, got fp0=%q fp1=%q", fp0, fp1)
		}

		resolved := ResolveMetricPointFingerprints(md, o)
		if len(resolved) != 2 || resolved[0] != fp0 || resolved[1] != fp1 {
			t.Fatalf("ResolveMetricPointFingerprints = %v, want [%q %q]", resolved, fp0, fp1)
		}

		peers := PreserveMetricOrdinalPeersForContract(md, []int{0, 1}, []int{1}, o)
		if len(peers) != 2 || peers[0] != 0 || peers[1] != 1 {
			t.Fatalf("PreserveMetricOrdinalPeersForContract = %v, want [0 1] so truncated prefix peers stay grouped on partial retry", peers)
		}
	})

	t.Run("ResolveLogInsertIDs matches truncated explicit insert_id", func(t *testing.T) {
		ld := plog.NewLogs()
		lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(ts)
		lr.Attributes().PutStr("logging.googleapis.com/insertId", "explicit-insert-id-oversize")

		o := truncateOpts(10)
		o.SynthesizeInsertID = true
		rows, rejects := LogRows(ld, o)
		if len(rejects) != 0 || len(rows) != 1 {
			t.Fatalf("LogRows rejects=%+v len=%d", rejects, len(rows))
		}
		resolved := ResolveLogInsertIDs(ld, o)
		if len(resolved) != 1 || resolved[0] != rows[0]["insert_id"] {
			t.Fatalf("ResolveLogInsertIDs = %v, want [%q]", resolved, rows[0]["insert_id"])
		}
	})
}

func TestTruncateSmallMaxValueBytesEdgeCases(t *testing.T) {
	ts := pcommon.Timestamp(1_700_000_000_000_000_000)

	t.Run("invalid utf8 metric_name rejected at MaxValueBytes 1 and 2", func(t *testing.T) {
		for _, maxBytes := range []int{1, 2} {
			md := pmetric.NewMetrics()
			m := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
			m.SetName("\xff")
			dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
			dp.SetTimestamp(ts)
			dp.SetIntValue(1)

			o := truncateOpts(maxBytes)
			rows, rejects := MetricRows(md, o)
			if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonValueSize || rejects[0].FieldPath != "metric_name" {
				t.Fatalf("maxBytes=%d MetricRows rows=%d rejects=%+v, want ReasonValueSize(metric_name)", maxBytes, len(rows), rejects)
			}
			if rejects[0].Actual < 3 {
				t.Errorf("maxBytes=%d MetricRows Actual=%d, want >= 3", maxBytes, rejects[0].Actual)
			}

			sink := &captureWireSink{}
			wireRows, _, wRej, _ := StreamMetricRows(md, o, 0, sink)
			if len(wireRows) != 0 || len(wRej) != 1 || wRej[0].Reason != ReasonValueSize || wRej[0].FieldPath != "metric_name" {
				t.Fatalf("maxBytes=%d StreamMetricRows rows=%d rejects=%+v, want ReasonValueSize(metric_name)", maxBytes, len(wireRows), wRej)
			}
		}
	})

	t.Run("explicit multi-byte or invalid utf8 insert_id truncated to empty falls back to synthesis consistently", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			rawID    string
			maxBytes int
		}{
			{name: "emoji_4byte_cap3", rawID: "😀", maxBytes: 3},
			{name: "invalid_utf8_cap2", rawID: "\xff", maxBytes: 2},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ld := plog.NewLogs()
				sl := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
				for range 2 {
					lr := sl.LogRecords().AppendEmpty()
					lr.SetTimestamp(ts)
					lr.Body().SetStr("ok")
					lr.Attributes().PutStr("logging.googleapis.com/insertId", tc.rawID)
				}

				o := truncateOpts(tc.maxBytes)
				o.SynthesizeInsertID = true

				rows, rejects := LogRows(ld, o)
				if len(rejects) != 0 || len(rows) != 2 {
					t.Fatalf("LogRows rejects=%+v len=%d", rejects, len(rows))
				}
				id0, _ := rows[0]["insert_id"].(string)
				id1, _ := rows[1]["insert_id"].(string)
				if !strings.HasPrefix(id0, "id1:") || !strings.HasPrefix(id1, "id1:") || id0 == id1 {
					t.Fatalf("LogRows insert_ids = (%q, %q), want two distinct id1:... synthesized IDs", id0, id1)
				}
				if got, _ := rows[0]["is_truncated"].(bool); !got {
					t.Errorf("LogRows[0] is_truncated = %v, want true", rows[0]["is_truncated"])
				}

				sink := &captureWireSink{}
				_, _, wRej, _ := StreamLogRows(ld, o, 0, sink)
				if len(wRej) != 0 || len(sink.logs) != 2 {
					t.Fatalf("StreamLogRows rejects=%+v len=%d", wRej, len(sink.logs))
				}
				if sink.logs[0].InsertID != id0 || sink.logs[1].InsertID != id1 {
					t.Fatalf("StreamLogRows insert_ids = (%q, %q), want (%q, %q)", sink.logs[0].InsertID, sink.logs[1].InsertID, id0, id1)
				}
				if !sink.logs[0].IsTruncated {
					t.Errorf("StreamLogRows[0] IsTruncated = false, want true")
				}

				resolved := ResolveLogInsertIDs(ld, o)
				if len(resolved) != 2 || resolved[0] != id0 || resolved[1] != id1 {
					t.Fatalf("ResolveLogInsertIDs = %v, want [%q %q]", resolved, id0, id1)
				}

				if AllLogsHaveExplicitInsertIDWithLimits(ld, []int{0, 1}, o.InsertIDAttribute, o.Limits) {
					t.Fatalf("AllLogsHaveExplicitInsertIDWithLimits = true, want false when explicit insert_id truncates to empty")
				}
				peers := PreserveLogOrdinalPeersForContract(ld, []int{0, 1}, []int{1}, o)
				if len(peers) != 2 || peers[0] != 0 || peers[1] != 1 {
					t.Fatalf("PreserveLogOrdinalPeersForContract = %v, want [0 1]", peers)
				}
			})
		}
	})

	t.Run("invalid utf8 single-byte attribute at MaxValueBytes 1 and 2 is truncated and marked is_truncated", func(t *testing.T) {
		for _, maxBytes := range []int{1, 2} {
			o := truncateOpts(maxBytes)

			td := makeSpanForTruncateTest()
			sp := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0)
			sp.SetName("a")
			sp.Attributes().PutStr("k", "\xff")
			rows, rejects := SpanRows(td, o)
			if len(rejects) != 0 || len(rows) != 1 {
				t.Fatalf("maxBytes=%d SpanRows rejects=%+v len=%d", maxBytes, rejects, len(rows))
			}
			if got, _ := rows[0]["is_truncated"].(bool); !got {
				t.Errorf("maxBytes=%d span is_truncated = %v, want true", maxBytes, rows[0]["is_truncated"])
			}
			var attrs map[string]any
			if err := json.Unmarshal([]byte(rows[0]["attributes"].(string)), &attrs); err != nil {
				t.Fatal(err)
			}
			if v, _ := attrs["k"].(string); !utf8.ValidString(v) || len(v) > maxBytes {
				t.Errorf("maxBytes=%d span attr k = %q (len %d, valid=%v), want valid UTF-8 <= %d", maxBytes, v, len(v), utf8.ValidString(v), maxBytes)
			}
		}
	})
}
