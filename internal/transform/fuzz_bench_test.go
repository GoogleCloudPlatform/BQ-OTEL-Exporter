// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package transform

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/otlpjson"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/redact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
)

func FuzzSpanRows(f *testing.F) {
	f.Add("invoke_agent", "gcp.vertex.agent", "gemini-2.5-pro", int64(120), int64(45), uint8(2), int64(1700000000000000000), int64(1700000001000000000))
	f.Add("", "", "", int64(-10), int64(0), uint8(0), int64(1700000005000000000), int64(1700000001000000000))
	f.Add("call_llm\x00\xff", "openai", "gpt-4o", int64(999999), int64(888888), uint8(5), int64(0), int64(0))

	f.Fuzz(func(t *testing.T, name, system, model string, inTok, outTok int64, kind uint8, startNano, endNano int64) {
		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", "fuzz-service")
		ss := rs.ScopeSpans().AppendEmpty()
		ss.Scope().SetName("fuzz.scope")
		sp := ss.Spans().AppendEmpty()
		sp.SetTraceID(pcommon.TraceID([16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}))
		sp.SetSpanID(pcommon.SpanID([8]byte{1, 2, 3, 4, 5, 6, 7, 8}))
		sp.SetName(name)
		sp.SetKind(ptrace.SpanKind(kind % 7))
		if startNano > 0 {
			sp.SetStartTimestamp(pcommon.Timestamp(uint64(startNano)))
		}
		if endNano > 0 {
			sp.SetEndTimestamp(pcommon.Timestamp(uint64(endNano)))
		}
		sp.Attributes().PutStr("gen_ai.system", system)
		sp.Attributes().PutStr("gen_ai.request.model", model)
		sp.Attributes().PutInt("gen_ai.usage.input_tokens", inTok)
		sp.Attributes().PutInt("gen_ai.usage.output_tokens", outTok)

		rows, rejects := SpanRows(td, Options{
			Limits: DefaultLimits(),
			Now:    func() time.Time { return time.Unix(1700000000, 0).UTC() },
		})

		// Conservation property: every input span produces either a Row or a Rejection.
		if len(rows)+len(rejects) != 1 {
			t.Fatalf("conservation violated: len(rows)=%d + len(rejects)=%d != 1", len(rows), len(rejects))
		}
		for _, r := range rows {
			if d, ok := r["duration_nano"].(int64); ok && d < 0 {
				t.Fatalf("negative duration_nano: %d", d)
			}
			for col, v := range r {
				if s, ok := v.(string); ok && !utf8.ValidString(s) {
					t.Fatalf("column %s is not valid UTF-8", col)
				}
			}
		}

		// Redaction pass: the blocked key forces the copy-on-write branch on
		// every input, the value pattern exercises substring replacement on
		// fuzzed text, and the caller's batch must come back untouched.
		sp.Attributes().PutStr("x-api-key", system)
		before, err := (&ptrace.JSONMarshaler{}).MarshalTraces(td)
		if err != nil {
			t.Fatal(err)
		}
		rrows, rrejects := SpanRows(td, Options{
			Limits:   DefaultLimits(),
			Now:      func() time.Time { return time.Unix(1700000000, 0).UTC() },
			Redactor: fuzzRedactor(t),
		})
		if len(rrows)+len(rrejects) != 1 {
			t.Fatalf("redaction broke conservation: rows=%d rejects=%d", len(rrows), len(rrejects))
		}
		after, err := (&ptrace.JSONMarshaler{}).MarshalTraces(td)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Fatal("SpanRows with a Redactor mutated the caller's batch")
		}
	})
}

// fuzzRedactor is the redactor shared by the fuzz targets: default keys plus
// value patterns broad enough to fire on fuzzed strings.
func fuzzRedactor(t testing.TB) *redact.Redactor {
	t.Helper()
	r, err := redact.New(redact.Config{
		BlockedKeys:          redact.DefaultBlockedKeys(),
		BlockedValuePatterns: []string{`(?i)secret[a-z0-9_-]*`, `\d{3}-\d{2}-\d{4}`},
		RedactLogBody:        true,
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func FuzzLogRows(f *testing.F) {
	f.Add("gen_ai.user.message", "Hello agent", "sess-1", "inv-1", int64(1700000000000000000), int64(1700000001000000000))
	f.Add("", "\xff\xfeinvalid_utf8", "", "", int64(0), int64(0))
	f.Add("gen_ai.choice", `{"role":"assistant","content":"hi"}`, "sess-2", "inv-2", int64(1700000002000000000), int64(0))

	f.Fuzz(func(t *testing.T, eventName, bodyStr, sessID, invID string, tsNano, obsNano int64) {
		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", "fuzz-log-svc")
		sl := rl.ScopeLogs().AppendEmpty()
		lr := sl.LogRecords().AppendEmpty()
		if tsNano > 0 {
			lr.SetTimestamp(pcommon.Timestamp(uint64(tsNano)))
		}
		if obsNano > 0 {
			lr.SetObservedTimestamp(pcommon.Timestamp(uint64(obsNano)))
		}
		lr.SetEventName(eventName)
		lr.Body().SetStr(bodyStr)
		lr.Attributes().PutStr("gen_ai.conversation.id", sessID)
		lr.Attributes().PutStr("gcp.vertex.agent.invocation_id", invID)

		rows, rejects := LogRows(ld, Options{
			Limits:             DefaultLimits(),
			Now:                func() time.Time { return time.Unix(1700000000, 0).UTC() },
			SynthesizeInsertID: true,
		})

		// Conservation property: every input log record produces either a Row or a Rejection.
		if len(rows)+len(rejects) != 1 {
			t.Fatalf("conservation violated: len(rows)=%d + len(rejects)=%d != 1", len(rows), len(rejects))
		}
		for _, r := range rows {
			id, ok := r["insert_id"].(string)
			if !ok || len(id) != 26 || !strings.HasPrefix(id, schema.InsertIDPrefixV1) {
				t.Fatalf("expected 26-char %s insert_id, got %q", schema.InsertIDPrefixV1, id)
			}
		}

		// Redaction pass over the same record, including the body path.
		lr.Attributes().PutStr("session_token", sessID)
		before, err := (&plog.JSONMarshaler{}).MarshalLogs(ld)
		if err != nil {
			t.Fatal(err)
		}
		rrows, rrejects := LogRows(ld, Options{
			Limits:             DefaultLimits(),
			Now:                func() time.Time { return time.Unix(1700000000, 0).UTC() },
			Redactor:           fuzzRedactor(t),
			SynthesizeInsertID: true,
		})
		if len(rrows)+len(rrejects) != 1 {
			t.Fatalf("redaction broke conservation: rows=%d rejects=%d", len(rrows), len(rrejects))
		}
		after, err := (&plog.JSONMarshaler{}).MarshalLogs(ld)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Fatal("LogRows with a Redactor mutated the caller's batch")
		}
		for _, r := range rrows {
			id, ok := r["insert_id"].(string)
			if !ok || len(id) != 26 || !strings.HasPrefix(id, schema.InsertIDPrefixV1) {
				t.Fatalf("redacted record lost its %s insert_id, got %q", schema.InsertIDPrefixV1, id)
			}
		}
	})
}

func FuzzLogFingerprint(f *testing.F) {
	f.Add("body-1", 0)
	f.Add("", 1)
	f.Add("duplicate-record", 42)

	f.Fuzz(func(t *testing.T, bodyStr string, ordinal int) {
		ld := plog.NewLogs()
		lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.Body().SetStr(bodyStr)
		h := sha256.New()
		var origin [32]byte
		id1 := formatInsertIDV1(hashLogRecordDigestV1(h, lr, origin, ordinal, nil))
		id2 := formatInsertIDV1(hashLogRecordDigestV1(h, lr, origin, ordinal, nil))
		if id1 != id2 {
			t.Fatalf("formatInsertIDV1 not deterministic: %q != %q", id1, id2)
		}
		if len(id1) != 26 || !strings.HasPrefix(id1, schema.InsertIDPrefixV1) {
			t.Fatalf("expected 26-char %s digest, got len=%d (%q)", schema.InsertIDPrefixV1, len(id1), id1)
		}
		idNext := formatInsertIDV1(hashLogRecordDigestV1(h, lr, origin, ordinal+1, nil))
		if id1 == idNext {
			t.Fatalf("expected distinct insert_ids for different ordinals (%d vs %d)", ordinal, ordinal+1)
		}
	})
}

func TestTransformConservationProperty(t *testing.T) {
	const totalSpans = 25
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	ss := rs.ScopeSpans().AppendEmpty()

	for i := 0; i < totalSpans; i++ {
		sp := ss.Spans().AppendEmpty()
		sp.SetTraceID(pcommon.TraceID([16]byte{1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, byte(i + 1)}))
		sp.SetSpanID(pcommon.SpanID([8]byte{2, 2, 2, 2, 2, 2, 2, byte(i + 1)}))
		sp.SetName("span")
		sp.SetStartTimestamp(pcommon.Timestamp(1700000000000000000))
		sp.SetEndTimestamp(pcommon.Timestamp(1700000001000000000))
		if i%5 == 0 {
			// Exceed attribute count limit to force rejection.
			for k := 0; k < 10; k++ {
				sp.Attributes().PutInt(strings.Repeat("k", k+1), int64(k))
			}
		}
	}

	limits := DefaultLimits()
	limits.MaxAttributeCount = 5
	rows, rejects := SpanRows(td, Options{Limits: limits})
	if len(rows)+len(rejects) != totalSpans {
		t.Fatalf("SpanRows conservation violated: rows=%d + rejects=%d != %d", len(rows), len(rejects), totalSpans)
	}
	if len(rejects) != 5 {
		t.Fatalf("expected 5 rejected spans, got %d", len(rejects))
	}
}

func BenchmarkSpanRows(b *testing.B) {
	td := benchTraces(false)
	opts := Options{
		Limits: DefaultLimits(),
		Now:    func() time.Time { return time.Unix(1700000000, 0).UTC() },
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rows, rejects := SpanRows(td, opts)
		if len(rows) != 10 || len(rejects) != 0 {
			b.Fatalf("unexpected result: rows=%d rejects=%d", len(rows), len(rejects))
		}
	}
}

// BenchmarkSpanRowsRedactionEnabled measures the redaction step on the same
// fixture as BenchmarkSpanRows. "nomatch" is the hot path that must stay
// allocation-neutral relative to the baseline; "match" pays one batch clone.
func BenchmarkSpanRowsRedactionEnabled(b *testing.B) {
	for _, tc := range []struct {
		name       string
		withSecret bool
	}{
		{"nomatch", false},
		{"match", true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			td := benchTraces(tc.withSecret)
			opts := Options{
				Limits:   DefaultLimits(),
				Now:      func() time.Time { return time.Unix(1700000000, 0).UTC() },
				Redactor: fuzzRedactor(b),
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				rows, rejects := SpanRows(td, opts)
				if len(rows) != 10 || len(rejects) != 0 {
					b.Fatalf("unexpected result: rows=%d rejects=%d", len(rows), len(rejects))
				}
			}
		})
	}
}

// benchTraces is the ten-span GenAI batch the span benchmarks share. With
// withSecret each span also carries a blocked key and a pattern-matching
// value so the redaction clone path is exercised on every record.
func benchTraces(withSecret bool) ptrace.Traces {
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "bench-agent")
	rs.Resource().Attributes().PutStr("service.version", "1.0.0")
	ss := rs.ScopeSpans().AppendEmpty()
	ss.Scope().SetName("opentelemetry.instrumentation.genai")

	for i := 0; i < 10; i++ {
		sp := ss.Spans().AppendEmpty()
		sp.SetTraceID(pcommon.TraceID([16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, byte(i + 1)}))
		sp.SetSpanID(pcommon.SpanID([8]byte{1, 2, 3, 4, 5, 6, 7, byte(i + 1)}))
		sp.SetName("invoke_agent")
		sp.SetKind(ptrace.SpanKindClient)
		sp.SetStartTimestamp(pcommon.Timestamp(1700000000000000000))
		sp.SetEndTimestamp(pcommon.Timestamp(1700000000500000000))
		sp.Attributes().PutStr("gen_ai.system", "gcp.vertex.agent")
		sp.Attributes().PutStr("gen_ai.operation.name", "invoke_agent")
		sp.Attributes().PutStr("gen_ai.request.model", "gemini-2.5-pro")
		sp.Attributes().PutInt("gen_ai.usage.input_tokens", 512)
		sp.Attributes().PutInt("gen_ai.usage.output_tokens", 256)
		sp.Attributes().PutStr("gen_ai.conversation.id", "conv-bench-1")
		if withSecret {
			sp.Attributes().PutStr("http.request.header.authorization", "Bearer secret-bench-token")
			sp.Attributes().PutStr("api_key", "k-bench")
		}
	}
	return td
}

func BenchmarkLogRows(b *testing.B) {
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "bench-agent")
	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().SetName("opentelemetry.instrumentation.genai")

	for i := 0; i < 10; i++ {
		lr := sl.LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1700000000000000000 + uint64(i)*1000))
		lr.SetObservedTimestamp(pcommon.Timestamp(1700000000100000000 + uint64(i)*1000))
		lr.SetEventName("gen_ai.user.message")
		lr.SetSeverityNumber(plog.SeverityNumberInfo)
		lr.SetSeverityText("INFO")
		lr.Body().SetStr("Summarize the quarterly metrics for Q3.")
		lr.Attributes().PutStr("gen_ai.system", "gcp.vertex.agent")
		lr.Attributes().PutStr("gen_ai.conversation.id", "conv-bench-1")
	}

	opts := Options{
		Limits: DefaultLimits(),
		Now:    func() time.Time { return time.Unix(1700000000, 0).UTC() },
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rows, rejects := LogRows(ld, opts)
		if len(rows) != 10 || len(rejects) != 0 {
			b.Fatalf("unexpected result: rows=%d rejects=%d", len(rows), len(rejects))
		}
	}
}

// metricFuzzInput holds the values FuzzMetricRows spreads over one batch that
// carries every metric data type.
type metricFuzzInput struct {
	name, unit, key, val string
	intVal               int64
	dblVal               float64
	count                uint64
	ts, start            int64
	flags, buckets       uint8
	scale, offset        int32
	// exemplarIDs holds every exemplar's trace ID in bytes 0-15 and its span
	// ID in bytes 16-23, zero-padded, so a short or empty slice yields
	// partial or empty IDs.
	exemplarIDs []byte
	// exemplars is the number of exemplars on each data point that has
	// them, modulo 5. Their values alternate between double and int.
	exemplars uint8
	// withSecret adds blocked-key attributes to the resource and to every
	// data point and exemplar, so a Redactor has something to scrub.
	withSecret bool
}

// build returns six data points: two identical gauge points first, then one
// sum, histogram, exponential histogram and summary point. The identical pair
// exercises the intra-batch ordinal that keeps their fingerprints apart.
func (in metricFuzzInput) build() pmetric.Metrics {
	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	rm.Resource().Attributes().PutStr("service.name", "fuzz-metric-svc")
	if in.withSecret {
		rm.Resource().Attributes().PutStr("session_token", in.val)
	}
	sm := rm.ScopeMetrics().AppendEmpty()
	sm.Scope().SetName("fuzz.scope")

	at := pcommon.Timestamp(uint64(in.ts))
	since := pcommon.Timestamp(uint64(in.start))
	flags := pmetric.DataPointFlags(in.flags)
	n := int(in.buckets % 8)
	counts := make([]uint64, n)
	bounds := make([]float64, n)
	for i := range n {
		counts[i] = in.count + uint64(i)
		bounds[i] = in.dblVal + float64(i)
	}

	attrs := func(m pcommon.Map) {
		m.PutStr(in.key, in.val)
		if in.withSecret {
			m.PutStr("x-api-key", in.val)
		}
	}
	var traceID pcommon.TraceID
	var spanID pcommon.SpanID
	copy(traceID[:], in.exemplarIDs)
	if len(in.exemplarIDs) > len(traceID) {
		copy(spanID[:], in.exemplarIDs[len(traceID):])
	}
	exemplar := func(es pmetric.ExemplarSlice) {
		for i := range int(in.exemplars % 5) {
			ex := es.AppendEmpty()
			ex.SetTimestamp(at)
			if i%2 == 0 {
				ex.SetDoubleValue(in.dblVal)
			} else {
				ex.SetIntValue(in.intVal)
			}
			ex.SetTraceID(traceID)
			ex.SetSpanID(spanID)
			attrs(ex.FilteredAttributes())
		}
	}
	next := func() pmetric.Metric {
		m := sm.Metrics().AppendEmpty()
		m.SetName(in.name)
		m.SetDescription(in.val)
		m.SetUnit(in.unit)
		return m
	}

	gauge := next().SetEmptyGauge()
	for range 2 {
		dp := gauge.DataPoints().AppendEmpty()
		dp.SetTimestamp(at)
		dp.SetStartTimestamp(since)
		dp.SetFlags(flags)
		dp.SetIntValue(in.intVal)
		attrs(dp.Attributes())
		exemplar(dp.Exemplars())
	}

	total := next().SetEmptySum()
	total.SetIsMonotonic(in.buckets%2 == 0)
	total.SetAggregationTemporality(pmetric.AggregationTemporalityCumulative)
	sdp := total.DataPoints().AppendEmpty()
	sdp.SetTimestamp(at)
	sdp.SetStartTimestamp(since)
	sdp.SetFlags(flags)
	sdp.SetDoubleValue(in.dblVal)
	attrs(sdp.Attributes())
	exemplar(sdp.Exemplars())

	hist := next().SetEmptyHistogram()
	hist.SetAggregationTemporality(pmetric.AggregationTemporalityDelta)
	hdp := hist.DataPoints().AppendEmpty()
	hdp.SetTimestamp(at)
	hdp.SetStartTimestamp(since)
	hdp.SetFlags(flags)
	hdp.SetCount(in.count)
	if in.buckets%2 == 0 {
		hdp.SetSum(in.dblVal)
	}
	if in.buckets%3 == 0 {
		hdp.SetMin(in.dblVal)
		hdp.SetMax(in.dblVal)
	}
	hdp.ExplicitBounds().FromRaw(bounds)
	hdp.BucketCounts().FromRaw(append(slices.Clone(counts), in.count))
	attrs(hdp.Attributes())
	exemplar(hdp.Exemplars())

	expo := next().SetEmptyExponentialHistogram()
	expo.SetAggregationTemporality(pmetric.AggregationTemporalityCumulative)
	edp := expo.DataPoints().AppendEmpty()
	edp.SetTimestamp(at)
	edp.SetStartTimestamp(since)
	edp.SetFlags(flags)
	edp.SetCount(in.count)
	edp.SetSum(in.dblVal)
	edp.SetScale(in.scale)
	edp.SetZeroCount(uint64(in.buckets))
	edp.SetZeroThreshold(in.dblVal)
	edp.Positive().SetOffset(in.offset)
	edp.Positive().BucketCounts().FromRaw(counts)
	edp.Negative().SetOffset(-in.offset)
	edp.Negative().BucketCounts().FromRaw(counts[:n/2])
	attrs(edp.Attributes())
	exemplar(edp.Exemplars())

	summary := next().SetEmptySummary()
	qdp := summary.DataPoints().AppendEmpty()
	qdp.SetTimestamp(at)
	qdp.SetStartTimestamp(since)
	qdp.SetFlags(flags)
	qdp.SetCount(in.count)
	qdp.SetSum(in.dblVal)
	qv := qdp.QuantileValues().AppendEmpty()
	qv.SetQuantile(in.dblVal)
	qv.SetValue(in.dblVal)
	attrs(qdp.Attributes())

	return md
}

// requireMetricRows checks what every MetricRows result must satisfy whatever
// the input: each data point becomes a row or a rejection, rejection indices
// are in range and in walk order, and each row has a well-formed fingerprint,
// a positive timestamp and only valid UTF-8 text.
func requireMetricRows(t *testing.T, label string, points int, rows []Row, rejects []Rejection) {
	t.Helper()
	if len(rows)+len(rejects) != points {
		t.Fatalf("%s: conservation violated: rows=%d + rejects=%d != %d data points", label, len(rows), len(rejects), points)
	}
	prev := -1
	for _, rj := range rejects {
		if rj.Index <= prev || rj.Index >= points {
			t.Fatalf("%s: rejection index %d is out of order or range (previous %d, %d data points)", label, rj.Index, prev, points)
		}
		prev = rj.Index
	}
	for i, r := range rows {
		fp, ok := r["point_fingerprint"].(string)
		if !ok || len(fp) != 68 || !strings.HasPrefix(fp, schema.FingerprintPrefix) {
			t.Fatalf("%s: row %d point_fingerprint = %v, want a 68-char %q digest", label, i, r["point_fingerprint"], schema.FingerprintPrefix)
		}
		if ns, _ := r["time_unix_nano"].(int64); ns <= 0 {
			t.Fatalf("%s: row %d time_unix_nano = %v, want a positive value", label, i, r["time_unix_nano"])
		}
		requireValidUTF8(t, label, r)
	}
}

// requireValidUTF8 walks a row, including nested and repeated structs, and
// fails on any string column that is not valid UTF-8.
func requireValidUTF8(t *testing.T, path string, v any) {
	t.Helper()
	switch x := v.(type) {
	case string:
		if !utf8.ValidString(x) {
			t.Fatalf("%s is not valid UTF-8", path)
		}
	case Row:
		for col, e := range x {
			requireValidUTF8(t, path+"."+col, e)
		}
	case []Row:
		for _, e := range x {
			requireValidUTF8(t, path+"[]", e)
		}
	}
}

func metricFingerprints(rows []Row) []string {
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i], _ = r["point_fingerprint"].(string)
	}
	return out
}

func FuzzMetricRows(f *testing.F) {
	// One exemplar per point with these IDs is what the seeds below used
	// before exemplar IDs and counts were fuzzed.
	fixedIDs := []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 1, 2, 3, 4, 5, 6, 7, 8}
	f.Add("gen_ai.client.token.usage", "{token}", "gen_ai.token.type", "input", int64(120), 0.5, uint64(3), int64(1700000000000000000), int64(1699999990000000000), uint8(0), uint8(4), int32(2), int32(-1), fixedIDs, uint8(1))
	f.Add("", "", "", "", int64(-10), math.NaN(), uint64(0), int64(0), int64(0), uint8(1), uint8(0), int32(0), int32(0), fixedIDs, uint8(1))
	f.Add("m\x00\xff", "\xffu", "k\xff", "secret-token 123-45-6789", int64(math.MaxInt64), math.Inf(1), uint64(math.MaxUint64), int64(1700000005000000000), int64(-1), uint8(255), uint8(255), int32(math.MinInt32), int32(math.MaxInt32), fixedIDs, uint8(1))
	// GenAI token usage split by modality, with valid, empty, partial and
	// overlong exemplar IDs and up to four exemplars per point.
	f.Add("gen_ai.client.inference.usage.input_tokens", "{token}", "gen_ai.token.modality", "text", int64(2048), 2048.0, uint64(1), int64(1700000000000000000), int64(1699999990000000000), uint8(0), uint8(6), int32(0), int32(0), fixedIDs, uint8(2))
	f.Add("gen_ai.client.inference.usage.reasoning.output_tokens", "{token}", "gen_ai.token.modality", "image", int64(512), 512.0, uint64(4), int64(1700000000000000000), int64(1699999990000000000), uint8(0), uint8(3), int32(1), int32(0), []byte(nil), uint8(3))
	f.Add("gen_ai.client.inference.usage.input_tokens", "{token}", "gen_ai.token.modality", "audio", int64(96), 96.5, uint64(2), int64(1700000000000000000), int64(1699999990000000000), uint8(1), uint8(2), int32(-2), int32(3), []byte{0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0x0a}, uint8(4))
	f.Add("gen_ai.client.inference.usage.reasoning.output_tokens", "{token}", "gen_ai.token.modality", "text", int64(7), 7.0, uint64(1), int64(1700000000000000000), int64(0), uint8(0), uint8(1), int32(0), int32(0), []byte("0123456789abcdefghij"), uint8(1))

	f.Fuzz(func(t *testing.T, name, unit, key, val string, intVal int64, dblVal float64, count uint64, ts, start int64, flags, buckets uint8, scale, offset int32, exemplarIDs []byte, exemplars uint8) {
		in := metricFuzzInput{
			name: name, unit: unit, key: key, val: val,
			intVal: intVal, dblVal: dblVal, count: count,
			ts: ts, start: start, flags: flags, buckets: buckets,
			scale: scale, offset: offset,
			exemplarIDs: exemplarIDs, exemplars: exemplars,
		}
		md := in.build()
		points := md.DataPointCount()
		opts := Options{
			Limits: DefaultLimits(),
			Now:    func() time.Time { return time.Unix(1700000000, 0).UTC() },
		}

		rows, rejects := MetricRows(md, opts)
		requireMetricRows(t, "plain", points, rows, rejects)

		// A fingerprint is a pure function of the point and its position
		// among identical points, so a second pass reproduces it.
		again, _ := MetricRows(md, opts)
		if !slices.Equal(metricFingerprints(rows), metricFingerprints(again)) {
			t.Fatal("a second MetricRows over the same batch produced different fingerprints")
		}

		// The two identical gauge points lead the batch. Unless both were
		// rejected, their ordinals must keep the fingerprints apart.
		if len(rejects) == 0 || rejects[0].Index >= 2 {
			if fps := metricFingerprints(rows); fps[0] == fps[1] {
				t.Fatalf("identical gauge points share the fingerprint %q", fps[0])
			}
		}

		// Every rejected point has exactly one quarantine row.
		if len(rejects) > 0 {
			entries := make([]QuarantineEntry, len(rejects))
			for i, rj := range rejects {
				entries[i] = QuarantineEntry{Rejection: rj}
			}
			quarantined := MetricQuarantineRows(md, entries, opts)
			if len(quarantined) != len(rejects) {
				t.Fatalf("got %d quarantine rows for %d rejections", len(quarantined), len(rejects))
			}
			for _, q := range quarantined {
				if q["signal"] != schema.SignalMetrics {
					t.Fatalf("quarantine signal = %v, want %q", q["signal"], schema.SignalMetrics)
				}
				requireValidUTF8(t, "quarantine", q)
			}
		}

		// Redaction pass: the blocked keys force the copy-on-write branch on
		// every input, and the caller's batch must come back untouched.
		in.withSecret = true
		secret := in.build()
		before, err := (&pmetric.ProtoMarshaler{}).MarshalMetrics(secret)
		if err != nil {
			t.Fatal(err)
		}
		opts.Redactor = fuzzRedactor(t)
		rrows, rrejects := MetricRows(secret, opts)
		requireMetricRows(t, "redacted", secret.DataPointCount(), rrows, rrejects)
		after, err := (&pmetric.ProtoMarshaler{}).MarshalMetrics(secret)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Fatal("MetricRows with a Redactor mutated the caller's batch")
		}

		// Redacted fingerprints are as reproducible as plain ones.
		ragain, _ := MetricRows(secret, opts)
		if !slices.Equal(metricFingerprints(rrows), metricFingerprints(ragain)) {
			t.Fatal("a second redacted MetricRows over the same batch produced different fingerprints")
		}

		// MetricRows redacts before it reads anything, so its result matches
		// that of a batch redacted up front and converted without a Redactor.
		upfront := opts
		upfront.Redactor = nil
		urows, urejects := MetricRows(opts.Redactor.Metrics(secret), upfront)
		if !slices.Equal(metricFingerprints(rrows), metricFingerprints(urows)) {
			t.Fatal("redacting inside MetricRows and redacting up front produced different fingerprints")
		}
		if !slices.Equal(rrejects, urejects) {
			t.Fatalf("redacting inside MetricRows rejected %v, redacting up front %v", rrejects, urejects)
		}
	})
}

func BenchmarkMetricRows(b *testing.B) {
	md := benchMetrics(false)
	opts := Options{
		Limits: DefaultLimits(),
		Now:    func() time.Time { return time.Unix(1700000000, 0).UTC() },
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rows, rejects := MetricRows(md, opts)
		if len(rows) != 10 || len(rejects) != 0 {
			b.Fatalf("unexpected result: rows=%d rejects=%d", len(rows), len(rejects))
		}
	}
}

// BenchmarkMetricRowsRedactionEnabled measures the redaction step on the same
// fixture as BenchmarkMetricRows. "nomatch" is the hot path that must stay
// allocation-neutral relative to the baseline; "match" pays one batch clone.
func BenchmarkMetricRowsRedactionEnabled(b *testing.B) {
	for _, tc := range []struct {
		name       string
		withSecret bool
	}{
		{"nomatch", false},
		{"match", true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			md := benchMetrics(tc.withSecret)
			opts := Options{
				Limits:   DefaultLimits(),
				Now:      func() time.Time { return time.Unix(1700000000, 0).UTC() },
				Redactor: fuzzRedactor(b),
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				rows, rejects := MetricRows(md, opts)
				if len(rows) != 10 || len(rejects) != 0 {
					b.Fatalf("unexpected result: rows=%d rejects=%d", len(rows), len(rejects))
				}
			}
		})
	}
}

// BenchmarkMetricRowsHighCardinality measures a batch whose attribute values
// never repeat: 1,000 histogram points in one metric, each with 50 attributes
// whose values are unique to the point and 4 exemplars with distinct trace
// and span IDs.
func BenchmarkMetricRowsHighCardinality(b *testing.B) {
	const points = 1000
	md := benchHighCardinalityMetrics(points, 50, 4)
	opts := Options{
		Limits: DefaultLimits(),
		Now:    func() time.Time { return time.Unix(1700000000, 0).UTC() },
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rows, rejects := MetricRows(md, opts)
		if len(rows) != points || len(rejects) != 0 {
			b.Fatalf("unexpected result: rows=%d rejects=%d", len(rows), len(rejects))
		}
	}
}

// benchHighCardinalityMetrics returns one GenAI token-usage histogram with
// the given number of points, each carrying attrs attributes valued uniquely
// for the point and exemplars exemplars whose IDs no other exemplar shares.
func benchHighCardinalityMetrics(points, attrs, exemplars int) pmetric.Metrics {
	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	rm.Resource().Attributes().PutStr("service.name", "bench-agent")
	rm.Resource().Attributes().PutStr("service.version", "1.0.0")
	sm := rm.ScopeMetrics().AppendEmpty()
	sm.Scope().SetName("opentelemetry.instrumentation.genai")
	m := sm.Metrics().AppendEmpty()
	m.SetName("gen_ai.client.token.usage")
	m.SetUnit("{token}")
	h := m.SetEmptyHistogram()
	h.SetAggregationTemporality(pmetric.AggregationTemporalityDelta)

	const base = pcommon.Timestamp(1700000000000000000)
	bounds := []float64{1, 4, 16, 64, 256, 1024, 4096, 16384, 65536}
	counts := []uint64{0, 1, 3, 9, 20, 11, 4, 2, 1, 0}
	keys := make([]string, attrs)
	for k := range keys {
		keys[k] = "bench.attribute." + strconv.Itoa(k)
	}
	for p := range points {
		dp := h.DataPoints().AppendEmpty()
		dp.SetStartTimestamp(base)
		dp.SetTimestamp(base + pcommon.Timestamp(p+1)*1_000_000)
		dp.SetCount(51)
		dp.SetSum(4217)
		dp.SetMin(1)
		dp.SetMax(40000)
		dp.ExplicitBounds().FromRaw(bounds)
		dp.BucketCounts().FromRaw(counts)
		suffix := "-point-" + strconv.Itoa(p)
		for k, key := range keys {
			dp.Attributes().PutStr(key, "value-"+strconv.Itoa(k)+suffix)
		}
		for e := range exemplars {
			id := uint64(p*exemplars + e + 1)
			var traceID pcommon.TraceID
			var spanID pcommon.SpanID
			binary.BigEndian.PutUint64(traceID[8:], id)
			binary.BigEndian.PutUint64(spanID[:], id)
			ex := dp.Exemplars().AppendEmpty()
			ex.SetTimestamp(dp.Timestamp())
			ex.SetDoubleValue(float64(512 + e))
			ex.SetTraceID(traceID)
			ex.SetSpanID(spanID)
		}
	}
	return md
}

// benchMetrics is the ten-point GenAI batch the metric benchmarks share:
// token-usage and operation-duration histograms that carry exemplars, plus one
// point of each other metric type. With withSecret every point also carries a
// blocked key and a pattern-matching value so the redaction clone path is
// exercised on every record.
func benchMetrics(withSecret bool) pmetric.Metrics {
	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	rm.Resource().Attributes().PutStr("service.name", "bench-agent")
	rm.Resource().Attributes().PutStr("service.version", "1.0.0")
	sm := rm.ScopeMetrics().AppendEmpty()
	sm.Scope().SetName("opentelemetry.instrumentation.genai")

	const base = pcommon.Timestamp(1700000000000000000)
	traceID := pcommon.TraceID([16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
	spanID := pcommon.SpanID([8]byte{1, 2, 3, 4, 5, 6, 7, 8})
	bounds := []float64{1, 4, 16, 64, 256, 1024, 4096, 16384, 65536}
	counts := []uint64{0, 1, 3, 9, 20, 11, 4, 2, 1, 0}
	tokenTypes := []string{"input", "output"}
	modelAttrs := func(m pcommon.Map, i int) {
		m.PutStr("gen_ai.operation.name", "chat")
		m.PutStr("gen_ai.request.model", "gemini-2.5-pro")
		m.PutStr("gen_ai.token.type", tokenTypes[i%2])
		if withSecret {
			m.PutStr("http.request.header.authorization", "Bearer secret-bench-token")
			m.PutStr("api_key", "k-bench")
		}
	}

	histogram := func(name, unit string, points int) {
		m := sm.Metrics().AppendEmpty()
		m.SetName(name)
		m.SetUnit(unit)
		h := m.SetEmptyHistogram()
		h.SetAggregationTemporality(pmetric.AggregationTemporalityDelta)
		for i := range points {
			dp := h.DataPoints().AppendEmpty()
			dp.SetStartTimestamp(base)
			dp.SetTimestamp(base + pcommon.Timestamp(i+1)*1_000_000_000)
			dp.SetCount(51)
			dp.SetSum(4217)
			dp.SetMin(1)
			dp.SetMax(40000)
			dp.ExplicitBounds().FromRaw(bounds)
			dp.BucketCounts().FromRaw(counts)
			modelAttrs(dp.Attributes(), i)
			ex := dp.Exemplars().AppendEmpty()
			ex.SetTimestamp(dp.Timestamp())
			ex.SetDoubleValue(512)
			ex.SetTraceID(traceID)
			ex.SetSpanID(spanID)
		}
	}
	histogram("gen_ai.client.token.usage", "{token}", 4)
	histogram("gen_ai.client.operation.duration", "s", 2)

	gauge := sm.Metrics().AppendEmpty()
	gauge.SetName("gen_ai.client.active_sessions")
	gdp := gauge.SetEmptyGauge().DataPoints().AppendEmpty()
	gdp.SetTimestamp(base + 1_000_000_000)
	gdp.SetIntValue(7)
	modelAttrs(gdp.Attributes(), 0)

	total := sm.Metrics().AppendEmpty()
	total.SetName("gen_ai.client.requests")
	sum := total.SetEmptySum()
	sum.SetIsMonotonic(true)
	sum.SetAggregationTemporality(pmetric.AggregationTemporalityCumulative)
	sdp := sum.DataPoints().AppendEmpty()
	sdp.SetStartTimestamp(base)
	sdp.SetTimestamp(base + 1_000_000_000)
	sdp.SetIntValue(42)
	modelAttrs(sdp.Attributes(), 0)

	expo := sm.Metrics().AppendEmpty()
	expo.SetName("gen_ai.client.latency.drift")
	eh := expo.SetEmptyExponentialHistogram()
	eh.SetAggregationTemporality(pmetric.AggregationTemporalityDelta)
	edp := eh.DataPoints().AppendEmpty()
	edp.SetStartTimestamp(base)
	edp.SetTimestamp(base + 1_000_000_000)
	edp.SetCount(6)
	edp.SetSum(12.5)
	edp.SetScale(2)
	edp.SetZeroCount(1)
	edp.Positive().SetOffset(-2)
	edp.Positive().BucketCounts().FromRaw([]uint64{1, 2, 1})
	edp.Negative().SetOffset(1)
	edp.Negative().BucketCounts().FromRaw([]uint64{1})
	modelAttrs(edp.Attributes(), 0)

	summary := sm.Metrics().AppendEmpty()
	summary.SetName("gen_ai.client.ttft")
	qdp := summary.SetEmptySummary().DataPoints().AppendEmpty()
	qdp.SetStartTimestamp(base)
	qdp.SetTimestamp(base + 1_000_000_000)
	qdp.SetCount(9)
	qdp.SetSum(18.5)
	for _, q := range []struct{ quantile, value float64 }{{0.5, 1}, {0.99, 2.25}} {
		qv := qdp.QuantileValues().AppendEmpty()
		qv.SetQuantile(q.quantile)
		qv.SetValue(q.value)
	}
	modelAttrs(qdp.Attributes(), 0)

	return md
}

func benchWideFlatLog4096() plog.Logs {
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "wide-bench")
	lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	lr.Body().SetStr("wide flat attribute benchmark")
	attrs := lr.Attributes()
	attrs.EnsureCapacity(4096)
	for i := 0; i < 4096; i++ {
		attrs.PutStr("k_"+strconv.Itoa(i), "v_"+strconv.Itoa(i))
	}
	return ld
}

func BenchmarkSelectLogsWideFlatMap4096(b *testing.B) {
	ld := benchWideFlatLog4096()
	indices := []int{0}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		got := SelectLogs(ld, indices)
		if got.LogRecordCount() != 1 {
			b.Fatalf("LogRecordCount = %d, want 1", got.LogRecordCount())
		}
	}
}

func BenchmarkLogQuarantineRowsWideFlatMap4096(b *testing.B) {
	ld := benchWideFlatLog4096()
	entries := []QuarantineEntry{{Rejection: Rejection{Index: 0, Reason: ReasonAttributeCount}}}
	opts := Options{
		Limits: DefaultLimits(),
		Now:    func() time.Time { return time.Unix(1_700_000_000, 0).UTC() },
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rows := LogQuarantineRows(ld, entries, opts)
		if len(rows) != 1 {
			b.Fatalf("len(rows) = %d, want 1", len(rows))
		}
	}
}

type benchEnvelopeOffloader struct {
	minBytes   int
	resCalls   atomic.Int64
	scopeCalls atomic.Int64
}

func (o *benchEnvelopeOffloader) MaxConcurrency() int { return 4 }

func (o *benchEnvelopeOffloader) hasEligibleMap(m pcommon.Map) bool {
	found := false
	m.Range(func(_ string, v pcommon.Value) bool {
		if v.Type() == pcommon.ValueTypeStr && len(v.Str()) >= o.minBytes {
			found = true
			return false
		}
		return true
	})
	return found
}

func (o *benchEnvelopeOffloader) offloadMap(signal, prefix string, m pcommon.Map) ([]PayloadRef, bool) {
	var refs []PayloadRef
	m.Range(func(k string, v pcommon.Value) bool {
		if v.Type() == pcommon.ValueTypeStr && len(v.Str()) >= o.minBytes {
			sum := sha256.Sum256([]byte(v.Str()))
			uri := "gs://bench-bucket/otel/" + signal + "/" + hex.EncodeToString(sum[:])
			v.SetStr("<offloaded:" + uri + ">")
			refs = append(refs, PayloadRef{
				AttributePath: prefix + "." + k,
				ByteSize:      int64(len(v.Str())),
				ObjectRef:     ObjectRef{URI: uri},
			})
		}
		return true
	})
	return refs, len(refs) > 0
}

func (o *benchEnvelopeOffloader) OffloadSpan(_ context.Context, span ptrace.Span, res pcommon.Resource, scope pcommon.InstrumentationScope) ([]PayloadRef, error) {
	r1, _ := o.offloadMap(schema.SignalSpans, "resource.attributes", res.Attributes())
	r2, _ := o.offloadMap(schema.SignalSpans, "instrumentation_scope.attributes", scope.Attributes())
	r3, _ := o.offloadMap(schema.SignalSpans, "attributes", span.Attributes())
	return slices.Concat(r1, r2, r3), nil
}

func (o *benchEnvelopeOffloader) OffloadLog(_ context.Context, lr plog.LogRecord, res pcommon.Resource, scope pcommon.InstrumentationScope) ([]PayloadRef, error) {
	var bodyRefs []PayloadRef
	if lr.Body().Type() == pcommon.ValueTypeStr && len(lr.Body().Str()) >= o.minBytes {
		sum := sha256.Sum256([]byte(lr.Body().Str()))
		uri := "gs://bench-bucket/otel/logs/" + hex.EncodeToString(sum[:])
		lr.Body().SetStr("<offloaded:" + uri + ">")
		bodyRefs = append(bodyRefs, PayloadRef{AttributePath: "body", ObjectRef: ObjectRef{URI: uri}})
	}
	r1, _ := o.offloadMap(schema.SignalLogs, "resource.attributes", res.Attributes())
	r2, _ := o.offloadMap(schema.SignalLogs, "instrumentation_scope.attributes", scope.Attributes())
	r3, _ := o.offloadMap(schema.SignalLogs, "attributes", lr.Attributes())
	return slices.Concat(bodyRefs, r1, r2, r3), nil
}

func (o *benchEnvelopeOffloader) HasEligibleResource(res pcommon.Resource) bool {
	return o.hasEligibleMap(res.Attributes())
}

func (o *benchEnvelopeOffloader) HasEligibleScope(scope pcommon.InstrumentationScope) bool {
	return o.hasEligibleMap(scope.Attributes())
}

func (o *benchEnvelopeOffloader) HasEligibleSpanRecord(span ptrace.Span) bool {
	return o.hasEligibleMap(span.Attributes())
}

func (o *benchEnvelopeOffloader) HasEligibleLogRecord(lr plog.LogRecord) bool {
	return (lr.Body().Type() == pcommon.ValueTypeStr && len(lr.Body().Str()) >= o.minBytes) ||
		o.hasEligibleMap(lr.Attributes())
}

func (o *benchEnvelopeOffloader) OffloadResource(_ context.Context, signal string, res pcommon.Resource) ([]PayloadRef, bool, error) {
	o.resCalls.Add(1)
	refs, mut := o.offloadMap(signal, "resource.attributes", res.Attributes())
	return refs, mut, nil
}

func (o *benchEnvelopeOffloader) OffloadScope(_ context.Context, signal string, scope pcommon.InstrumentationScope) ([]PayloadRef, bool, error) {
	o.scopeCalls.Add(1)
	refs, mut := o.offloadMap(signal, "instrumentation_scope.attributes", scope.Attributes())
	return refs, mut, nil
}

func (o *benchEnvelopeOffloader) OffloadSpanRecordTracked(_ context.Context, span ptrace.Span) (OffloadReport, error) {
	refs, mut := o.offloadMap(schema.SignalSpans, "attributes", span.Attributes())
	return OffloadReport{Refs: refs, Mutated: mut}, nil
}

func (o *benchEnvelopeOffloader) OffloadLogRecordTracked(_ context.Context, lr plog.LogRecord) (OffloadReport, error) {
	var bodyRefs []PayloadRef
	if lr.Body().Type() == pcommon.ValueTypeStr && len(lr.Body().Str()) >= o.minBytes {
		sum := sha256.Sum256([]byte(lr.Body().Str()))
		uri := "gs://bench-bucket/otel/logs/" + hex.EncodeToString(sum[:])
		lr.Body().SetStr("<offloaded:" + uri + ">")
		bodyRefs = append(bodyRefs, PayloadRef{AttributePath: "body", ObjectRef: ObjectRef{URI: uri}})
	}
	attrRefs, _ := o.offloadMap(schema.SignalLogs, "attributes", lr.Attributes())
	refs := slices.Concat(bodyRefs, attrRefs)
	return OffloadReport{Refs: refs, BodyRefCount: len(bodyRefs), Mutated: len(refs) > 0}, nil
}

type benchLogWireSink struct{}

func (benchLogWireSink) EncodeLogResource(attrs pcommon.Map, _ uint32) []byte {
	return []byte(otlpjson.EncodePlainMap(attrs))
}

func (benchLogWireSink) EncodeLogScope(name, version string, attrs pcommon.Map, _ uint32) []byte {
	return []byte(name + ":" + version + ":" + otlpjson.EncodePlainMap(attrs))
}

func (benchLogWireSink) EncodeLogWire(in *LogWireInput, _ int) ([]byte, int, bool) {
	var buf []byte
	buf = append(buf, in.ResourceWire...)
	buf = append(buf, in.ScopeWire...)
	buf = append(buf, in.InsertID...)
	buf = otlpjson.AppendPlainMap(buf, in.Record.Attributes())
	return buf, len(buf), false
}

func benchEnvelopeOffloadLogs1000() plog.Logs {
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "bench-envelope-agent")
	rl.Resource().Attributes().PutStr("gen_ai.system_prompt", strings.Repeat("P", 4096))
	rl.Resource().Attributes().PutStr("k8s.cluster.name", "prod-us-central1")
	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().SetName("opentelemetry.instrumentation.genai")
	sl.Scope().Attributes().PutStr("scope.tool_manifest", strings.Repeat("T", 2048))
	for i := range 1000 {
		lr := sl.LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000 + int64(i)*1000))
		lr.SetSeverityNumber(plog.SeverityNumberInfo)
		lr.SetSeverityText("INFO")
		lr.Body().SetStr("short turn event")
		lr.Attributes().PutInt("turn.index", int64(i))
	}
	return ld
}

func BenchmarkLogRowsEnvelopeOffload1000(b *testing.B) {
	ld := benchEnvelopeOffloadLogs1000()
	off := &benchEnvelopeOffloader{minBytes: 512}
	var resEnc, scopeEnc, envChecks atomic.Int64
	lim := DefaultLimits()
	lim.MaxValueBytes = 256
	opts := Options{
		Limits:                lim,
		Now:                   func() time.Time { return time.Unix(1_700_000_000, 0).UTC() },
		PayloadOffloader:      off,
		Contract:              schema.ContractV1Candidate,
		SynthesizeInsertID:    true,
		onEncodeResource:      func() { resEnc.Add(1) },
		onEncodeScope:         func() { scopeEnc.Add(1) },
		onCheckEnvelopeLimits: func() { envChecks.Add(1) },
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		off.resCalls.Store(0)
		off.scopeCalls.Store(0)
		resEnc.Store(0)
		scopeEnc.Store(0)
		envChecks.Store(0)
		rows, rejects := LogRows(ld, opts)
		if len(rows) != 1000 || len(rejects) != 0 {
			b.Fatalf("unexpected result: rows=%d rejects=%d", len(rows), len(rejects))
		}
		if off.resCalls.Load() != 1 || off.scopeCalls.Load() != 1 || resEnc.Load() != 1 || scopeEnc.Load() != 1 || envChecks.Load() != 2 {
			b.Fatalf("envelope counts = (offRes=%d, offScope=%d, encRes=%d, encScope=%d, envChecks=%d), want (1, 1, 1, 1, 2)",
				off.resCalls.Load(), off.scopeCalls.Load(), resEnc.Load(), scopeEnc.Load(), envChecks.Load())
		}
	}
}

func BenchmarkStreamLogRowsEnvelopeOffload1000(b *testing.B) {
	ld := benchEnvelopeOffloadLogs1000()
	off := &benchEnvelopeOffloader{minBytes: 512}
	var resEnc, scopeEnc, envChecks atomic.Int64
	lim := DefaultLimits()
	lim.MaxValueBytes = 256
	opts := Options{
		Limits:                lim,
		Now:                   func() time.Time { return time.Unix(1_700_000_000, 0).UTC() },
		PayloadOffloader:      off,
		Contract:              schema.ContractV1Candidate,
		SynthesizeInsertID:    true,
		onEncodeResource:      func() { resEnc.Add(1) },
		onEncodeScope:         func() { scopeEnc.Add(1) },
		onCheckEnvelopeLimits: func() { envChecks.Add(1) },
	}
	var sink benchLogWireSink
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		off.resCalls.Store(0)
		off.scopeCalls.Store(0)
		resEnc.Store(0)
		scopeEnc.Store(0)
		envChecks.Store(0)
		enc, kept, rejects, drops := StreamLogRows(ld, opts, 1<<20, sink)
		if len(enc) != 1000 || len(kept) != 1000 || len(rejects) != 0 || len(drops) != 0 {
			b.Fatalf("unexpected result: enc=%d kept=%d rejects=%d drops=%d", len(enc), len(kept), len(rejects), len(drops))
		}
		if off.resCalls.Load() != 1 || off.scopeCalls.Load() != 1 || resEnc.Load() != 1 || scopeEnc.Load() != 1 || envChecks.Load() != 2 {
			b.Fatalf("envelope counts = (offRes=%d, offScope=%d, encRes=%d, encScope=%d, envChecks=%d), want (1, 1, 1, 1, 2)",
				off.resCalls.Load(), off.scopeCalls.Load(), resEnc.Load(), scopeEnc.Load(), envChecks.Load())
		}
	}
}
