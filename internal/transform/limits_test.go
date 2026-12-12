// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package transform

import (
	"context"
	"strings"
	"testing"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
)

func tightLimits() Limits {
	return Limits{
		MaxAttributeCount:    2,
		MaxEventCount:        2,
		MaxLinkCount:         2,
		MaxNestingDepth:      3,
		MaxCollectionSize:    2,
		MaxAttributeKeyBytes: 32,
		MaxValueBytes:        16,
	}
}

func TestLimitsValidate(t *testing.T) {
	if err := DefaultLimits().Validate(); err != nil {
		t.Fatalf("defaults should validate: %v", err)
	}
	l := DefaultLimits()
	l.MaxValueBytes = 0
	if err := l.Validate(); err == nil {
		t.Fatal("a zero limit can never accept a record and must be rejected")
	}
	lKey := DefaultLimits()
	lKey.MaxAttributeKeyBytes = 0
	if err := lKey.Validate(); err == nil {
		t.Fatal("a zero max_attribute_key_bytes must be rejected")
	}
}

// A breach drops only the offending record, never the batch around it.
func TestStructuralLimitsDropOnlyTheOffender(t *testing.T) {
	td := ptrace.NewTraces()
	ss := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty()

	good := validSpan(ss.Spans().AppendEmpty())
	good.SetName("fine")

	bad := validSpan(ss.Spans().AppendEmpty())
	bad.SetName("too many attributes")
	for i := 0; i < 10; i++ {
		bad.Attributes().PutStr(string(rune('a'+i)), "v")
	}

	alsoGood := validSpan(ss.Spans().AppendEmpty())
	alsoGood.SetName("also fine")

	rows, rejects := SpanRows(td, Options{Limits: tightLimits()})
	if len(rows) != 2 {
		t.Fatalf("kept %d rows, want the 2 valid ones", len(rows))
	}
	if len(rejects) != 1 {
		t.Fatalf("got %d rejections, want 1", len(rejects))
	}
	if rejects[0].Reason != ReasonAttributeCount {
		t.Errorf("reason = %s, want %s", rejects[0].Reason, ReasonAttributeCount)
	}
	// The index must locate the record in the caller's batch.
	if rejects[0].Index != 1 {
		t.Errorf("index = %d, want 1", rejects[0].Index)
	}
}

func TestEachLimitIsEnforced(t *testing.T) {
	tests := map[string]struct {
		build func(ptrace.Span)
		want  Reason
	}{
		"attribute count": {func(s ptrace.Span) {
			for i := 0; i < 5; i++ {
				s.Attributes().PutStr(string(rune('a'+i)), "v")
			}
		}, ReasonAttributeCount},

		"attribute key size": {func(s ptrace.Span) {
			s.Attributes().PutStr("this.attribute.key.is.longer.than.thirty.two.bytes", "v")
		}, ReasonAttributeKeySize},

		"nested map key size": {func(s ptrace.Span) {
			m := s.Attributes().PutEmptyMap("nested")
			m.PutStr("this.nested.map.key.is.longer.than.thirty.two.bytes", "v")
		}, ReasonAttributeKeySize},

		"event count": {func(s ptrace.Span) {
			for i := 0; i < 5; i++ {
				s.Events().AppendEmpty()
			}
		}, ReasonEventCount},

		"link count": {func(s ptrace.Span) {
			for i := 0; i < 5; i++ {
				s.Links().AppendEmpty()
			}
		}, ReasonLinkCount},

		"value size": {func(s ptrace.Span) {
			s.Attributes().PutStr("k", "this string is definitely longer than sixteen bytes")
		}, ReasonValueSize},

		"collection size": {func(s ptrace.Span) {
			sl := s.Attributes().PutEmptySlice("k")
			for i := 0; i < 5; i++ {
				sl.AppendEmpty().SetInt(int64(i))
			}
		}, ReasonCollectionSize},

		"nesting depth": {func(s ptrace.Span) {
			m := s.Attributes().PutEmptyMap("k")
			for i := 0; i < 6; i++ {
				m = m.PutEmptyMap("deeper")
			}
		}, ReasonNestingDepth},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			td := ptrace.NewTraces()
			span := validSpan(td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty())
			tc.build(span)

			rows, rejects := SpanRows(td, Options{Limits: tightLimits()})
			if len(rows) != 0 {
				t.Fatalf("expected the record to be dropped, kept %d rows", len(rows))
			}
			if len(rejects) != 1 || rejects[0].Reason != tc.want {
				t.Fatalf("got %+v, want reason %s", rejects, tc.want)
			}
		})
	}
}

// The field path names the bag, never the attribute key inside it: keys are
// telemetry content and diagnostics end up in logs.
func TestViolationPathCarriesNoAttributeKey(t *testing.T) {
	td := ptrace.NewTraces()
	span := validSpan(td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty())
	span.Attributes().PutStr("customer.email.address", "this string is definitely longer than sixteen bytes")

	_, rejects := SpanRows(td, Options{Limits: tightLimits()})
	if len(rejects) != 1 {
		t.Fatalf("expected one rejection, got %d", len(rejects))
	}
	if rejects[0].FieldPath != "attributes" {
		t.Fatalf("field path = %q, want the bag name only", rejects[0].FieldPath)
	}
}

// Each bag's path is the column, or nested field, the bag is written to, so
// an operator can find it in the table.
func TestViolationPathNamesTheBagColumn(t *testing.T) {
	const long = "this string is definitely longer than sixteen bytes"
	for want, build := range map[string]func(ptrace.ResourceSpans, ptrace.Span){
		"resource.attributes": func(rs ptrace.ResourceSpans, _ ptrace.Span) {
			rs.Resource().Attributes().PutStr("k", long)
		},
		"instrumentation_scope.attributes": func(rs ptrace.ResourceSpans, _ ptrace.Span) {
			rs.ScopeSpans().At(0).Scope().Attributes().PutStr("k", long)
		},
		"attributes": func(_ ptrace.ResourceSpans, s ptrace.Span) {
			s.Attributes().PutStr("k", long)
		},
		"events.attributes": func(_ ptrace.ResourceSpans, s ptrace.Span) {
			s.Events().AppendEmpty().Attributes().PutStr("k", long)
		},
		"links.attributes": func(_ ptrace.ResourceSpans, s ptrace.Span) {
			s.Links().AppendEmpty().Attributes().PutStr("k", long)
		},
	} {
		t.Run(want, func(t *testing.T) {
			td := ptrace.NewTraces()
			rs := td.ResourceSpans().AppendEmpty()
			span := validSpan(rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty())
			build(rs, span)

			_, rejects := SpanRows(td, Options{Limits: tightLimits()})
			if len(rejects) != 1 || rejects[0].FieldPath != want {
				t.Fatalf("rejections = %+v, want field path %q", rejects, want)
			}
		})
	}
}

// A contract violation breaches no configured limit, so its message must not
// claim one.
func TestViolationError(t *testing.T) {
	for _, tc := range []struct {
		v    Violation
		want string
	}{
		{Violation{ReasonAttributeCount, "attributes", 2, 5}, "attribute_count: attributes exceeds limit (5 > 2)"},
		{Violation{Reason: ReasonInvalidID, FieldPath: "trace_id"}, "invalid_id: trace_id"},
	} {
		if got := tc.v.Error(); got != tc.want {
			t.Errorf("Error() = %q, want %q", got, tc.want)
		}
	}
}

func TestLogBodyLimit(t *testing.T) {
	ld := plog.NewLogs()
	lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	lr.SetTimestamp(pcommon.Timestamp(1))
	lr.Body().SetStr("this body is definitely longer than sixteen bytes")

	rows, rejects := LogRows(ld, Options{Limits: tightLimits()})
	if len(rows) != 0 || len(rejects) != 1 {
		t.Fatalf("rows=%d rejects=%+v, want the record dropped", len(rows), rejects)
	}
	if rejects[0].FieldPath != "body" {
		t.Errorf("field path = %q, want body", rejects[0].FieldPath)
	}
}

// A log record's bags and body report the column, or nested field, they are
// written to, as span bags do.
func TestLogViolationPathNamesTheColumn(t *testing.T) {
	const long = "this string is definitely longer than sixteen bytes"
	for want, build := range map[string]func(plog.ResourceLogs, plog.LogRecord){
		"resource.attributes": func(rl plog.ResourceLogs, _ plog.LogRecord) {
			rl.Resource().Attributes().PutStr("k", long)
		},
		"instrumentation_scope.attributes": func(rl plog.ResourceLogs, _ plog.LogRecord) {
			rl.ScopeLogs().At(0).Scope().Attributes().PutStr("k", long)
		},
		"attributes": func(_ plog.ResourceLogs, lr plog.LogRecord) {
			lr.Attributes().PutStr("k", long)
		},
		"body": func(_ plog.ResourceLogs, lr plog.LogRecord) {
			lr.Body().SetStr(long)
		},
	} {
		t.Run(want, func(t *testing.T) {
			ld := plog.NewLogs()
			rl := ld.ResourceLogs().AppendEmpty()
			lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
			build(rl, lr)

			_, rejects := LogRows(ld, Options{Limits: tightLimits()})
			if len(rejects) != 1 || rejects[0].FieldPath != want {
				t.Fatalf("rejections = %+v, want field path %q", rejects, want)
			}
		})
	}
}

type panicOffloader struct {
	calls int
}

func (p *panicOffloader) OffloadSpan(_ context.Context, _ ptrace.Span, _ pcommon.Resource, _ pcommon.InstrumentationScope) ([]PayloadRef, error) {
	p.calls++
	return nil, nil
}

func (p *panicOffloader) OffloadLog(_ context.Context, _ plog.LogRecord, _ pcommon.Resource, _ pcommon.InstrumentationScope) ([]PayloadRef, error) {
	p.calls++
	return nil, nil
}

func TestTopLevelSpanStringMaxValueBytes(t *testing.T) {
	const limit = 16
	atLimit := strings.Repeat("a", limit)
	overLimit := strings.Repeat("a", limit+1)

	cases := []struct {
		name      string
		wantPath  string
		setString func(ptrace.Span, string)
	}{
		{
			name:     "span_name",
			wantPath: "name",
			setString: func(s ptrace.Span, v string) {
				s.SetName(v)
			},
		},
		{
			name:     "span_status_message",
			wantPath: "status.message",
			setString: func(s ptrace.Span, v string) {
				s.Status().SetMessage(v)
			},
		},
		{
			name:     "span_event_name",
			wantPath: "events.name",
			setString: func(s ptrace.Span, v string) {
				ev := s.Events().AppendEmpty()
				ev.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
				ev.SetName(v)
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lim := DefaultLimits()
			lim.MaxValueBytes = limit

			// Boundary: exact limit passes.
			tdOK := ptrace.NewTraces()
			sOK := validSpan(tdOK.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty())
			tc.setString(sOK, atLimit)
			rows, rejects := SpanRows(tdOK, Options{Limits: lim})
			if len(rows) != 1 || len(rejects) != 0 {
				t.Fatalf("at-limit %s: rows=%d rejects=%+v, want 1 row, 0 rejects", tc.name, len(rows), rejects)
			}

			// One byte over limit: rejected with ReasonValueSize and exact path,
			// and fails pre-offload without invoking PayloadOffloader.
			tdBad := ptrace.NewTraces()
			sBad := validSpan(tdBad.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty())
			tc.setString(sBad, overLimit)
			sBad.Attributes().PutStr("large_attr", strings.Repeat("z", 1024))
			off := &panicOffloader{}
			rows, rejects = SpanRows(tdBad, Options{Limits: lim, PayloadOffloader: off})
			if len(rows) != 0 || len(rejects) != 1 {
				t.Fatalf("over-limit %s: rows=%d rejects=%+v, want 0 rows, 1 reject", tc.name, len(rows), rejects)
			}
			wantRej := Rejection{
				Index:     0,
				Reason:    ReasonValueSize,
				FieldPath: tc.wantPath,
				Limit:     limit,
				Actual:    limit + 1,
			}
			if rejects[0] != wantRej {
				t.Fatalf("over-limit %s rejection = %+v, want %+v", tc.name, rejects[0], wantRej)
			}
			if off.calls != 0 {
				t.Fatalf("over-limit %s invoked PayloadOffloader %d times, want 0 (pre-offload rejection)", tc.name, off.calls)
			}

			// Quarantine row captures VALUE_SIZE and field path cleanly.
			qRows := SpanQuarantineRows(tdBad, []QuarantineEntry{{Rejection: rejects[0]}}, Options{Limits: lim})
			if len(qRows) != 1 || qRows[0]["error_code"] != strings.ToUpper(string(ReasonValueSize)) {
				t.Fatalf("quarantine rows = %+v, want 1 row with error_code=%q", qRows, strings.ToUpper(string(ReasonValueSize)))
			}
			if msg, _ := qRows[0]["error_message"].(string); !strings.Contains(msg, tc.wantPath) {
				t.Fatalf("quarantine error_message = %q, want substring %q", msg, tc.wantPath)
			}

			// MaxValueBytes == 0 disables the check.
			limDisabled := DefaultLimits()
			limDisabled.MaxValueBytes = 0
			rows, rejects = SpanRows(tdBad, Options{Limits: limDisabled})
			if len(rows) != 1 || len(rejects) != 0 {
				t.Fatalf("MaxValueBytes=0 %s: rows=%d rejects=%+v, want 1 row, 0 rejects", tc.name, len(rows), rejects)
			}
		})
	}
}

func newValidGaugeMetric(name, desc, unit string) pmetric.Metrics {
	md := pmetric.NewMetrics()
	m := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
	m.SetName(name)
	m.SetDescription(desc)
	m.SetUnit(unit)
	dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
	dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	dp.SetDoubleValue(1.5)
	return md
}

func TestMetricTopStringMaxValueBytes(t *testing.T) {
	const limit = 16
	atLimit := strings.Repeat("m", limit)
	overLimit := strings.Repeat("m", limit+1)

	cases := []struct {
		name     string
		wantPath string
		build    func(string) pmetric.Metrics
	}{
		{
			name:     "metric_name",
			wantPath: "metric_name",
			build:    func(v string) pmetric.Metrics { return newValidGaugeMetric(v, "ok", "1") },
		},
		{
			name:     "metric_description",
			wantPath: "metric_description",
			build:    func(v string) pmetric.Metrics { return newValidGaugeMetric("ok", v, "1") },
		},
		{
			name:     "metric_unit",
			wantPath: "metric_unit",
			build:    func(v string) pmetric.Metrics { return newValidGaugeMetric("ok", "ok", v) },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lim := DefaultLimits()
			lim.MaxValueBytes = limit

			// Boundary: exact limit passes.
			rows, rejects := MetricRows(tc.build(atLimit), Options{Limits: lim})
			if len(rows) != 1 || len(rejects) != 0 {
				t.Fatalf("at-limit %s: rows=%d rejects=%+v, want 1 row, 0 rejects", tc.name, len(rows), rejects)
			}

			// Over limit: rejected with ReasonValueSize and exact path.
			mdBad := tc.build(overLimit)
			rows, rejects = MetricRows(mdBad, Options{Limits: lim})
			if len(rows) != 0 || len(rejects) != 1 {
				t.Fatalf("over-limit %s: rows=%d rejects=%+v, want 0 rows, 1 reject", tc.name, len(rows), rejects)
			}
			wantRej := Rejection{
				Index:     0,
				Reason:    ReasonValueSize,
				FieldPath: tc.wantPath,
				Limit:     limit,
				Actual:    limit + 1,
			}
			if rejects[0] != wantRej {
				t.Fatalf("over-limit %s rejection = %+v, want %+v", tc.name, rejects[0], wantRej)
			}

			// Quarantine row captures VALUE_SIZE and field path.
			qRows := MetricQuarantineRows(mdBad, []QuarantineEntry{{Rejection: rejects[0]}}, Options{Limits: lim})
			if len(qRows) != 1 || qRows[0]["error_code"] != strings.ToUpper(string(ReasonValueSize)) {
				t.Fatalf("quarantine rows = %+v, want 1 row with error_code=%q", qRows, strings.ToUpper(string(ReasonValueSize)))
			}
			if msg, _ := qRows[0]["error_message"].(string); !strings.Contains(msg, tc.wantPath) {
				t.Fatalf("quarantine error_message = %q, want substring %q", msg, tc.wantPath)
			}

			// MaxValueBytes == 0 disables the check.
			limDisabled := DefaultLimits()
			limDisabled.MaxValueBytes = 0
			rows, rejects = MetricRows(mdBad, Options{Limits: limDisabled})
			if len(rows) != 1 || len(rejects) != 0 {
				t.Fatalf("MaxValueBytes=0 %s: rows=%d rejects=%+v, want 1 row, 0 rejects", tc.name, len(rows), rejects)
			}
		})
	}
}

func TestMetricCollectionSizeLimits(t *testing.T) {
	const limit = 3

	buildHist := func(boundsN, countsN int, noVal bool) pmetric.Metrics {
		md := pmetric.NewMetrics()
		m := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		m.SetName("req.duration")
		dp := m.SetEmptyHistogram().DataPoints().AppendEmpty()
		dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		if noVal {
			dp.SetFlags(pmetric.DefaultDataPointFlags.WithNoRecordedValue(true))
		}
		dp.SetCount(1)
		bounds := make([]float64, boundsN)
		for i := range bounds {
			bounds[i] = float64(i + 1)
		}
		dp.ExplicitBounds().FromRaw(bounds)
		counts := make([]uint64, countsN)
		dp.BucketCounts().FromRaw(counts)
		return md
	}

	buildExpHist := func(posN, negN int, noVal bool) pmetric.Metrics {
		md := pmetric.NewMetrics()
		m := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		m.SetName("req.exp_duration")
		dp := m.SetEmptyExponentialHistogram().DataPoints().AppendEmpty()
		dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		if noVal {
			dp.SetFlags(pmetric.DefaultDataPointFlags.WithNoRecordedValue(true))
		}
		dp.SetCount(1)
		dp.Positive().BucketCounts().FromRaw(make([]uint64, posN))
		dp.Negative().BucketCounts().FromRaw(make([]uint64, negN))
		return md
	}

	buildSummary := func(quantilesN int, noVal bool) pmetric.Metrics {
		md := pmetric.NewMetrics()
		m := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		m.SetName("req.summary")
		dp := m.SetEmptySummary().DataPoints().AppendEmpty()
		dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		if noVal {
			dp.SetFlags(pmetric.DefaultDataPointFlags.WithNoRecordedValue(true))
		}
		dp.SetCount(1)
		for i := 0; i < quantilesN; i++ {
			qv := dp.QuantileValues().AppendEmpty()
			qv.SetQuantile(float64(i) / float64(max(quantilesN, 1)))
			qv.SetValue(float64(i))
		}
		return md
	}

	cases := []struct {
		name     string
		wantPath string
		build    func(n int, noVal bool) pmetric.Metrics
	}{
		{
			name:     "histogram_explicit_bounds",
			wantPath: "explicit_bounds",
			build:    func(n int, noVal bool) pmetric.Metrics { return buildHist(n, 1, noVal) },
		},
		{
			name:     "histogram_bucket_counts",
			wantPath: "bucket_counts",
			build:    func(n int, noVal bool) pmetric.Metrics { return buildHist(1, n, noVal) },
		},
		{
			name:     "exp_histogram_positive_bucket_counts",
			wantPath: "exp_positive.bucket_counts",
			build:    func(n int, noVal bool) pmetric.Metrics { return buildExpHist(n, 1, noVal) },
		},
		{
			name:     "exp_histogram_negative_bucket_counts",
			wantPath: "exp_negative.bucket_counts",
			build:    func(n int, noVal bool) pmetric.Metrics { return buildExpHist(1, n, noVal) },
		},
		{
			name:     "summary_quantiles",
			wantPath: "summary_quantiles",
			build:    buildSummary,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lim := DefaultLimits()
			lim.MaxCollectionSize = limit

			// Boundary: exact limit passes.
			rows, rejects := MetricRows(tc.build(limit, false), Options{Limits: lim})
			if len(rows) != 1 || len(rejects) != 0 {
				t.Fatalf("at-limit %s: rows=%d rejects=%+v, want 1 row, 0 rejects", tc.name, len(rows), rejects)
			}

			// One element over limit: rejected with ReasonCollectionSize and exact path.
			mdBad := tc.build(limit+1, false)
			rows, rejects = MetricRows(mdBad, Options{Limits: lim})
			if len(rows) != 0 || len(rejects) != 1 {
				t.Fatalf("over-limit %s: rows=%d rejects=%+v, want 0 rows, 1 reject", tc.name, len(rows), rejects)
			}
			wantRej := Rejection{
				Index:     0,
				Reason:    ReasonCollectionSize,
				FieldPath: tc.wantPath,
				Limit:     limit,
				Actual:    limit + 1,
			}
			if rejects[0] != wantRej {
				t.Fatalf("over-limit %s rejection = %+v, want %+v", tc.name, rejects[0], wantRej)
			}

			// Quarantine row captures COLLECTION_SIZE and field path.
			qRows := MetricQuarantineRows(mdBad, []QuarantineEntry{{Rejection: rejects[0]}}, Options{Limits: lim})
			if len(qRows) != 1 || qRows[0]["error_code"] != strings.ToUpper(string(ReasonCollectionSize)) {
				t.Fatalf("quarantine rows = %+v, want 1 row with error_code=%q", qRows, strings.ToUpper(string(ReasonCollectionSize)))
			}
			if msg, _ := qRows[0]["error_message"].(string); !strings.Contains(msg, tc.wantPath) {
				t.Fatalf("quarantine error_message = %q, want substring %q", msg, tc.wantPath)
			}

			// NoRecordedValue points omit bucket/quantile fields and remain accepted.
			rows, rejects = MetricRows(tc.build(limit+1, true), Options{Limits: lim})
			if len(rows) != 1 || len(rejects) != 0 {
				t.Fatalf("NoRecordedValue %s: rows=%d rejects=%+v, want 1 row, 0 rejects", tc.name, len(rows), rejects)
			}

			// MaxCollectionSize == 0 disables the check.
			limDisabled := DefaultLimits()
			limDisabled.MaxCollectionSize = 0
			rows, rejects = MetricRows(mdBad, Options{Limits: limDisabled})
			if len(rows) != 1 || len(rejects) != 0 {
				t.Fatalf("MaxCollectionSize=0 %s: rows=%d rejects=%+v, want 1 row, 0 rejects", tc.name, len(rows), rejects)
			}
		})
	}
}
