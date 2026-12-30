// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package transform

import (
	"context"
	"encoding/json"
	"math"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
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
	cases := []struct {
		name string
		set  func(*Limits, int)
	}{
		{"max_attribute_count", func(l *Limits, v int) { l.MaxAttributeCount = v }},
		{"max_event_count", func(l *Limits, v int) { l.MaxEventCount = v }},
		{"max_link_count", func(l *Limits, v int) { l.MaxLinkCount = v }},
		{"max_nesting_depth", func(l *Limits, v int) { l.MaxNestingDepth = v }},
		{"max_collection_size", func(l *Limits, v int) { l.MaxCollectionSize = v }},
		{"max_attribute_key_bytes", func(l *Limits, v int) { l.MaxAttributeKeyBytes = v }},
		{"max_value_bytes", func(l *Limits, v int) { l.MaxValueBytes = v }},
	}
	for _, tc := range cases {
		for _, bad := range []int{0, -1} {
			l := DefaultLimits()
			tc.set(&l, bad)
			err := l.Validate()
			if err == nil {
				t.Fatalf("%s=%d must be rejected by Validate()", tc.name, bad)
			}
			if !strings.Contains(err.Error(), "limits."+tc.name) {
				t.Errorf("%s=%d error = %q, want field name", tc.name, bad, err.Error())
			}
		}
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

type countingOffloader struct {
	calls atomic.Int64
}

func (c *countingOffloader) OffloadSpan(_ context.Context, _ ptrace.Span, _ pcommon.Resource, _ pcommon.InstrumentationScope) ([]PayloadRef, error) {
	c.calls.Add(1)
	return nil, nil
}

func (c *countingOffloader) OffloadLog(_ context.Context, _ plog.LogRecord, _ pcommon.Resource, _ pcommon.InstrumentationScope) ([]PayloadRef, error) {
	c.calls.Add(1)
	return nil, nil
}

type concurrentCountingOffloader struct {
	countingOffloader
	concurrency int
}

func (c *concurrentCountingOffloader) MaxConcurrency() int {
	return c.concurrency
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
			off := &countingOffloader{}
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
			if got := off.calls.Load(); got != 0 {
				t.Fatalf("over-limit %s invoked PayloadOffloader %d times, want 0 (pre-offload rejection)", tc.name, got)
			}

			// Quarantine row captures VALUE_SIZE and field path cleanly.
			qRows := SpanQuarantineRows(tdBad, []QuarantineEntry{{Rejection: rejects[0]}}, Options{Limits: lim})
			if len(qRows) != 1 || qRows[0]["error_code"] != strings.ToUpper(string(ReasonValueSize)) {
				t.Fatalf("quarantine rows = %+v, want 1 row with error_code=%q", qRows, strings.ToUpper(string(ReasonValueSize)))
			}
			if msg, _ := qRows[0]["error_message"].(string); !strings.Contains(msg, tc.wantPath) {
				t.Fatalf("quarantine error_message = %q, want substring %q", msg, tc.wantPath)
			}

			// Zero and negative MaxValueBytes reject strictly.
			for _, badLim := range []int{0, -1} {
				limStrict := DefaultLimits()
				limStrict.MaxValueBytes = badLim
				rows, rejects = SpanRows(tdOK, Options{Limits: limStrict})
				if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonValueSize {
					t.Fatalf("MaxValueBytes=%d %s: rows=%d rejects=%+v, want 0 rows, 1 ReasonValueSize reject", badLim, tc.name, len(rows), rejects)
				}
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

			// Zero and negative MaxValueBytes reject strictly.
			mdAt := tc.build(atLimit)
			for _, badLim := range []int{0, -1} {
				limStrict := DefaultLimits()
				limStrict.MaxValueBytes = badLim
				rows, rejects = MetricRows(mdAt, Options{Limits: limStrict})
				if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonValueSize {
					t.Fatalf("MaxValueBytes=%d %s: rows=%d rejects=%+v, want 0 rows, 1 ReasonValueSize reject", badLim, tc.name, len(rows), rejects)
				}
			}
		})
	}

	buildMetricOfType := func(kind string, noVal bool, name, desc, unit string) pmetric.Metrics {
		md := pmetric.NewMetrics()
		m := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		m.SetName(name)
		m.SetDescription(desc)
		m.SetUnit(unit)
		ts := pcommon.Timestamp(1_700_000_000_000_000_000)
		var flags pmetric.DataPointFlags
		if noVal {
			flags = pmetric.DefaultDataPointFlags.WithNoRecordedValue(true)
		}
		switch kind {
		case "gauge":
			dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
			dp.SetTimestamp(ts)
			dp.SetFlags(flags)
			dp.SetDoubleValue(1.5)
		case "sum":
			dp := m.SetEmptySum().DataPoints().AppendEmpty()
			dp.SetTimestamp(ts)
			dp.SetFlags(flags)
			dp.SetIntValue(1)
		case "histogram":
			dp := m.SetEmptyHistogram().DataPoints().AppendEmpty()
			dp.SetTimestamp(ts)
			dp.SetFlags(flags)
			dp.SetCount(1)
			dp.BucketCounts().FromRaw([]uint64{1})
		case "exponential_histogram":
			dp := m.SetEmptyExponentialHistogram().DataPoints().AppendEmpty()
			dp.SetTimestamp(ts)
			dp.SetFlags(flags)
			dp.SetCount(1)
			dp.Positive().BucketCounts().FromRaw([]uint64{1})
		case "summary":
			dp := m.SetEmptySummary().DataPoints().AppendEmpty()
			dp.SetTimestamp(ts)
			dp.SetFlags(flags)
			dp.SetCount(1)
			qv := dp.QuantileValues().AppendEmpty()
			qv.SetQuantile(0.5)
			qv.SetValue(1.0)
		}
		return md
	}

	metricKinds := []string{"gauge", "sum", "histogram", "exponential_histogram", "summary"}
	noValModes := []struct {
		label string
		noVal bool
	}{
		{"recorded", false},
		{"no_recorded_value", true},
	}
	fields := []struct {
		path  string
		build func(kind string, noVal bool, v string) pmetric.Metrics
	}{
		{
			path: "metric_name",
			build: func(kind string, noVal bool, v string) pmetric.Metrics {
				return buildMetricOfType(kind, noVal, v, "ok", "1")
			},
		},
		{
			path: "metric_description",
			build: func(kind string, noVal bool, v string) pmetric.Metrics {
				return buildMetricOfType(kind, noVal, "ok", v, "1")
			},
		},
		{
			path: "metric_unit",
			build: func(kind string, noVal bool, v string) pmetric.Metrics {
				return buildMetricOfType(kind, noVal, "ok", "ok", v)
			},
		},
	}
	for _, kind := range metricKinds {
		for _, mode := range noValModes {
			for _, f := range fields {
				sub := kind + "_" + mode.label + "_" + f.path
				t.Run(sub, func(t *testing.T) {
					lim := DefaultLimits()
					lim.MaxValueBytes = limit

					rows, rejects := MetricRows(f.build(kind, mode.noVal, atLimit), Options{Limits: lim})
					if len(rows) != 1 || len(rejects) != 0 {
						t.Fatalf("at-limit %s: rows=%d rejects=%+v, want 1 row, 0 rejects", sub, len(rows), rejects)
					}

					rows, rejects = MetricRows(f.build(kind, mode.noVal, overLimit), Options{Limits: lim})
					want := Rejection{Index: 0, Reason: ReasonValueSize, FieldPath: f.path, Limit: limit, Actual: limit + 1}
					if len(rows) != 0 || len(rejects) != 1 || rejects[0] != want {
						t.Fatalf("over-limit %s: rows=%d rejects=%+v, want %+v", sub, len(rows), rejects, want)
					}
				})
			}
		}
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
		if countsN > 0 {
			counts[0] = 1
		}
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
		posCounts := make([]uint64, posN)
		negCounts := make([]uint64, negN)
		switch {
		case posN > 0:
			posCounts[0] = 1
		case negN > 0:
			negCounts[0] = 1
		default:
			dp.SetZeroCount(1)
		}
		dp.Positive().BucketCounts().FromRaw(posCounts)
		dp.Negative().BucketCounts().FromRaw(negCounts)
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
			build:    func(n int, noVal bool) pmetric.Metrics { return buildHist(n, 0, noVal) },
		},
		{
			name:     "histogram_bucket_counts",
			wantPath: "bucket_counts",
			build:    func(n int, noVal bool) pmetric.Metrics { return buildHist(0, n, noVal) },
		},
		{
			name:     "exp_histogram_positive_bucket_counts",
			wantPath: "exp_positive.bucket_counts",
			build:    func(n int, noVal bool) pmetric.Metrics { return buildExpHist(n, 0, noVal) },
		},
		{
			name:     "exp_histogram_negative_bucket_counts",
			wantPath: "exp_negative.bucket_counts",
			build:    func(n int, noVal bool) pmetric.Metrics { return buildExpHist(0, n, noVal) },
		},
		{
			name:     "summary_quantiles",
			wantPath: "summary_quantiles",
			build:    buildSummary,
		},
	}

	assertHistRowCountsConsistent := func(t *testing.T, row Row) {
		t.Helper()
		count, ok := row["count"].(int64)
		if !ok {
			t.Fatalf("row[count] = %T (%v), want int64", row["count"], row["count"])
		}
		buckets, ok := row["bucket_counts"].([]int64)
		if !ok {
			t.Fatalf("row[bucket_counts] = %T (%v), want []int64", row["bucket_counts"], row["bucket_counts"])
		}
		var sum int64
		for _, c := range buckets {
			sum += c
		}
		if sum != count {
			t.Fatalf("sum(bucket_counts) = %d, want count = %d", sum, count)
		}
	}

	assertExpHistRowCountsConsistent := func(t *testing.T, row Row) {
		t.Helper()
		count, ok := row["count"].(int64)
		if !ok {
			t.Fatalf("row[count] = %T (%v), want int64", row["count"], row["count"])
		}
		sum, ok := row["exp_zero_count"].(int64)
		if !ok {
			t.Fatalf("row[exp_zero_count] = %T (%v), want int64", row["exp_zero_count"], row["exp_zero_count"])
		}
		for _, field := range []string{"exp_positive", "exp_negative"} {
			raw, exists := row[field]
			if !exists {
				continue
			}
			sub, ok := raw.(Row)
			if !ok {
				t.Fatalf("row[%s] = %T (%v), want Row", field, raw, raw)
			}
			buckets, ok := sub["bucket_counts"].([]int64)
			if !ok {
				t.Fatalf("row[%s][bucket_counts] = %T (%v), want []int64", field, sub["bucket_counts"], sub["bucket_counts"])
			}
			for _, c := range buckets {
				sum += c
			}
		}
		if sum != count {
			t.Fatalf("exp_zero_count + sum(bucket_counts) = %d, want count = %d", sum, count)
		}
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
			switch tc.wantPath {
			case "bucket_counts":
				assertHistRowCountsConsistent(t, rows[0])
			case "exp_positive.bucket_counts", "exp_negative.bucket_counts":
				assertExpHistRowCountsConsistent(t, rows[0])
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

			// Zero and negative MaxCollectionSize reject strictly.
			// For -1 on cases that check a sibling slice first, the
			// empty sibling triggers ReasonCollectionSize first.
			limZero := DefaultLimits()
			limZero.MaxCollectionSize = 0
			rows, rejects = MetricRows(tc.build(limit, false), Options{Limits: limZero})
			if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonCollectionSize || rejects[0].FieldPath != tc.wantPath {
				t.Fatalf("MaxCollectionSize=0 %s: rows=%d rejects=%+v, want 0 rows, 1 ReasonCollectionSize(%s) reject", tc.name, len(rows), rejects, tc.wantPath)
			}
			limNeg := DefaultLimits()
			limNeg.MaxCollectionSize = -1
			rows, rejects = MetricRows(tc.build(0, false), Options{Limits: limNeg})
			if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonCollectionSize || rejects[0].Limit != -1 {
				t.Fatalf("MaxCollectionSize=-1 %s: rows=%d rejects=%+v, want 0 rows, 1 ReasonCollectionSize(limit=-1) reject", tc.name, len(rows), rejects)
			}
		})
	}

	t.Run("well_formed_explicit_histogram_max_bounds_is_limit_minus_1", func(t *testing.T) {
		lim := DefaultLimits()
		lim.MaxCollectionSize = limit

		rows, rejects := MetricRows(buildHist(limit-1, limit, false), Options{Limits: lim})
		if len(rows) != 1 || len(rejects) != 0 {
			t.Fatalf("bounds=%d buckets=%d: rows=%d rejects=%+v, want 1 row, 0 rejects", limit-1, limit, len(rows), rejects)
		}
		assertHistRowCountsConsistent(t, rows[0])
		rows, rejects = MetricRows(buildHist(limit, limit+1, false), Options{Limits: lim})
		want := Rejection{Index: 0, Reason: ReasonCollectionSize, FieldPath: "bucket_counts", Limit: limit, Actual: limit + 1}
		if len(rows) != 0 || len(rejects) != 1 || rejects[0] != want {
			t.Fatalf("bounds=%d buckets=%d: rows=%d rejects=%+v, want %+v", limit, limit+1, len(rows), rejects, want)
		}
	})
}

func TestZeroAndNegativeLimitsAreStrictlyEnforced(t *testing.T) {
	cases := []struct {
		name     string
		badVal   int
		setLimit func(*Limits, int)
		build    func(ptrace.Span)
		want     Reason
		wantPath string
	}{
		{
			name:     "max_attribute_count_zero",
			badVal:   0,
			setLimit: func(l *Limits, v int) { l.MaxAttributeCount = v },
			build:    func(s ptrace.Span) { s.Attributes().PutStr("k", "v") },
			want:     ReasonAttributeCount,
			wantPath: "attributes",
		},
		{
			name:     "max_attribute_count_negative",
			badVal:   -1,
			setLimit: func(l *Limits, v int) { l.MaxAttributeCount = v },
			build:    func(ptrace.Span) {},
			want:     ReasonAttributeCount,
			wantPath: "resource.attributes",
		},
		{
			name:     "max_event_count_zero",
			badVal:   0,
			setLimit: func(l *Limits, v int) { l.MaxEventCount = v },
			build:    func(s ptrace.Span) { s.Events().AppendEmpty() },
			want:     ReasonEventCount,
			wantPath: "events",
		},
		{
			name:     "max_event_count_negative",
			badVal:   -1,
			setLimit: func(l *Limits, v int) { l.MaxEventCount = v },
			build:    func(ptrace.Span) {},
			want:     ReasonEventCount,
			wantPath: "events",
		},
		{
			name:     "max_link_count_zero",
			badVal:   0,
			setLimit: func(l *Limits, v int) { l.MaxLinkCount = v },
			build:    func(s ptrace.Span) { s.Links().AppendEmpty() },
			want:     ReasonLinkCount,
			wantPath: "links",
		},
		{
			name:     "max_link_count_negative",
			badVal:   -1,
			setLimit: func(l *Limits, v int) { l.MaxLinkCount = v },
			build:    func(ptrace.Span) {},
			want:     ReasonLinkCount,
			wantPath: "links",
		},
		{
			name:     "max_nesting_depth_zero",
			badVal:   0,
			setLimit: func(l *Limits, v int) { l.MaxNestingDepth = v },
			build:    func(s ptrace.Span) { s.Attributes().PutStr("k", "v") },
			want:     ReasonNestingDepth,
			wantPath: "attributes",
		},
		{
			name:     "max_nesting_depth_negative",
			badVal:   -1,
			setLimit: func(l *Limits, v int) { l.MaxNestingDepth = v },
			build:    func(s ptrace.Span) { s.Attributes().PutStr("k", "v") },
			want:     ReasonNestingDepth,
			wantPath: "attributes",
		},
		{
			name:     "max_collection_size_zero_slice",
			badVal:   0,
			setLimit: func(l *Limits, v int) { l.MaxCollectionSize = v },
			build:    func(s ptrace.Span) { s.Attributes().PutEmptySlice("k").AppendEmpty().SetInt(1) },
			want:     ReasonCollectionSize,
			wantPath: "attributes",
		},
		{
			name:     "max_collection_size_negative_empty_slice",
			badVal:   -1,
			setLimit: func(l *Limits, v int) { l.MaxCollectionSize = v },
			build:    func(s ptrace.Span) { s.Attributes().PutEmptySlice("k") },
			want:     ReasonCollectionSize,
			wantPath: "attributes",
		},
		{
			name:     "max_collection_size_zero_map",
			badVal:   0,
			setLimit: func(l *Limits, v int) { l.MaxCollectionSize = v },
			build:    func(s ptrace.Span) { s.Attributes().PutEmptyMap("k").PutStr("a", "b") },
			want:     ReasonCollectionSize,
			wantPath: "attributes",
		},
		{
			name:     "max_collection_size_negative_empty_map",
			badVal:   -1,
			setLimit: func(l *Limits, v int) { l.MaxCollectionSize = v },
			build:    func(s ptrace.Span) { s.Attributes().PutEmptyMap("k") },
			want:     ReasonCollectionSize,
			wantPath: "attributes",
		},
		{
			name:     "max_attribute_key_bytes_zero",
			badVal:   0,
			setLimit: func(l *Limits, v int) { l.MaxAttributeKeyBytes = v },
			build:    func(s ptrace.Span) { s.Attributes().PutStr("k", "v") },
			want:     ReasonAttributeKeySize,
			wantPath: "attributes",
		},
		{
			name:     "max_attribute_key_bytes_negative_empty_key",
			badVal:   -1,
			setLimit: func(l *Limits, v int) { l.MaxAttributeKeyBytes = v },
			build:    func(s ptrace.Span) { s.Attributes().PutStr("", "v") },
			want:     ReasonAttributeKeySize,
			wantPath: "attributes",
		},
		{
			name:     "max_value_bytes_zero_bytes_attr",
			badVal:   0,
			setLimit: func(l *Limits, v int) { l.MaxValueBytes = v },
			build: func(s ptrace.Span) {
				s.SetName("")
				s.Attributes().PutEmptyBytes("b").FromRaw([]byte{1})
			},
			want:     ReasonValueSize,
			wantPath: "attributes",
		},
		{
			name:     "max_value_bytes_negative_empty_bytes_attr",
			badVal:   -1,
			setLimit: func(l *Limits, v int) { l.MaxValueBytes = v },
			build: func(s ptrace.Span) {
				s.Attributes().PutEmptyBytes("b")
			},
			want:     ReasonValueSize,
			wantPath: "attributes",
		},
		{
			name:     "max_value_bytes_negative_empty_span_name",
			badVal:   -1,
			setLimit: func(l *Limits, v int) { l.MaxValueBytes = v },
			build:    func(s ptrace.Span) { s.SetName("") },
			want:     ReasonValueSize,
			wantPath: "name",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lim := DefaultLimits()
			tc.setLimit(&lim, tc.badVal)
			td := ptrace.NewTraces()
			s := validSpan(td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty())
			tc.build(s)

			rows, rejects := SpanRows(td, Options{Limits: lim})
			if len(rows) != 0 || len(rejects) != 1 {
				t.Fatalf("rows=%d rejects=%+v, want 0 rows, 1 reject", len(rows), rejects)
			}
			if rejects[0].Reason != tc.want || rejects[0].FieldPath != tc.wantPath || rejects[0].Limit != tc.badVal {
				t.Fatalf("reject = %+v, want reason=%s path=%s limit=%d", rejects[0], tc.want, tc.wantPath, tc.badVal)
			}
		})
	}

	t.Run("max_attribute_key_bytes_zero_nested_map_key", func(t *testing.T) {
		lim := DefaultLimits()
		lim.MaxAttributeKeyBytes = 0
		td := ptrace.NewTraces()
		s := validSpan(td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty())
		// Outer empty key passes MaxAttributeKeyBytes=0; inner key
		// must still be caught by checkValueMode.
		s.Attributes().PutEmptyMap("").PutStr("k", "v")
		rows, rejects := SpanRows(td, Options{Limits: lim})
		if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonAttributeKeySize {
			t.Fatalf("rows=%d rejects=%+v, want 0 rows, 1 ReasonAttributeKeySize reject", len(rows), rejects)
		}
	})
}

func TestValueTypeBytesMaxValueBytes(t *testing.T) {
	const limit = 16
	atLimit := make([]byte, limit)
	overLimit := make([]byte, limit+1)

	cases := []struct {
		name     string
		wantPath string
		run      func(Limits, PayloadOffloader, []byte) ([]Row, []Rejection)
	}{
		{
			name:     "span_attribute_bytes",
			wantPath: "attributes",
			run: func(lim Limits, off PayloadOffloader, payload []byte) ([]Row, []Rejection) {
				td := ptrace.NewTraces()
				s := validSpan(td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty())
				s.Attributes().PutEmptyBytes("bin").FromRaw(payload)
				return SpanRows(td, Options{Limits: lim, PayloadOffloader: off})
			},
		},
		{
			name:     "span_nested_slice_bytes",
			wantPath: "attributes",
			run: func(lim Limits, off PayloadOffloader, payload []byte) ([]Row, []Rejection) {
				td := ptrace.NewTraces()
				s := validSpan(td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty())
				s.Attributes().PutEmptySlice("arr").AppendEmpty().SetEmptyBytes().FromRaw(payload)
				return SpanRows(td, Options{Limits: lim, PayloadOffloader: off})
			},
		},
		{
			name:     "span_nested_map_bytes",
			wantPath: "attributes",
			run: func(lim Limits, off PayloadOffloader, payload []byte) ([]Row, []Rejection) {
				td := ptrace.NewTraces()
				s := validSpan(td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty())
				s.Attributes().PutEmptyMap("m").PutEmptyBytes("bin").FromRaw(payload)
				return SpanRows(td, Options{Limits: lim, PayloadOffloader: off})
			},
		},
		{
			name:     "log_body_bytes",
			wantPath: "body",
			run: func(lim Limits, off PayloadOffloader, payload []byte) ([]Row, []Rejection) {
				ld := plog.NewLogs()
				lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
				lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
				lr.Body().SetEmptyBytes().FromRaw(payload)
				return LogRows(ld, Options{Limits: lim, PayloadOffloader: off})
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lim := DefaultLimits()
			lim.MaxValueBytes = limit

			rows, rejects := tc.run(lim, nil, atLimit)
			if len(rows) != 1 || len(rejects) != 0 {
				t.Fatalf("at-limit %s: rows=%d rejects=%+v, want 1 row, 0 rejects", tc.name, len(rows), rejects)
			}

			rows, rejects = tc.run(lim, nil, overLimit)
			wantRej := Rejection{Index: 0, Reason: ReasonValueSize, FieldPath: tc.wantPath, Limit: limit, Actual: limit + 1}
			if len(rows) != 0 || len(rejects) != 1 || rejects[0] != wantRej {
				t.Fatalf("over-limit %s: rows=%d rejects=%+v, want %+v", tc.name, len(rows), rejects, wantRej)
			}

			// With a no-op offloader, unoffloaded ValueTypeBytes
			// must be rejected post-offload.
			off := &countingOffloader{}
			rows, rejects = tc.run(lim, off, overLimit)
			if len(rows) != 0 || len(rejects) != 1 || rejects[0] != wantRej {
				t.Fatalf("post-offload %s: rows=%d rejects=%+v, want %+v", tc.name, len(rows), rejects, wantRej)
			}
			if got := off.calls.Load(); got != 1 {
				t.Fatalf("post-offload %s: offloader calls = %d, want 1", tc.name, got)
			}
		})
	}
}

func TestMultiByteUTF8ValueAndKeyLimits(t *testing.T) {
	const limit = 16
	// 5 runes (15 bytes <= 16) pass; 6 runes (18 bytes > 16) reject.
	fiveEuro := strings.Repeat("\u20ac", 5)
	sixEuro := strings.Repeat("\u20ac", 6)
	if rc := utf8.RuneCountInString(sixEuro); rc > limit || len(sixEuro) <= limit {
		t.Fatalf("test fixture precondition broken: runes=%d bytes=%d limit=%d", rc, len(sixEuro), limit)
	}

	lim := DefaultLimits()
	lim.MaxValueBytes = limit
	lim.MaxAttributeKeyBytes = limit

	t.Run("value_bytes_utf8", func(t *testing.T) {
		tdOK := ptrace.NewTraces()
		sOK := validSpan(tdOK.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty())
		sOK.SetName(fiveEuro)
		sOK.Attributes().PutStr("k", fiveEuro)
		if rows, rejects := SpanRows(tdOK, Options{Limits: lim}); len(rows) != 1 || len(rejects) != 0 {
			t.Fatalf("15-byte UTF-8 span: rows=%d rejects=%+v, want 1 row, 0 rejects", len(rows), rejects)
		}

		tdBad := ptrace.NewTraces()
		sBad := validSpan(tdBad.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty())
		sBad.SetName(sixEuro)
		rows, rejects := SpanRows(tdBad, Options{Limits: lim})
		want := Rejection{Index: 0, Reason: ReasonValueSize, FieldPath: "name", Limit: limit, Actual: len(sixEuro)}
		if len(rows) != 0 || len(rejects) != 1 || rejects[0] != want {
			t.Fatalf("18-byte UTF-8 span name: rows=%d rejects=%+v, want %+v", len(rows), rejects, want)
		}

		ldBad := plog.NewLogs()
		lr := ldBad.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		lr.Body().SetStr(sixEuro)
		rows, rejects = LogRows(ldBad, Options{Limits: lim})
		wantLog := Rejection{Index: 0, Reason: ReasonValueSize, FieldPath: "body", Limit: limit, Actual: len(sixEuro)}
		if len(rows) != 0 || len(rejects) != 1 || rejects[0] != wantLog {
			t.Fatalf("18-byte UTF-8 log body: rows=%d rejects=%+v, want %+v", len(rows), rejects, wantLog)
		}
	})

	t.Run("attribute_key_bytes_utf8", func(t *testing.T) {
		tdOK := ptrace.NewTraces()
		sOK := validSpan(tdOK.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty())
		sOK.Attributes().PutStr(fiveEuro, "v")
		if rows, rejects := SpanRows(tdOK, Options{Limits: lim}); len(rows) != 1 || len(rejects) != 0 {
			t.Fatalf("15-byte UTF-8 key: rows=%d rejects=%+v, want 1 row, 0 rejects", len(rows), rejects)
		}

		tdBad := ptrace.NewTraces()
		sBad := validSpan(tdBad.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty())
		sBad.Attributes().PutStr(sixEuro, "v")
		rows, rejects := SpanRows(tdBad, Options{Limits: lim})
		want := Rejection{Index: 0, Reason: ReasonAttributeKeySize, FieldPath: "attributes", Limit: limit, Actual: len(sixEuro)}
		if len(rows) != 0 || len(rejects) != 1 || rejects[0] != want {
			t.Fatalf("18-byte UTF-8 key: rows=%d rejects=%+v, want %+v", len(rows), rejects, want)
		}

		tdNestedOK := ptrace.NewTraces()
		sNestedOK := validSpan(tdNestedOK.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty())
		sNestedOK.Attributes().PutEmptyMap("m").PutStr(fiveEuro, "v")
		if rows, rejects := SpanRows(tdNestedOK, Options{Limits: lim}); len(rows) != 1 || len(rejects) != 0 {
			t.Fatalf("15-byte UTF-8 nested key: rows=%d rejects=%+v, want 1 row, 0 rejects", len(rows), rejects)
		}

		tdNestedBad := ptrace.NewTraces()
		sNestedBad := validSpan(tdNestedBad.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty())
		sNestedBad.Attributes().PutEmptyMap("m").PutStr(sixEuro, "v")
		rows, rejects = SpanRows(tdNestedBad, Options{Limits: lim})
		if len(rows) != 0 || len(rejects) != 1 || rejects[0] != want {
			t.Fatalf("18-byte UTF-8 nested key: rows=%d rejects=%+v, want %+v", len(rows), rejects, want)
		}
	})
}

func TestPreOffloadSpansRejectsTopLevelStringsWithoutUpload(t *testing.T) {
	const limit = 16
	over := strings.Repeat("x", limit+1)
	largeAttr := strings.Repeat("z", 1024)

	t.Run("all_spans_rejected_pre_offload_zero_uploads", func(t *testing.T) {
		td := ptrace.NewTraces()
		spans := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans()

		s0 := validSpan(spans.AppendEmpty())
		s0.SetName(over)
		s0.Attributes().PutStr("large", largeAttr)

		s1 := validSpan(spans.AppendEmpty())
		s1.Status().SetMessage(over)
		s1.Attributes().PutStr("large", largeAttr)

		s2 := validSpan(spans.AppendEmpty())
		ev := s2.Events().AppendEmpty()
		ev.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		ev.SetName(over)
		s2.Attributes().PutStr("large", largeAttr)

		lim := DefaultLimits()
		lim.MaxValueBytes = limit
		off := &concurrentCountingOffloader{concurrency: 4}
		rows, rejects := SpanRows(td, Options{Limits: lim, PayloadOffloader: off})
		if len(rows) != 0 || len(rejects) != 3 {
			t.Fatalf("rows=%d rejects=%+v, want 0 rows, 3 rejects", len(rows), rejects)
		}
		if got := off.calls.Load(); got != 0 {
			t.Fatalf("preOffloadSpans invoked PayloadOffloader %d times, want 0", got)
		}
		wantPaths := []string{"name", "status.message", "events.name"}
		for i, wantPath := range wantPaths {
			if rejects[i].Index != i || rejects[i].Reason != ReasonValueSize || rejects[i].FieldPath != wantPath {
				t.Errorf("reject[%d] = %+v, want Index=%d ReasonValueSize Path=%s", i, rejects[i], i, wantPath)
			}
		}
	})

	t.Run("mixed_batch_uploads_only_valid_spans", func(t *testing.T) {
		td := ptrace.NewTraces()
		spans := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans()

		s0 := validSpan(spans.AppendEmpty())
		s0.SetName(over)
		s0.Attributes().PutStr("large", largeAttr)

		s1 := validSpan(spans.AppendEmpty())
		s1.SetName("ok")
		s1.Attributes().PutStr("ok_attr", "v")

		s2 := validSpan(spans.AppendEmpty())
		s2.Status().SetMessage(over)
		s2.Attributes().PutStr("large", largeAttr)

		lim := DefaultLimits()
		lim.MaxValueBytes = limit
		off := &concurrentCountingOffloader{concurrency: 4}
		rows, rejects := SpanRows(td, Options{Limits: lim, PayloadOffloader: off})
		if len(rows) != 1 || len(rejects) != 2 {
			t.Fatalf("rows=%d rejects=%+v, want 1 row, 2 rejects", len(rows), rejects)
		}
		if got := off.calls.Load(); got != 1 {
			t.Fatalf("preOffloadSpans invoked PayloadOffloader %d times, want 1", got)
		}
	})
}

func TestExpHistogramCollectionSizePrecedesInt64Overflow(t *testing.T) {
	const limit = 3
	overUint64 := uint64(math.MaxInt64) + 1

	for _, tc := range []struct {
		name     string
		wantPath string
		setPos   bool
	}{
		{name: "exp_positive", wantPath: "exp_positive.bucket_counts", setPos: true},
		{name: "exp_negative", wantPath: "exp_negative.bucket_counts", setPos: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			build := func(buckets []uint64) pmetric.Metrics {
				md := pmetric.NewMetrics()
				m := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
				m.SetName("exp.overflow")
				dp := m.SetEmptyExponentialHistogram().DataPoints().AppendEmpty()
				dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
				dp.SetCount(1)
				if tc.setPos {
					dp.Positive().BucketCounts().FromRaw(buckets)
				} else {
					dp.Negative().BucketCounts().FromRaw(buckets)
				}
				return md
			}

			lim := DefaultLimits()
			lim.MaxCollectionSize = limit

			// Over limit + overflowing uint64 element must report
			// COLLECTION_SIZE before the int64 overflow walk.
			rows, rejects := MetricRows(build([]uint64{1, 2, 3, overUint64}), Options{Limits: lim})
			wantColl := Rejection{Index: 0, Reason: ReasonCollectionSize, FieldPath: tc.wantPath, Limit: limit, Actual: limit + 1}
			if len(rows) != 0 || len(rejects) != 1 || rejects[0] != wantColl {
				t.Fatalf("over-limit+overflow: rows=%d rejects=%+v, want %+v", len(rows), rejects, wantColl)
			}

			// Within limit, overflowing element reports
			// ReasonSerialization with matching bucket_counts path.
			rows, rejects = MetricRows(build([]uint64{1, overUint64}), Options{Limits: lim})
			wantSer := Rejection{Index: 0, Reason: ReasonSerialization, FieldPath: tc.wantPath}
			if len(rows) != 0 || len(rejects) != 1 || rejects[0] != wantSer {
				t.Fatalf("within-limit overflow: rows=%d rejects=%+v, want %+v", len(rows), rejects, wantSer)
			}
		})
	}
}

func TestExplicitHistogramCollectionSizePrecedesInt64Overflow(t *testing.T) {
	const limit = 3
	overUint64 := uint64(math.MaxInt64) + 1

	build := func(bounds []float64, counts []uint64) pmetric.Metrics {
		md := pmetric.NewMetrics()
		m := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		m.SetName("hist.overflow")
		dp := m.SetEmptyHistogram().DataPoints().AppendEmpty()
		dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		dp.SetCount(1)
		dp.ExplicitBounds().FromRaw(bounds)
		dp.BucketCounts().FromRaw(counts)
		return md
	}

	lim := DefaultLimits()
	lim.MaxCollectionSize = limit

	t.Run("bucket_counts_over_limit_with_overflow", func(t *testing.T) {
		rows, rejects := MetricRows(build([]float64{1, 2}, []uint64{1, 2, 3, overUint64}), Options{Limits: lim})
		want := Rejection{Index: 0, Reason: ReasonCollectionSize, FieldPath: "bucket_counts", Limit: limit, Actual: limit + 1}
		if len(rows) != 0 || len(rejects) != 1 || rejects[0] != want {
			t.Fatalf("rows=%d rejects=%+v, want %+v", len(rows), rejects, want)
		}
	})

	t.Run("explicit_bounds_over_limit_with_overflow_in_counts", func(t *testing.T) {
		rows, rejects := MetricRows(build([]float64{1, 2, 3, 4}, []uint64{overUint64}), Options{Limits: lim})
		want := Rejection{Index: 0, Reason: ReasonCollectionSize, FieldPath: "explicit_bounds", Limit: limit, Actual: limit + 1}
		if len(rows) != 0 || len(rejects) != 1 || rejects[0] != want {
			t.Fatalf("rows=%d rejects=%+v, want %+v", len(rows), rejects, want)
		}
	})

	t.Run("within_limit_overflow_reports_serialization", func(t *testing.T) {
		rows, rejects := MetricRows(build([]float64{1}, []uint64{1, overUint64}), Options{Limits: lim})
		want := Rejection{Index: 0, Reason: ReasonSerialization, FieldPath: "bucket_counts"}
		if len(rows) != 0 || len(rejects) != 1 || rejects[0] != want {
			t.Fatalf("rows=%d rejects=%+v, want %+v", len(rows), rejects, want)
		}
	})
}

func TestStructuralLimitsPrecedeTopLevelStringValueSize(t *testing.T) {
	const (
		valLim  = 16
		collLim = 2
	)
	overStr := strings.Repeat("x", valLim+1)

	t.Run("span_event_and_link_counts_precede_span_strings", func(t *testing.T) {
		lim := DefaultLimits()
		lim.MaxValueBytes = valLim
		lim.MaxEventCount = 1
		lim.MaxLinkCount = 1
		lim.MaxAttributeCount = 1

		cases := []struct {
			name     string
			build    func(ptrace.Span)
			want     Reason
			wantPath string
		}{
			{
				name: "event_count_over_span_name",
				build: func(s ptrace.Span) {
					s.SetName(overStr)
					s.Events().AppendEmpty()
					s.Events().AppendEmpty()
				},
				want:     ReasonEventCount,
				wantPath: "events",
			},
			{
				name: "link_count_over_status_message",
				build: func(s ptrace.Span) {
					s.Status().SetMessage(overStr)
					s.Links().AppendEmpty()
					s.Links().AppendEmpty()
				},
				want:     ReasonLinkCount,
				wantPath: "links",
			},
			{
				name: "event_attr_count_over_event_name",
				build: func(s ptrace.Span) {
					ev := s.Events().AppendEmpty()
					ev.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
					ev.SetName(overStr)
					ev.Attributes().PutStr("a", "1")
					ev.Attributes().PutStr("b", "2")
				},
				want:     ReasonAttributeCount,
				wantPath: "events.attributes",
			},
			{
				name: "links_attr_count_over_span_name",
				build: func(s ptrace.Span) {
					s.SetName(overStr)
					lk := s.Links().AppendEmpty()
					lk.Attributes().PutStr("a", "1")
					lk.Attributes().PutStr("b", "2")
				},
				want:     ReasonAttributeCount,
				wantPath: "links.attributes",
			},
			{
				name: "links_attr_count_over_status_message",
				build: func(s ptrace.Span) {
					s.Status().SetMessage(overStr)
					lk := s.Links().AppendEmpty()
					lk.Attributes().PutStr("a", "1")
					lk.Attributes().PutStr("b", "2")
				},
				want:     ReasonAttributeCount,
				wantPath: "links.attributes",
			},
			{
				name: "links_attr_count_over_event_name",
				build: func(s ptrace.Span) {
					ev := s.Events().AppendEmpty()
					ev.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
					ev.SetName(overStr)
					lk := s.Links().AppendEmpty()
					lk.Attributes().PutStr("a", "1")
					lk.Attributes().PutStr("b", "2")
				},
				want:     ReasonAttributeCount,
				wantPath: "links.attributes",
			},
			{
				name: "event_timestamp_overflow_over_span_name",
				build: func(s ptrace.Span) {
					s.SetName(overStr)
					ev := s.Events().AppendEmpty()
					ev.SetTimestamp(pcommon.Timestamp(uint64(math.MaxInt64) + 1))
				},
				want:     ReasonTimestampOverflow,
				wantPath: "events.time_unix_nano",
			},
			{
				name: "event_timestamp_overflow_over_status_message",
				build: func(s ptrace.Span) {
					s.Status().SetMessage(overStr)
					ev := s.Events().AppendEmpty()
					ev.SetTimestamp(pcommon.Timestamp(uint64(math.MaxInt64) + 1))
				},
				want:     ReasonTimestampOverflow,
				wantPath: "events.time_unix_nano",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				td := ptrace.NewTraces()
				s := validSpan(td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty())
				tc.build(s)
				rows, rejects := SpanRows(td, Options{Limits: lim})
				if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != tc.want || rejects[0].FieldPath != tc.wantPath {
					t.Fatalf("no-offload rows=%d rejects=%+v, want reason=%s path=%s", len(rows), rejects, tc.want, tc.wantPath)
				}
				off := &countingOffloader{}
				rows, rejects = SpanRows(td, Options{Limits: lim, PayloadOffloader: off})
				if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != tc.want || rejects[0].FieldPath != tc.wantPath {
					t.Fatalf("with-offload rows=%d rejects=%+v, want reason=%s path=%s", len(rows), rejects, tc.want, tc.wantPath)
				}
				if got := off.calls.Load(); got != 0 {
					t.Fatalf("offloader calls = %d, want 0", got)
				}
			})
		}
	})

	t.Run("metric_structural_limits_precede_metric_strings", func(t *testing.T) {
		lim := DefaultLimits()
		lim.MaxValueBytes = valLim
		lim.MaxAttributeCount = 1
		lim.MaxEventCount = 1
		lim.MaxCollectionSize = collLim

		t.Run("attribute_count_over_metric_name", func(t *testing.T) {
			md := newValidGaugeMetric(overStr, "ok", "1")
			dp := md.ResourceMetrics().At(0).ScopeMetrics().At(0).Metrics().At(0).Gauge().DataPoints().At(0)
			dp.Attributes().PutStr("a", "1")
			dp.Attributes().PutStr("b", "2")

			rows, rejects := MetricRows(md, Options{Limits: lim})
			if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonAttributeCount || rejects[0].FieldPath != "attributes" {
				t.Fatalf("rows=%d rejects=%+v, want ReasonAttributeCount(attributes)", len(rows), rejects)
			}
		})

		t.Run("exemplar_count_over_metric_description", func(t *testing.T) {
			md := newValidGaugeMetric("ok", overStr, "1")
			dp := md.ResourceMetrics().At(0).ScopeMetrics().At(0).Metrics().At(0).Gauge().DataPoints().At(0)
			dp.Exemplars().AppendEmpty()
			dp.Exemplars().AppendEmpty()

			rows, rejects := MetricRows(md, Options{Limits: lim})
			if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonEventCount || rejects[0].FieldPath != "exemplars" {
				t.Fatalf("rows=%d rejects=%+v, want ReasonEventCount(exemplars)", len(rows), rejects)
			}
		})

		t.Run("explicit_bounds_collection_size_over_metric_unit", func(t *testing.T) {
			md := pmetric.NewMetrics()
			m := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
			m.SetName("hist")
			m.SetUnit(overStr)
			dp := m.SetEmptyHistogram().DataPoints().AppendEmpty()
			dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
			dp.SetCount(1)
			dp.ExplicitBounds().FromRaw([]float64{1, 2, 3})
			dp.BucketCounts().FromRaw([]uint64{1})

			rows, rejects := MetricRows(md, Options{Limits: lim})
			if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonCollectionSize || rejects[0].FieldPath != "explicit_bounds" {
				t.Fatalf("rows=%d rejects=%+v, want ReasonCollectionSize(explicit_bounds)", len(rows), rejects)
			}
		})

		t.Run("exp_positive_collection_size_over_metric_strings", func(t *testing.T) {
			md := pmetric.NewMetrics()
			m := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
			m.SetName(overStr)
			m.SetDescription(overStr)
			m.SetUnit(overStr)
			dp := m.SetEmptyExponentialHistogram().DataPoints().AppendEmpty()
			dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
			dp.SetCount(1)
			dp.Positive().BucketCounts().FromRaw([]uint64{1, 2, 3})

			rows, rejects := MetricRows(md, Options{Limits: lim})
			if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonCollectionSize || rejects[0].FieldPath != "exp_positive.bucket_counts" {
				t.Fatalf("rows=%d rejects=%+v, want ReasonCollectionSize(exp_positive.bucket_counts)", len(rows), rejects)
			}
		})

		t.Run("summary_quantiles_collection_size_over_metric_strings", func(t *testing.T) {
			md := pmetric.NewMetrics()
			m := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
			m.SetName(overStr)
			m.SetDescription(overStr)
			m.SetUnit(overStr)
			dp := m.SetEmptySummary().DataPoints().AppendEmpty()
			dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
			dp.SetCount(1)
			for i := range 3 {
				qv := dp.QuantileValues().AppendEmpty()
				qv.SetQuantile(float64(i) * 0.25)
				qv.SetValue(float64(i))
			}

			rows, rejects := MetricRows(md, Options{Limits: lim})
			if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonCollectionSize || rejects[0].FieldPath != "summary_quantiles" {
				t.Fatalf("rows=%d rejects=%+v, want ReasonCollectionSize(summary_quantiles)", len(rows), rejects)
			}
		})
	})
}

type limitsMetricCountingSink struct {
	resCalls    atomic.Int64
	scopeCalls  atomic.Int64
	recordCalls atomic.Int64
}

func (s *limitsMetricCountingSink) EncodeMetricResource(_ pcommon.Map, _ uint32) []byte {
	s.resCalls.Add(1)
	return []byte("res")
}

func (s *limitsMetricCountingSink) EncodeMetricScope(_, _ string, _ pcommon.Map, _ uint32) []byte {
	s.scopeCalls.Add(1)
	return []byte("scope")
}

func (s *limitsMetricCountingSink) EncodeMetricWire(in *MetricWireInput, _ int) ([]byte, int, bool) {
	s.recordCalls.Add(1)
	return append([]byte{}, in.ResourceWire...), len(in.ResourceWire), false
}

func populateInvalidEnvelopeMap(m pcommon.Map, reason Reason, lim Limits) {
	switch reason {
	case ReasonAttributeCount:
		for i := 0; i <= lim.MaxAttributeCount; i++ {
			m.PutInt(strings.Repeat("k", i+1), int64(i))
		}
	case ReasonAttributeKeySize:
		m.PutStr(strings.Repeat("k", lim.MaxAttributeKeyBytes+1), "ok")
	case ReasonCollectionSize:
		sl := m.PutEmptySlice("arr")
		for i := 0; i <= lim.MaxCollectionSize; i++ {
			sl.AppendEmpty().SetInt(int64(i))
		}
	case ReasonValueSize:
		m.PutStr("big", strings.Repeat("v", lim.MaxValueBytes+1))
	case ReasonNestingDepth:
		cur := m
		for d := 1; d <= lim.MaxNestingDepth; d++ {
			cur = cur.PutEmptyMap("n")
		}
		cur.PutStr("leaf", "x")
	}
}

func TestEnvelopeLimitsValidatedOnceBeforeEncodeAndHash(t *testing.T) {
	const numRecords = 100
	lim := Limits{
		MaxAttributeCount:    3,
		MaxEventCount:        4,
		MaxLinkCount:         4,
		MaxNestingDepth:      3,
		MaxCollectionSize:    3,
		MaxAttributeKeyBytes: 12,
		MaxValueBytes:        20,
	}

	reasons := []Reason{
		ReasonAttributeCount,
		ReasonAttributeKeySize,
		ReasonCollectionSize,
		ReasonValueSize,
		ReasonNestingDepth,
	}

	for _, target := range []struct {
		fieldPath  string
		wantChecks int64
	}{
		{fieldPath: "resource.attributes", wantChecks: 1},
		{fieldPath: "instrumentation_scope.attributes", wantChecks: 2},
	} {
		for _, reason := range reasons {
			t.Run("spans_"+target.fieldPath+"_"+string(reason), func(t *testing.T) {
				td := ptrace.NewTraces()
				rs := td.ResourceSpans().AppendEmpty()
				rs.Resource().Attributes().PutStr("service.name", "svc")
				ss := rs.ScopeSpans().AppendEmpty()
				ss.Scope().SetName("tracer")
				if target.fieldPath == "resource.attributes" {
					rs.Resource().Attributes().Clear()
					populateInvalidEnvelopeMap(rs.Resource().Attributes(), reason, lim)
				} else {
					populateInvalidEnvelopeMap(ss.Scope().Attributes(), reason, lim)
				}
				for i := range numRecords {
					sp := validSpan(ss.Spans().AppendEmpty())
					sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, byte(i + 1)})
				}

				for _, mode := range []string{"rows", "stream"} {
					var resEnc, scopeEnc, recEnc, shaCalls, envChecks atomic.Int64
					opts := Options{
						Limits:                lim,
						Now:                   testOpts().Now,
						Contract:              schema.ContractV1Candidate,
						SynthesizeInsertID:    true,
						onEncodeResource:      func() { resEnc.Add(1) },
						onEncodeScope:         func() { scopeEnc.Add(1) },
						onEncodeRecord:        func() { recEnc.Add(1) },
						onSHA256:              func() { shaCalls.Add(1) },
						onCheckEnvelopeLimits: func() { envChecks.Add(1) },
					}
					var rejects []Rejection
					if mode == "rows" {
						rows, rej := SpanRows(td, opts)
						if len(rows) != 0 {
							t.Fatalf("SpanRows len(rows) = %d, want 0", len(rows))
						}
						rejects = rej
					} else {
						sink := &stubCountingSink{}
						enc, kept, rej, drops := StreamSpanRows(td, opts, 0, sink)
						if len(enc) != 0 || len(kept) != 0 || len(drops) != 0 {
							t.Fatalf("StreamSpanRows = (enc=%d, kept=%d, drops=%d), want all 0", len(enc), len(kept), len(drops))
						}
						if sink.resCalls.Load() != 0 || sink.scopeCalls.Load() != 0 || sink.recordCalls.Load() != 0 {
							t.Fatalf("StreamSpanRows sink calls = (res=%d, scope=%d, rec=%d), want all 0",
								sink.resCalls.Load(), sink.scopeCalls.Load(), sink.recordCalls.Load())
						}
						rejects = rej
					}
					if len(rejects) != numRecords {
						t.Fatalf("%s len(rejects) = %d, want %d", mode, len(rejects), numRecords)
					}
					for i, r := range rejects {
						if r.Index != i || r.Reason != reason || r.FieldPath != target.fieldPath {
							t.Fatalf("%s rejects[%d] = %+v, want Index=%d Reason=%s FieldPath=%s",
								mode, i, r, i, reason, target.fieldPath)
						}
					}
					if resEnc.Load() != 0 || scopeEnc.Load() != 0 || recEnc.Load() != 0 || shaCalls.Load() != 0 {
						t.Fatalf("%s hooks = (res=%d, scope=%d, rec=%d, sha=%d), want all 0",
							mode, resEnc.Load(), scopeEnc.Load(), recEnc.Load(), shaCalls.Load())
					}
					if envChecks.Load() != target.wantChecks {
						t.Fatalf("%s onCheckEnvelopeLimits = %d, want %d (1 per evaluated envelope)",
							mode, envChecks.Load(), target.wantChecks)
					}
				}
			})

			t.Run("logs_"+target.fieldPath+"_"+string(reason), func(t *testing.T) {
				ld := plog.NewLogs()
				rl := ld.ResourceLogs().AppendEmpty()
				rl.Resource().Attributes().PutStr("service.name", "svc")
				sl := rl.ScopeLogs().AppendEmpty()
				sl.Scope().SetName("logger")
				if target.fieldPath == "resource.attributes" {
					rl.Resource().Attributes().Clear()
					populateInvalidEnvelopeMap(rl.Resource().Attributes(), reason, lim)
				} else {
					populateInvalidEnvelopeMap(sl.Scope().Attributes(), reason, lim)
				}
				for i := range numRecords {
					lr := sl.LogRecords().AppendEmpty()
					lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000 + int64(i)))
					lr.Body().SetStr("ok")
				}

				for _, mode := range []string{"rows", "stream"} {
					var resEnc, scopeEnc, recEnc, shaCalls, envChecks atomic.Int64
					opts := Options{
						Limits:                lim,
						Now:                   testOpts().Now,
						Contract:              schema.ContractV1Candidate,
						SynthesizeInsertID:    true,
						onEncodeResource:      func() { resEnc.Add(1) },
						onEncodeScope:         func() { scopeEnc.Add(1) },
						onEncodeRecord:        func() { recEnc.Add(1) },
						onSHA256:              func() { shaCalls.Add(1) },
						onCheckEnvelopeLimits: func() { envChecks.Add(1) },
					}
					var rejects []Rejection
					if mode == "rows" {
						rows, rej := LogRows(ld, opts)
						if len(rows) != 0 {
							t.Fatalf("LogRows len(rows) = %d, want 0", len(rows))
						}
						rejects = rej
					} else {
						sink := &stubCountingSink{}
						enc, kept, rej, drops := StreamLogRows(ld, opts, 0, sink)
						if len(enc) != 0 || len(kept) != 0 || len(drops) != 0 {
							t.Fatalf("StreamLogRows = (enc=%d, kept=%d, drops=%d), want all 0", len(enc), len(kept), len(drops))
						}
						if sink.resCalls.Load() != 0 || sink.scopeCalls.Load() != 0 || sink.recordCalls.Load() != 0 {
							t.Fatalf("StreamLogRows sink calls = (res=%d, scope=%d, rec=%d), want all 0",
								sink.resCalls.Load(), sink.scopeCalls.Load(), sink.recordCalls.Load())
						}
						rejects = rej
					}
					if len(rejects) != numRecords {
						t.Fatalf("%s len(rejects) = %d, want %d", mode, len(rejects), numRecords)
					}
					for i, r := range rejects {
						if r.Index != i || r.Reason != reason || r.FieldPath != target.fieldPath {
							t.Fatalf("%s rejects[%d] = %+v, want Index=%d Reason=%s FieldPath=%s",
								mode, i, r, i, reason, target.fieldPath)
						}
					}
					if resEnc.Load() != 0 || scopeEnc.Load() != 0 || recEnc.Load() != 0 || shaCalls.Load() != 0 {
						t.Fatalf("%s hooks = (res=%d, scope=%d, rec=%d, sha=%d), want all 0",
							mode, resEnc.Load(), scopeEnc.Load(), recEnc.Load(), shaCalls.Load())
					}
					if envChecks.Load() != target.wantChecks {
						t.Fatalf("%s onCheckEnvelopeLimits = %d, want %d (1 per evaluated envelope)",
							mode, envChecks.Load(), target.wantChecks)
					}
				}
			})
		}
	}

	for _, target := range []struct {
		fieldPath  string
		wantChecks int64
	}{
		{fieldPath: "resource.attributes", wantChecks: 1},
		{fieldPath: "instrumentation_scope.attributes", wantChecks: 2},
		{fieldPath: "metric_metadata", wantChecks: 3},
	} {
		for _, reason := range reasons {
			t.Run("metrics_"+target.fieldPath+"_"+string(reason), func(t *testing.T) {
				md := pmetric.NewMetrics()
				rm := md.ResourceMetrics().AppendEmpty()
				rm.Resource().Attributes().PutStr("service.name", "svc")
				sm := rm.ScopeMetrics().AppendEmpty()
				sm.Scope().SetName("meter")
				m := sm.Metrics().AppendEmpty()
				m.SetName("req.count")
				switch target.fieldPath {
				case "resource.attributes":
					rm.Resource().Attributes().Clear()
					populateInvalidEnvelopeMap(rm.Resource().Attributes(), reason, lim)
				case "instrumentation_scope.attributes":
					populateInvalidEnvelopeMap(sm.Scope().Attributes(), reason, lim)
				case "metric_metadata":
					populateInvalidEnvelopeMap(m.Metadata(), reason, lim)
				}
				dps := m.SetEmptyGauge().DataPoints()
				for i := range numRecords {
					dp := dps.AppendEmpty()
					dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000 + int64(i)))
					dp.SetIntValue(int64(i))
				}

				for _, mode := range []string{"rows", "stream"} {
					var resEnc, scopeEnc, recEnc, shaCalls, envChecks atomic.Int64
					opts := Options{
						Limits:                lim,
						Now:                   testOpts().Now,
						Contract:              schema.ContractV1Candidate,
						onEncodeResource:      func() { resEnc.Add(1) },
						onEncodeScope:         func() { scopeEnc.Add(1) },
						onEncodeRecord:        func() { recEnc.Add(1) },
						onSHA256:              func() { shaCalls.Add(1) },
						onCheckEnvelopeLimits: func() { envChecks.Add(1) },
					}
					var rejects []Rejection
					if mode == "rows" {
						rows, rej := MetricRows(md, opts)
						if len(rows) != 0 {
							t.Fatalf("MetricRows len(rows) = %d, want 0", len(rows))
						}
						rejects = rej
					} else {
						sink := &limitsMetricCountingSink{}
						enc, kept, rej, drops := StreamMetricRows(md, opts, 0, sink)
						if len(enc) != 0 || len(kept) != 0 || len(drops) != 0 {
							t.Fatalf("StreamMetricRows = (enc=%d, kept=%d, drops=%d), want all 0", len(enc), len(kept), len(drops))
						}
						if sink.resCalls.Load() != 0 || sink.scopeCalls.Load() != 0 || sink.recordCalls.Load() != 0 {
							t.Fatalf("StreamMetricRows sink calls = (res=%d, scope=%d, rec=%d), want all 0",
								sink.resCalls.Load(), sink.scopeCalls.Load(), sink.recordCalls.Load())
						}
						rejects = rej
					}
					if len(rejects) != numRecords {
						t.Fatalf("%s len(rejects) = %d, want %d", mode, len(rejects), numRecords)
					}
					for i, r := range rejects {
						if r.Index != i || r.Reason != reason || r.FieldPath != target.fieldPath {
							t.Fatalf("%s rejects[%d] = %+v, want Index=%d Reason=%s FieldPath=%s",
								mode, i, r, i, reason, target.fieldPath)
						}
					}
					if resEnc.Load() != 0 || scopeEnc.Load() != 0 || recEnc.Load() != 0 || shaCalls.Load() != 0 {
						t.Fatalf("%s hooks = (res=%d, scope=%d, rec=%d, sha=%d), want all 0",
							mode, resEnc.Load(), scopeEnc.Load(), recEnc.Load(), shaCalls.Load())
					}
					if envChecks.Load() != target.wantChecks {
						t.Fatalf("%s onCheckEnvelopeLimits = %d, want %d (1 per evaluated envelope)",
							mode, envChecks.Load(), target.wantChecks)
					}
				}
			})
		}
	}

	t.Run("metric_top_strings_cached_per_metric_skip_encode_and_hash", func(t *testing.T) {
		md := pmetric.NewMetrics()
		rm := md.ResourceMetrics().AppendEmpty()
		rm.Resource().Attributes().PutStr("service.name", "svc")
		sm := rm.ScopeMetrics().AppendEmpty()
		sm.Scope().SetName("meter")
		m := sm.Metrics().AppendEmpty()
		m.SetName("ok")
		m.SetDescription(strings.Repeat("d", lim.MaxValueBytes+1))
		dps := m.SetEmptyGauge().DataPoints()
		for i := range numRecords {
			dp := dps.AppendEmpty()
			dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000 + int64(i)))
			dp.SetIntValue(int64(i))
		}

		for _, mode := range []string{"rows", "stream"} {
			var resEnc, scopeEnc, recEnc, shaCalls, envChecks atomic.Int64
			opts := Options{
				Limits:                lim,
				Now:                   testOpts().Now,
				Contract:              schema.ContractV1Candidate,
				onEncodeResource:      func() { resEnc.Add(1) },
				onEncodeScope:         func() { scopeEnc.Add(1) },
				onEncodeRecord:        func() { recEnc.Add(1) },
				onSHA256:              func() { shaCalls.Add(1) },
				onCheckEnvelopeLimits: func() { envChecks.Add(1) },
			}
			var rejects []Rejection
			if mode == "rows" {
				rows, rej := MetricRows(md, opts)
				if len(rows) != 0 {
					t.Fatalf("MetricRows len(rows) = %d, want 0", len(rows))
				}
				rejects = rej
			} else {
				sink := &limitsMetricCountingSink{}
				enc, kept, rej, drops := StreamMetricRows(md, opts, 0, sink)
				if len(enc) != 0 || len(kept) != 0 || len(drops) != 0 {
					t.Fatalf("StreamMetricRows = (enc=%d, kept=%d, drops=%d), want all 0", len(enc), len(kept), len(drops))
				}
				rejects = rej
			}
			if len(rejects) != numRecords || rejects[0].Reason != ReasonValueSize || rejects[0].FieldPath != "metric_description" {
				t.Fatalf("%s rejects = %+v, want %d ReasonValueSize(metric_description)", mode, rejects, numRecords)
			}
			if resEnc.Load() != 0 || scopeEnc.Load() != 0 || recEnc.Load() != 0 || shaCalls.Load() != 0 {
				t.Fatalf("%s hooks = (res=%d, scope=%d, rec=%d, sha=%d), want all 0",
					mode, resEnc.Load(), scopeEnc.Load(), recEnc.Load(), shaCalls.Load())
			}
			if envChecks.Load() != 3 {
				t.Fatalf("%s onCheckEnvelopeLimits = %d, want 3", mode, envChecks.Load())
			}
		}
	})
}

func TestEnvelopeLimitsPreservesChildContractPrecedence(t *testing.T) {
	lim := tightLimits()

	t.Run("spans_child_contract_wins_over_invalid_resource_and_scope", func(t *testing.T) {
		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		populateInvalidEnvelopeMap(rs.Resource().Attributes(), ReasonAttributeCount, lim)
		ss := rs.ScopeSpans().AppendEmpty()
		populateInvalidEnvelopeMap(ss.Scope().Attributes(), ReasonAttributeKeySize, lim)

		// Child 0: missing trace_id (contract error must beat resource.attributes).
		sp0 := ss.Spans().AppendEmpty()
		sp0.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 8})
		sp0.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		sp0.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))

		// Child 1: missing end_time (contract error must beat resource.attributes).
		sp1 := validSpan(ss.Spans().AppendEmpty())
		sp1.SetEndTimestamp(0)

		// Child 2: valid span contract -> falls through to cached resource.attributes violation.
		validSpan(ss.Spans().AppendEmpty())

		opts := Options{Limits: lim, Now: testOpts().Now}
		rows, rejects := SpanRows(td, opts)
		if len(rows) != 0 || len(rejects) != 3 {
			t.Fatalf("SpanRows = (rows=%d, rejects=%+v), want 0 rows and 3 rejects", len(rows), rejects)
		}
		if rejects[0].Reason != ReasonInvalidID || rejects[0].FieldPath != "trace_id" {
			t.Fatalf("rejects[0] = %+v, want ReasonInvalidID(trace_id)", rejects[0])
		}
		if rejects[1].Reason != ReasonMissingTimestamp || rejects[1].FieldPath != "end_time" {
			t.Fatalf("rejects[1] = %+v, want ReasonMissingTimestamp(end_time)", rejects[1])
		}
		if rejects[2].Reason != ReasonAttributeCount || rejects[2].FieldPath != "resource.attributes" {
			t.Fatalf("rejects[2] = %+v, want ReasonAttributeCount(resource.attributes)", rejects[2])
		}

		sink := &stubCountingSink{}
		_, _, sRejects, _ := StreamSpanRows(td, opts, 0, sink)
		if len(sRejects) != 3 || sRejects[0] != rejects[0] || sRejects[1] != rejects[1] || sRejects[2] != rejects[2] {
			t.Fatalf("StreamSpanRows rejects = %+v, want %+v", sRejects, rejects)
		}
	})

	t.Run("logs_child_contract_wins_over_invalid_resource_and_scope", func(t *testing.T) {
		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		populateInvalidEnvelopeMap(rl.Resource().Attributes(), ReasonAttributeCount, lim)
		sl := rl.ScopeLogs().AppendEmpty()
		populateInvalidEnvelopeMap(sl.Scope().Attributes(), ReasonAttributeKeySize, lim)

		// Child 0: overflowing time_unix_nano (contract error must beat resource.attributes).
		lr0 := sl.LogRecords().AppendEmpty()
		lr0.SetTimestamp(pcommon.Timestamp(uint64(math.MaxInt64) + 1))

		// Child 1: valid log contract -> falls through to cached resource.attributes violation.
		lr1 := sl.LogRecords().AppendEmpty()
		lr1.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		lr1.Body().SetStr("ok")

		opts := Options{Limits: lim, Now: testOpts().Now}
		rows, rejects := LogRows(ld, opts)
		if len(rows) != 0 || len(rejects) != 2 {
			t.Fatalf("LogRows = (rows=%d, rejects=%+v), want 0 rows and 2 rejects", len(rows), rejects)
		}
		if rejects[0].Reason != ReasonTimestampOverflow || rejects[0].FieldPath != "time_unix_nano" {
			t.Fatalf("rejects[0] = %+v, want ReasonTimestampOverflow(time_unix_nano)", rejects[0])
		}
		if rejects[1].Reason != ReasonAttributeCount || rejects[1].FieldPath != "resource.attributes" {
			t.Fatalf("rejects[1] = %+v, want ReasonAttributeCount(resource.attributes)", rejects[1])
		}

		sink := &stubCountingSink{}
		_, _, sRejects, _ := StreamLogRows(ld, opts, 0, sink)
		if len(sRejects) != 2 || sRejects[0] != rejects[0] || sRejects[1] != rejects[1] {
			t.Fatalf("StreamLogRows rejects = %+v, want %+v", sRejects, rejects)
		}
	})

	t.Run("metrics_child_contract_wins_over_invalid_envelopes", func(t *testing.T) {
		md := pmetric.NewMetrics()
		rm := md.ResourceMetrics().AppendEmpty()
		populateInvalidEnvelopeMap(rm.Resource().Attributes(), ReasonAttributeCount, lim)
		sm := rm.ScopeMetrics().AppendEmpty()
		populateInvalidEnvelopeMap(sm.Scope().Attributes(), ReasonAttributeKeySize, lim)

		// Metric 0: empty metric_name -> ReasonInvalidID(metric_name).
		m0 := sm.Metrics().AppendEmpty()
		populateInvalidEnvelopeMap(m0.Metadata(), ReasonValueSize, lim)
		dp0 := m0.SetEmptyGauge().DataPoints().AppendEmpty()
		dp0.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))

		// Metric 1: valid metric_name, point 0 has timestamp==0 -> ReasonInvalidTimestamp(timestamp);
		// point 1 has valid timestamp -> ReasonAttributeCount(resource.attributes).
		m1 := sm.Metrics().AppendEmpty()
		m1.SetName("valid")
		dps := m1.SetEmptyGauge().DataPoints()
		dps.AppendEmpty().SetIntValue(1) // timestamp == 0
		dp2 := dps.AppendEmpty()
		dp2.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		dp2.SetIntValue(2)

		opts := Options{Limits: lim, Now: testOpts().Now}
		rows, rejects := MetricRows(md, opts)
		if len(rows) != 0 || len(rejects) != 3 {
			t.Fatalf("MetricRows = (rows=%d, rejects=%+v), want 0 rows and 3 rejects", len(rows), rejects)
		}
		if rejects[0].Reason != ReasonInvalidID || rejects[0].FieldPath != "metric_name" {
			t.Fatalf("rejects[0] = %+v, want ReasonInvalidID(metric_name)", rejects[0])
		}
		if rejects[1].Reason != ReasonMissingTimestamp || rejects[1].FieldPath != "timestamp" {
			t.Fatalf("rejects[1] = %+v, want ReasonMissingTimestamp(timestamp)", rejects[1])
		}
		if rejects[2].Reason != ReasonAttributeCount || rejects[2].FieldPath != "resource.attributes" {
			t.Fatalf("rejects[2] = %+v, want ReasonAttributeCount(resource.attributes)", rejects[2])
		}

		sink := &limitsMetricCountingSink{}
		_, _, sRejects, _ := StreamMetricRows(md, opts, 0, sink)
		if len(sRejects) != 3 || sRejects[0] != rejects[0] || sRejects[1] != rejects[1] || sRejects[2] != rejects[2] {
			t.Fatalf("StreamMetricRows rejects = %+v, want %+v", sRejects, rejects)
		}
	})
}

func TestSanitizedUTF8LenMatchesToValidUTF8(t *testing.T) {
	cases := []string{
		"",
		"ascii-only",
		"valid-\u00e9-\u4e2d-\U0001f680",
		"\xff",
		"\xff\xfe",
		"\xff\xfe\xfd\xfc",
		"\xffa",
		"a\xff",
		"a\xffb\xfe\xfdc",
		"\xc0\xaf",
		"\xe0\x80\xaf",
		"\xf0\x80\x80\xaf",
		"\xed\xa0\x80",
		"\xc2\x7f",
		"\xe2\x82",
		"\xe2\x82a",
		"\xf0\x9f\x98",
		"\xf0\x9f\x98\x80\xff\xf0\x9f",
		strings.Repeat("\xffa", 64),
		strings.Repeat("\xff\xfe\xfd", 64),
	}
	for _, s := range cases {
		want := len(strings.ToValidUTF8(s, "\uFFFD"))
		if got := sanitizedUTF8Len(s); got != want {
			t.Fatalf("sanitizedUTF8Len(%q) = %d, want %d", s, got, want)
		}
	}

	// Exhaustive 2-byte and representative 3-byte edge combinations.
	buf := make([]byte, 3)
	edgeBytes := []byte{0x00, 0x41, 0x7f, 0x80, 0xbf, 0xc0, 0xc2, 0xe0, 0xe2, 0xed, 0xf0, 0xf4, 0xf5, 0xfe, 0xff}
	for _, b0 := range edgeBytes {
		for _, b1 := range edgeBytes {
			s2 := string([]byte{b0, b1})
			if got, want := sanitizedUTF8Len(s2), len(strings.ToValidUTF8(s2, "\uFFFD")); got != want {
				t.Fatalf("sanitizedUTF8Len(%x) = %d, want %d", s2, got, want)
			}
			for _, b2 := range edgeBytes {
				buf[0], buf[1], buf[2] = b0, b1, b2
				s3 := string(buf)
				if got, want := sanitizedUTF8Len(s3), len(strings.ToValidUTF8(s3, "\uFFFD")); got != want {
					t.Fatalf("sanitizedUTF8Len(%x) = %d, want %d", s3, got, want)
				}
			}
		}
	}

	// Zero heap allocations for both valid and invalid UTF-8 inputs.
	validSample := strings.Repeat("hello-\u00e9", 64)
	invalidSample := strings.Repeat("\xffa\xfe\xfd", 64)
	if allocs := testing.AllocsPerRun(100, func() { _ = sanitizedUTF8Len(validSample) }); allocs != 0 {
		t.Fatalf("sanitizedUTF8Len(valid) allocs = %v, want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(100, func() { _ = sanitizedUTF8Len(invalidSample) }); allocs != 0 {
		t.Fatalf("sanitizedUTF8Len(invalid) allocs = %v, want 0", allocs)
	}
}

// Regression test closing invalid UTF-8 U+FFFD byte-expansion bypasses and
// OnOversizeReject vs OnOversizeTruncate policy inversions across all signals.
func TestInvalidUTF8ExpansionLimitsAndPolicyParity(t *testing.T) {
	t.Run("metric_name_single_invalid_byte_at_limit_2_rejected_under_both_policies", func(t *testing.T) {
		md := pmetric.NewMetrics()
		m := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		m.SetName("\xff")
		dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
		dp.SetTimestamp(1_700_000_000_000_000_000)
		dp.SetIntValue(1)

		for _, policy := range []string{OnOversizeReject, OnOversizeTruncate} {
			t.Run(policy, func(t *testing.T) {
				opts := Options{
					Limits: Limits{
						MaxAttributeCount:    DefaultLimits().MaxAttributeCount,
						MaxEventCount:        DefaultLimits().MaxEventCount,
						MaxLinkCount:         DefaultLimits().MaxLinkCount,
						MaxNestingDepth:      DefaultLimits().MaxNestingDepth,
						MaxCollectionSize:    DefaultLimits().MaxCollectionSize,
						MaxAttributeKeyBytes: DefaultLimits().MaxAttributeKeyBytes,
						MaxValueBytes:        2,
						OnOversize:           policy,
					},
					Now: testOpts().Now,
				}
				rows, rejects := MetricRows(md, opts)
				if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonValueSize || rejects[0].FieldPath != "metric_name" || rejects[0].Limit != 2 || rejects[0].Actual != 3 {
					t.Fatalf("MetricRows(%s) = (rows=%d, rej=%+v), want ReasonValueSize(metric_name, 2, 3)", policy, len(rows), rejects)
				}
				sink := &limitsMetricCountingSink{}
				enc, kept, sRej, drops := StreamMetricRows(md, opts, 1<<20, sink)
				if len(enc) != 0 || len(kept) != 0 || len(drops) != 0 || len(sRej) != 1 || sRej[0] != rejects[0] {
					t.Fatalf("StreamMetricRows(%s) = (enc=%d, kept=%v, rej=%+v, drops=%+v), want %+v", policy, len(enc), kept, sRej, drops, rejects)
				}
			})
		}
	})

	t.Run("default_value_limit_rejects_2x_utf8_expansion_across_all_signals", func(t *testing.T) {
		// 131072 * 2 = 262144 raw bytes == DefaultLimits().MaxValueBytes,
		// expanding to 131072 * 4 = 524288 sanitized UTF-8 bytes after ToValidUTF8.
		payload := strings.Repeat("\xffa", DefaultLimits().MaxValueBytes/2)
		if len(payload) != DefaultLimits().MaxValueBytes {
			t.Fatalf("raw payload len = %d, want %d", len(payload), DefaultLimits().MaxValueBytes)
		}
		wantActual := DefaultLimits().MaxValueBytes * 2
		opts := Options{Limits: DefaultLimits(), Now: testOpts().Now}

		// Traces.
		td := ptrace.NewTraces()
		sp := validSpan(td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty())
		sp.Attributes().PutStr("k", payload)
		sRows, sRej := SpanRows(td, opts)
		if len(sRows) != 0 || len(sRej) != 1 || sRej[0].Reason != ReasonValueSize || sRej[0].Actual != wantActual {
			t.Fatalf("SpanRows = (rows=%d, rej=%+v), want ReasonValueSize actual=%d", len(sRows), sRej, wantActual)
		}
		_, _, stRej, _ := StreamSpanRows(td, opts, 1<<20, &stubCountingSink{})
		if len(stRej) != 1 || stRej[0] != sRej[0] {
			t.Fatalf("StreamSpanRows rejects = %+v, want %+v", stRej, sRej)
		}

		// Logs.
		ld := plog.NewLogs()
		lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(1_700_000_000_000_000_000)
		lr.Body().SetStr(payload)
		lRows, lRej := LogRows(ld, opts)
		if len(lRows) != 0 || len(lRej) != 1 || lRej[0].Reason != ReasonValueSize || lRej[0].Actual != wantActual {
			t.Fatalf("LogRows = (rows=%d, rej=%+v), want ReasonValueSize actual=%d", len(lRows), lRej, wantActual)
		}
		_, _, slRej, _ := StreamLogRows(ld, opts, 1<<20, &stubCountingSink{})
		if len(slRej) != 1 || slRej[0] != lRej[0] {
			t.Fatalf("StreamLogRows rejects = %+v, want %+v", slRej, lRej)
		}

		// Metrics.
		md := pmetric.NewMetrics()
		m := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		m.SetName("m")
		dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
		dp.SetTimestamp(1_700_000_000_000_000_000)
		dp.Attributes().PutStr("k", payload)
		mRows, mRej := MetricRows(md, opts)
		if len(mRows) != 0 || len(mRej) != 1 || mRej[0].Reason != ReasonValueSize || mRej[0].Actual != wantActual {
			t.Fatalf("MetricRows = (rows=%d, rej=%+v), want ReasonValueSize actual=%d", len(mRows), mRej, wantActual)
		}
		_, _, smRej, _ := StreamMetricRows(md, opts, 1<<20, &limitsMetricCountingSink{})
		if len(smRej) != 1 || smRej[0] != mRej[0] {
			t.Fatalf("StreamMetricRows rejects = %+v, want %+v", smRej, mRej)
		}
	})

	t.Run("attribute_key_utf8_expansion_rejected_top_level_and_nested_under_both_policies", func(t *testing.T) {
		// Raw 4 bytes -> sanitized 8 bytes ("\uFFFDa\uFFFDa") > MaxAttributeKeyBytes=4.
		key := "\xffa\xffa"
		for _, policy := range []string{OnOversizeReject, OnOversizeTruncate} {
			for _, nested := range []bool{false, true} {
				name := policy + "_top"
				if nested {
					name = policy + "_nested"
				}
				t.Run(name, func(t *testing.T) {
					lim := DefaultLimits()
					lim.MaxAttributeKeyBytes = 4
					lim.OnOversize = policy
					opts := Options{Limits: lim, Now: testOpts().Now}
					putKey := func(m pcommon.Map) {
						if nested {
							m.PutEmptyMap("n").PutStr(key, "v")
						} else {
							m.PutStr(key, "v")
						}
					}

					// Traces.
					td := ptrace.NewTraces()
					sp := validSpan(td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty())
					putKey(sp.Attributes())
					sRows, sRej := SpanRows(td, opts)
					if len(sRows) != 0 || len(sRej) != 1 || sRej[0].Reason != ReasonAttributeKeySize || sRej[0].Limit != 4 || sRej[0].Actual != 8 {
						t.Fatalf("SpanRows = (rows=%d, rej=%+v), want ReasonAttributeKeySize(4, 8)", len(sRows), sRej)
					}
					_, _, stRej, _ := StreamSpanRows(td, opts, 1<<20, &stubCountingSink{})
					if len(stRej) != 1 || stRej[0] != sRej[0] {
						t.Fatalf("StreamSpanRows rejects = %+v, want %+v", stRej, sRej)
					}

					// Logs.
					ld := plog.NewLogs()
					lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
					lr.SetTimestamp(1_700_000_000_000_000_000)
					lr.Body().SetStr("ok")
					putKey(lr.Attributes())
					lRows, lRej := LogRows(ld, opts)
					if len(lRows) != 0 || len(lRej) != 1 || lRej[0].Reason != ReasonAttributeKeySize || lRej[0].Limit != 4 || lRej[0].Actual != 8 {
						t.Fatalf("LogRows = (rows=%d, rej=%+v), want ReasonAttributeKeySize(4, 8)", len(lRows), lRej)
					}
					_, _, slRej, _ := StreamLogRows(ld, opts, 1<<20, &stubCountingSink{})
					if len(slRej) != 1 || slRej[0] != lRej[0] {
						t.Fatalf("StreamLogRows rejects = %+v, want %+v", slRej, lRej)
					}

					// Metrics.
					md := pmetric.NewMetrics()
					m := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
					m.SetName("m")
					dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
					dp.SetTimestamp(1_700_000_000_000_000_000)
					putKey(dp.Attributes())
					mRows, mRej := MetricRows(md, opts)
					if len(mRows) != 0 || len(mRej) != 1 || mRej[0].Reason != ReasonAttributeKeySize || mRej[0].Limit != 4 || mRej[0].Actual != 8 {
						t.Fatalf("MetricRows = (rows=%d, rej=%+v), want ReasonAttributeKeySize(4, 8)", len(mRows), mRej)
					}
					_, _, smRej, _ := StreamMetricRows(md, opts, 1<<20, &limitsMetricCountingSink{})
					if len(smRej) != 1 || smRej[0] != mRej[0] {
						t.Fatalf("StreamMetricRows rejects = %+v, want %+v", smRej, mRej)
					}
				})
			}
		}
	})

	t.Run("shrinking_invalid_utf8_run_still_enforces_raw_limit_on_reject_and_truncates_cleanly", func(t *testing.T) {
		// 4 contiguous invalid bytes collapse to 1 U+FFFD (3 bytes).
		// Under Reject (limit=3), raw len=4 still fails ReasonValueSize(actual=4).
		// Under Truncate (limit=3), sanitized len=3 fits without emitting empty/rejected.
		raw := "\xff\xfe\xfd\xfc"
		ld := plog.NewLogs()
		lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(1_700_000_000_000_000_000)
		lr.Body().SetStr(raw)

		limRej := DefaultLimits()
		limRej.MaxValueBytes = 3
		limRej.OnOversize = OnOversizeReject
		rows, rejects := LogRows(ld, Options{Limits: limRej, Now: testOpts().Now})
		if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonValueSize || rejects[0].Actual != 4 {
			t.Fatalf("LogRows(reject, shrinking run) = (rows=%d, rej=%+v), want ReasonValueSize(actual=4)", len(rows), rejects)
		}

		limTrunc := limRej
		limTrunc.OnOversize = OnOversizeTruncate
		tRows, tRej := LogRows(ld, Options{Limits: limTrunc, Now: testOpts().Now})
		if len(tRows) != 1 || len(tRej) != 0 {
			t.Fatalf("LogRows(truncate, shrinking run) = (rows=%d, rej=%+v), want 1 kept, 0 rejects", len(tRows), tRej)
		}
		var got string
		if err := json.Unmarshal([]byte(tRows[0]["body"].(string)), &got); err != nil {
			t.Fatalf("unmarshal truncated body %q: %v", tRows[0]["body"], err)
		}
		if got != "\uFFFD" || !utf8.ValidString(got) || len(got) > 3 {
			t.Fatalf("truncated body = %q (len=%d), want valid U+FFFD <= 3 bytes", got, len(got))
		}
	})

	t.Run("truncate_policy_truncates_expanding_utf8_value_within_max_bytes", func(t *testing.T) {
		// Raw 4 bytes ("\xffa\xffa") expand to 8 bytes ("\uFFFDa\uFFFDa") > limit=5.
		// Under Truncate, hasOversizeString must detect the post-sanitization
		// expansion so the output is truncated to <= 5 valid UTF-8 bytes and marked
		// is_truncated=true.
		ld := plog.NewLogs()
		lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(1_700_000_000_000_000_000)
		lr.Body().SetStr("\xffa\xffa")

		lim := DefaultLimits()
		lim.MaxValueBytes = 5
		lim.OnOversize = OnOversizeTruncate
		rows, rejects := LogRows(ld, Options{Limits: lim, Now: testOpts().Now})
		if len(rows) != 1 || len(rejects) != 0 {
			t.Fatalf("LogRows(truncate, expanding value) = (rows=%d, rej=%+v), want 1 kept, 0 rejects", len(rows), rejects)
		}
		var got string
		if err := json.Unmarshal([]byte(rows[0]["body"].(string)), &got); err != nil {
			t.Fatalf("unmarshal truncated body %q: %v", rows[0]["body"], err)
		}
		if !utf8.ValidString(got) || len(got) > 5 {
			t.Fatalf("truncated body = %q (len=%d), want valid UTF-8 <= 5 bytes", got, len(got))
		}
		if got != "\uFFFDa" {
			t.Fatalf("truncated body = %q, want %q", got, "\uFFFDa")
		}
		if trunc, _ := rows[0]["is_truncated"].(bool); !trunc {
			t.Fatalf("is_truncated = %v, want true for expanding invalid UTF-8 body", rows[0]["is_truncated"])
		}
	})
}
