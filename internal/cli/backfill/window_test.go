// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package backfill

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
)

func TestTimeWindowValidation(t *testing.T) {
	t0 := time.Date(2025, time.March, 14, 10, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Hour)

	if _, err := ParseTimeBound("2025-03-14T10:00:00Z"); err != nil {
		t.Errorf("ParseTimeBound RFC3339 failed: %v", err)
	}
	if _, err := ParseTimeBound("2025-03-14T10:00:00.123456789+02:00"); err != nil {
		t.Errorf("ParseTimeBound RFC3339Nano failed: %v", err)
	}
	for _, bad := range []string{"", "   ", "2025-03-14", "not-a-time"} {
		if _, err := ParseTimeBound(bad); err == nil {
			t.Errorf("ParseTimeBound(%q) = nil, want error", bad)
		}
	}

	base := Config{Source: testSource, Project: testProject, Dataset: testDataset}
	// start == end -> error
	cEq := base
	cEq.StartTime = &t0
	cEq.EndTime = &t0
	if err := cEq.Validate(); err == nil {
		t.Errorf("Validate() with start == end = nil, want error")
	}
	// start > end -> error
	cRev := base
	cRev.StartTime = &t1
	cRev.EndTime = &t0
	if err := cRev.Validate(); err == nil {
		t.Errorf("Validate() with start > end = nil, want error")
	}
	// start < end -> ok
	cOk := base
	cOk.StartTime = &t0
	cOk.EndTime = &t1
	if err := cOk.Validate(); err != nil {
		t.Errorf("Validate() with start < end: %v", err)
	}
}

func TestTimeWindowTracesInclusiveStartExclusiveEnd(t *testing.T) {
	start := time.Date(2025, time.March, 14, 10, 0, 0, 0, time.UTC)
	end := start.Add(10 * time.Second)

	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "checkout")
	spans := rs.ScopeSpans().AppendEmpty().Spans()

	addSpan := func(name string, id byte, ts pcommon.Timestamp) {
		sp := spans.AppendEmpty()
		sp.SetName(name)
		sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
		sp.SetSpanID(pcommon.SpanID{1, 0, 0, 0, 0, 0, 0, id})
		sp.SetStartTimestamp(ts)
		if ts > 0 {
			sp.SetEndTimestamp(ts + 1_000_000)
		}
	}
	addSpan("before-1ns", 1, pcommon.NewTimestampFromTime(start.Add(-time.Nanosecond)))
	addSpan("at-start", 2, pcommon.NewTimestampFromTime(start))
	addSpan("inside", 3, pcommon.NewTimestampFromTime(start.Add(5*time.Second)))
	addSpan("before-end-1ns", 4, pcommon.NewTimestampFromTime(end.Add(-time.Nanosecond)))
	addSpan("at-end", 5, pcommon.NewTimestampFromTime(end))
	addSpan("after-end", 6, pcommon.NewTimestampFromTime(end.Add(time.Second)))
	addSpan("zero-ts", 7, 0)

	e := newTestEnv(t)
	e.gcs.put("exports/spans.jsonl", jsonl(tracesJSON(t, td)))

	cfg := e.config()
	cfg.Signal = SignalTraces
	cfg.StartTime = &start
	cfg.EndTime = &end
	rep := mustRun(t, cfg)

	sr := rep.Signals[0]
	if sr.Records != 7 || sr.Filtered != 4 || sr.Appended != 3 {
		t.Fatalf("traces report = {records:%d filtered:%d appended:%d}, want {7 4 3}",
			sr.Records, sr.Filtered, sr.Appended)
	}
	rows := e.bq.Rows("otel_spans")
	if len(rows) != 3 {
		t.Fatalf("appended rows = %d, want 3", len(rows))
	}
	gotNames := make([]string, 0, len(rows))
	for _, r := range rows {
		gotNames = append(gotNames, r["name"].(string))
	}
	for _, want := range []string{"at-start", "inside", "before-end-1ns"} {
		found := false
		for _, g := range gotNames {
			if g == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing expected span %q in %q", want, gotNames)
		}
	}
}

func TestTimeWindowLogsEffectiveTimestampAndZeroExclusion(t *testing.T) {
	start := time.Date(2025, time.March, 15, 7, 0, 0, 0, time.UTC)
	end := start.Add(time.Minute)

	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "checkout")
	records := rl.ScopeLogs().AppendEmpty().LogRecords()

	addLog := func(body string, ts, obs pcommon.Timestamp) {
		lr := records.AppendEmpty()
		lr.SetTimestamp(ts)
		lr.SetObservedTimestamp(obs)
		lr.SetSeverityText("INFO")
		lr.Body().SetStr(body)
	}

	inTS := pcommon.NewTimestampFromTime(start.Add(10 * time.Second))
	beforeTS := pcommon.NewTimestampFromTime(start.Add(-time.Second))
	atEndTS := pcommon.NewTimestampFromTime(end)

	// 1. Timestamp in window -> kept.
	addLog("ts-in", inTS, 0)
	// 2. Timestamp out of window, even though ObservedTimestamp is in -> excluded.
	addLog("ts-out-obs-in", beforeTS, inTS)
	// 3. Timestamp == 0, ObservedTimestamp in window -> kept (fallback).
	addLog("obs-fallback-in", 0, inTS)
	// 4. Timestamp == 0, ObservedTimestamp at exclusive end -> excluded.
	addLog("obs-fallback-at-end", 0, atEndTS)
	// 5. Both Timestamp == 0 and ObservedTimestamp == 0 -> excluded when any time bound is active.
	addLog("both-zero", 0, 0)

	// Check with both start and end bounds.
	e := newTestEnv(t)
	e.gcs.put("exports/logs.jsonl", jsonl(logsJSON(t, ld)))
	cfg := e.config()
	cfg.Signal = SignalLogs
	cfg.StartTime = &start
	cfg.EndTime = &end
	rep := mustRun(t, cfg)
	if sr := rep.Signals[0]; sr.Records != 5 || sr.Filtered != 3 || sr.Appended != 2 {
		t.Fatalf("both bounds logs report = {records:%d filtered:%d appended:%d}, want {5 3 2}",
			sr.Records, sr.Filtered, sr.Appended)
	}

	// Check end-time only: both-zero must STILL be excluded (never sneak past end-only bound).
	eEndOnly := newTestEnv(t)
	eEndOnly.gcs.put("exports/logs.jsonl", jsonl(logsJSON(t, ld)))
	cfgEndOnly := eEndOnly.config()
	cfgEndOnly.Signal = SignalLogs
	cfgEndOnly.EndTime = &end
	repEnd := mustRun(t, cfgEndOnly)
	// Kept: ts-in, ts-out-obs-in (before end), obs-fallback-in -> 3 kept, 2 filtered (obs-fallback-at-end, both-zero).
	if sr := repEnd.Signals[0]; sr.Records != 5 || sr.Filtered != 2 || sr.Appended != 3 {
		t.Fatalf("end-only logs report = {records:%d filtered:%d appended:%d}, want {5 2 3}",
			sr.Records, sr.Filtered, sr.Appended)
	}
}

func TestTimeWindowMetricsAllFiveTypes(t *testing.T) {
	start := time.Date(2025, time.March, 16, 18, 0, 0, 0, time.UTC)
	end := start.Add(time.Minute)
	inTS := pcommon.NewTimestampFromTime(start)
	inEndMinus1 := pcommon.NewTimestampFromTime(end.Add(-time.Nanosecond))
	beforeTS := pcommon.NewTimestampFromTime(start.Add(-time.Nanosecond))
	atEndTS := pcommon.NewTimestampFromTime(end)

	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	rm.Resource().Attributes().PutStr("service.name", "checkout")
	ms := rm.ScopeMetrics().AppendEmpty().Metrics()

	// 1. Gauge: 1 in, 1 out
	g := ms.AppendEmpty()
	g.SetName("m.gauge")
	gdp1 := g.SetEmptyGauge().DataPoints().AppendEmpty()
	gdp1.SetTimestamp(inTS)
	gdp1.SetDoubleValue(1.5)
	gdp2 := g.Gauge().DataPoints().AppendEmpty()
	gdp2.SetTimestamp(beforeTS)
	gdp2.SetDoubleValue(2.5)

	// 2. Sum: 1 in, 1 out
	sm := ms.AppendEmpty()
	sm.SetName("m.sum")
	sm.SetEmptySum().SetAggregationTemporality(pmetric.AggregationTemporalityCumulative)
	sdp1 := sm.Sum().DataPoints().AppendEmpty()
	sdp1.SetTimestamp(inEndMinus1)
	sdp1.SetIntValue(10)
	sdp2 := sm.Sum().DataPoints().AppendEmpty()
	sdp2.SetTimestamp(atEndTS)
	sdp2.SetIntValue(20)

	// 3. Histogram: 1 in, 1 out
	h := ms.AppendEmpty()
	h.SetName("m.hist")
	h.SetEmptyHistogram().SetAggregationTemporality(pmetric.AggregationTemporalityCumulative)
	hdp1 := h.Histogram().DataPoints().AppendEmpty()
	hdp1.SetTimestamp(inTS)
	hdp1.SetCount(1)
	hdp1.BucketCounts().FromRaw([]uint64{1})
	hdp2 := h.Histogram().DataPoints().AppendEmpty()
	hdp2.SetTimestamp(0)
	hdp2.SetCount(1)
	hdp2.BucketCounts().FromRaw([]uint64{1})

	// 4. ExponentialHistogram: 1 in, 1 out
	eh := ms.AppendEmpty()
	eh.SetName("m.exphist")
	eh.SetEmptyExponentialHistogram().SetAggregationTemporality(pmetric.AggregationTemporalityCumulative)
	ehdp1 := eh.ExponentialHistogram().DataPoints().AppendEmpty()
	ehdp1.SetTimestamp(inTS)
	ehdp1.SetCount(1)
	ehdp2 := eh.ExponentialHistogram().DataPoints().AppendEmpty()
	ehdp2.SetTimestamp(atEndTS)
	ehdp2.SetCount(1)

	// 5. Summary: 1 in, 1 out (plus a 6th metric whose points are ALL excluded to verify clean empty drop)
	sy := ms.AppendEmpty()
	sy.SetName("m.summary")
	sydp1 := sy.SetEmptySummary().DataPoints().AppendEmpty()
	sydp1.SetTimestamp(inTS)
	sydp1.SetCount(1)
	sydp2 := sy.Summary().DataPoints().AppendEmpty()
	sydp2.SetTimestamp(beforeTS)
	sydp2.SetCount(1)

	allOut := ms.AppendEmpty()
	allOut.SetName("m.dropped")
	odp := allOut.SetEmptyGauge().DataPoints().AppendEmpty()
	odp.SetTimestamp(atEndTS)
	odp.SetDoubleValue(9.9)

	raw, err := (&pmetric.JSONMarshaler{}).MarshalMetrics(md)
	if err != nil {
		t.Fatal(err)
	}

	e := newTestEnv(t)
	e.gcs.put("exports/metrics.jsonl", jsonl(string(raw)))
	cfg := e.config()
	cfg.Signal = SignalMetrics
	cfg.StartTime = &start
	cfg.EndTime = &end
	rep := mustRun(t, cfg)

	sr := rep.Signals[0]
	if sr.Records != 11 || sr.Filtered != 6 || sr.Appended != 5 {
		t.Fatalf("metrics report = {records:%d filtered:%d appended:%d}, want {11 6 5}",
			sr.Records, sr.Filtered, sr.Appended)
	}
	if got := e.bq.RowCount("otel_metrics"); got != 5 {
		t.Fatalf("otel_metrics rows = %d, want 5", got)
	}
}

func TestTimeWindowDryRunAndReportFormatting(t *testing.T) {
	start := spanStart.Add(time.Second)
	end := spanStart.Add(3 * time.Second)

	e := newTestEnv(t)
	// newSpans(5, ...) produces spans at spanStart + {0s, 1s, 2s, 3s, 4s}.
	// Window [start, end) keeps {1s, 2s} (2 kept, 3 filtered).
	e.gcs.put("exports/spans.jsonl", jsonl(spansLine(t, 5, "s", spanStart)))

	cfg := e.config()
	cfg.Signal = SignalTraces
	cfg.DryRun = true
	cfg.StartTime = &start
	cfg.EndTime = &end
	rep := mustRun(t, cfg)

	sr := rep.Signals[0]
	if sr.Records != 5 || sr.Filtered != 3 || sr.WouldAppend == nil || sr.WouldAppend.Rows != 2 {
		t.Fatalf("dry-run report = %+v, want records=5 filtered=3 would_append.rows=2", sr)
	}

	var textBuf bytes.Buffer
	if err := rep.WriteText(&textBuf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(textBuf.String(), "5 spans, 3 filtered, 2 would be appended") {
		t.Errorf("WriteText missing filtered count:\n%s", textBuf.String())
	}

	var jsonBuf bytes.Buffer
	if err := rep.WriteJSON(&jsonBuf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(jsonBuf.String(), `"filtered": 3`) {
		t.Errorf("WriteJSON missing filtered count:\n%s", jsonBuf.String())
	}
}
