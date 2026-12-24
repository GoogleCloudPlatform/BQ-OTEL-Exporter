// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package transform

import (
	"context"
	"errors"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
)

// Two resources with two spans each, so the flattened index order and the
// resource grouping can both be checked.
func multiResourceTraces() ptrace.Traces {
	td := ptrace.NewTraces()
	for r := 0; r < 2; r++ {
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", []string{"a", "b"}[r])
		ss := rs.ScopeSpans().AppendEmpty()
		ss.Scope().SetName([]string{"scope-a", "scope-b"}[r])
		for s := 0; s < 2; s++ {
			validSpan(ss.Spans().AppendEmpty()).SetName([]string{"s0", "s1", "s2", "s3"}[r*2+s])
		}
	}
	return td
}

func TestSelectSpans(t *testing.T) {
	td := multiResourceTraces()

	got := SelectSpans(td, []int{1, 2})
	if got.SpanCount() != 2 {
		t.Fatalf("selected %d spans, want 2", got.SpanCount())
	}

	var names []string
	for _, rs := range got.ResourceSpans().All() {
		for _, ss := range rs.ScopeSpans().All() {
			for _, s := range ss.Spans().All() {
				names = append(names, s.Name())
			}
		}
	}
	if len(names) != 2 || names[0] != "s1" || names[1] != "s2" {
		t.Fatalf("selected %v, want [s1 s2]", names)
	}
}

// Resource and scope must travel with the span. Flattening them would change
// the resource attributes attached to a retried span, which would change its
// row and its fingerprint.
func TestSelectSpansPreservesResourceGrouping(t *testing.T) {
	got := SelectSpans(multiResourceTraces(), []int{1, 2})
	if got.ResourceSpans().Len() != 2 {
		t.Fatalf("got %d resource groups, want 2", got.ResourceSpans().Len())
	}
	first, _ := got.ResourceSpans().At(0).Resource().Attributes().Get("service.name")
	second, _ := got.ResourceSpans().At(1).Resource().Attributes().Get("service.name")
	if first.Str() != "a" || second.Str() != "b" {
		t.Fatalf("resource attributes not preserved: %s, %s", first.Str(), second.Str())
	}
	if got.ResourceSpans().At(0).ScopeSpans().At(0).Scope().Name() != "scope-a" {
		t.Error("scope not preserved")
	}
}

func TestSelectSpansEmpty(t *testing.T) {
	if got := SelectSpans(multiResourceTraces(), nil); got.SpanCount() != 0 {
		t.Fatalf("selecting nothing produced %d spans", got.SpanCount())
	}
}

func TestSelectSpansAll(t *testing.T) {
	td := multiResourceTraces()
	if got := SelectSpans(td, []int{0, 1, 2, 3}); got.SpanCount() != td.SpanCount() {
		t.Fatalf("selecting everything produced %d of %d spans", got.SpanCount(), td.SpanCount())
	}
}

// The indices SelectSpans takes must mean the same thing as the indices
// SpanRows reports, or a retry payload would contain the wrong records.
func TestSelectSpansAgreesWithRowOrder(t *testing.T) {
	td := multiResourceTraces()
	rows, rejects := SpanRows(td, Options{Limits: DefaultLimits()})
	if len(rejects) != 0 || len(rows) != 4 {
		t.Fatalf("setup: rows=%d rejects=%d", len(rows), len(rejects))
	}

	// Row 2 should be span "s2"; selecting index 2 must yield the same span.
	if rows[2]["name"] != "s2" {
		t.Fatalf("row 2 is %v, want s2", rows[2]["name"])
	}
	got := SelectSpans(td, []int{2})
	name := got.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Name()
	if name != "s2" {
		t.Fatalf("SelectSpans(2) gave %q, want s2", name)
	}
}

func TestSelectLogs(t *testing.T) {
	ld := plog.NewLogs()
	sl := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
	for _, body := range []string{"l0", "l1", "l2"} {
		sl.LogRecords().AppendEmpty().Body().SetStr(body)
	}

	got := SelectLogs(ld, []int{0, 2})
	if got.LogRecordCount() != 2 {
		t.Fatalf("selected %d records, want 2", got.LogRecordCount())
	}
	recs := got.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords()
	if recs.At(0).Body().Str() != "l0" || recs.At(1).Body().Str() != "l2" {
		t.Fatalf("selected the wrong records: %q, %q",
			recs.At(0).Body().Str(), recs.At(1).Body().Str())
	}
}

// ordinalBatch builds six log records under two resources and three scopes.
// Records are numbered by their flattened position, and groups names, for each
// of them, the records it is identical to: the same body under the same
// resource and scope.
//
//	0  A  r0 / s0
//	1  B  r0 / s0
//	2  A  r0 / s0  identical to 0
//	3  A  r0 / s1  same body as 0 under another scope: a different record
//	4  A  r0 / s1  identical to 3
//	5  B  r1 / s0  same body as 1 under another resource: a different record
func ordinalBatch() (plog.Logs, []string) {
	ld := plog.NewLogs()
	var groups []string
	add := func(sl plog.ScopeLogs, group, body string) {
		lr := sl.LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		lr.Body().SetStr(body)
		groups = append(groups, group)
	}

	r0 := ld.ResourceLogs().AppendEmpty()
	r0.Resource().Attributes().PutStr("service.name", "r0")
	s0 := r0.ScopeLogs().AppendEmpty()
	s0.Scope().SetName("s0")
	add(s0, "r0/s0/A", "A")
	add(s0, "r0/s0/B", "B")
	add(s0, "r0/s0/A", "A")
	s1 := r0.ScopeLogs().AppendEmpty()
	s1.Scope().SetName("s1")
	add(s1, "r0/s1/A", "A")
	add(s1, "r0/s1/A", "A")

	r1 := ld.ResourceLogs().AppendEmpty()
	r1.Resource().Attributes().PutStr("service.name", "r1")
	s2 := r1.ScopeLogs().AppendEmpty()
	s2.Scope().SetName("s0")
	add(s2, "r1/s0/B", "B")
	return ld, groups
}

// A retry payload is fingerprinted from scratch, so an acknowledged record
// that is identical to a retried one has to travel with it. Records that are
// not identical to a retried one, and records that were never sent, have no
// reason to.
func TestPreserveLogOrdinalPeers(t *testing.T) {
	ld, _ := ordinalBatch()
	all := []int{0, 1, 2, 3, 4, 5}

	tests := []struct {
		name       string
		candidates []int
		retryable  []int
		want       []int
	}{
		{"nothing to retry", all, nil, nil},
		{"everything retried", all, all, all},
		{"a distinct acknowledged record stays out", all, []int{1}, []int{1}},
		{"an identical acknowledged record before a retried one travels with it", all, []int{2}, []int{0, 2}},
		{"an identical acknowledged record after a retried one travels with it too", all, []int{0}, []int{0, 2}},
		{"the same body under another scope is not an identical record", all, []int{3}, []int{3, 4}},
		{"the same body under another resource is not an identical record", all, []int{5}, []int{5}},
		{"each group is widened on its own", all, []int{2, 4}, []int{0, 2, 3, 4}},
		{"a record that was not sent never comes back", []int{1, 2, 3}, []int{2}, []int{2}},
		{"candidates in any order give ascending indices", []int{5, 4, 3, 2, 1, 0}, []int{4}, []int{3, 4}},
		{"a retried record missing from the candidates is kept", []int{0, 2}, []int{1}, []int{1}},
		{"a retried peer missing from candidates widens candidates in same group", []int{2}, []int{0}, []int{0, 2}},
		{"offload failed retryable index alongside accepted peer candidate", []int{0, 2}, []int{0}, []int{0, 2}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := PreserveLogOrdinalPeers(ld, tc.candidates, tc.retryable)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("PreserveLogOrdinalPeers(candidates %v, retryable %v) = %v, want %v",
					tc.candidates, tc.retryable, got, tc.want)
			}
		})
	}
}

// Whichever records are retried, the payload built from the result must give
// every record it carries the fingerprint, and so the insert_id, it had in the
// original batch. Checked for every retried subset of the batch short of all of
// it, against an oracle that knows which records are identical by construction
// rather than by fingerprinting.
func TestPreserveLogOrdinalPeersReproducesFingerprints(t *testing.T) {
	ld, groups := ordinalBatch()
	original, rejects := LogRows(ld, testOpts())
	if len(rejects) != 0 || len(original) != len(groups) {
		t.Fatalf("setup: %d rows and %d rejections for %d records", len(original), len(rejects), len(groups))
	}
	seen := make(map[any]bool, len(original))
	for _, row := range original {
		if seen[row["insert_id"]] {
			t.Fatalf("setup: insert_id %v is shared by two records of the batch", row["insert_id"])
		}
		seen[row["insert_id"]] = true
	}
	all := make([]int, len(groups))
	for i := range all {
		all[i] = i
	}

	full := 1<<len(all) - 1
	for mask := 1; mask < full; mask++ {
		var retry []int
		retriedGroups := make(map[string]bool)
		for i := range all {
			if mask&(1<<i) != 0 {
				retry = append(retry, i)
				retriedGroups[groups[i]] = true
			}
		}
		// The retried records, and every record identical to one of them.
		var want []int
		for i := range all {
			if retriedGroups[groups[i]] {
				want = append(want, i)
			}
		}

		got := PreserveLogOrdinalPeers(ld, all, retry)
		if !slices.Equal(got, want) {
			t.Fatalf("retrying %v: got %v, want %v", retry, got, want)
		}

		replay, rejects := LogRows(SelectLogs(ld, got), testOpts())
		if len(rejects) != 0 || len(replay) != len(got) {
			t.Fatalf("retrying %v: payload gave %d rows and %d rejections, want %d rows", retry, len(replay), len(rejects), len(got))
		}
		for pos, idx := range got {
			if replay[pos]["insert_id"] != original[idx]["insert_id"] {
				t.Errorf("retrying %v: record %d has insert_id %v in the payload, want its original %v",
					retry, idx, replay[pos]["insert_id"], original[idx]["insert_id"])
			}
		}
	}
}

// 0  cpu (val 10)  r0 / s0
// 1  mem (val 20)  r0 / s0
// 2  cpu (val 10)  r0 / s0  identical to 0
// 3  cpu (val 10)  r0 / s1  same metric and value under another scope: a different point
// 4  cpu (val 10)  r0 / s1  identical to 3
// 5  mem (val 20)  r1 / s0  same metric and value under another resource: a different point
func metricOrdinalBatch() (pmetric.Metrics, []string) {
	md := pmetric.NewMetrics()
	var groups []string

	r0 := md.ResourceMetrics().AppendEmpty()
	r0.Resource().Attributes().PutStr("service.name", "r0")
	s0 := r0.ScopeMetrics().AppendEmpty()
	s0.Scope().SetName("s0")

	// 0: r0/s0/cpu (val 10)
	m0 := s0.Metrics().AppendEmpty()
	m0.SetName("cpu")
	dp0 := m0.SetEmptyGauge().DataPoints().AppendEmpty()
	dp0.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	dp0.SetDoubleValue(10.0)
	groups = append(groups, "r0/s0/cpu")

	// 1: r0/s0/mem (val 20)
	m1 := s0.Metrics().AppendEmpty()
	m1.SetName("mem")
	dp1 := m1.SetEmptyGauge().DataPoints().AppendEmpty()
	dp1.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	dp1.SetDoubleValue(20.0)
	groups = append(groups, "r0/s0/mem")

	// 2: r0/s0/cpu (val 10) - identical to 0
	m2 := s0.Metrics().AppendEmpty()
	m2.SetName("cpu")
	dp2 := m2.SetEmptyGauge().DataPoints().AppendEmpty()
	dp2.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	dp2.SetDoubleValue(10.0)
	groups = append(groups, "r0/s0/cpu")

	s1 := r0.ScopeMetrics().AppendEmpty()
	s1.Scope().SetName("s1")

	// 3: r0/s1/cpu (val 10)
	m3 := s1.Metrics().AppendEmpty()
	m3.SetName("cpu")
	dp3 := m3.SetEmptyGauge().DataPoints().AppendEmpty()
	dp3.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	dp3.SetDoubleValue(10.0)
	groups = append(groups, "r0/s1/cpu")

	// 4: r0/s1/cpu (val 10) - identical to 3
	m4 := s1.Metrics().AppendEmpty()
	m4.SetName("cpu")
	dp4 := m4.SetEmptyGauge().DataPoints().AppendEmpty()
	dp4.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	dp4.SetDoubleValue(10.0)
	groups = append(groups, "r0/s1/cpu")

	r1 := md.ResourceMetrics().AppendEmpty()
	r1.Resource().Attributes().PutStr("service.name", "r1")
	s2 := r1.ScopeMetrics().AppendEmpty()
	s2.Scope().SetName("s0")

	// 5: r1/s0/mem (val 20)
	m5 := s2.Metrics().AppendEmpty()
	m5.SetName("mem")
	dp5 := m5.SetEmptyGauge().DataPoints().AppendEmpty()
	dp5.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	dp5.SetDoubleValue(20.0)
	groups = append(groups, "r1/s0/mem")

	return md, groups
}

func TestPreserveMetricOrdinalPeers(t *testing.T) {
	md, _ := metricOrdinalBatch()
	all := []int{0, 1, 2, 3, 4, 5}

	tests := []struct {
		name       string
		candidates []int
		retryable  []int
		want       []int
	}{
		{"nothing to retry", all, nil, nil},
		{"everything retried", all, all, all},
		{"a distinct acknowledged point stays out", all, []int{1}, []int{1}},
		{"an identical acknowledged point before a retried one travels with it", all, []int{2}, []int{0, 2}},
		{"an identical acknowledged point after a retried one travels with it too", all, []int{0}, []int{0, 2}},
		{"the same point under another scope is not an identical point", all, []int{3}, []int{3, 4}},
		{"the same point under another resource is not an identical point", all, []int{5}, []int{5}},
		{"each group is widened on its own", all, []int{2, 4}, []int{0, 2, 3, 4}},
		{"a point that was not sent never comes back", []int{1, 2, 3}, []int{2}, []int{2}},
		{"candidates in any order give ascending indices", []int{5, 4, 3, 2, 1, 0}, []int{4}, []int{3, 4}},
		{"a retried point missing from candidates is kept", []int{0, 2}, []int{1}, []int{1}},
		{"a retried peer missing from candidates widens candidates in same group", []int{2}, []int{0}, []int{0, 2}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := PreserveMetricOrdinalPeers(md, tc.candidates, tc.retryable)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("PreserveMetricOrdinalPeers(candidates %v, retryable %v) = %v, want %v",
					tc.candidates, tc.retryable, got, tc.want)
			}
		})
	}
}

func TestPreserveMetricOrdinalPeersReproducesFingerprints(t *testing.T) {
	md, groups := metricOrdinalBatch()
	original, rejects := MetricRows(md, testOpts())
	if len(rejects) != 0 || len(original) != len(groups) {
		t.Fatalf("setup: %d rows and %d rejections for %d points", len(original), len(rejects), len(groups))
	}
	seen := make(map[any]bool, len(original))
	for _, row := range original {
		if seen[row["point_fingerprint"]] {
			t.Fatalf("setup: point_fingerprint %v is shared by two points of the batch", row["point_fingerprint"])
		}
		seen[row["point_fingerprint"]] = true
	}
	all := make([]int, len(groups))
	for i := range all {
		all[i] = i
	}

	full := 1<<len(all) - 1
	for mask := 1; mask < full; mask++ {
		var retry []int
		retriedGroups := make(map[string]bool)
		for i := range all {
			if mask&(1<<i) != 0 {
				retry = append(retry, i)
				retriedGroups[groups[i]] = true
			}
		}
		var want []int
		for i := range all {
			if retriedGroups[groups[i]] {
				want = append(want, i)
			}
		}

		got := PreserveMetricOrdinalPeers(md, all, retry)
		if !slices.Equal(got, want) {
			t.Fatalf("retrying %v: got %v, want %v", retry, got, want)
		}

		replay, rejects := MetricRows(SelectMetrics(md, got), testOpts())
		if len(rejects) != 0 || len(replay) != len(got) {
			t.Fatalf("retrying %v: payload gave %d rows and %d rejections, want %d rows", retry, len(replay), len(rejects), len(got))
		}
		for pos, idx := range got {
			col := "point_fingerprint"
			if replay[pos][col] != original[idx][col] {
				t.Errorf("retrying %v: point %d has %s %v in the payload, want its original %v",
					retry, idx, col, replay[pos][col], original[idx][col])
			}
		}
	}
}

func TestPreserveMetricOrdinalPeersAllTypes(t *testing.T) {
	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	rm.Resource().Attributes().PutStr("service.name", "svc")
	sm := rm.ScopeMetrics().AppendEmpty()
	sm.Scope().SetName("scope")

	// Gauge: 2 identical points
	g := sm.Metrics().AppendEmpty()
	g.SetName("test.gauge")
	gdp0 := g.SetEmptyGauge().DataPoints().AppendEmpty()
	gdp0.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	gdp0.SetDoubleValue(1.5)
	gdp1 := g.Gauge().DataPoints().AppendEmpty()
	gdp1.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	gdp1.SetDoubleValue(1.5)

	// Sum: 2 identical points
	s := sm.Metrics().AppendEmpty()
	s.SetName("test.sum")
	sdp0 := s.SetEmptySum().DataPoints().AppendEmpty()
	sdp0.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	sdp0.SetIntValue(100)
	sdp1 := s.Sum().DataPoints().AppendEmpty()
	sdp1.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	sdp1.SetIntValue(100)

	// Histogram: 2 identical points
	h := sm.Metrics().AppendEmpty()
	h.SetName("test.hist")
	hdp0 := h.SetEmptyHistogram().DataPoints().AppendEmpty()
	hdp0.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	hdp0.SetCount(10)
	hdp0.SetSum(50.0)
	hdp0.ExplicitBounds().FromRaw([]float64{1.0, 5.0})
	hdp0.BucketCounts().FromRaw([]uint64{2, 5, 3})
	hdp1 := h.Histogram().DataPoints().AppendEmpty()
	hdp1.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	hdp1.SetCount(10)
	hdp1.SetSum(50.0)
	hdp1.ExplicitBounds().FromRaw([]float64{1.0, 5.0})
	hdp1.BucketCounts().FromRaw([]uint64{2, 5, 3})

	// Exponential Histogram: 2 identical points
	eh := sm.Metrics().AppendEmpty()
	eh.SetName("test.exphist")
	ehdp0 := eh.SetEmptyExponentialHistogram().DataPoints().AppendEmpty()
	ehdp0.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	ehdp0.SetCount(5)
	ehdp0.SetScale(1)
	ehdp1 := eh.ExponentialHistogram().DataPoints().AppendEmpty()
	ehdp1.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	ehdp1.SetCount(5)
	ehdp1.SetScale(1)

	// Summary: 2 identical points
	smry := sm.Metrics().AppendEmpty()
	smry.SetName("test.summary")
	sudp0 := smry.SetEmptySummary().DataPoints().AppendEmpty()
	sudp0.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	sudp0.SetCount(10)
	sudp0.SetSum(100.0)
	sudp1 := smry.Summary().DataPoints().AppendEmpty()
	sudp1.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	sudp1.SetCount(10)
	sudp1.SetSum(100.0)

	// Total points: 10 points (2 of each type)
	// indices:
	// 0, 1: gauge
	// 2, 3: sum
	// 4, 5: hist
	// 6, 7: exphist
	// 8, 9: summary
	candidates := []int{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}

	// Test retrying one of each type widens to its peer
	testCases := []struct {
		name      string
		retryable []int
		want      []int
	}{
		{"gauge peer", []int{1}, []int{0, 1}},
		{"sum peer", []int{2}, []int{2, 3}},
		{"histogram peer", []int{5}, []int{4, 5}},
		{"exponential histogram peer", []int{6}, []int{6, 7}},
		{"summary peer", []int{9}, []int{8, 9}},
		{"multiple types", []int{0, 3, 7}, []int{0, 1, 2, 3, 6, 7}},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := PreserveMetricOrdinalPeers(md, candidates, tc.retryable)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("PreserveMetricOrdinalPeers(retryable %v) = %v, want %v", tc.retryable, got, tc.want)
			}
		})
	}
}

func TestPreserveLogOrdinalPeersInvalidUTF8MatchesLogRows(t *testing.T) {
	ld := plog.NewLogs()
	for _, suffix := range []string{"\xff", "\xfe"} {
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", "svc")
		rl.SetSchemaUrl("https://res/" + suffix)
		sl := rl.ScopeLogs().AppendEmpty()
		sl.Scope().SetName("scope-" + suffix)
		sl.Scope().SetVersion("v1-" + suffix)
		sl.SetSchemaUrl("https://scope/" + suffix)

		lr := sl.LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		lr.SetEventName("ev-" + suffix)
		lr.SetSeverityText("WARN-" + suffix)
		lr.Body().SetStr("hello")
	}

	rows, rejects := LogRows(ld, Options{Limits: DefaultLimits(), SynthesizeInsertID: true})
	if len(rejects) != 0 || len(rows) != 2 {
		t.Fatalf("LogRows got %d rows, %d rejects; want 2 rows, 0 rejects", len(rows), len(rejects))
	}
	if rows[0]["insert_id"] == rows[1]["insert_id"] {
		t.Fatalf("expected distinct ordinal insert_ids after UTF-8 sanitization, both got %v", rows[0]["insert_id"])
	}

	got := PreserveLogOrdinalPeers(ld, []int{0, 1}, []int{1})
	if want := []int{0, 1}; !slices.Equal(got, want) {
		t.Fatalf("PreserveLogOrdinalPeers = %v, want %v", got, want)
	}
}

func TestPreserveMetricOrdinalPeersInvalidUTF8MatchesMetricRows(t *testing.T) {
	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	rm.Resource().Attributes().PutStr("service.name", "svc")
	rm.SetSchemaUrl("https://res/\xff")
	sm := rm.ScopeMetrics().AppendEmpty()
	sm.Scope().SetName("scope-\xff")
	sm.Scope().SetVersion("v1-\xff")
	sm.SetSchemaUrl("https://scope/\xff")

	for _, suffix := range []string{"\xff", "\xfe"} {
		m := sm.Metrics().AppendEmpty()
		m.SetName("m." + suffix)
		dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
		dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		dp.SetIntValue(42)
	}

	rows, rejects := MetricRows(md, Options{Limits: DefaultLimits()})
	if len(rejects) != 0 || len(rows) != 2 {
		t.Fatalf("MetricRows got %d rows, %d rejects; want 2 rows, 0 rejects", len(rows), len(rejects))
	}
	if rows[0]["point_fingerprint"] == rows[1]["point_fingerprint"] {
		t.Fatalf("expected distinct ordinal point_fingerprints after UTF-8 sanitization, both got %v", rows[0]["point_fingerprint"])
	}

	got := PreserveMetricOrdinalPeers(md, []int{0, 1}, []int{1})
	if want := []int{0, 1}; !slices.Equal(got, want) {
		t.Fatalf("PreserveMetricOrdinalPeers = %v, want %v", got, want)
	}
}

func TestBatchUploadCacheLeaderContextBoundedByTimeout(t *testing.T) {
	orig := batchUploadTimeout
	batchUploadTimeout = 25 * time.Millisecond
	defer func() { batchUploadTimeout = orig }()

	cache := &BatchUploadCache{entries: map[string]*batchUploadEntry{}}
	waiterCtx, waiterCancel := context.WithCancel(context.Background())

	started := make(chan struct{})
	startedOnce := sync.OnceFunc(func() { close(started) })
	leaderCtxErr := make(chan error, 1)
	errCh := make(chan error, 1)
	var leaderStarted atomic.Bool
	var leaderMu sync.Mutex
	var leader *batchUploadEntry
	waiterDrained := false
	leaderErrDrained := false
	leaderDoneDrained := false
	defer func() {
		deadline := time.Now().Add(transformTestWaitTimeout)
		if !waiterDrained {
			drainTransformValueUntil(t, errCh, deadline, "waiter Do exit")
		}
		if leaderStarted.Load() && !leaderErrDrained {
			drainTransformValueUntil(t, leaderCtxErr, deadline, "leader context error")
		}
		leaderMu.Lock()
		entry := leader
		leaderMu.Unlock()
		if entry != nil && !leaderDoneDrained {
			drainTransformSignalUntil(t, entry.done, deadline, "leader entry done")
		}
	}()
	defer waiterCancel()

	fn := func(ctx context.Context) (string, error) {
		// The entry stays in the cache until fn returns, so it can be read
		// here without racing the eviction.
		leaderStarted.Store(true)
		cache.mu.Lock()
		entry := cache.entries["k1"]
		cache.mu.Unlock()
		leaderMu.Lock()
		leader = entry
		leaderMu.Unlock()
		startedOnce()
		<-ctx.Done()
		leaderCtxErr <- ctx.Err()
		return "", ctx.Err()
	}

	go func() {
		_, _, err := cache.Do(waiterCtx, "k1", fn)
		errCh <- err
	}()

	awaitTransformSignal(t, started, "batch upload cache leader start")
	waiterCancel()

	err := awaitTransformValue(t, errCh, "waiter Do result")
	waiterDrained = true
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("waiter error = %v, want context.Canceled", err)
	}
	lerr := awaitTransformValueTimeout(t, leaderCtxErr, time.Second, "leader context timeout within batchUploadTimeout")
	leaderErrDrained = true
	if !errors.Is(lerr, context.DeadlineExceeded) {
		t.Fatalf("leader ctx.Err() = %v, want context.DeadlineExceeded", lerr)
	}

	// fn's send above happens before the leader goroutine evicts the failed
	// key, so a retry issued right after it can still join the failed entry.
	// The goroutine closes done after the eviction, under the same lock.
	leaderMu.Lock()
	entry := leader
	leaderMu.Unlock()
	if entry == nil {
		t.Fatal("k1 had no cache entry while its upload ran")
	}
	awaitTransformSignalTimeout(t, entry.done, time.Second, "leader goroutine completion after context timeout")
	leaderDoneDrained = true

	// Failed upload must have evicted k1 so a subsequent retry runs afresh.
	ver, shared, err := cache.Do(context.Background(), "k1", func(context.Context) (string, error) {
		return "v2", nil
	})
	if err != nil || shared || ver != "v2" {
		t.Fatalf("subsequent Do = (ver=%q, shared=%v, err=%v), want (v2, false, nil)", ver, shared, err)
	}
}

func TestSelectBoundedCopyDepth5000UnderSmallStack(t *testing.T) {
	const (
		deepDepth  = 5000
		deepLeaf   = "blocked-key-depth-5000-sentinel"
		stackLimit = 512 * 1024
	)

	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "checkout")
	buildDeepValueForTest(rs.Resource().Attributes().PutEmpty("password"), deepDepth, "mixed", deepLeaf)
	ss := rs.ScopeSpans().AppendEmpty()
	ss.Scope().SetName("scope")
	buildDeepValueForTest(ss.Scope().Attributes().PutEmpty("client_secret"), deepDepth, "map", deepLeaf)
	sp := validSpan(ss.Spans().AppendEmpty())
	sp.SetName("retry-span")
	sp.Attributes().PutStr("note", leakedSecret)
	buildDeepValueForTest(sp.Attributes().PutEmpty("authorization"), deepDepth, "mixed", deepLeaf)

	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "checkout")
	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().SetName("scope")
	lr := sl.LogRecords().AppendEmpty()
	lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	lr.Attributes().PutStr("note", leakedSecret)
	buildDeepValueForTest(lr.Attributes().PutEmpty("password"), deepDepth, "mixed", deepLeaf)
	buildDeepValueForTest(lr.Body().SetEmptyMap().PutEmpty("password"), deepDepth, "slice", deepLeaf)

	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	rm.Resource().Attributes().PutStr("service.name", "checkout")
	sm := rm.ScopeMetrics().AppendEmpty()
	sm.Scope().SetName("scope")
	m := sm.Metrics().AppendEmpty()
	m.SetName("retry_metric")
	buildDeepValueForTest(m.Metadata().PutEmpty("password"), deepDepth, "map", deepLeaf)
	dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
	dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	dp.SetIntValue(7)
	dp.Attributes().PutStr("note", leakedSecret)
	buildDeepValueForTest(dp.Attributes().PutEmpty("password"), deepDepth, "mixed", deepLeaf)
	ex := dp.Exemplars().AppendEmpty()
	ex.SetIntValue(7)
	buildDeepValueForTest(ex.FilteredAttributes().PutEmpty("password"), deepDepth, "map", deepLeaf)

	type selectResult struct {
		gotTD ptrace.Traces
		gotLD plog.Logs
		gotMD pmetric.Metrics
	}

	prev := debug.SetMaxStack(stackLimit)
	defer debug.SetMaxStack(prev)

	resCh := make(chan selectResult, 1)
	go func() {
		resCh <- selectResult{
			gotTD: SelectSpans(td, []int{0}),
			gotLD: SelectLogs(ld, []int{0}),
			gotMD: SelectMetrics(md, []int{0}),
		}
	}()
	res := awaitTransformValue(t, resCh, "small-stack select result")
	debug.SetMaxStack(prev)

	wantDepth := DefaultLimits().MaxNestingDepth + 1

	if res.gotTD.SpanCount() != 1 {
		t.Fatalf("SelectSpans count = %d, want 1", res.gotTD.SpanCount())
	}
	gotTDJSON := marshalTracesJSON(t, res.gotTD)
	if strings.Contains(gotTDJSON, deepLeaf) {
		t.Fatalf("SelectSpans leaked depth-5000 leaf")
	}
	if got := otlpPayloadMaxAnyValueDepth(t, gotTDJSON); got != wantDepth {
		t.Fatalf("SelectSpans max AnyValue depth = %d, want %d", got, wantDepth)
	}
	gotSpan := res.gotTD.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0)
	if note, ok := gotSpan.Attributes().Get("note"); !ok || note.Str() != leakedSecret {
		t.Fatalf("SelectSpans altered normal-depth note = %q (ok=%v), want unredacted original", note.Str(), ok)
	}

	if res.gotLD.LogRecordCount() != 1 {
		t.Fatalf("SelectLogs count = %d, want 1", res.gotLD.LogRecordCount())
	}
	gotLDJSON := marshalLogsJSON(t, res.gotLD)
	if strings.Contains(gotLDJSON, deepLeaf) {
		t.Fatalf("SelectLogs leaked depth-5000 leaf")
	}
	if got := otlpPayloadMaxAnyValueDepth(t, gotLDJSON); got != wantDepth {
		t.Fatalf("SelectLogs max AnyValue depth = %d, want %d", got, wantDepth)
	}
	gotLR := res.gotLD.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
	if note, ok := gotLR.Attributes().Get("note"); !ok || note.Str() != leakedSecret {
		t.Fatalf("SelectLogs altered normal-depth note = %q (ok=%v), want unredacted original", note.Str(), ok)
	}

	if res.gotMD.DataPointCount() != 1 {
		t.Fatalf("SelectMetrics count = %d, want 1", res.gotMD.DataPointCount())
	}
	gotMDJSON := marshalMetricsJSON(t, res.gotMD)
	if strings.Contains(gotMDJSON, deepLeaf) {
		t.Fatalf("SelectMetrics leaked depth-5000 leaf")
	}
	if got := otlpPayloadMaxAnyValueDepth(t, gotMDJSON); got != wantDepth {
		t.Fatalf("SelectMetrics max AnyValue depth = %d, want %d", got, wantDepth)
	}
	gotDP := res.gotMD.ResourceMetrics().At(0).ScopeMetrics().At(0).Metrics().At(0).Gauge().DataPoints().At(0)
	if note, ok := gotDP.Attributes().Get("note"); !ok || note.Str() != leakedSecret {
		t.Fatalf("SelectMetrics altered normal-depth note = %q (ok=%v), want unredacted original", note.Str(), ok)
	}
}

func TestSelectWithMaxDepthRespectsCustomAndDefaultBounds(t *testing.T) {
	t.Run("custom low maxDepth caps at maxDepth+1", func(t *testing.T) {
		const (
			customCap = 5
			leaf      = "custom-cap-deep-leaf"
		)
		td := ptrace.NewTraces()
		sp := validSpan(td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty())
		buildDeepValueForTest(sp.Attributes().PutEmpty("password"), 20, "mixed", leaf)

		ld := plog.NewLogs()
		lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		buildDeepValueForTest(lr.Body(), 20, "mixed", leaf)

		md := pmetric.NewMetrics()
		dp := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty().SetEmptyGauge().DataPoints().AppendEmpty()
		buildDeepValueForTest(dp.Attributes().PutEmpty("password"), 20, "mixed", leaf)

		gotTD := SelectSpansWithMaxDepth(td, []int{0}, customCap)
		gotLD := SelectLogsWithMaxDepth(ld, []int{0}, customCap)
		gotMD := SelectMetricsWithMaxDepth(md, []int{0}, customCap)

		for name, payload := range map[string]string{
			"spans":   marshalTracesJSON(t, gotTD),
			"logs":    marshalLogsJSON(t, gotLD),
			"metrics": marshalMetricsJSON(t, gotMD),
		} {
			if strings.Contains(payload, leaf) {
				t.Errorf("%s leaked over-depth leaf under customCap=%d", name, customCap)
			}
			if got := otlpPayloadMaxAnyValueDepth(t, payload); got != customCap+1 {
				t.Errorf("%s max AnyValue depth = %d, want %d", name, got, customCap+1)
			}
		}
	})

	t.Run("custom high maxDepth preserves valid payloads deeper than default 16", func(t *testing.T) {
		const (
			customCap  = 20
			validDepth = 18
			leaf       = "valid-depth-18-leaf"
		)
		td := ptrace.NewTraces()
		sp := validSpan(td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty())
		buildDeepValueForTest(sp.Attributes().PutEmpty("nested"), validDepth, "mixed", leaf)

		ld := plog.NewLogs()
		lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		buildDeepValueForTest(lr.Body(), validDepth, "mixed", leaf)

		md := pmetric.NewMetrics()
		dp := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty().SetEmptyGauge().DataPoints().AppendEmpty()
		buildDeepValueForTest(dp.Attributes().PutEmpty("nested"), validDepth, "mixed", leaf)

		gotTD := SelectSpansWithMaxDepth(td, []int{0}, customCap)
		gotLD := SelectLogsWithMaxDepth(ld, []int{0}, customCap)
		gotMD := SelectMetricsWithMaxDepth(md, []int{0}, customCap)

		for name, payload := range map[string]string{
			"spans":   marshalTracesJSON(t, gotTD),
			"logs":    marshalLogsJSON(t, gotLD),
			"metrics": marshalMetricsJSON(t, gotMD),
		} {
			if !strings.Contains(payload, leaf) {
				t.Errorf("%s truncated valid depth-%d leaf under customCap=%d", name, validDepth, customCap)
			}
			if got := otlpPayloadMaxAnyValueDepth(t, payload); got != validDepth {
				t.Errorf("%s max AnyValue depth = %d, want %d", name, got, validDepth)
			}
		}
	})

	t.Run("non-positive maxDepth falls back to DefaultLimits().MaxNestingDepth", func(t *testing.T) {
		td := ptrace.NewTraces()
		sp := validSpan(td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty())
		buildDeepValueForTest(sp.Attributes().PutEmpty("deep"), 40, "map", "leaf")

		got := SelectSpansWithMaxDepth(td, []int{0}, 0)
		wantDepth := DefaultLimits().MaxNestingDepth + 1
		if d := otlpPayloadMaxAnyValueDepth(t, marshalTracesJSON(t, got)); d != wantDepth {
			t.Fatalf("SelectSpansWithMaxDepth(..., 0) depth = %d, want %d", d, wantDepth)
		}
	})
}

func TestDuplicateAttributeKeysPreserveContentAndIdentityAcrossRetryAndQuarantine(t *testing.T) {
	const dupLogJSON = `{"resourceLogs":[{"resource":{"attributes":[` +
		`{"key":"service.name","value":{"stringValue":"svc-first"}},` +
		`{"key":"service.name","value":{"stringValue":"svc-second"}}` +
		`]},"scopeLogs":[{"logRecords":[{"timeUnixNano":"1700000000000000000","body":{"stringValue":"hello"},"attributes":[` +
		`{"key":"k","value":{"stringValue":"first"}},` +
		`{"key":"k","value":{"stringValue":"second"}},` +
		`{"key":"nested","value":{"kvlistValue":{"values":[` +
		`{"key":"nk","value":{"stringValue":"n-first"}},` +
		`{"key":"nk","value":{"stringValue":"n-second"}}` +
		`]}}},` +
		`{"key":"list","value":{"arrayValue":{"values":[` +
		`{"kvlistValue":{"values":[` +
		`{"key":"sk","value":{"stringValue":"s-first"}},` +
		`{"key":"sk","value":{"stringValue":"s-second"}}` +
		`]}}` +
		`]}}}` +
		`]}]}]}]}`

	t.Run("logs_retry_subset_and_quarantine_keep_first_value_and_insert_id", func(t *testing.T) {
		ld, err := (&plog.JSONUnmarshaler{}).UnmarshalLogs([]byte(dupLogJSON))
		if err != nil {
			t.Fatalf("UnmarshalLogs: %v", err)
		}
		opts := Options{
			Limits:             DefaultLimits(),
			Now:                func() time.Time { return time.Unix(1_700_000_000, 0).UTC() },
			SynthesizeInsertID: true,
		}

		origRows, origRejects := LogRows(ld, opts)
		if len(origRejects) != 0 || len(origRows) != 1 {
			t.Fatalf("orig LogRows = (rows=%d, rejects=%+v), want 1 row", len(origRows), origRejects)
		}

		retried := SelectLogs(ld, []int{0})
		retryRows, retryRejects := LogRows(retried, opts)
		if len(retryRejects) != 0 || len(retryRows) != 1 {
			t.Fatalf("retry LogRows = (rows=%d, rejects=%+v), want 1 row", len(retryRows), retryRejects)
		}
		if retryRows[0]["insert_id"] != origRows[0]["insert_id"] {
			t.Fatalf("retry insert_id = %v, want original %v", retryRows[0]["insert_id"], origRows[0]["insert_id"])
		}
		if retryRows[0]["attributes"] != origRows[0]["attributes"] {
			t.Fatalf("retry attributes = %v, want original %v", retryRows[0]["attributes"], origRows[0]["attributes"])
		}
		if retryRows[0]["service_name"] != "svc-first" {
			t.Fatalf("retry service_name = %v, want svc-first", retryRows[0]["service_name"])
		}

		qRows := LogQuarantineRows(ld, []QuarantineEntry{{Rejection: Rejection{Index: 0, Reason: ReasonRowError}}}, opts)
		if len(qRows) != 1 {
			t.Fatalf("LogQuarantineRows = %d, want 1", len(qRows))
		}
		if got := qRows[0]["service_name"]; got != "svc-first" {
			t.Fatalf("quarantine service_name = %v, want svc-first", got)
		}
		rawAttrs, _ := qRows[0]["raw_attributes"].(string)
		for _, want := range []string{`"k":"first"`, `"nk":"n-first"`, `"sk":"s-first"`} {
			if !strings.Contains(rawAttrs, want) {
				t.Errorf("quarantine raw_attributes missing %s: %s", want, rawAttrs)
			}
		}
		for _, bad := range []string{`"second"`, `"n-second"`, `"s-second"`} {
			if strings.Contains(rawAttrs, bad) {
				t.Errorf("quarantine raw_attributes used later duplicate %s: %s", bad, rawAttrs)
			}
		}
		rawPayload, _ := qRows[0]["raw_payload"].(string)
		replayedLD, err := (&plog.JSONUnmarshaler{}).UnmarshalLogs([]byte(rawPayload))
		if err != nil {
			t.Fatalf("UnmarshalLogs(quarantine raw_payload): %v", err)
		}
		replayedRows, replayedRejects := LogRows(replayedLD, opts)
		if len(replayedRejects) != 0 || len(replayedRows) != 1 {
			t.Fatalf("replayed LogRows = (rows=%d, rejects=%+v), want 1 row", len(replayedRows), replayedRejects)
		}
		if replayedRows[0]["insert_id"] != origRows[0]["insert_id"] {
			t.Fatalf("quarantine replay insert_id = %v, want original %v", replayedRows[0]["insert_id"], origRows[0]["insert_id"])
		}
	})

	t.Run("logs_with_over_depth_sibling_still_keep_first_duplicate_on_retry_and_quarantine", func(t *testing.T) {
		ld, err := (&plog.JSONUnmarshaler{}).UnmarshalLogs([]byte(dupLogJSON))
		if err != nil {
			t.Fatalf("UnmarshalLogs: %v", err)
		}
		lr := ld.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
		buildDeepValueForTest(lr.Attributes().PutEmpty("deep"), 40, "mixed", "over-depth-leaf")

		gotRetry := SelectLogsWithMaxDepth(ld, []int{0}, 6)
		retryLR := gotRetry.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
		if v, ok := retryLR.Attributes().Get("k"); !ok || v.Str() != "first" {
			t.Fatalf("retry k = %q (ok=%v), want first", v.Str(), ok)
		}

		opts := Options{
			Limits: Limits{
				MaxAttributeCount:    1024,
				MaxEventCount:        1024,
				MaxLinkCount:         1024,
				MaxNestingDepth:      6,
				MaxCollectionSize:    4096,
				MaxAttributeKeyBytes: 1024,
				MaxValueBytes:        256 * 1024,
			},
			Now: func() time.Time { return time.Unix(1_700_000_000, 0).UTC() },
		}
		qRows := LogQuarantineRows(ld, []QuarantineEntry{{Rejection: Rejection{Index: 0, Reason: ReasonNestingDepth}}}, opts)
		if len(qRows) != 1 {
			t.Fatalf("LogQuarantineRows = %d, want 1", len(qRows))
		}
		rawPayload, _ := qRows[0]["raw_payload"].(string)
		if strings.Contains(rawPayload, "over-depth-leaf") {
			t.Fatalf("quarantine raw_payload leaked over-depth leaf")
		}
		qLD, err := (&plog.JSONUnmarshaler{}).UnmarshalLogs([]byte(rawPayload))
		if err != nil {
			t.Fatalf("UnmarshalLogs(quarantine raw_payload): %v", err)
		}
		qAttrs := qLD.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Attributes()
		if v, ok := qAttrs.Get("k"); !ok || v.Str() != "first" {
			t.Fatalf("quarantine k = %q (ok=%v), want first", v.Str(), ok)
		}
		if strings.Contains(rawPayload, `"second"`) {
			t.Fatalf("quarantine raw_payload retained overwritten duplicate value: %s", rawPayload)
		}
	})

	t.Run("spans_and_metrics_retry_keep_first_duplicate_and_fingerprint", func(t *testing.T) {
		const dupSpanJSON = `{"resourceSpans":[{"scopeSpans":[{"spans":[{` +
			`"traceId":"01000000000000000000000000000000","spanId":"0100000000000000",` +
			`"name":"op","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000001000000000",` +
			`"attributes":[{"key":"k","value":{"stringValue":"first"}},{"key":"k","value":{"stringValue":"second"}}]` +
			`}]}]}]}`
		td, err := (&ptrace.JSONUnmarshaler{}).UnmarshalTraces([]byte(dupSpanJSON))
		if err != nil {
			t.Fatalf("UnmarshalTraces: %v", err)
		}
		opts := Options{Limits: DefaultLimits(), Now: func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }}
		origSpanRows, _ := SpanRows(td, opts)
		retrySpanRows, _ := SpanRows(SelectSpans(td, []int{0}), opts)
		if len(origSpanRows) != 1 || len(retrySpanRows) != 1 || retrySpanRows[0]["attributes"] != origSpanRows[0]["attributes"] {
			t.Fatalf("span retry attributes mismatch: got=%v want=%v", retrySpanRows, origSpanRows)
		}

		const dupMetricJSON = `{"resourceMetrics":[{"scopeMetrics":[{"metrics":[{` +
			`"name":"m","gauge":{"dataPoints":[{` +
			`"timeUnixNano":"1700000000000000000","asInt":"7",` +
			`"attributes":[{"key":"k","value":{"stringValue":"first"}},{"key":"k","value":{"stringValue":"second"}}]` +
			`}]}}]}]}]}`
		md, err := (&pmetric.JSONUnmarshaler{}).UnmarshalMetrics([]byte(dupMetricJSON))
		if err != nil {
			t.Fatalf("UnmarshalMetrics: %v", err)
		}
		origMetricRows, _ := MetricRows(md, opts)
		retryMetricRows, _ := MetricRows(SelectMetrics(md, []int{0}), opts)
		if len(origMetricRows) != 1 || len(retryMetricRows) != 1 {
			t.Fatalf("metric rows unexpected: orig=%d retry=%d", len(origMetricRows), len(retryMetricRows))
		}
		if retryMetricRows[0]["point_fingerprint"] != origMetricRows[0]["point_fingerprint"] {
			t.Fatalf("metric retry fingerprint = %v, want %v", retryMetricRows[0]["point_fingerprint"], origMetricRows[0]["point_fingerprint"])
		}
		if retryMetricRows[0]["attributes"] != origMetricRows[0]["attributes"] {
			t.Fatalf("metric retry attributes = %v, want %v", retryMetricRows[0]["attributes"], origMetricRows[0]["attributes"])
		}
	})
}

func TestDepthCopierBoundsNestingAndPreservesRejection(t *testing.T) {
	const (
		maxDepth   = 6
		inputDepth = 150
		sentinel   = "over-depth-sentinel"
	)

	putDeep := func(m pcommon.Map) {
		cur := m.PutEmptyMap("deep")
		for range inputDepth - 1 {
			cur = cur.PutEmptyMap("n")
		}
		cur.PutStr("leaf", sentinel)
	}

	opts := Options{
		Limits: Limits{
			MaxAttributeCount:    1024,
			MaxEventCount:        1024,
			MaxLinkCount:         1024,
			MaxNestingDepth:      maxDepth,
			MaxCollectionSize:    4096,
			MaxAttributeKeyBytes: 1024,
			MaxValueBytes:        256 * 1024,
		},
		Now: func() time.Time { return time.Unix(1_700_000_000, 0).UTC() },
	}
	copier := NewDepthCopier(maxDepth)

	t.Run("traces", func(t *testing.T) {
		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("tenant.id", "tenant-a")
		rs.SetSchemaUrl("https://schema.example/traces")
		ss := rs.ScopeSpans().AppendEmpty()
		ss.Scope().SetName("scope-a")
		sp := validSpan(ss.Spans().AppendEmpty())
		putDeep(sp.Attributes())

		cp := copier.CopyTraces(td)
		if cp.SpanCount() != 1 {
			t.Fatalf("CopyTraces span count = %d, want 1", cp.SpanCount())
		}
		tv, ok := cp.ResourceSpans().At(0).Resource().Attributes().Get("tenant.id")
		if !ok || tv.Str() != "tenant-a" {
			t.Fatalf("tenant.id = %q (ok=%v), want tenant-a", tv.Str(), ok)
		}
		raw, err := (&ptrace.JSONMarshaler{}).MarshalTraces(cp)
		if err != nil {
			t.Fatalf("MarshalTraces: %v", err)
		}
		if strings.Contains(string(raw), sentinel) {
			t.Fatalf("CopyTraces copied over-depth sentinel")
		}
		rows, rejects := SpanRows(cp, opts)
		if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonNestingDepth {
			t.Fatalf("SpanRows(cp) = rows:%d rejects:%+v, want 1 ReasonNestingDepth", len(rows), rejects)
		}
	})

	t.Run("logs", func(t *testing.T) {
		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("tenant.id", "tenant-a")
		sl := rl.ScopeLogs().AppendEmpty()
		sl.Scope().SetName("scope-a")
		lr := sl.LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0)))
		putDeep(lr.Body().SetEmptyMap())

		cp := copier.CopyLogs(ld)
		if cp.LogRecordCount() != 1 {
			t.Fatalf("CopyLogs record count = %d, want 1", cp.LogRecordCount())
		}
		tv, ok := cp.ResourceLogs().At(0).Resource().Attributes().Get("tenant.id")
		if !ok || tv.Str() != "tenant-a" {
			t.Fatalf("tenant.id = %q (ok=%v), want tenant-a", tv.Str(), ok)
		}
		raw, err := (&plog.JSONMarshaler{}).MarshalLogs(cp)
		if err != nil {
			t.Fatalf("MarshalLogs: %v", err)
		}
		if strings.Contains(string(raw), sentinel) {
			t.Fatalf("CopyLogs copied over-depth sentinel")
		}
		rows, rejects := LogRows(cp, opts)
		if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonNestingDepth {
			t.Fatalf("LogRows(cp) = rows:%d rejects:%+v, want 1 ReasonNestingDepth", len(rows), rejects)
		}
	})

	t.Run("metrics", func(t *testing.T) {
		md := pmetric.NewMetrics()
		rm := md.ResourceMetrics().AppendEmpty()
		rm.Resource().Attributes().PutStr("tenant.id", "tenant-a")
		sm := rm.ScopeMetrics().AppendEmpty()
		sm.Scope().SetName("scope-a")
		m := sm.Metrics().AppendEmpty()
		m.SetName("cpu.usage")
		dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
		dp.SetTimestamp(pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0)))
		dp.SetDoubleValue(3.14)
		putDeep(dp.Attributes())

		cp := copier.CopyMetrics(md)
		if cp.DataPointCount() != 1 {
			t.Fatalf("CopyMetrics data point count = %d, want 1", cp.DataPointCount())
		}
		tv, ok := cp.ResourceMetrics().At(0).Resource().Attributes().Get("tenant.id")
		if !ok || tv.Str() != "tenant-a" {
			t.Fatalf("tenant.id = %q (ok=%v), want tenant-a", tv.Str(), ok)
		}
		raw, err := (&pmetric.JSONMarshaler{}).MarshalMetrics(cp)
		if err != nil {
			t.Fatalf("MarshalMetrics: %v", err)
		}
		if strings.Contains(string(raw), sentinel) {
			t.Fatalf("CopyMetrics copied over-depth sentinel")
		}
		rows, rejects := MetricRows(cp, opts)
		if len(rows) != 0 || len(rejects) != 1 || rejects[0].Reason != ReasonNestingDepth {
			t.Fatalf("MetricRows(cp) = rows:%d rejects:%+v, want 1 ReasonNestingDepth", len(rows), rejects)
		}
	})

	t.Run("zero_value_uses_default_depth", func(t *testing.T) {
		var zero DepthCopier
		td := multiResourceTraces()
		cp := zero.CopyTraces(td)
		if cp.SpanCount() != td.SpanCount() {
			t.Fatalf("zero DepthCopier span count = %d, want %d", cp.SpanCount(), td.SpanCount())
		}
	})
}
