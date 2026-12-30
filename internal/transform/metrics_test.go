// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package transform

import (
	"context"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pmetric"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/redact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
)

func TestMetricRowsAllFiveTypes(t *testing.T) {
	fixed := time.Date(2026, 10, 11, 12, 0, 0, 0, time.UTC)
	opts := Options{
		Limits: DefaultLimits(),
		Now:    func() time.Time { return fixed },
	}

	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	rm.Resource().Attributes().PutStr("service.name", "genai-worker")
	rm.SetSchemaUrl("https://opentelemetry.io/schemas/1.40.0")
	sm := rm.ScopeMetrics().AppendEmpty()
	sm.Scope().SetName("otel.genai")
	sm.Scope().SetVersion("1.0.0")
	sm.SetSchemaUrl("https://opentelemetry.io/schemas/1.40.0")

	// 1. Gauge (double + exemplar)
	mGauge := sm.Metrics().AppendEmpty()
	mGauge.SetName("gen_ai.Server.active_requests")
	mGauge.SetDescription("Active GenAI requests")
	mGauge.SetUnit("{request}")
	mGauge.Metadata().PutStr("prometheus.type", "gauge")
	gdp := mGauge.SetEmptyGauge().DataPoints().AppendEmpty()
	gdp.SetTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
	gdp.SetDoubleValue(12.5)
	gdp.Attributes().PutStr("gen_ai.provider.name", "gcp.vertex_ai")
	ex := gdp.Exemplars().AppendEmpty()
	ex.SetTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
	ex.SetDoubleValue(12.5)
	ex.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
	ex.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 8})
	ex.FilteredAttributes().PutStr("region", "us-central1")

	// 2. Sum (int64, cumulative, monotonic)
	mSum := sm.Metrics().AppendEmpty()
	mSum.SetName("gen_ai.client.token.usage")
	mSum.SetUnit("{token}")
	sum := mSum.SetEmptySum()
	sum.SetAggregationTemporality(pmetric.AggregationTemporalityCumulative)
	sum.SetIsMonotonic(true)
	sdp := sum.DataPoints().AppendEmpty()
	sdp.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	sdp.SetTimestamp(pcommon.Timestamp(1_700_000_002_000_000_000))
	sdp.SetIntValue(4096)
	sdp.Attributes().PutStr("gen_ai.token.type", "input")

	// 3. Histogram
	mHist := sm.Metrics().AppendEmpty()
	mHist.SetName("gen_ai.client.operation.duration")
	mHist.SetUnit("s")
	hist := mHist.SetEmptyHistogram()
	hist.SetAggregationTemporality(pmetric.AggregationTemporalityDelta)
	hdp := hist.DataPoints().AppendEmpty()
	hdp.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	hdp.SetTimestamp(pcommon.Timestamp(1_700_000_003_000_000_000))
	hdp.SetCount(10)
	hdp.SetSum(4.5)
	hdp.SetMin(0.1)
	hdp.SetMax(1.2)
	hdp.ExplicitBounds().FromRaw([]float64{0.25, 0.5, 1.0})
	hdp.BucketCounts().FromRaw([]uint64{3, 4, 2, 1})

	// 4. ExponentialHistogram
	mExp := sm.Metrics().AppendEmpty()
	mExp.SetName("gen_ai.Server.time_to_first_token")
	mExp.SetUnit("s")
	exp := mExp.SetEmptyExponentialHistogram()
	exp.SetAggregationTemporality(pmetric.AggregationTemporalityDelta)
	edp := exp.DataPoints().AppendEmpty()
	edp.SetTimestamp(pcommon.Timestamp(1_700_000_004_000_000_000))
	edp.SetCount(5)
	edp.SetSum(1.8)
	edp.SetScale(3)
	edp.SetZeroCount(1)
	edp.SetZeroThreshold(0.001)
	edp.Positive().SetOffset(2)
	edp.Positive().BucketCounts().FromRaw([]uint64{2, 2})

	// 5. Summary
	mSumy := sm.Metrics().AppendEmpty()
	mSumy.SetName("rpc.client.duration")
	sumyDP := mSumy.SetEmptySummary().DataPoints().AppendEmpty()
	sumyDP.SetTimestamp(pcommon.Timestamp(1_700_000_005_000_000_000))
	sumyDP.SetCount(100)
	sumyDP.SetSum(55.0)
	qv := sumyDP.QuantileValues().AppendEmpty()
	qv.SetQuantile(0.95)
	qv.SetValue(1.1)

	rows, rejects := MetricRows(md, opts)
	if len(rejects) != 0 {
		t.Fatalf("unexpected rejections: %+v", rejects)
	}
	if len(rows) != 5 {
		t.Fatalf("len(rows) = %d, want 5", len(rows))
	}

	// Verify Gauge row
	if rows[0]["metric_type"] != MetricTypeGauge || rows[0]["value_type"] != ScalarValueTypeDouble || rows[0]["value_double"] != 12.5 {
		t.Errorf("gauge row = %+v", rows[0])
	}
	if rows[0]["metric_metadata"] != `{"prometheus.type":"gauge"}` {
		t.Errorf("gauge metric_metadata = %v", rows[0]["metric_metadata"])
	}
	exRows, ok := rows[0]["exemplars"].([]Row)
	if !ok || len(exRows) != 1 || exRows[0]["trace_id"] != "0102030405060708090a0b0c0d0e0f10" {
		t.Errorf("gauge exemplars = %+v", rows[0]["exemplars"])
	}

	// Verify Sum row
	if rows[1]["metric_type"] != MetricTypeSum || rows[1]["value_type"] != ScalarValueTypeInt64 || rows[1]["value_int64"] != int64(4096) {
		t.Errorf("sum row = %+v", rows[1])
	}
	if rows[1]["aggregation_temporality"] != TemporalityCumulative || rows[1]["is_monotonic"] != true {
		t.Errorf("sum temporality/monotonic = %+v", rows[1])
	}

	// Verify Histogram row
	if rows[2]["metric_type"] != MetricTypeHistogram || rows[2]["count"] != int64(10) || rows[2]["sum"] != 4.5 {
		t.Errorf("histogram row = %+v", rows[2])
	}
	if bounds := rows[2]["explicit_bounds"].([]float64); len(bounds) != 3 {
		t.Errorf("explicit_bounds = %v", bounds)
	}
	if buckets := rows[2]["bucket_counts"].([]int64); len(buckets) != 4 {
		t.Errorf("bucket_counts = %v", buckets)
	}

	// Verify ExponentialHistogram row
	if rows[3]["metric_type"] != MetricTypeExponentialHistogram || rows[3]["exp_scale"] != int64(3) || rows[3]["exp_zero_count"] != int64(1) {
		t.Errorf("exp histogram row = %+v", rows[3])
	}
	pos, ok := rows[3]["exp_positive"].(Row)
	if !ok || pos["offset"] != int64(2) {
		t.Errorf("exp_positive = %+v", rows[3]["exp_positive"])
	}

	// Verify Summary row
	if rows[4]["metric_type"] != MetricTypeSummary || rows[4]["count"] != int64(100) {
		t.Errorf("summary row = %+v", rows[4])
	}
	qRows, ok := rows[4]["summary_quantiles"].([]Row)
	if !ok || len(qRows) != 1 || qRows[0]["quantile"] != 0.95 || qRows[0]["value"] != 1.1 {
		t.Errorf("summary_quantiles = %+v", rows[4]["summary_quantiles"])
	}

	for i, r := range rows {
		fp, ok := r["point_fingerprint"].(string)
		if !ok || !strings.HasPrefix(fp, schema.FingerprintPrefix) {
			t.Errorf("row[%d] point_fingerprint = %q, want fp1:*", i, fp)
		}
	}
}

func TestMetricRejectionsAndQuarantine(t *testing.T) {
	fixed := time.Date(2026, 10, 11, 12, 0, 0, 0, time.UTC)
	opts := Options{
		Limits:           DefaultLimits(),
		ExporterInstance: "collector-1",
		MaxRowBytes:      1 << 20,
		Now:              func() time.Time { return fixed },
	}

	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	rm.Resource().Attributes().PutStr("service.name", "svc")
	sm := rm.ScopeMetrics().AppendEmpty()

	// idx 0: empty metric name -> INVALID_ID
	m0 := sm.Metrics().AppendEmpty()
	dp0 := m0.SetEmptyGauge().DataPoints().AppendEmpty()
	dp0.SetTimestamp(1_700_000_000_000_000_000)
	dp0.SetDoubleValue(1.0)

	// idx 1: missing timestamp -> MISSING_TIMESTAMP
	m1 := sm.Metrics().AppendEmpty()
	m1.SetName("m.missing_ts")
	dp1 := m1.SetEmptyGauge().DataPoints().AppendEmpty()
	dp1.SetDoubleValue(1.0)

	// idx 2: overflowing timestamp -> TIMESTAMP_OVERFLOW
	m2 := sm.Metrics().AppendEmpty()
	m2.SetName("m.overflow_ts")
	dp2 := m2.SetEmptyGauge().DataPoints().AppendEmpty()
	dp2.SetTimestamp(pcommon.Timestamp(1 << 63))
	dp2.SetDoubleValue(1.0)

	// idx 3: overflowing uint64 count -> SERIALIZATION
	m3 := sm.Metrics().AppendEmpty()
	m3.SetName("m.overflow_count")
	dp3 := m3.SetEmptyHistogram().DataPoints().AppendEmpty()
	dp3.SetTimestamp(1_700_000_000_000_000_000)
	dp3.SetCount(uint64(math.MaxInt64) + 1)

	// idx 4: valid point
	m4 := sm.Metrics().AppendEmpty()
	m4.SetName("m.ok")
	dp4 := m4.SetEmptyGauge().DataPoints().AppendEmpty()
	dp4.SetTimestamp(1_700_000_000_000_000_000)
	dp4.SetIntValue(7)

	rows, rejects := MetricRows(md, opts)
	if len(rows) != 1 {
		t.Fatalf("len(rows) = %d, want 1", len(rows))
	}
	if len(rejects) != 4 {
		t.Fatalf("len(rejects) = %d, want 4: %+v", len(rejects), rejects)
	}

	var entries []QuarantineEntry
	for _, r := range rejects {
		entries = append(entries, QuarantineEntry{Rejection: r})
	}
	qRows := MetricQuarantineRows(md, entries, opts)
	if len(qRows) != 4 {
		t.Fatalf("len(qRows) = %d, want 4", len(qRows))
	}
	wantCodes := []string{"INVALID_ID", "MISSING_TIMESTAMP", "TIMESTAMP_OVERFLOW", "SERIALIZATION"}
	for i, want := range wantCodes {
		if qRows[i]["signal"] != schema.SignalMetrics {
			t.Errorf("qRows[%d].signal = %v, want %q", i, qRows[i]["signal"], schema.SignalMetrics)
		}
		if qRows[i]["error_code"] != want {
			t.Errorf("qRows[%d].error_code = %v, want %q", i, qRows[i]["error_code"], want)
		}
	}

	selected := SelectMetrics(md, []int{4})
	if selected.DataPointCount() != 1 {
		t.Fatalf("selected DataPointCount = %d, want 1", selected.DataPointCount())
	}
	gotName := selected.ResourceMetrics().At(0).ScopeMetrics().At(0).Metrics().At(0).Name()
	if gotName != "m.ok" {
		t.Fatalf("selected metric name = %q, want m.ok", gotName)
	}
}

func TestMetricRowsPreservesNonFiniteFloats(t *testing.T) {
	fixed := time.Date(2026, 10, 11, 12, 0, 0, 0, time.UTC)
	opts := Options{
		Limits: DefaultLimits(),
		Now:    func() time.Time { return fixed },
	}
	const ts = pcommon.Timestamp(1_700_000_000_000_000_000)

	md := pmetric.NewMetrics()
	sm := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty()

	// Gauge with NaN, +Inf, -Inf points and non-finite exemplars.
	gm := sm.Metrics().AppendEmpty()
	gm.SetName("m.gauge.nonfinite")
	g := gm.SetEmptyGauge()
	for _, v := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		dp := g.DataPoints().AppendEmpty()
		dp.SetTimestamp(ts)
		dp.SetDoubleValue(v)
		ex := dp.Exemplars().AppendEmpty()
		ex.SetTimestamp(ts)
		ex.SetDoubleValue(v)
	}

	// Histogram with NaN sum, -Inf min, +Inf max.
	hm := sm.Metrics().AppendEmpty()
	hm.SetName("m.hist.nonfinite")
	hdp := hm.SetEmptyHistogram().DataPoints().AppendEmpty()
	hdp.SetTimestamp(ts)
	hdp.SetCount(2)
	hdp.SetSum(math.NaN())
	hdp.SetMin(math.Inf(-1))
	hdp.SetMax(math.Inf(1))

	// ExponentialHistogram with +Inf sum, -Inf min, NaN max.
	ehm := sm.Metrics().AppendEmpty()
	ehm.SetName("m.exphist.nonfinite")
	ehdp := ehm.SetEmptyExponentialHistogram().DataPoints().AppendEmpty()
	ehdp.SetTimestamp(ts)
	ehdp.SetCount(2)
	ehdp.SetSum(math.Inf(1))
	ehdp.SetMin(math.Inf(-1))
	ehdp.SetMax(math.NaN())

	// Summary with NaN sum and NaN/+Inf/-Inf quantile values.
	summ := sm.Metrics().AppendEmpty()
	summ.SetName("m.summary.nonfinite")
	sdp := summ.SetEmptySummary().DataPoints().AppendEmpty()
	sdp.SetTimestamp(ts)
	sdp.SetCount(3)
	sdp.SetSum(math.NaN())
	for i, v := range []float64{math.NaN(), math.Inf(1), math.Inf(-1)} {
		qv := sdp.QuantileValues().AppendEmpty()
		qv.SetQuantile(float64(i+1) * 0.25)
		qv.SetValue(v)
	}

	rows, rejects := MetricRows(md, opts)
	if len(rejects) != 0 {
		t.Fatalf("unexpected rejections for non-finite floats: %+v", rejects)
	}
	if len(rows) != 6 {
		t.Fatalf("len(rows) = %d, want 6", len(rows))
	}

	if v, ok := rows[0]["value_double"].(float64); !ok || !math.IsNaN(v) {
		t.Fatalf("rows[0].value_double = %v, want NaN", rows[0]["value_double"])
	}
	if v, ok := rows[1]["value_double"].(float64); !ok || !math.IsInf(v, 1) {
		t.Fatalf("rows[1].value_double = %v, want +Inf", rows[1]["value_double"])
	}
	if v, ok := rows[2]["value_double"].(float64); !ok || !math.IsInf(v, -1) {
		t.Fatalf("rows[2].value_double = %v, want -Inf", rows[2]["value_double"])
	}
	if v, ok := rows[3]["sum"].(float64); !ok || !math.IsNaN(v) {
		t.Fatalf("rows[3].sum = %v, want NaN", rows[3]["sum"])
	}
	if v, ok := rows[4]["sum"].(float64); !ok || !math.IsInf(v, 1) {
		t.Fatalf("rows[4].sum = %v, want +Inf", rows[4]["sum"])
	}
	if v, ok := rows[5]["sum"].(float64); !ok || !math.IsNaN(v) {
		t.Fatalf("rows[5].sum = %v, want NaN", rows[5]["sum"])
	}
}

func TestMetricPointFingerprintsIncludeDistributionsAndExemplars(t *testing.T) {
	fixed := time.Date(2026, 10, 11, 12, 0, 0, 0, time.UTC)
	opts := Options{
		Limits: DefaultLimits(),
		Now:    func() time.Time { return fixed },
	}
	const ts = pcommon.Timestamp(1_700_000_000_000_000_000)

	fingerprintFor := func(t *testing.T, build func(pmetric.Metric)) string {
		t.Helper()
		md := pmetric.NewMetrics()
		m := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		m.SetName("m.fp")
		build(m)
		rows, rejects := MetricRows(md, opts)
		if len(rejects) != 0 || len(rows) != 1 {
			t.Fatalf("MetricRows() rows=%d rejects=%+v", len(rows), rejects)
		}
		fp, _ := rows[0]["point_fingerprint"].(string)
		return fp
	}

	// 1. Histogram explicit_bounds and bucket_counts.
	histBase := fingerprintFor(t, func(m pmetric.Metric) {
		dp := m.SetEmptyHistogram().DataPoints().AppendEmpty()
		dp.SetTimestamp(ts)
		dp.SetCount(3)
		dp.SetSum(6.0)
		dp.ExplicitBounds().FromRaw([]float64{1.0, 5.0})
		dp.BucketCounts().FromRaw([]uint64{1, 1, 1})
	})
	histBoundsChanged := fingerprintFor(t, func(m pmetric.Metric) {
		dp := m.SetEmptyHistogram().DataPoints().AppendEmpty()
		dp.SetTimestamp(ts)
		dp.SetCount(3)
		dp.SetSum(6.0)
		dp.ExplicitBounds().FromRaw([]float64{1.0, 10.0})
		dp.BucketCounts().FromRaw([]uint64{1, 1, 1})
	})
	histBucketsChanged := fingerprintFor(t, func(m pmetric.Metric) {
		dp := m.SetEmptyHistogram().DataPoints().AppendEmpty()
		dp.SetTimestamp(ts)
		dp.SetCount(3)
		dp.SetSum(6.0)
		dp.ExplicitBounds().FromRaw([]float64{1.0, 5.0})
		dp.BucketCounts().FromRaw([]uint64{0, 2, 1})
	})
	if histBase == histBoundsChanged {
		t.Errorf("histogram point_fingerprint did not change when explicit_bounds changed: %q", histBase)
	}
	if histBase == histBucketsChanged {
		t.Errorf("histogram point_fingerprint did not change when bucket_counts changed: %q", histBase)
	}

	// 2. ExponentialHistogram buckets, threshold, min, max.
	expBase := fingerprintFor(t, func(m pmetric.Metric) {
		dp := m.SetEmptyExponentialHistogram().DataPoints().AppendEmpty()
		dp.SetTimestamp(ts)
		dp.SetCount(3)
		dp.SetSum(6.0)
		dp.SetMin(1.0)
		dp.SetMax(3.0)
		dp.SetScale(1)
		dp.SetZeroCount(0)
		dp.SetZeroThreshold(0.0)
		dp.Positive().SetOffset(1)
		dp.Positive().BucketCounts().FromRaw([]uint64{1, 2})
		dp.Negative().SetOffset(0)
		dp.Negative().BucketCounts().FromRaw([]uint64{1})
	})
	expPosChanged := fingerprintFor(t, func(m pmetric.Metric) {
		dp := m.SetEmptyExponentialHistogram().DataPoints().AppendEmpty()
		dp.SetTimestamp(ts)
		dp.SetCount(3)
		dp.SetSum(6.0)
		dp.SetMin(1.0)
		dp.SetMax(3.0)
		dp.SetScale(1)
		dp.SetZeroCount(0)
		dp.SetZeroThreshold(0.0)
		dp.Positive().SetOffset(1)
		dp.Positive().BucketCounts().FromRaw([]uint64{2, 1})
		dp.Negative().SetOffset(0)
		dp.Negative().BucketCounts().FromRaw([]uint64{1})
	})
	expNegChanged := fingerprintFor(t, func(m pmetric.Metric) {
		dp := m.SetEmptyExponentialHistogram().DataPoints().AppendEmpty()
		dp.SetTimestamp(ts)
		dp.SetCount(3)
		dp.SetSum(6.0)
		dp.SetMin(1.0)
		dp.SetMax(3.0)
		dp.SetScale(1)
		dp.SetZeroCount(0)
		dp.SetZeroThreshold(0.0)
		dp.Positive().SetOffset(1)
		dp.Positive().BucketCounts().FromRaw([]uint64{1, 2})
		dp.Negative().SetOffset(1)
		dp.Negative().BucketCounts().FromRaw([]uint64{1})
	})
	expThresholdChanged := fingerprintFor(t, func(m pmetric.Metric) {
		dp := m.SetEmptyExponentialHistogram().DataPoints().AppendEmpty()
		dp.SetTimestamp(ts)
		dp.SetCount(3)
		dp.SetSum(6.0)
		dp.SetMin(1.0)
		dp.SetMax(3.0)
		dp.SetScale(1)
		dp.SetZeroCount(0)
		dp.SetZeroThreshold(0.001)
		dp.Positive().SetOffset(1)
		dp.Positive().BucketCounts().FromRaw([]uint64{1, 2})
		dp.Negative().SetOffset(0)
		dp.Negative().BucketCounts().FromRaw([]uint64{1})
	})
	expMinChanged := fingerprintFor(t, func(m pmetric.Metric) {
		dp := m.SetEmptyExponentialHistogram().DataPoints().AppendEmpty()
		dp.SetTimestamp(ts)
		dp.SetCount(3)
		dp.SetSum(6.0)
		dp.SetMin(0.5)
		dp.SetMax(3.0)
		dp.SetScale(1)
		dp.SetZeroCount(0)
		dp.SetZeroThreshold(0.0)
		dp.Positive().SetOffset(1)
		dp.Positive().BucketCounts().FromRaw([]uint64{1, 2})
		dp.Negative().SetOffset(0)
		dp.Negative().BucketCounts().FromRaw([]uint64{1})
	})
	expMaxChanged := fingerprintFor(t, func(m pmetric.Metric) {
		dp := m.SetEmptyExponentialHistogram().DataPoints().AppendEmpty()
		dp.SetTimestamp(ts)
		dp.SetCount(3)
		dp.SetSum(6.0)
		dp.SetMin(1.0)
		dp.SetMax(4.0)
		dp.SetScale(1)
		dp.SetZeroCount(0)
		dp.SetZeroThreshold(0.0)
		dp.Positive().SetOffset(1)
		dp.Positive().BucketCounts().FromRaw([]uint64{1, 2})
		dp.Negative().SetOffset(0)
		dp.Negative().BucketCounts().FromRaw([]uint64{1})
	})
	for name, other := range map[string]string{
		"exp_positive":       expPosChanged,
		"exp_negative":       expNegChanged,
		"exp_zero_threshold": expThresholdChanged,
		"min":                expMinChanged,
		"max":                expMaxChanged,
	} {
		if expBase == other {
			t.Errorf("exponential histogram point_fingerprint did not change when %s changed: %q", name, expBase)
		}
	}

	// 3. Summary quantiles.
	sumBase := fingerprintFor(t, func(m pmetric.Metric) {
		dp := m.SetEmptySummary().DataPoints().AppendEmpty()
		dp.SetTimestamp(ts)
		dp.SetCount(10)
		dp.SetSum(5.0)
		qv := dp.QuantileValues().AppendEmpty()
		qv.SetQuantile(0.5)
		qv.SetValue(0.4)
	})
	sumQuantileChanged := fingerprintFor(t, func(m pmetric.Metric) {
		dp := m.SetEmptySummary().DataPoints().AppendEmpty()
		dp.SetTimestamp(ts)
		dp.SetCount(10)
		dp.SetSum(5.0)
		qv := dp.QuantileValues().AppendEmpty()
		qv.SetQuantile(0.5)
		qv.SetValue(0.8)
	})
	if sumBase == sumQuantileChanged {
		t.Errorf("summary point_fingerprint did not change when summary_quantiles changed: %q", sumBase)
	}

	// 4. Exemplars.
	exBase := fingerprintFor(t, func(m pmetric.Metric) {
		dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
		dp.SetTimestamp(ts)
		dp.SetDoubleValue(1.0)
		ex := dp.Exemplars().AppendEmpty()
		ex.SetTimestamp(ts)
		ex.SetDoubleValue(1.0)
		ex.SetTraceID([16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
		ex.SetSpanID([8]byte{1, 2, 3, 4, 5, 6, 7, 8})
		ex.FilteredAttributes().PutStr("k", "v1")
	})
	exChanged := fingerprintFor(t, func(m pmetric.Metric) {
		dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
		dp.SetTimestamp(ts)
		dp.SetDoubleValue(1.0)
		ex := dp.Exemplars().AppendEmpty()
		ex.SetTimestamp(ts)
		ex.SetDoubleValue(1.0)
		ex.SetTraceID([16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
		ex.SetSpanID([8]byte{1, 2, 3, 4, 5, 6, 7, 8})
		ex.FilteredAttributes().PutStr("k", "v2")
	})
	if exBase == exChanged {
		t.Errorf("gauge point_fingerprint did not change when exemplars changed: %q", exBase)
	}
}

func TestMetricQuarantineRowsCancelledContextShortCircuits(t *testing.T) {
	const totalPoints = 10_000
	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	sm := rm.ScopeMetrics().AppendEmpty()
	m := sm.Metrics().AppendEmpty()
	m.SetName("cpu.utilization")
	dps := m.SetEmptyGauge().DataPoints()

	entries := make([]QuarantineEntry, totalPoints)
	for i := range totalPoints {
		dp := dps.AppendEmpty()
		dp.SetTimestamp(pcommon.Timestamp(1760000000000000000 + int64(i)))
		dp.SetDoubleValue(float64(i))
		entries[i] = QuarantineEntry{
			Rejection: Rejection{Index: i, Reason: ReasonAttributeCount},
		}
	}

	// Verify visitMetricPoints stops immediately when the visitor returns false.
	visited := 0
	cont := visitMetricPoints(m, func(_ int, _ metricPointRef) bool {
		visited++
		return false
	})
	if cont || visited != 1 {
		t.Fatalf("visitMetricPoints cont=%v visited=%d, want false and 1", cont, visited)
	}

	// Verify MetricQuarantineRows short-circuits remaining points once ctx is cancelled after point 1.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	offloadCalls := 0
	rows := MetricQuarantineRows(md, entries, Options{
		Context:                   ctx,
		Limits:                    DefaultLimits(),
		MaxQuarantinePayloadBytes: 8 * 1024 * 1024,
		QuarantinePayloadOffloader: func(_ context.Context, _ string, _ []byte) ObjectRef {
			offloadCalls++
			cancel()
			return ObjectRef{URI: "gs://b/k"}
		},
	})
	if offloadCalls != 1 {
		t.Fatalf("QuarantinePayloadOffloader called %d times, want 1 (must short-circuit remaining %d points)",
			offloadCalls, totalPoints-1)
	}
	if len(rows) != 1 {
		t.Fatalf("len(rows) = %d, want 1", len(rows))
	}
}

func TestV1CandidateMetricRowsTypeTaggedPointFingerprint(t *testing.T) {
	buildGauge := func(configure func(pmetric.Metrics, pmetric.Metric, pmetric.NumberDataPoint)) pmetric.Metrics {
		md := pmetric.NewMetrics()
		rm := md.ResourceMetrics().AppendEmpty()
		rm.Resource().Attributes().PutStr("service.name", "metrics-svc")
		sm := rm.ScopeMetrics().AppendEmpty()
		m := sm.Metrics().AppendEmpty()
		m.SetName("http.server.duration")
		dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
		dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		dp.SetIntValue(1)
		configure(md, m, dp)
		return md
	}

	opts := testOpts()
	opts.Contract = schema.ContractV1Candidate

	// 1. Point attributes: int 42 vs string "42" produce distinct point_fingerprint with 0 sidecars.
	rInt, rej1 := MetricRows(buildGauge(func(_ pmetric.Metrics, _ pmetric.Metric, dp pmetric.NumberDataPoint) {
		dp.Attributes().PutInt("code", 42)
		ex := dp.Exemplars().AppendEmpty()
		ex.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		ex.SetIntValue(1)
		ex.FilteredAttributes().PutInt("ex_k", 42)
	}), opts)
	rStr, rej2 := MetricRows(buildGauge(func(_ pmetric.Metrics, _ pmetric.Metric, dp pmetric.NumberDataPoint) {
		dp.Attributes().PutStr("code", "42")
		ex := dp.Exemplars().AppendEmpty()
		ex.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		ex.SetIntValue(1)
		ex.FilteredAttributes().PutInt("ex_k", 42)
	}), opts)
	if len(rej1) != 0 || len(rej2) != 0 || len(rInt) != 1 || len(rStr) != 1 {
		t.Fatalf("unexpected rows/rejects: (%d,%v) (%d,%v)", len(rInt), rej1, len(rStr), rej2)
	}
	fpInt := rInt[0]["point_fingerprint"].(string)
	fpStr := rStr[0]["point_fingerprint"].(string)
	if !strings.HasPrefix(fpInt, schema.FingerprintPrefix) || len(fpInt) != 68 {
		t.Fatalf("fpInt = %q, want 68-char fp1:...", fpInt)
	}
	if fpInt == fpStr {
		t.Fatalf("int 42 and string \"42\" collided to the same point_fingerprint %q", fpInt)
	}

	// Verify 0 *_schema sidecars and 0 schema_version anywhere in row.
	for _, k := range []string{"attributes_schema", "metric_metadata_schema", "schema_version"} {
		if _, ok := rInt[0][k]; ok {
			t.Errorf("ContractV1Candidate metric row unexpectedly contains %q", k)
		}
	}
	for _, bagKey := range []string{"resource", "instrumentation_scope"} {
		if bag, ok := rInt[0][bagKey].(Row); ok {
			if _, ok := bag["attributes_schema"]; ok {
				t.Errorf("%s unexpectedly contains attributes_schema", bagKey)
			}
		}
	}
	if exs, ok := rInt[0]["exemplars"].([]Row); ok && len(exs) == 1 {
		if _, ok := exs[0]["filtered_attributes_schema"]; ok {
			t.Error("exemplar unexpectedly contains filtered_attributes_schema")
		}
	}

	// 2. Also verify exemplar filtered_attributes, resource.attributes, and metric.metadata distinguish int 42 vs string "42".
	rExStr, _ := MetricRows(buildGauge(func(_ pmetric.Metrics, _ pmetric.Metric, dp pmetric.NumberDataPoint) {
		dp.Attributes().PutInt("code", 42)
		ex := dp.Exemplars().AppendEmpty()
		ex.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		ex.SetIntValue(1)
		ex.FilteredAttributes().PutStr("ex_k", "42")
	}), opts)
	if rExStr[0]["point_fingerprint"] == fpInt {
		t.Fatal("exemplar filtered_attributes int 42 vs string \"42\" collided")
	}

	rMetaInt, _ := MetricRows(buildGauge(func(_ pmetric.Metrics, m pmetric.Metric, _ pmetric.NumberDataPoint) {
		m.Metadata().PutInt("m", 42)
	}), opts)
	rMetaStr, _ := MetricRows(buildGauge(func(_ pmetric.Metrics, m pmetric.Metric, _ pmetric.NumberDataPoint) {
		m.Metadata().PutStr("m", "42")
	}), opts)
	if rMetaInt[0]["point_fingerprint"] == rMetaStr[0]["point_fingerprint"] {
		t.Fatal("metric_metadata int 42 vs string \"42\" collided")
	}

	// 3. PreserveMetricOrdinalPeersForContract preserves ordinal peer under ContractV1Candidate.
	dupMD := pmetric.NewMetrics()
	sm := dupMD.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty()
	m := sm.Metrics().AppendEmpty()
	m.SetName("dup.counter")
	g := m.SetEmptyGauge()
	for i := 0; i < 2; i++ {
		dp := g.DataPoints().AppendEmpty()
		dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		dp.SetIntValue(7)
	}
	dupRows, _ := MetricRows(dupMD, opts)
	if dupRows[0]["point_fingerprint"] == dupRows[1]["point_fingerprint"] {
		t.Fatal("duplicate points shared point_fingerprint")
	}
	peers := PreserveMetricOrdinalPeersForContract(dupMD, []int{0, 1}, []int{1}, Options{Contract: schema.ContractV1Candidate})
	if len(peers) != 2 || peers[0] != 0 || peers[1] != 1 {
		t.Fatalf("PreserveMetricOrdinalPeersForContract = %v, want [0 1]", peers)
	}
	replayRows, _ := MetricRows(SelectMetrics(dupMD, peers), opts)
	if replayRows[0]["point_fingerprint"] != dupRows[0]["point_fingerprint"] ||
		replayRows[1]["point_fingerprint"] != dupRows[1]["point_fingerprint"] {
		t.Fatal("replayed ContractV1Candidate point_fingerprints drifted from original")
	}
}

func TestMetricQuarantineRowsHonorsDeadlinePassedBeforeTimerFires(t *testing.T) {
	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	sm := rm.ScopeMetrics().AppendEmpty()
	m := sm.Metrics().AppendEmpty()
	m.SetName("cpu.utilization")
	dps := m.SetEmptyGauge().DataPoints()
	for i := range 8 {
		dp := dps.AppendEmpty()
		dp.SetTimestamp(pcommon.Timestamp(1_760_000_000_000_000_000 + int64(i)))
		dp.SetDoubleValue(float64(i))
	}

	// 1. Already-expired deadline with ctx.Err() == nil must return nil immediately
	// without visiting points or calling Now().
	nowCalls := 0
	expiredOpts := Options{
		Context: newDeadlineStepContext(0),
		Limits:  DefaultLimits(),
		Now: func() time.Time {
			nowCalls++
			return fixedNow
		},
	}
	got := MetricQuarantineRows(md, []QuarantineEntry{{
		Rejection: Rejection{Index: 7, Reason: ReasonAttributeCount},
	}}, expiredOpts)
	if got != nil {
		t.Fatalf("MetricQuarantineRows on past-deadline nil-Err context = %v, want nil", got)
	}
	if nowCalls != 0 {
		t.Fatalf("MetricQuarantineRows called Now() %d times on expired context, want 0 (must short-circuit before newQuarantineRowBuilder)", nowCalls)
	}

	// 2. Context expiring right inside quarantinedRecord.row() still populates
	// REQUIRED error_message and falls back to inline raw_payload without
	// calling the offloader.
	metricEntries := []QuarantineEntry{{
		Rejection: Rejection{Index: 0, Reason: ReasonAttributeCount, FieldPath: "attributes", Limit: 1, Actual: 2},
	}}
	liveChecks := calibrateOffloadGateLiveChecks(t, func(opts Options) []Row {
		return MetricQuarantineRows(md, metricEntries, opts)
	})
	offloadCalls := 0
	midRowOpts := Options{
		Context: newDeadlineStepContext(liveChecks),
		Limits:  DefaultLimits(),
		Now:     func() time.Time { return fixedNow },
		QuarantinePayloadOffloader: func(context.Context, string, []byte) ObjectRef {
			offloadCalls++
			return ObjectRef{URI: "gs://bucket/metric"}
		},
	}
	rows := MetricQuarantineRows(md, metricEntries, midRowOpts)
	if offloadCalls != 0 {
		t.Fatalf("QuarantinePayloadOffloader calls = %d, want 0 after deadline passed", offloadCalls)
	}
	if len(rows) != 1 {
		t.Fatalf("len(rows) = %d, want 1", len(rows))
	}
	if msg, ok := rows[0]["error_message"].(string); !ok || msg == "" {
		t.Fatalf("metric quarantine row missing REQUIRED error_message: %#v", rows[0]["error_message"])
	}
	if _, hasRef := rows[0]["payload_ref"]; hasRef {
		t.Fatalf("metric quarantine row unexpectedly set payload_ref after deadline passed: %#v", rows[0]["payload_ref"])
	}
	if raw, ok := rows[0]["raw_payload"].(string); !ok || raw == "" {
		t.Fatalf("metric quarantine row missing inline raw_payload fallback after deadline passed: %#v", rows[0]["raw_payload"])
	}
}

func TestResolveMetricPointFingerprintsForIndices(t *testing.T) {
	opts := Options{Limits: DefaultLimits()}

	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	rm.Resource().Attributes().PutStr("service.name", "resolve-metric-indices-svc")
	sm := rm.ScopeMetrics().AppendEmpty()
	addGauge := func(name string, val int64, secret string) {
		m := sm.Metrics().AppendEmpty()
		m.SetName(name)
		m.SetUnit("1")
		dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
		dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		dp.SetIntValue(val)
		if secret != "" {
			dp.Attributes().PutStr("note", secret)
		}
	}
	// Index layout:
	//   0: distinct base hash (dropped — pins `if only != nil && !only[idx]`)
	//   1: duplicate peer (dropped — must not advance surviving ordinals)
	//   2: duplicate peer (surviving -> ordinal 0)
	//   3: distinct surviving metric
	//   4: duplicate peer (surviving -> ordinal 1)
	addGauge("distinct_dropped_metric", 99, "")
	addGauge("shared_peer_metric", 7, "token sk-live-aaaa")
	addGauge("shared_peer_metric", 7, "token sk-live-bbbb")
	addGauge("distinct_surviving_metric", 42, "")
	addGauge("shared_peer_metric", 7, "token sk-live-cccc")

	if got := ResolveMetricPointFingerprintsForIndices(md, nil, opts); got != nil {
		t.Fatalf("ResolveMetricPointFingerprintsForIndices(nil) = %v, want nil", got)
	}
	if got := ResolveMetricPointFingerprintsForIndices(md, []int{}, opts); got != nil {
		t.Fatalf("ResolveMetricPointFingerprintsForIndices(empty) = %v, want nil", got)
	}

	red, err := redact.New(redact.Config{
		BlockedValuePatterns: []string{`sk-live-[0-9a-z]+`},
	})
	if err != nil {
		t.Fatalf("redact.New: %v", err)
	}
	redOpts := opts
	redOpts.Redactor = red

	surviving := []int{2, 3, 4}
	unordered := []int{4, 2, 3, 4}
	got := ResolveMetricPointFingerprintsForIndices(md, unordered, redOpts)
	want := ResolveMetricPointFingerprints(SelectMetrics(md, surviving), redOpts)
	if len(got) != len(surviving) {
		t.Fatalf("len(ResolveMetricPointFingerprintsForIndices) = %d, want %d (got=%v)", len(got), len(surviving), got)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ResolveMetricPointFingerprintsForIndices = %v, want %v", got, want)
	}
	if got[0] == "" || got[1] == "" || got[2] == "" {
		t.Fatalf("expected non-empty fingerprints, got %v", got)
	}
	if got[0] == got[2] {
		t.Fatalf("surviving duplicate peers collided on fingerprint %q", got[0])
	}
	// Confirm caller-owned md was not mutated by redaction.
	if v, ok := sm.Metrics().At(2).Gauge().DataPoints().At(0).Attributes().Get("note"); !ok || v.Str() != "token sk-live-bbbb" {
		t.Fatalf("caller metric attribute mutated by ResolveMetricPointFingerprintsForIndices: %v (%v)", v, ok)
	}
}
