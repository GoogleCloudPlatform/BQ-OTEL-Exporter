// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package transform // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"

import (
	"crypto/sha256"
	"hash"
	"math"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/pmetric"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/otlpjson"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/redact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
)

// Metric type, aggregation temporality, and scalar value type constants written
// to otel_metrics.
const (
	MetricTypeGauge                = "GAUGE"
	MetricTypeSum                  = "SUM"
	MetricTypeHistogram            = "HISTOGRAM"
	MetricTypeExponentialHistogram = "EXPONENTIAL_HISTOGRAM"
	MetricTypeSummary              = "SUMMARY"

	TemporalityUnspecified = "UNSPECIFIED"
	TemporalityDelta       = "DELTA"
	TemporalityCumulative  = "CUMULATIVE"

	ScalarValueTypeDouble = "DOUBLE"
	ScalarValueTypeInt64  = "INT64"
)

// MetricRows converts a metrics batch into rows, one per data point, dropping
// points that violate the metric contract or breach the FR8 structural limits
// and reporting them as rejections.
//
// Index in a rejection is the 0-based position of the data point in a
// flattened walk of the batch, matching MetricQuarantineRows and SelectMetrics.
func MetricRows(md pmetric.Metrics, opts Options) ([]Row, []Rejection) {
	// Step 0: redact before anything reads an attribute, metadata entry, or
	// exemplar. point_fingerprint below is taken from the redacted point.
	md = opts.Redactor.Metrics(md)
	received := opts.now()
	rows := make([]Row, 0, md.DataPointCount())
	var rejects []Rejection
	v1Fingerprints := fingerprinterV1{}
	v1Hash := sha256.New()
	idx := -1

	for _, rm := range md.ResourceMetrics().All() {
		resource := rm.Resource()
		resBad := checkEnvelopeMap(opts, resource.Attributes(), "resource.attributes", true)
		var res encodedBag
		var resTrunc bool
		resEncoded := false
		ensureRes := func() {
			if !resEncoded {
				effRes, cut := truncateResource(resource, opts.Limits, false)
				resTrunc = cut
				res = encodeBag(effRes.Attributes(), effRes.DroppedAttributesCount())
				if opts.onEncodeResource != nil {
					opts.onEncodeResource()
				}
				resEncoded = true
			}
		}
		svc, svcTrunc := truncateResolvedString(sanitize(stringAttr(resource.Attributes(), serviceNameAttr)), opts.Limits)

		for _, sm := range rm.ScopeMetrics().All() {
			scope := sm.Scope()
			var scopeBad *Violation
			if resBad == nil {
				scopeBad = checkEnvelopeMap(opts, scope.Attributes(), "instrumentation_scope.attributes", true)
			}
			origin := metricOrigin{
				resSchemaURL:   rm.SchemaUrl(),
				scopeSchemaURL: sm.SchemaUrl(),
				svc:            svc,
			}
			var scopeTrunc bool
			scopeEncoded := false
			ensureOrigin := func() {
				ensureRes()
				if !scopeEncoded {
					effScope, cut := truncateScope(scope, opts.Limits, false)
					scopeTrunc = cut
					origin.res = res
					origin.scope = encodedScope{
						name:    sanitize(effScope.Name()),
						version: sanitize(effScope.Version()),
						bag:     encodeBag(effScope.Attributes(), effScope.DroppedAttributesCount()),
					}
					if opts.onEncodeScope != nil {
						opts.onEncodeScope()
					}
					origin.v1Digest = hashOriginV1(v1Hash, resource, rm.SchemaUrl(), scope, sm.SchemaUrl(), opts.onSHA256)
					scopeEncoded = true
				}
			}

			for _, m := range sm.Metrics().All() {
				var metaBad *Violation
				if resBad == nil && scopeBad == nil {
					metaBad = checkEnvelopeMap(opts, m.Metadata(), "metric_metadata", true)
				}
				metricName, nameTrunc := truncateResolvedString(sanitize(m.Name()), opts.Limits)
				metricDesc, descTrunc := truncateResolvedString(sanitize(m.Description()), opts.Limits)
				metricUnit, unitTrunc := truncateResolvedString(sanitize(m.Unit()), opts.Limits)
				desc := metricDescriptor{
					name:    metricName,
					rawName: m.Name(),
					desc:    metricDesc,
					rawDesc: m.Description(),
					unit:    metricUnit,
					rawUnit: m.Unit(),
					hasMeta: m.Metadata().Len() > 0,
					rawMeta: m.Metadata(),
				}
				var topStrBad *Violation
				if resBad == nil && scopeBad == nil && metaBad == nil {
					topStrBad = checkMetricTopStrings(desc, opts.Limits)
				}
				envLim := metricEnvelopeLimits{
					resBad:    resBad,
					scopeBad:  scopeBad,
					metaBad:   metaBad,
					topStrBad: topStrBad,
				}
				var metaTrunc bool
				metaEncoded := false
				ensurePointReady := func() {
					ensureOrigin()
					if !metaEncoded {
						effMeta, cut := truncateMap(m.Metadata(), opts.Limits)
						metaTrunc = cut
						desc.meta = otlpjson.EncodePlainMap(effMeta)
						metaEncoded = true
					}
				}
				envelopeTrunc := func() bool {
					return resTrunc || svcTrunc || scopeTrunc || metaTrunc || nameTrunc || descTrunc || unitTrunc
				}

				switch m.Type() {
				case pmetric.MetricTypeGauge:
					desc.metricType = MetricTypeGauge
					for _, dp := range m.Gauge().DataPoints().All() {
						idx++
						if bad := checkNumberPoint(dp, desc, envLim, opts.Limits); bad != nil {
							rejects = append(rejects, Rejection{idx, bad.Reason, bad.FieldPath, bad.Limit, bad.Actual})
							continue
						}
						ensurePointReady()
						if opts.onEncodeRecord != nil {
							opts.onEncodeRecord()
						}
						rows = append(rows, numberPointRowV1(dp, desc, origin, v1Fingerprints, v1Hash, received, opts.Limits, envelopeTrunc()))
					}

				case pmetric.MetricTypeSum:
					desc.metricType = MetricTypeSum
					desc.temporality = temporalityName(m.Sum().AggregationTemporality())
					monotonic := m.Sum().IsMonotonic()
					desc.monotonic = &monotonic
					for _, dp := range m.Sum().DataPoints().All() {
						idx++
						if bad := checkNumberPoint(dp, desc, envLim, opts.Limits); bad != nil {
							rejects = append(rejects, Rejection{idx, bad.Reason, bad.FieldPath, bad.Limit, bad.Actual})
							continue
						}
						ensurePointReady()
						if opts.onEncodeRecord != nil {
							opts.onEncodeRecord()
						}
						rows = append(rows, numberPointRowV1(dp, desc, origin, v1Fingerprints, v1Hash, received, opts.Limits, envelopeTrunc()))
					}

				case pmetric.MetricTypeHistogram:
					desc.metricType = MetricTypeHistogram
					desc.temporality = temporalityName(m.Histogram().AggregationTemporality())
					for _, dp := range m.Histogram().DataPoints().All() {
						idx++
						if bad := checkHistogramPoint(dp, desc, envLim, opts.Limits); bad != nil {
							rejects = append(rejects, Rejection{idx, bad.Reason, bad.FieldPath, bad.Limit, bad.Actual})
							continue
						}
						ensurePointReady()
						if opts.onEncodeRecord != nil {
							opts.onEncodeRecord()
						}
						rows = append(rows, histogramPointRowV1(dp, desc, origin, v1Fingerprints, v1Hash, received, opts.Limits, envelopeTrunc()))
					}

				case pmetric.MetricTypeExponentialHistogram:
					desc.metricType = MetricTypeExponentialHistogram
					desc.temporality = temporalityName(m.ExponentialHistogram().AggregationTemporality())
					for _, dp := range m.ExponentialHistogram().DataPoints().All() {
						idx++
						if bad := checkExpHistogramPoint(dp, desc, envLim, opts.Limits); bad != nil {
							rejects = append(rejects, Rejection{idx, bad.Reason, bad.FieldPath, bad.Limit, bad.Actual})
							continue
						}
						ensurePointReady()
						if opts.onEncodeRecord != nil {
							opts.onEncodeRecord()
						}
						rows = append(rows, expHistogramPointRowV1(dp, desc, origin, v1Fingerprints, v1Hash, received, opts.Limits, envelopeTrunc()))
					}

				case pmetric.MetricTypeSummary:
					desc.metricType = MetricTypeSummary
					for _, dp := range m.Summary().DataPoints().All() {
						idx++
						if bad := checkSummaryPoint(dp, desc, envLim, opts.Limits); bad != nil {
							rejects = append(rejects, Rejection{idx, bad.Reason, bad.FieldPath, bad.Limit, bad.Actual})
							continue
						}
						ensurePointReady()
						if opts.onEncodeRecord != nil {
							opts.onEncodeRecord()
						}
						rows = append(rows, summaryPointRowV1(dp, desc, origin, v1Fingerprints, v1Hash, received, opts.Limits, envelopeTrunc()))
					}
				}
			}
		}
	}
	return rows, rejects
}

type metricOrigin struct {
	res            encodedBag
	resSchemaURL   string
	scope          encodedScope
	scopeSchemaURL string
	svc            string
	v1Digest       [32]byte
}

type metricDescriptor struct {
	name        string
	rawName     string
	desc        string
	rawDesc     string
	unit        string
	rawUnit     string
	metricType  string
	temporality string
	monotonic   *bool
	meta        string
	hasMeta     bool
	rawMeta     pcommon.Map
}

func temporalityName(t pmetric.AggregationTemporality) string {
	switch t {
	case pmetric.AggregationTemporalityDelta:
		return TemporalityDelta
	case pmetric.AggregationTemporalityCumulative:
		return TemporalityCumulative
	case pmetric.AggregationTemporalityUnspecified:
		return TemporalityUnspecified
	}
	return TemporalityUnspecified
}

func hasNoRecordedValue(flags pmetric.DataPointFlags) bool {
	return flags.NoRecordedValue()
}

func checkMetricTopStrings(desc metricDescriptor, l Limits) *Violation {
	if l.truncateOversize() {
		// Never fabricate an empty required metric_name if MaxValueBytes is
		// smaller than the leading UTF-8 rune of a non-empty metric name
		// (including invalid UTF-8 bytes replaced by 3-byte U+FFFD).
		if desc.rawName != "" && desc.name == "" {
			actual := max(len(desc.rawName), sanitizedUTF8Len(desc.rawName))
			return &Violation{ReasonValueSize, "metric_name", l.MaxValueBytes, actual}
		}
		return nil
	}
	if bad := l.checkStringBytes(desc.rawName, "metric_name"); bad != nil {
		return bad
	}
	if bad := l.checkStringBytes(desc.rawDesc, "metric_description"); bad != nil {
		return bad
	}
	return l.checkStringBytes(desc.rawUnit, "metric_unit")
}

type metricEnvelopeLimits struct {
	resBad    *Violation
	scopeBad  *Violation
	metaBad   *Violation
	topStrBad *Violation
}

func checkCommonPoint(
	ts, startTS pcommon.Timestamp,
	attrs pcommon.Map,
	exemplars pmetric.ExemplarSlice,
	desc metricDescriptor,
	env metricEnvelopeLimits,
	l Limits,
) *Violation {
	switch {
	case desc.rawName == "":
		return &Violation{Reason: ReasonInvalidID, FieldPath: "metric_name"}
	case ts == 0:
		return &Violation{Reason: ReasonMissingTimestamp, FieldPath: "timestamp"}
	case overflowsInt64(ts):
		return &Violation{Reason: ReasonTimestampOverflow, FieldPath: "time_unix_nano"}
	case overflowsInt64(startTS):
		return &Violation{Reason: ReasonTimestampOverflow, FieldPath: "start_time_unix_nano"}
	}
	if env.resBad != nil {
		return env.resBad
	}
	if env.scopeBad != nil {
		return env.scopeBad
	}
	if env.metaBad != nil {
		return env.metaBad
	}
	if bad := l.checkMap(attrs, "attributes"); bad != nil {
		return bad
	}
	if n := exemplars.Len(); n > l.MaxEventCount {
		return &Violation{ReasonEventCount, "exemplars", l.MaxEventCount, n}
	}
	for _, ex := range exemplars.All() {
		if overflowsInt64(ex.Timestamp()) {
			return &Violation{Reason: ReasonTimestampOverflow, FieldPath: "exemplars.time_unix_nano"}
		}
		if bad := l.checkMap(ex.FilteredAttributes(), "exemplars.filtered_attributes"); bad != nil {
			return bad
		}
	}
	return nil
}

func checkNumberPoint(
	dp pmetric.NumberDataPoint,
	desc metricDescriptor,
	env metricEnvelopeLimits,
	l Limits,
) *Violation {
	if bad := checkCommonPoint(dp.Timestamp(), dp.StartTimestamp(), dp.Attributes(), dp.Exemplars(), desc, env, l); bad != nil {
		return bad
	}
	return env.topStrBad
}

func checkHistogramPoint(
	dp pmetric.HistogramDataPoint,
	desc metricDescriptor,
	env metricEnvelopeLimits,
	l Limits,
) *Violation {
	if bad := checkCommonPoint(dp.Timestamp(), dp.StartTimestamp(), dp.Attributes(), dp.Exemplars(), desc, env, l); bad != nil {
		return bad
	}
	if !hasNoRecordedValue(dp.Flags()) {
		if dp.Count() > math.MaxInt64 {
			return &Violation{Reason: ReasonSerialization, FieldPath: "count"}
		}
		if bad := l.checkCollectionLen(dp.ExplicitBounds().Len(), "explicit_bounds"); bad != nil {
			return bad
		}
		if bad := l.checkCollectionLen(dp.BucketCounts().Len(), "bucket_counts"); bad != nil {
			return bad
		}
		for _, c := range dp.BucketCounts().All() {
			if c > math.MaxInt64 {
				return &Violation{Reason: ReasonSerialization, FieldPath: "bucket_counts"}
			}
		}
	}
	return env.topStrBad
}

func checkExpHistogramPoint(
	dp pmetric.ExponentialHistogramDataPoint,
	desc metricDescriptor,
	env metricEnvelopeLimits,
	l Limits,
) *Violation {
	if bad := checkCommonPoint(dp.Timestamp(), dp.StartTimestamp(), dp.Attributes(), dp.Exemplars(), desc, env, l); bad != nil {
		return bad
	}
	if !hasNoRecordedValue(dp.Flags()) {
		if dp.Count() > math.MaxInt64 {
			return &Violation{Reason: ReasonSerialization, FieldPath: "count"}
		}
		if dp.ZeroCount() > math.MaxInt64 {
			return &Violation{Reason: ReasonSerialization, FieldPath: "exp_zero_count"}
		}
		if bad := l.checkCollectionLen(dp.Positive().BucketCounts().Len(), "exp_positive.bucket_counts"); bad != nil {
			return bad
		}
		if bad := l.checkCollectionLen(dp.Negative().BucketCounts().Len(), "exp_negative.bucket_counts"); bad != nil {
			return bad
		}
		for _, c := range dp.Positive().BucketCounts().All() {
			if c > math.MaxInt64 {
				return &Violation{Reason: ReasonSerialization, FieldPath: "exp_positive.bucket_counts"}
			}
		}
		for _, c := range dp.Negative().BucketCounts().All() {
			if c > math.MaxInt64 {
				return &Violation{Reason: ReasonSerialization, FieldPath: "exp_negative.bucket_counts"}
			}
		}
	}
	return env.topStrBad
}

func checkSummaryPoint(
	dp pmetric.SummaryDataPoint,
	desc metricDescriptor,
	env metricEnvelopeLimits,
	l Limits,
) *Violation {
	if bad := checkCommonPoint(dp.Timestamp(), dp.StartTimestamp(), dp.Attributes(), pmetric.NewExemplarSlice(), desc, env, l); bad != nil {
		return bad
	}
	if !hasNoRecordedValue(dp.Flags()) {
		if dp.Count() > math.MaxInt64 {
			return &Violation{Reason: ReasonSerialization, FieldPath: "count"}
		}
		if bad := l.checkCollectionLen(dp.QuantileValues().Len(), "summary_quantiles"); bad != nil {
			return bad
		}
	}
	return env.topStrBad
}

func expBucketsRow(b pmetric.ExponentialHistogramDataPointBuckets) Row {
	if b.BucketCounts().Len() == 0 && b.Offset() == 0 {
		return nil
	}
	r := Row{"offset": int64(b.Offset())}
	if b.BucketCounts().Len() > 0 {
		r["bucket_counts"] = uint64SliceToInt64(b.BucketCounts().AsRaw())
	}
	return r
}

// PreserveMetricOrdinalPeers widens the metric data points to retry so that
// retrying them reproduces the point_fingerprints they had in the original batch.
func PreserveMetricOrdinalPeers(md pmetric.Metrics, candidateIndices, retryableIndices []int) []int {
	return PreserveMetricOrdinalPeersForContract(md, candidateIndices, retryableIndices, Options{Contract: schema.ContractV1Candidate})
}

// ResolveMetricPointFingerprints computes the point_fingerprint for every data
// point in md in the exact flattened (ResourceMetrics -> ScopeMetrics ->
// Metrics -> DataPoints) walk order of MetricRows, without allocating Row maps
// or JSON strings. Data points that fail metric contract or Limits validation
// (with any unset numeric limit defaulting to DefaultLimits()) produce ""
// without hashing, unbounded recursion, or advancing intra-batch ordinals.
func ResolveMetricPointFingerprints(md pmetric.Metrics, opts Options) []string {
	return resolveMetricPointFingerprints(md, nil, opts)
}

// ResolveMetricPointFingerprintsForIndices computes point_fingerprint for only
// the data points at indices in md, in flattened batch order, advancing
// intra-batch ordinals solely across those surviving data points.
func ResolveMetricPointFingerprintsForIndices(md pmetric.Metrics, indices []int, opts Options) []string {
	if len(indices) == 0 {
		return nil
	}
	return resolveMetricPointFingerprints(md, indexSet(indices), opts)
}

func resolveMetricPointFingerprints(md pmetric.Metrics, only map[int]bool, opts Options) []string {
	// Redact first so point fingerprints match MetricRows without mutating
	// caller-owned md.
	md = opts.Redactor.Metrics(md)
	capOut := md.DataPointCount()
	if only != nil && len(only) < capOut {
		capOut = len(only)
	}
	out := make([]string, 0, capOut)
	if capOut == 0 {
		return out
	}

	lim := effectiveResolveLimits(opts.Limits)

	v1Fingerprints := fingerprinterV1{}
	v1Hash := sha256.New()
	idx := -1

	for _, rm := range md.ResourceMetrics().All() {
		resource := rm.Resource()
		resChecked := false
		var resBad *Violation
		checkRes := func() *Violation {
			if !resChecked {
				resBad = lim.checkMapMode(resource.Attributes(), "resource.attributes", true)
				resChecked = true
			}
			return resBad
		}
		svc, _ := truncateResolvedString(sanitize(stringAttr(resource.Attributes(), serviceNameAttr)), lim)

		for _, sm := range rm.ScopeMetrics().All() {
			scope := sm.Scope()
			scopeChecked := false
			var scopeBad *Violation
			checkScope := func() (*Violation, *Violation) {
				rb := checkRes()
				if !scopeChecked {
					if rb == nil {
						scopeBad = lim.checkMapMode(scope.Attributes(), "instrumentation_scope.attributes", true)
					}
					scopeChecked = true
				}
				return rb, scopeBad
			}
			var origin metricOrigin
			hasOrigin := false
			ensureOrigin := func() metricOrigin {
				if !hasOrigin {
					origin = metricOrigin{
						svc:      svc,
						v1Digest: hashOriginV1(v1Hash, resource, rm.SchemaUrl(), scope, sm.SchemaUrl(), opts.onSHA256),
					}
					hasOrigin = true
				}
				return origin
			}

			for _, m := range sm.Metrics().All() {
				metricName, _ := truncateResolvedString(sanitize(m.Name()), lim)
				metricDesc, _ := truncateResolvedString(sanitize(m.Description()), lim)
				metricUnit, _ := truncateResolvedString(sanitize(m.Unit()), lim)
				desc := metricDescriptor{
					name:    metricName,
					rawName: m.Name(),
					desc:    metricDesc,
					rawDesc: m.Description(),
					unit:    metricUnit,
					rawUnit: m.Unit(),
					hasMeta: m.Metadata().Len() > 0,
					rawMeta: m.Metadata(),
				}
				envChecked := false
				var envLim metricEnvelopeLimits
				getEnvLim := func() metricEnvelopeLimits {
					if !envChecked {
						rb, sb := checkScope()
						var metaBad, topStrBad *Violation
						if rb == nil && sb == nil {
							metaBad = lim.checkMapMode(m.Metadata(), "metric_metadata", true)
						}
						if rb == nil && sb == nil && metaBad == nil {
							topStrBad = checkMetricTopStrings(desc, lim)
						}
						envLim = metricEnvelopeLimits{
							resBad:    rb,
							scopeBad:  sb,
							metaBad:   metaBad,
							topStrBad: topStrBad,
						}
						envChecked = true
					}
					return envLim
				}
				appendFP := func(
					ts, startTS pcommon.Timestamp,
					flags pmetric.DataPointFlags,
					attrs pcommon.Map,
					exemplars pmetric.ExemplarSlice,
					checkPoint func(metricEnvelopeLimits) *Violation,
					writeValue func(hash.Hash),
				) {
					idx++
					if only != nil && !only[idx] {
						return
					}
					if checkPoint(getEnvLim()) != nil {
						out = append(out, "")
						return
					}
					orig := ensureOrigin()
					fp := v1Fingerprints.nextMetricFingerprint(func(ordinal int) [32]byte {
						return hashMetricPointV1(v1Hash, ts, startTS, flags, attrs, exemplars, desc, orig, writeValue, ordinal)
					})
					out = append(out, fp)
				}

				switch m.Type() {
				case pmetric.MetricTypeGauge:
					desc.metricType = MetricTypeGauge
					for _, dp := range m.Gauge().DataPoints().All() {
						appendFP(dp.Timestamp(), dp.StartTimestamp(), dp.Flags(), dp.Attributes(), dp.Exemplars(), func(el metricEnvelopeLimits) *Violation {
							return checkNumberPoint(dp, desc, el, lim)
						}, func(hh hash.Hash) {
							writeHashNumberValueV1(hh, dp)
						})
					}

				case pmetric.MetricTypeSum:
					desc.metricType = MetricTypeSum
					desc.temporality = temporalityName(m.Sum().AggregationTemporality())
					monotonic := m.Sum().IsMonotonic()
					desc.monotonic = &monotonic
					for _, dp := range m.Sum().DataPoints().All() {
						appendFP(dp.Timestamp(), dp.StartTimestamp(), dp.Flags(), dp.Attributes(), dp.Exemplars(), func(el metricEnvelopeLimits) *Violation {
							return checkNumberPoint(dp, desc, el, lim)
						}, func(hh hash.Hash) {
							writeHashNumberValueV1(hh, dp)
						})
					}

				case pmetric.MetricTypeHistogram:
					desc.metricType = MetricTypeHistogram
					desc.temporality = temporalityName(m.Histogram().AggregationTemporality())
					for _, dp := range m.Histogram().DataPoints().All() {
						appendFP(dp.Timestamp(), dp.StartTimestamp(), dp.Flags(), dp.Attributes(), dp.Exemplars(), func(el metricEnvelopeLimits) *Violation {
							return checkHistogramPoint(dp, desc, el, lim)
						}, func(hh hash.Hash) {
							writeHashHistogramValueV1(hh, dp)
						})
					}

				case pmetric.MetricTypeExponentialHistogram:
					desc.metricType = MetricTypeExponentialHistogram
					desc.temporality = temporalityName(m.ExponentialHistogram().AggregationTemporality())
					for _, dp := range m.ExponentialHistogram().DataPoints().All() {
						appendFP(dp.Timestamp(), dp.StartTimestamp(), dp.Flags(), dp.Attributes(), dp.Exemplars(), func(el metricEnvelopeLimits) *Violation {
							return checkExpHistogramPoint(dp, desc, el, lim)
						}, func(hh hash.Hash) {
							writeHashExpHistogramValueV1(hh, dp)
						})
					}

				case pmetric.MetricTypeSummary:
					desc.metricType = MetricTypeSummary
					for _, dp := range m.Summary().DataPoints().All() {
						appendFP(dp.Timestamp(), dp.StartTimestamp(), dp.Flags(), dp.Attributes(), pmetric.NewExemplarSlice(), func(el metricEnvelopeLimits) *Violation {
							return checkSummaryPoint(dp, desc, el, lim)
						}, func(hh hash.Hash) {
							writeHashSummaryValueV1(hh, dp)
						})
					}
				}
			}
		}
	}
	return out
}

func pointExceedsMaxDepth(l Limits, attrs pcommon.Map, exemplars pmetric.ExemplarSlice) bool {
	if l.exceedsMaxDepthMap(attrs) {
		return true
	}
	for _, ex := range exemplars.All() {
		if l.exceedsMaxDepthMap(ex.FilteredAttributes()) {
			return true
		}
	}
	return false
}

func uint64SliceToInt64(in []uint64) []int64 {
	out := make([]int64, len(in))
	for i, v := range in {
		out[i] = int64(v)
	}
	return out
}

func hashMetricPointV1(
	h hash.Hash,
	ts, startTS pcommon.Timestamp,
	flags pmetric.DataPointFlags,
	attrs pcommon.Map,
	exemplars pmetric.ExemplarSlice,
	desc metricDescriptor,
	origin metricOrigin,
	writeValue func(hash.Hash),
	ordinal int,
) [32]byte {
	h.Reset()
	writeHashFieldStr(h, "version", schema.FingerprintPrefix)
	writeHashFieldStr(h, "service_name", origin.svc)
	writeHashFieldStr(h, "metric_name", desc.name)
	writeHashFieldStr(h, "metric_type", desc.metricType)
	writeHashFieldStr(h, "metric_unit", desc.unit)
	writeHashFieldStr(h, "aggregation_temporality", desc.temporality)
	if desc.monotonic != nil {
		if *desc.monotonic {
			writeHashFieldUint64(h, "is_monotonic", 1)
		} else {
			writeHashFieldUint64(h, "is_monotonic", 0)
		}
	}
	writeHashFieldUint64(h, "time_unix_nano", uint64(ts))
	writeHashFieldUint64(h, "start_time_unix_nano", uint64(startTS))
	writeHashFieldUint64(h, "flags", uint64(flags))
	writeHashFieldTaggedMap(h, "attributes", attrs)
	writeHashFieldTaggedMap(h, "metric_metadata", desc.rawMeta)
	if writeValue != nil {
		writeValue(h)
	}
	writeHashExemplarsV1(h, exemplars)
	writeHashFieldBytes(h, "origin_digest", origin.v1Digest[:])
	writeHashFieldInt64(h, "intra_batch_ordinal", int64(ordinal))
	return finalizeSHA256(h, nil)
}

func writeHashNumberValueV1(h hash.Hash, dp pmetric.NumberDataPoint) {
	writeHashFieldStr(h, "value_type", dp.ValueType().String())
	if !hasNoRecordedValue(dp.Flags()) {
		switch dp.ValueType() {
		case pmetric.NumberDataPointValueTypeDouble:
			writeHashFieldFloat64(h, "value_double", dp.DoubleValue())
		case pmetric.NumberDataPointValueTypeInt:
			writeHashFieldInt64(h, "value_int64", dp.IntValue())
		}
	}
}

func writeHashHistogramValueV1(h hash.Hash, dp pmetric.HistogramDataPoint) {
	if hasNoRecordedValue(dp.Flags()) {
		return
	}
	writeHashFieldUint64(h, "count", dp.Count())
	if dp.HasSum() {
		writeHashFieldFloat64(h, "sum", dp.Sum())
	}
	if dp.HasMin() {
		writeHashFieldFloat64(h, "min", dp.Min())
	}
	if dp.HasMax() {
		writeHashFieldFloat64(h, "max", dp.Max())
	}
	writeHashFieldInt64(h, "explicit_bounds_count", int64(dp.ExplicitBounds().Len()))
	for _, b := range dp.ExplicitBounds().All() {
		writeHashFieldFloat64(h, "bound", b)
	}
	writeHashFieldInt64(h, "bucket_counts_count", int64(dp.BucketCounts().Len()))
	for _, c := range dp.BucketCounts().All() {
		writeHashFieldUint64(h, "bucket_count", c)
	}
}

func writeHashExpBucketsV1(h hash.Hash, prefix string, buckets pmetric.ExponentialHistogramDataPointBuckets) {
	writeHashFieldInt64(h, prefix+".offset", int64(buckets.Offset()))
	writeHashFieldInt64(h, prefix+".count", int64(buckets.BucketCounts().Len()))
	for _, c := range buckets.BucketCounts().All() {
		writeHashFieldUint64(h, prefix+".bucket", c)
	}
}

func writeHashExpHistogramValueV1(h hash.Hash, dp pmetric.ExponentialHistogramDataPoint) {
	if hasNoRecordedValue(dp.Flags()) {
		return
	}
	writeHashFieldUint64(h, "count", dp.Count())
	writeHashFieldInt64(h, "exp_scale", int64(dp.Scale()))
	writeHashFieldUint64(h, "exp_zero_count", dp.ZeroCount())
	writeHashFieldFloat64(h, "exp_zero_threshold", dp.ZeroThreshold())
	if dp.HasSum() {
		writeHashFieldFloat64(h, "sum", dp.Sum())
	}
	if dp.HasMin() {
		writeHashFieldFloat64(h, "min", dp.Min())
	}
	if dp.HasMax() {
		writeHashFieldFloat64(h, "max", dp.Max())
	}
	writeHashExpBucketsV1(h, "exp_positive", dp.Positive())
	writeHashExpBucketsV1(h, "exp_negative", dp.Negative())
}

func writeHashSummaryValueV1(h hash.Hash, dp pmetric.SummaryDataPoint) {
	if hasNoRecordedValue(dp.Flags()) {
		return
	}
	writeHashFieldUint64(h, "count", dp.Count())
	writeHashFieldFloat64(h, "sum", dp.Sum())
	writeHashFieldInt64(h, "summary_quantiles_count", int64(dp.QuantileValues().Len()))
	for _, qv := range dp.QuantileValues().All() {
		writeHashFieldFloat64(h, "quantile", qv.Quantile())
		writeHashFieldFloat64(h, "value", qv.Value())
	}
}

func writeHashExemplarsV1(h hash.Hash, exemplars pmetric.ExemplarSlice) {
	if exemplars.Len() == 0 {
		return
	}
	writeHashFieldInt64(h, "exemplars_count", int64(exemplars.Len()))
	for _, ex := range exemplars.All() {
		writeHashFieldUint64(h, "exemplar.time_unix_nano", uint64(ex.Timestamp()))
		writeHashFieldStr(h, "exemplar.value_type", ex.ValueType().String())
		switch ex.ValueType() {
		case pmetric.ExemplarValueTypeDouble:
			writeHashFieldFloat64(h, "exemplar.value_double", ex.DoubleValue())
		case pmetric.ExemplarValueTypeInt:
			writeHashFieldInt64(h, "exemplar.value_int64", ex.IntValue())
		}
		writeHashFieldStr(h, "exemplar.span_id", spanIDString(ex.SpanID()))
		writeHashFieldStr(h, "exemplar.trace_id", traceIDString(ex.TraceID()))
		writeHashFieldTaggedMap(h, "exemplar.filtered_attributes", ex.FilteredAttributes())
	}
}

func encodeExemplarsV1(exemplars pmetric.ExemplarSlice) []Row {
	if exemplars.Len() == 0 {
		return nil
	}
	out := make([]Row, 0, exemplars.Len())
	for _, ex := range exemplars.All() {
		er := Row{
			"time_unix_nano":      int64(ex.Timestamp()),
			"filtered_attributes": otlpjson.EncodePlainMap(ex.FilteredAttributes()),
		}
		if ex.Timestamp() != 0 {
			er["time"] = micros(ex.Timestamp())
		}
		switch ex.ValueType() {
		case pmetric.ExemplarValueTypeDouble:
			er["value_double"] = ex.DoubleValue()
		case pmetric.ExemplarValueTypeInt:
			er["value_int64"] = ex.IntValue()
		}
		putStrIfSet(er, "span_id", spanIDString(ex.SpanID()))
		putStrIfSet(er, "trace_id", traceIDString(ex.TraceID()))
		out = append(out, er)
	}
	return out
}

func baseMetricRowV1(
	ts, startTS pcommon.Timestamp,
	flags pmetric.DataPointFlags,
	attrs pcommon.Map,
	exemplars pmetric.ExemplarSlice,
	desc metricDescriptor,
	origin metricOrigin,
	received time.Time,
	writeValue func(hash.Hash),
	fingerprints fingerprinterV1,
	h hash.Hash,
	limits Limits,
	envTruncated bool,
) Row {
	fp := fingerprints.nextMetricFingerprint(func(ordinal int) [32]byte {
		return hashMetricPointV1(h, ts, startTS, flags, attrs, exemplars, desc, origin, writeValue, ordinal)
	})
	effAttrs, attrsTrunc := truncateMap(attrs, limits)
	effExemplars, exTrunc := truncateExemplars(exemplars, limits)
	isTruncated := envTruncated || attrsTrunc || exTrunc
	exRows := encodeExemplarsV1(effExemplars)

	r := Row{
		"timestamp":              micros(ts),
		"time_unix_nano":         int64(ts),
		"receive_time":           received.UnixMicro(),
		"receive_time_unix_nano": received.UnixNano(),
		"metric_name":            desc.name,
		"metric_type":            desc.metricType,
		"flags":                  int64(flags),
		"attributes":             otlpjson.EncodePlainMap(effAttrs),
		"resource":               origin.res.rowForContract(schema.ContractV1Candidate),
		"instrumentation_scope":  origin.scope.rowForContract(schema.ContractV1Candidate),
		"point_fingerprint":      fp,
	}
	if startTS != 0 {
		r["start_time"] = micros(startTS)
		r["start_time_unix_nano"] = int64(startTS)
	}
	putStrIfSet(r, "service_name", origin.svc)
	putStrIfSet(r, "metric_description", desc.desc)
	putStrIfSet(r, "metric_unit", desc.unit)
	putStrIfSet(r, "aggregation_temporality", desc.temporality)
	if desc.monotonic != nil {
		r["is_monotonic"] = *desc.monotonic
	}
	if desc.hasMeta {
		r["metric_metadata"] = desc.meta
	}
	putStrIfSet(r, "resource_schema_url", sanitize(origin.resSchemaURL))
	putStrIfSet(r, "scope_schema_url", sanitize(origin.scopeSchemaURL))
	if len(exRows) > 0 {
		r["exemplars"] = exRows
	}
	if isTruncated {
		r["is_truncated"] = true
	}
	return r
}

func numberPointRowV1(
	dp pmetric.NumberDataPoint,
	desc metricDescriptor,
	origin metricOrigin,
	fingerprints fingerprinterV1,
	h hash.Hash,
	received time.Time,
	limits Limits,
	envTruncated bool,
) Row {
	r := baseMetricRowV1(dp.Timestamp(), dp.StartTimestamp(), dp.Flags(), dp.Attributes(), dp.Exemplars(), desc, origin, received, func(hh hash.Hash) {
		writeHashNumberValueV1(hh, dp)
	}, fingerprints, h, limits, envTruncated)
	if !hasNoRecordedValue(dp.Flags()) {
		switch dp.ValueType() {
		case pmetric.NumberDataPointValueTypeDouble:
			r["value_type"] = ScalarValueTypeDouble
			r["value_double"] = dp.DoubleValue()
		case pmetric.NumberDataPointValueTypeInt:
			r["value_type"] = ScalarValueTypeInt64
			r["value_int64"] = dp.IntValue()
		}
	}
	return r
}

func histogramPointRowV1(
	dp pmetric.HistogramDataPoint,
	desc metricDescriptor,
	origin metricOrigin,
	fingerprints fingerprinterV1,
	h hash.Hash,
	received time.Time,
	limits Limits,
	envTruncated bool,
) Row {
	r := baseMetricRowV1(dp.Timestamp(), dp.StartTimestamp(), dp.Flags(), dp.Attributes(), dp.Exemplars(), desc, origin, received, func(hh hash.Hash) {
		writeHashHistogramValueV1(hh, dp)
	}, fingerprints, h, limits, envTruncated)
	if !hasNoRecordedValue(dp.Flags()) {
		r["count"] = int64(dp.Count())
		if dp.HasSum() {
			r["sum"] = dp.Sum()
		}
		if dp.HasMin() {
			r["min"] = dp.Min()
		}
		if dp.HasMax() {
			r["max"] = dp.Max()
		}
		if dp.ExplicitBounds().Len() > 0 {
			bounds := make([]float64, dp.ExplicitBounds().Len())
			copy(bounds, dp.ExplicitBounds().AsRaw())
			r["explicit_bounds"] = bounds
		}
		if dp.BucketCounts().Len() > 0 {
			r["bucket_counts"] = uint64SliceToInt64(dp.BucketCounts().AsRaw())
		}
	}
	return r
}

func expHistogramPointRowV1(
	dp pmetric.ExponentialHistogramDataPoint,
	desc metricDescriptor,
	origin metricOrigin,
	fingerprints fingerprinterV1,
	h hash.Hash,
	received time.Time,
	limits Limits,
	envTruncated bool,
) Row {
	r := baseMetricRowV1(dp.Timestamp(), dp.StartTimestamp(), dp.Flags(), dp.Attributes(), dp.Exemplars(), desc, origin, received, func(hh hash.Hash) {
		writeHashExpHistogramValueV1(hh, dp)
	}, fingerprints, h, limits, envTruncated)
	if !hasNoRecordedValue(dp.Flags()) {
		r["count"] = int64(dp.Count())
		if dp.HasSum() {
			r["sum"] = dp.Sum()
		}
		if dp.HasMin() {
			r["min"] = dp.Min()
		}
		if dp.HasMax() {
			r["max"] = dp.Max()
		}
		r["exp_scale"] = int64(dp.Scale())
		r["exp_zero_count"] = int64(dp.ZeroCount())
		r["exp_zero_threshold"] = dp.ZeroThreshold()
		if pos := expBucketsRow(dp.Positive()); pos != nil {
			r["exp_positive"] = pos
		}
		if neg := expBucketsRow(dp.Negative()); neg != nil {
			r["exp_negative"] = neg
		}
	}
	return r
}

func summaryPointRowV1(
	dp pmetric.SummaryDataPoint,
	desc metricDescriptor,
	origin metricOrigin,
	fingerprints fingerprinterV1,
	h hash.Hash,
	received time.Time,
	limits Limits,
	envTruncated bool,
) Row {
	r := baseMetricRowV1(dp.Timestamp(), dp.StartTimestamp(), dp.Flags(), dp.Attributes(), pmetric.NewExemplarSlice(), desc, origin, received, func(hh hash.Hash) {
		writeHashSummaryValueV1(hh, dp)
	}, fingerprints, h, limits, envTruncated)
	if !hasNoRecordedValue(dp.Flags()) {
		r["count"] = int64(dp.Count())
		r["sum"] = dp.Sum()
		if n := dp.QuantileValues().Len(); n > 0 {
			quantiles := make([]Row, 0, n)
			for _, qv := range dp.QuantileValues().All() {
				quantiles = append(quantiles, Row{
					"quantile": qv.Quantile(),
					"value":    qv.Value(),
				})
			}
			r["summary_quantiles"] = quantiles
		}
	}
	return r
}

// PreserveMetricOrdinalPeersForContract is the contract-aware counterpart of
// PreserveMetricOrdinalPeers.
func PreserveMetricOrdinalPeersForContract(
	md pmetric.Metrics,
	candidateIndices, retryableIndices []int,
	opts Options,
) []int {
	if len(retryableIndices) == 0 {
		return nil
	}
	if len(candidateIndices) == 0 {
		return retryableIndices
	}
	candidate := indexSet(candidateIndices)
	retryable := indexSet(retryableIndices)

	allCandidatesRetried := true
	for _, c := range candidateIndices {
		if !retryable[c] {
			allCandidatesRetried = false
			break
		}
	}
	if allCandidatesRetried {
		return retryableIndices
	}

	// Redact first so ordinal-peer fingerprints match MetricRows/StreamMetricRows
	// without mutating caller-owned md or firing OnRedact a second time when
	// opts.Redactor is a Remembering copy.
	md = opts.Redactor.CloneMetrics(md)
	lim := effectiveResolveLimits(opts.Limits)

	type member struct {
		idx     int
		noPeers bool
		group   [32]byte
	}
	members := make([]member, 0, len(candidateIndices))
	retried := make(map[[32]byte]bool)
	h := sha256.New()

	idx := -1
	for _, rm := range md.ResourceMetrics().All() {
		resource := rm.Resource()
		resDepthChecked := false
		resTooDeep := false
		checkResTooDeep := func() bool {
			if !resDepthChecked {
				resTooDeep = lim.exceedsMaxDepthMap(resource.Attributes())
				resDepthChecked = true
			}
			return resTooDeep
		}
		svc, _ := truncateResolvedString(sanitize(stringAttr(resource.Attributes(), serviceNameAttr)), lim)

		for _, sm := range rm.ScopeMetrics().All() {
			scope := sm.Scope()
			scopeDepthChecked := false
			scopeTooDeep := false
			checkScopeTooDeep := func() bool {
				if !scopeDepthChecked {
					scopeTooDeep = checkResTooDeep() || lim.exceedsMaxDepthMap(scope.Attributes())
					scopeDepthChecked = true
				}
				return scopeTooDeep
			}
			origin := metricOrigin{
				svc: svc,
			}
			hasOrigin := false
			ensureOrigin := func() metricOrigin {
				if !hasOrigin {
					origin.v1Digest = hashOriginV1(h, resource, rm.SchemaUrl(), scope, sm.SchemaUrl(), opts.onSHA256)
					hasOrigin = true
				}
				return origin
			}

			for _, m := range sm.Metrics().All() {
				metaDepthChecked := false
				metaTooDeep := false
				checkMetaTooDeep := func() bool {
					if !metaDepthChecked {
						metaTooDeep = checkScopeTooDeep() || lim.exceedsMaxDepthMap(m.Metadata())
						metaDepthChecked = true
					}
					return metaTooDeep
				}
				metricName, _ := truncateResolvedString(sanitize(m.Name()), lim)
				metricDesc, _ := truncateResolvedString(sanitize(m.Description()), lim)
				metricUnit, _ := truncateResolvedString(sanitize(m.Unit()), lim)
				desc := metricDescriptor{
					name:    metricName,
					rawName: m.Name(),
					desc:    metricDesc,
					unit:    metricUnit,
					hasMeta: m.Metadata().Len() > 0,
					rawMeta: m.Metadata(),
				}
				addPoint := func(
					ts, startTS pcommon.Timestamp,
					flags pmetric.DataPointFlags,
					attrs pcommon.Map,
					exemplars pmetric.ExemplarSlice,
					writeValue func(hash.Hash),
				) {
					idx++
					if !candidate[idx] && !retryable[idx] {
						return
					}
					if checkMetaTooDeep() || pointExceedsMaxDepth(lim, attrs, exemplars) {
						members = append(members, member{idx: idx, noPeers: true})
						return
					}
					group := hashMetricPointV1(h, ts, startTS, flags, attrs, exemplars, desc, ensureOrigin(), writeValue, 0)
					members = append(members, member{idx: idx, group: group})
					if retryable[idx] {
						retried[group] = true
					}
				}

				switch m.Type() {
				case pmetric.MetricTypeGauge:
					desc.metricType = MetricTypeGauge
					for _, dp := range m.Gauge().DataPoints().All() {
						addPoint(dp.Timestamp(), dp.StartTimestamp(), dp.Flags(), dp.Attributes(), dp.Exemplars(), func(hh hash.Hash) {
							writeHashNumberValueV1(hh, dp)
						})
					}

				case pmetric.MetricTypeSum:
					desc.metricType = MetricTypeSum
					desc.temporality = temporalityName(m.Sum().AggregationTemporality())
					monotonic := m.Sum().IsMonotonic()
					desc.monotonic = &monotonic
					for _, dp := range m.Sum().DataPoints().All() {
						addPoint(dp.Timestamp(), dp.StartTimestamp(), dp.Flags(), dp.Attributes(), dp.Exemplars(), func(hh hash.Hash) {
							writeHashNumberValueV1(hh, dp)
						})
					}

				case pmetric.MetricTypeHistogram:
					desc.metricType = MetricTypeHistogram
					desc.temporality = temporalityName(m.Histogram().AggregationTemporality())
					for _, dp := range m.Histogram().DataPoints().All() {
						addPoint(dp.Timestamp(), dp.StartTimestamp(), dp.Flags(), dp.Attributes(), dp.Exemplars(), func(hh hash.Hash) {
							writeHashHistogramValueV1(hh, dp)
						})
					}

				case pmetric.MetricTypeExponentialHistogram:
					desc.metricType = MetricTypeExponentialHistogram
					desc.temporality = temporalityName(m.ExponentialHistogram().AggregationTemporality())
					for _, dp := range m.ExponentialHistogram().DataPoints().All() {
						addPoint(dp.Timestamp(), dp.StartTimestamp(), dp.Flags(), dp.Attributes(), dp.Exemplars(), func(hh hash.Hash) {
							writeHashExpHistogramValueV1(hh, dp)
						})
					}

				case pmetric.MetricTypeSummary:
					desc.metricType = MetricTypeSummary
					for _, dp := range m.Summary().DataPoints().All() {
						addPoint(dp.Timestamp(), dp.StartTimestamp(), dp.Flags(), dp.Attributes(), pmetric.NewExemplarSlice(), func(hh hash.Hash) {
							writeHashSummaryValueV1(hh, dp)
						})
					}
				}
			}
		}
	}

	out := make([]int, 0, len(members))
	for _, m := range members {
		if retryable[m.idx] || (!m.noPeers && retried[m.group]) {
			out = append(out, m.idx)
		}
	}
	return out
}

// MetricQuarantineRows builds the quarantine rows for metric data points that
// will not reach the metric table: one row per entry, in batch order. An entry
// whose Index matches no data point is ignored.
func MetricQuarantineRows(md pmetric.Metrics, entries []QuarantineEntry, opts Options) []Row {
	if len(entries) == 0 {
		return nil
	}
	if contextExpired(opts.context()) {
		return nil
	}
	byIndex := entriesByIndex(entries)
	builder := newQuarantineRowBuilder(opts, len(entries))
	copier := quarantineCopier(builder.opts)
	marshaler := &pmetric.JSONMarshaler{}
	idx := -1

	for _, rm := range md.ResourceMetrics().All() {
		if contextExpired(builder.opts.context()) {
			break
		}
		for _, sm := range rm.ScopeMetrics().All() {
			if contextExpired(builder.opts.context()) {
				break
			}
			for _, m := range sm.Metrics().All() {
				if contextExpired(builder.opts.context()) {
					break
				}
				cont := visitMetricPoints(m, func(_ int, pt metricPointRef) bool {
					if contextExpired(builder.opts.context()) {
						return false
					}
					idx++
					group := byIndex[idx]
					if len(group) == 0 {
						return true
					}
					// Step 0 for the quarantine path; see SpanQuarantineRows.
					// Copy and redact (or depth-cap when redaction is disabled)
					// in one bounded pass so adversarial nesting never recurses
					// unboundedly through pdata.CopyTo. Attributes and
					// exemplars are read back from the bounded copy, never from
					// the visitor's view of the original.
					one := pmetric.NewMetrics()
					orm := one.ResourceMetrics().AppendEmpty()
					copier.CopyResource(orm.Resource(), rm.Resource())
					orm.SetSchemaUrl(rm.SchemaUrl())
					osm := orm.ScopeMetrics().AppendEmpty()
					copier.CopyScope(osm.Scope(), sm.Scope())
					osm.SetSchemaUrl(sm.SchemaUrl())
					om := osm.Metrics().AppendEmpty()
					copyMetricHeader(m, om, copier)
					pt.copyInto(om, copier)
					attrs, exemplars := singleMetricPoint(om)

					payload, err := marshaler.MarshalMetrics(one)
					if err != nil {
						payload = nil
					}
					var traceID, spanID string
					for _, ex := range exemplars.All() {
						if traceID == "" {
							traceID = traceIDString(ex.TraceID())
						}
						if spanID == "" {
							spanID = spanIDString(ex.SpanID())
						}
					}
					rec := quarantinedRecord{
						signal:  schema.SignalMetrics,
						service: stringAttr(orm.Resource().Attributes(), serviceNameAttr),
						traceID: traceID,
						spanID:  spanID,
						payload: payload,
						attrs:   attrs,
					}
					return builder.add(rec, group)
				})
				if !cont {
					break
				}
			}
		}
	}
	return builder.rows()
}

// singleMetricPoint returns the attributes and exemplars of the only data
// point in a metric produced by copyInto. A summary point has no exemplars,
// and an unknown or empty metric yields empty views.
func singleMetricPoint(m pmetric.Metric) (pcommon.Map, pmetric.ExemplarSlice) {
	switch m.Type() {
	case pmetric.MetricTypeGauge:
		if dps := m.Gauge().DataPoints(); dps.Len() > 0 {
			return dps.At(0).Attributes(), dps.At(0).Exemplars()
		}
	case pmetric.MetricTypeSum:
		if dps := m.Sum().DataPoints(); dps.Len() > 0 {
			return dps.At(0).Attributes(), dps.At(0).Exemplars()
		}
	case pmetric.MetricTypeHistogram:
		if dps := m.Histogram().DataPoints(); dps.Len() > 0 {
			return dps.At(0).Attributes(), dps.At(0).Exemplars()
		}
	case pmetric.MetricTypeExponentialHistogram:
		if dps := m.ExponentialHistogram().DataPoints(); dps.Len() > 0 {
			return dps.At(0).Attributes(), dps.At(0).Exemplars()
		}
	case pmetric.MetricTypeSummary:
		if dps := m.Summary().DataPoints(); dps.Len() > 0 {
			return dps.At(0).Attributes(), pmetric.NewExemplarSlice()
		}
	}
	return pcommon.NewMap(), pmetric.NewExemplarSlice()
}

// SelectMetrics rebuilds a metrics payload containing only the data points at
// the given flattened indices, in the same walk order as MetricRows, bounding
// nested attribute and metadata copies to DefaultLimits().MaxNestingDepth.
func SelectMetrics(md pmetric.Metrics, indices []int) pmetric.Metrics {
	return SelectMetricsWithMaxDepth(md, indices, DefaultLimits().MaxNestingDepth)
}

// SelectMetricsWithMaxDepth is SelectMetrics with an explicit nesting depth
// ceiling matching Limits.MaxNestingDepth; see SelectSpansWithMaxDepth.
func SelectMetricsWithMaxDepth(md pmetric.Metrics, indices []int, maxDepth int) pmetric.Metrics {
	out := pmetric.NewMetrics()
	if len(indices) == 0 {
		return out
	}
	keep := indexSet(indices)
	copier := depthCopier(maxDepth)
	idx := -1

	for _, rm := range md.ResourceMetrics().All() {
		var destRM pmetric.ResourceMetrics
		rmStarted := false

		for _, sm := range rm.ScopeMetrics().All() {
			var destSM pmetric.ScopeMetrics
			smStarted := false

			for _, m := range sm.Metrics().All() {
				var destM pmetric.Metric
				mStarted := false

				visitMetricPoints(m, func(_ int, pt metricPointRef) bool {
					idx++
					if !keep[idx] {
						return true
					}
					if !rmStarted {
						destRM = out.ResourceMetrics().AppendEmpty()
						copier.CopyResource(destRM.Resource(), rm.Resource())
						destRM.SetSchemaUrl(rm.SchemaUrl())
						rmStarted = true
					}
					if !smStarted {
						destSM = destRM.ScopeMetrics().AppendEmpty()
						copier.CopyScope(destSM.Scope(), sm.Scope())
						destSM.SetSchemaUrl(sm.SchemaUrl())
						smStarted = true
					}
					if !mStarted {
						destM = destSM.Metrics().AppendEmpty()
						copyMetricHeader(m, destM, copier)
						mStarted = true
					}
					pt.copyInto(destM, copier)
					return true
				})
			}
		}
	}
	return out
}

func copyMetricHeader(src, dst pmetric.Metric, r *redact.Redactor) {
	dst.SetName(src.Name())
	dst.SetDescription(src.Description())
	dst.SetUnit(src.Unit())
	r.CopyMap(dst.Metadata(), src.Metadata())
	switch src.Type() {
	case pmetric.MetricTypeGauge:
		dst.SetEmptyGauge()
	case pmetric.MetricTypeSum:
		s := dst.SetEmptySum()
		s.SetAggregationTemporality(src.Sum().AggregationTemporality())
		s.SetIsMonotonic(src.Sum().IsMonotonic())
	case pmetric.MetricTypeHistogram:
		h := dst.SetEmptyHistogram()
		h.SetAggregationTemporality(src.Histogram().AggregationTemporality())
	case pmetric.MetricTypeExponentialHistogram:
		eh := dst.SetEmptyExponentialHistogram()
		eh.SetAggregationTemporality(src.ExponentialHistogram().AggregationTemporality())
	case pmetric.MetricTypeSummary:
		dst.SetEmptySummary()
	}
}

type metricPointRef struct {
	copyInto  func(pmetric.Metric, *redact.Redactor)
	attrs     pcommon.Map
	exemplars pmetric.ExemplarSlice
}

func visitMetricPoints(
	m pmetric.Metric,
	fn func(pointIdx int, item metricPointRef) bool,
) bool {
	switch m.Type() {
	case pmetric.MetricTypeGauge:
		dps := m.Gauge().DataPoints()
		for i := 0; i < dps.Len(); i++ {
			dp := dps.At(i)
			if !fn(i, metricPointRef{
				copyInto: func(dst pmetric.Metric, r *redact.Redactor) {
					r.CopyNumberDataPoint(dst.Gauge().DataPoints().AppendEmpty(), dp)
				},
				attrs:     dp.Attributes(),
				exemplars: dp.Exemplars(),
			}) {
				return false
			}
		}
	case pmetric.MetricTypeSum:
		dps := m.Sum().DataPoints()
		for i := 0; i < dps.Len(); i++ {
			dp := dps.At(i)
			if !fn(i, metricPointRef{
				copyInto: func(dst pmetric.Metric, r *redact.Redactor) {
					r.CopyNumberDataPoint(dst.Sum().DataPoints().AppendEmpty(), dp)
				},
				attrs:     dp.Attributes(),
				exemplars: dp.Exemplars(),
			}) {
				return false
			}
		}
	case pmetric.MetricTypeHistogram:
		dps := m.Histogram().DataPoints()
		for i := 0; i < dps.Len(); i++ {
			dp := dps.At(i)
			if !fn(i, metricPointRef{
				copyInto: func(dst pmetric.Metric, r *redact.Redactor) {
					r.CopyHistogramDataPoint(dst.Histogram().DataPoints().AppendEmpty(), dp)
				},
				attrs:     dp.Attributes(),
				exemplars: dp.Exemplars(),
			}) {
				return false
			}
		}
	case pmetric.MetricTypeExponentialHistogram:
		dps := m.ExponentialHistogram().DataPoints()
		for i := 0; i < dps.Len(); i++ {
			dp := dps.At(i)
			if !fn(i, metricPointRef{
				copyInto: func(dst pmetric.Metric, r *redact.Redactor) {
					r.CopyExponentialHistogramDataPoint(dst.ExponentialHistogram().DataPoints().AppendEmpty(), dp)
				},
				attrs:     dp.Attributes(),
				exemplars: dp.Exemplars(),
			}) {
				return false
			}
		}
	case pmetric.MetricTypeSummary:
		dps := m.Summary().DataPoints()
		for i := 0; i < dps.Len(); i++ {
			dp := dps.At(i)
			if !fn(i, metricPointRef{
				copyInto: func(dst pmetric.Metric, r *redact.Redactor) {
					r.CopySummaryDataPoint(dst.Summary().DataPoints().AppendEmpty(), dp)
				},
				attrs:     dp.Attributes(),
				exemplars: pmetric.NewExemplarSlice(),
			}) {
				return false
			}
		}
	}
	return true
}
