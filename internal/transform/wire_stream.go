// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package transform // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"

import (
	"crypto/sha256"
	"hash"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/otlpjson"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
)

// SpanWireInput carries one validated span and its pre-encoded origin fields
// for zero-map streaming protobuf encoding.
type SpanWireInput struct {
	Span                ptrace.Span
	ReceiveTimeMicros   int64
	ReceiveTimeUnixNano int64
	ServiceName         string
	ResourceWire        []byte
	ResourceSchemaURL   string
	ScopeWire           []byte
	ScopeSchemaURL      string
	Refs                []PayloadRef
	IsTruncated         bool
}

// LogWireInput carries one validated log record and its pre-encoded origin
// fields for zero-map streaming protobuf encoding.
type LogWireInput struct {
	Record              plog.LogRecord
	TimestampMicros     int64
	TimestampSource     string
	ReceiveTimeMicros   int64
	ReceiveTimeUnixNano int64
	EventName           string
	ServiceName         string
	ResourceWire        []byte
	ResourceSchemaURL   string
	ScopeWire           []byte
	ScopeSchemaURL      string
	Refs                []PayloadRef
	LogName             string
	InsertID            string
	IsTruncated         bool
}

// MetricWireInput carries one validated metric data point and its pre-encoded
// origin fields for zero-map streaming protobuf encoding.
type MetricWireInput struct {
	Timestamp              pcommon.Timestamp
	StartTimestamp         pcommon.Timestamp
	ReceiveTimeMicros      int64
	ReceiveTimeUnixNano    int64
	ServiceName            string
	MetricName             string
	MetricDescription      string
	MetricUnit             string
	MetricType             string
	AggregationTemporality string
	HasMonotonic           bool
	IsMonotonic            bool
	Flags                  pmetric.DataPointFlags
	Attributes             pcommon.Map
	HasMetadata            bool
	MetadataJSON           []byte
	ValueType              string
	HasValueDouble         bool
	ValueDouble            float64
	HasValueInt64          bool
	ValueInt64             int64
	HasCount               bool
	Count                  int64
	HasSum                 bool
	Sum                    float64
	HasMin                 bool
	Min                    float64
	HasMax                 bool
	Max                    float64
	ExplicitBounds         []float64
	BucketCounts           []uint64
	IsExpHistogram         bool
	ExpScale               int64
	ExpZeroCount           int64
	ExpZeroThreshold       float64
	ExpPositive            pmetric.ExponentialHistogramDataPointBuckets
	ExpNegative            pmetric.ExponentialHistogramDataPointBuckets
	IsSummary              bool
	SummaryQuantiles       pmetric.SummaryDataPointValueAtQuantileSlice
	Exemplars              pmetric.ExemplarSlice
	ResourceWire           []byte
	ResourceSchemaURL      string
	ScopeWire              []byte
	ScopeSchemaURL         string
	PointFingerprint       string
	IsTruncated            bool
}

// SpanWireSink serializes pre-validated span batches directly to protobuf wire
// rows, caching Resource and InstrumentationScope field bytes per origin.
type SpanWireSink interface {
	EncodeSpanResource(attrs pcommon.Map, dropped uint32) []byte
	EncodeSpanScope(name, version string, attrs pcommon.Map, dropped uint32) []byte
	EncodeSpanWire(in *SpanWireInput, maxRowBytes int) (wire []byte, actualLen int, oversized bool)
}

// LogWireSink serializes pre-validated log batches directly to protobuf wire
// rows, caching Resource and InstrumentationScope field bytes per origin.
type LogWireSink interface {
	EncodeLogResource(attrs pcommon.Map, dropped uint32) []byte
	EncodeLogScope(name, version string, attrs pcommon.Map, dropped uint32) []byte
	EncodeLogWire(in *LogWireInput, maxRowBytes int) (wire []byte, actualLen int, oversized bool)
}

// MetricWireSink serializes pre-validated metric batches directly to protobuf
// wire rows, caching Resource and InstrumentationScope field bytes per origin.
type MetricWireSink interface {
	EncodeMetricResource(attrs pcommon.Map, dropped uint32) []byte
	EncodeMetricScope(name, version string, attrs pcommon.Map, dropped uint32) []byte
	EncodeMetricWire(in *MetricWireInput, maxRowBytes int) (wire []byte, actualLen int, oversized bool)
}

// StreamSpanRows validates, redacts, offloads, and directly serializes spans
// into protobuf wire rows without allocating intermediate Row maps.
//
// keptIndex holds the 0-based batch span index for each entry in encoded.
// drops carries maxRowBytes failures indexed by batch span index.
func StreamSpanRows(
	td ptrace.Traces,
	opts Options,
	maxRowBytes int,
	sink SpanWireSink,
) (encoded [][]byte, keptIndex []int, rejects []Rejection, drops []QuarantineEntry) {
	td = opts.Redactor.Traces(td)
	received := opts.now()
	receiveMicros := received.UnixMicro()
	receiveNano := received.UnixNano()
	spanCount := td.SpanCount()
	encoded = make([][]byte, 0, spanCount)
	keptIndex = make([]int, 0, spanCount)

	emitSpan := func(idx int, rowSpan ptrace.Span, svc, resSchemaURL, scopeSchemaURL string, rowResWire, rowScopeWire []byte, refs []PayloadRef, isTruncated bool) {
		if opts.onEncodeRecord != nil {
			opts.onEncodeRecord()
		}
		in := SpanWireInput{
			Span:                rowSpan,
			ReceiveTimeMicros:   receiveMicros,
			ReceiveTimeUnixNano: receiveNano,
			ServiceName:         svc,
			ResourceWire:        rowResWire,
			ResourceSchemaURL:   resSchemaURL,
			ScopeWire:           rowScopeWire,
			ScopeSchemaURL:      scopeSchemaURL,
			Refs:                refs,
			IsTruncated:         isTruncated,
		}
		b, actualLen, oversized := sink.EncodeSpanWire(&in, maxRowBytes)
		if oversized {
			drops = append(drops, QuarantineEntry{
				Rejection: Rejection{Index: idx, Reason: ReasonRowBytes, Limit: maxRowBytes, Actual: actualLen},
			})
			return
		}
		encoded = append(encoded, b)
		keptIndex = append(keptIndex, idx)
	}

	if opts.PayloadOffloader == nil {
		idx := -1
		for _, rs := range td.ResourceSpans().All() {
			resource := rs.Resource()
			resBad := checkEnvelopeMap(opts, resource.Attributes(), "resource.attributes", true)
			var resWire []byte
			var resTrunc bool
			resEncoded := false
			ensureRes := func() {
				if !resEncoded {
					effRes, cut := truncateResource(resource, opts.Limits, false)
					resTrunc = cut
					resWire = sink.EncodeSpanResource(effRes.Attributes(), effRes.DroppedAttributesCount())
					if opts.onEncodeResource != nil {
						opts.onEncodeResource()
					}
					resEncoded = true
				}
			}
			svc, svcTrunc := truncateResolvedString(sanitize(stringAttr(resource.Attributes(), serviceNameAttr)), opts.Limits)
			resSchemaURL := sanitize(rs.SchemaUrl())

			for _, ss := range rs.ScopeSpans().All() {
				scope := ss.Scope()
				var scopeBad *Violation
				if resBad == nil {
					scopeBad = checkEnvelopeMap(opts, scope.Attributes(), "instrumentation_scope.attributes", true)
				}
				var scopeWire []byte
				var scopeTrunc bool
				scopeEncoded := false
				ensureScope := func() {
					if !scopeEncoded {
						effScope, cut := truncateScope(scope, opts.Limits, false)
						scopeTrunc = cut
						scopeWire = sink.EncodeSpanScope(sanitize(effScope.Name()), sanitize(effScope.Version()), effScope.Attributes(), effScope.DroppedAttributesCount())
						if opts.onEncodeScope != nil {
							opts.onEncodeScope()
						}
						scopeEncoded = true
					}
				}
				scopeSchemaURL := sanitize(ss.SchemaUrl())

				for _, span := range ss.Spans().All() {
					idx++
					if bad := checkSpanWithEnvelope(span, resBad, scopeBad, opts.Limits, true); bad != nil {
						rejects = append(rejects, Rejection{idx, bad.Reason, bad.FieldPath, bad.Limit, bad.Actual})
						continue
					}
					ensureRes()
					ensureScope()
					effSpan, spanTrunc := truncateSpan(span, opts.Limits, false)
					emitSpan(idx, effSpan, svc, resSchemaURL, scopeSchemaURL, resWire, scopeWire, nil, resTrunc || scopeTrunc || svcTrunc || spanTrunc)
				}
			}
		}
		return encoded, keptIndex, rejects, drops
	}

	ctx, releaseCache := WithScopedBatchUploadCache(opts.context())
	defer releaseCache()

	if envOff, ok := opts.PayloadOffloader.(EnvelopePayloadOffloader); ok {
		plan := buildEnvelopeSpanPlan(ctx, td, opts, envOff)
		sGlobal := 0
		idx := 0
		for rIdx := 0; rIdx < td.ResourceSpans().Len(); rIdx++ {
			rs := td.ResourceSpans().At(rIdx)
			rawRes := rs.Resource()
			rp := &plan.res[rIdx]
			resSchemaURL := sanitize(rs.SchemaUrl())
			var svc string
			var svcTrunc bool
			var resWire []byte
			resEncoded := false
			ensureRes := func() {
				if !resEncoded {
					svc, svcTrunc = truncateResolvedString(sanitize(stringAttr(rawRes.Attributes(), serviceNameAttr)), opts.Limits)
					resWire = sink.EncodeSpanResource(rp.effRes.Attributes(), rp.effRes.DroppedAttributesCount())
					if opts.onEncodeResource != nil {
						opts.onEncodeResource()
					}
					resEncoded = true
				}
			}

			for sLocal := 0; sLocal < rs.ScopeSpans().Len(); sLocal++ {
				ss := rs.ScopeSpans().At(sLocal)
				sp := &plan.scopes[sGlobal]
				scopeSchemaURL := sanitize(ss.SchemaUrl())
				var scopeWire []byte
				scopeEncoded := false
				ensureScope := func() {
					if !scopeEncoded {
						scopeWire = sink.EncodeSpanScope(sanitize(sp.effScope.Name()), sanitize(sp.effScope.Version()), sp.effScope.Attributes(), sp.effScope.DroppedAttributesCount())
						if opts.onEncodeScope != nil {
							opts.onEncodeScope()
						}
						scopeEncoded = true
					}
				}

				for cLocal := 0; cLocal < ss.Spans().Len(); cLocal++ {
					span := ss.Spans().At(cLocal)
					cp := &plan.children[idx]
					curIdx := idx
					idx++
					rowSpan, refs, truncated, ok := resolveEnvelopeSpanChild(curIdx, span, rp, sp, cp, opts, &rejects)
					if !ok {
						continue
					}
					ensureRes()
					ensureScope()
					emitSpan(curIdx, rowSpan, svc, resSchemaURL, scopeSchemaURL, resWire, scopeWire, refs, truncated || svcTrunc)
				}
				sGlobal++
			}
		}
		return encoded, keptIndex, rejects, drops
	}

	var pre []preOffloadedSpan
	if spanCount > 1 {
		if conc := offloadConcurrency(opts.PayloadOffloader); conc > 1 {
			pre = preOffloadSpans(ctx, td, opts, conc)
		}
	}

	deps := newLegacyOffloadDeps(opts.PayloadOffloader)
	idx := -1
	for _, rs := range td.ResourceSpans().All() {
		resource := rs.Resource()
		var resPreBad *Violation
		if pre == nil {
			resPreBad = checkEnvelopeMap(opts, resource.Attributes(), "resource.attributes", false)
		}
		var resWire []byte
		var resTrunc bool
		resEncoded := false
		ensureRes := func() {
			if !resEncoded {
				effRes, cut := truncateResource(resource, opts.Limits, false)
				resTrunc = cut
				resWire = sink.EncodeSpanResource(effRes.Attributes(), effRes.DroppedAttributesCount())
				if opts.onEncodeResource != nil {
					opts.onEncodeResource()
				}
				resEncoded = true
			}
		}
		var resPostChecked bool
		var resPostBad *Violation
		svc, svcTrunc := truncateResolvedString(sanitize(stringAttr(resource.Attributes(), serviceNameAttr)), opts.Limits)
		resSchemaURL := sanitize(rs.SchemaUrl())

		for _, ss := range rs.ScopeSpans().All() {
			scope := ss.Scope()
			var scopePreBad *Violation
			if pre == nil && resPreBad == nil {
				scopePreBad = checkEnvelopeMap(opts, scope.Attributes(), "instrumentation_scope.attributes", false)
			}
			var scopeWire []byte
			var scopeTrunc bool
			scopeEncoded := false
			ensureScope := func() {
				if !scopeEncoded {
					effScope, cut := truncateScope(scope, opts.Limits, false)
					scopeTrunc = cut
					scopeWire = sink.EncodeSpanScope(sanitize(effScope.Name()), sanitize(effScope.Version()), effScope.Attributes(), effScope.DroppedAttributesCount())
					if opts.onEncodeScope != nil {
						opts.onEncodeScope()
					}
					scopeEncoded = true
				}
			}
			scopeSchemaURL := sanitize(ss.SchemaUrl())
			envCache := legacyEnvCache{
				resource:       resource,
				scope:          scope,
				resPreBad:      resPreBad,
				scopePreBad:    scopePreBad,
				resPostChecked: &resPostChecked,
				resPostBad:     &resPostBad,
			}

			for _, span := range ss.Spans().All() {
				idx++
				prep := prepareSpan(ctx, idx, span, &envCache, opts, pre, deps, &rejects)
				if !prep.ok {
					continue
				}
				var rowResWire []byte
				rowResTrunc := false
				if prep.resMutated {
					rowResWire = sink.EncodeSpanResource(prep.workRes.Attributes(), prep.workRes.DroppedAttributesCount())
					if opts.onEncodeResource != nil {
						opts.onEncodeResource()
					}
				} else {
					ensureRes()
					rowResWire = resWire
					rowResTrunc = resTrunc
				}
				var rowScopeWire []byte
				rowScopeTrunc := false
				if prep.scopeMutated {
					rowScopeWire = sink.EncodeSpanScope(sanitize(prep.workScope.Name()), sanitize(prep.workScope.Version()), prep.workScope.Attributes(), prep.workScope.DroppedAttributesCount())
					if opts.onEncodeScope != nil {
						opts.onEncodeScope()
					}
				} else {
					ensureScope()
					rowScopeWire = scopeWire
					rowScopeTrunc = scopeTrunc
				}
				emitSpan(idx, prep.span, svc, resSchemaURL, scopeSchemaURL, rowResWire, rowScopeWire, prep.refs, prep.truncated || rowResTrunc || rowScopeTrunc || svcTrunc)
			}
		}
	}
	return encoded, keptIndex, rejects, drops
}

// StreamLogRows validates, redacts, offloads, fingerprints, and directly
// serializes log records into protobuf wire rows without allocating
// intermediate Row maps.
//
// Resource and InstrumentationScope nested protobuf bytes are encoded once per
// ResourceLogs / ScopeLogs and spliced into every child row (re-encoded only if
// an offload hook mutates the working resource or scope).
func StreamLogRows(
	ld plog.Logs,
	opts Options,
	maxRowBytes int,
	sink LogWireSink,
) (encoded [][]byte, keptIndex []int, rejects []Rejection, drops []QuarantineEntry) {
	ld = opts.Redactor.Logs(ld)
	received := opts.now()
	receiveMicros := received.UnixMicro()
	receiveNano := received.UnixNano()
	logCount := ld.LogRecordCount()
	encoded = make([][]byte, 0, logCount)
	keptIndex = make([]int, 0, logCount)

	v1Fingerprints := fingerprinterV1{}
	var v1Hash hash.Hash

	emitLog := func(idx int, origLR, rowLR plog.LogRecord, origin *logOrigin, resSchemaURL, scopeSchemaURL string, rowResWire, rowScopeWire []byte, refs []PayloadRef, isTruncated bool) {
		// Derive all dedup-view identity columns (service_name via origin.svc,
		// log_name, insert_id) plus event_name from pre-offload origLR and
		// pre-offload origin.rawRes / origin.rawScope, matching logRowV1 so GCS
		// offload placeholders (including UTC-dated URIs when
		// resource.attributes["service.name"] is offloaded) never alter logical
		// record identity or break retry deduplication across UTC midnight.
		resolvedInsertID, insertIDCut := resolveExplicitInsertID(origLR.Attributes(), opts.InsertIDAttribute, opts.Limits)
		var (
			synthesizedKey [32]byte
			synthesized    bool
		)
		if resolvedInsertID == "" && opts.SynthesizeInsertID {
			if v1Hash == nil {
				v1Hash = sha256.New()
			}
			if !origin.hasV1Digest {
				origin.v1Digest = hashOriginV1(v1Hash, origin.rawRes, origin.resSchemaURL, origin.rawScope, origin.scopeSchemaURL, opts.onSHA256)
				origin.hasV1Digest = true
			}
			// Peek without committing the ordinal until EncodeLogWire accepts
			// the row: synthesized id1: insert_ids have constant 26-byte wire
			// width across all ordinals, so a dropped ReasonRowBytes row must
			// never advance intra_batch_ordinal or shift surviving peers on retry.
			resolvedInsertID, synthesizedKey = v1Fingerprints.peekLogInsertID(v1Hash, origLR, origin.v1Digest, opts.onSHA256)
			synthesized = true
		}

		resolvedLogName := logName(origLR.Attributes(), origin.svc, opts.LogNameAttribute)
		resolvedEventName := eventName(origLR)
		svc := origin.svc
		if opts.Limits.truncateOversize() {
			var svcCut, eventCut, logNameCut bool
			svc, svcCut = truncateResolvedString(svc, opts.Limits)
			resolvedEventName, eventCut = truncateResolvedString(resolvedEventName, opts.Limits)
			resolvedLogName, logNameCut = truncateResolvedString(resolvedLogName, opts.Limits)
			if resolvedLogName == "" {
				resolvedLogName = defaultLogName
			}
			isTruncated = isTruncated || svcCut || eventCut || logNameCut || insertIDCut
		}

		partitionMicros := receiveMicros
		source := schema.TimestampSourceExporter
		switch {
		case rowLR.Timestamp() != 0:
			partitionMicros = micros(rowLR.Timestamp())
			source = schema.TimestampSourceEvent
		case rowLR.ObservedTimestamp() != 0:
			partitionMicros = micros(rowLR.ObservedTimestamp())
			source = schema.TimestampSourceObserved
		}

		if opts.onEncodeRecord != nil {
			opts.onEncodeRecord()
		}
		in := LogWireInput{
			Record:              rowLR,
			TimestampMicros:     partitionMicros,
			TimestampSource:     source,
			ReceiveTimeMicros:   receiveMicros,
			ReceiveTimeUnixNano: receiveNano,
			EventName:           resolvedEventName,
			ServiceName:         svc,
			ResourceWire:        rowResWire,
			ResourceSchemaURL:   resSchemaURL,
			ScopeWire:           rowScopeWire,
			ScopeSchemaURL:      scopeSchemaURL,
			Refs:                refs,
			LogName:             resolvedLogName,
			InsertID:            resolvedInsertID,
			IsTruncated:         isTruncated,
		}
		b, actualLen, oversized := sink.EncodeLogWire(&in, maxRowBytes)
		if oversized {
			drops = append(drops, QuarantineEntry{
				Rejection: Rejection{Index: idx, Reason: ReasonRowBytes, Limit: maxRowBytes, Actual: actualLen},
			})
			return
		}
		if synthesized {
			v1Fingerprints.commit(synthesizedKey)
		}
		encoded = append(encoded, b)
		keptIndex = append(keptIndex, idx)
	}

	if opts.PayloadOffloader == nil {
		idx := -1
		for _, rl := range ld.ResourceLogs().All() {
			resource := rl.Resource()
			resBad := checkEnvelopeMap(opts, resource.Attributes(), "resource.attributes", true)
			var resWire []byte
			var resTrunc bool
			resEncoded := false
			ensureRes := func() {
				if !resEncoded {
					effRes, cut := truncateResource(resource, opts.Limits, false)
					resTrunc = cut
					resWire = sink.EncodeLogResource(effRes.Attributes(), effRes.DroppedAttributesCount())
					if opts.onEncodeResource != nil {
						opts.onEncodeResource()
					}
					resEncoded = true
				}
			}
			svc := sanitize(stringAttr(resource.Attributes(), serviceNameAttr))
			resSchemaURL := sanitize(rl.SchemaUrl())

			for _, sl := range rl.ScopeLogs().All() {
				scope := sl.Scope()
				var scopeBad *Violation
				if resBad == nil {
					scopeBad = checkEnvelopeMap(opts, scope.Attributes(), "instrumentation_scope.attributes", true)
				}
				var scopeWire []byte
				var scopeTrunc bool
				scopeEncoded := false
				ensureScope := func() {
					if !scopeEncoded {
						effScope, cut := truncateScope(scope, opts.Limits, false)
						scopeTrunc = cut
						scopeWire = sink.EncodeLogScope(sanitize(effScope.Name()), sanitize(effScope.Version()), effScope.Attributes(), effScope.DroppedAttributesCount())
						if opts.onEncodeScope != nil {
							opts.onEncodeScope()
						}
						scopeEncoded = true
					}
				}
				scopeSchemaURL := sanitize(sl.SchemaUrl())
				origin := logOrigin{
					resSchemaURL:   rl.SchemaUrl(),
					scopeSchemaURL: sl.SchemaUrl(),
					svc:            svc,
					rawRes:         resource,
					rawScope:       scope,
				}

				for _, lr := range sl.LogRecords().All() {
					idx++
					if bad := checkLogWithEnvelope(lr, resBad, scopeBad, opts.Limits, true); bad != nil {
						rejects = append(rejects, Rejection{idx, bad.Reason, bad.FieldPath, bad.Limit, bad.Actual})
						continue
					}
					ensureRes()
					ensureScope()
					effLR, lrTrunc := truncateLogRecord(lr, opts.Limits, false)
					emitLog(idx, lr, effLR, &origin, resSchemaURL, scopeSchemaURL, resWire, scopeWire, nil, resTrunc || scopeTrunc || lrTrunc)
				}
			}
		}
		return encoded, keptIndex, rejects, drops
	}

	ctx, releaseCache := WithScopedBatchUploadCache(opts.context())
	defer releaseCache()

	if envOff, ok := opts.PayloadOffloader.(EnvelopePayloadOffloader); ok {
		plan := buildEnvelopeLogPlan(ctx, ld, opts, envOff)
		sGlobal := 0
		idx := 0
		for rIdx := 0; rIdx < ld.ResourceLogs().Len(); rIdx++ {
			rl := ld.ResourceLogs().At(rIdx)
			rawRes := rl.Resource()
			rp := &plan.res[rIdx]
			resSchemaURL := sanitize(rl.SchemaUrl())
			var svc string
			var resWire []byte
			resEncoded := false
			ensureRes := func() {
				if !resEncoded {
					svc = sanitize(stringAttr(rawRes.Attributes(), serviceNameAttr))
					resWire = sink.EncodeLogResource(rp.effRes.Attributes(), rp.effRes.DroppedAttributesCount())
					if opts.onEncodeResource != nil {
						opts.onEncodeResource()
					}
					resEncoded = true
				}
			}

			for sLocal := 0; sLocal < rl.ScopeLogs().Len(); sLocal++ {
				sl := rl.ScopeLogs().At(sLocal)
				rawScope := sl.Scope()
				sp := &plan.scopes[sGlobal]
				scopeSchemaURL := sanitize(sl.SchemaUrl())
				var scopeWire []byte
				scopeEncoded := false
				origin := logOrigin{
					resSchemaURL:   rl.SchemaUrl(),
					scopeSchemaURL: sl.SchemaUrl(),
					rawRes:         rawRes,
					rawScope:       rawScope,
				}
				ensureScope := func() {
					ensureRes()
					if !scopeEncoded {
						scopeWire = sink.EncodeLogScope(sanitize(sp.effScope.Name()), sanitize(sp.effScope.Version()), sp.effScope.Attributes(), sp.effScope.DroppedAttributesCount())
						if opts.onEncodeScope != nil {
							opts.onEncodeScope()
						}
						origin.svc = svc
						scopeEncoded = true
					}
				}

				for cLocal := 0; cLocal < sl.LogRecords().Len(); cLocal++ {
					lr := sl.LogRecords().At(cLocal)
					cp := &plan.children[idx]
					curIdx := idx
					idx++
					rowLR, refs, truncated, ok := resolveEnvelopeLogChild(curIdx, lr, rp, sp, cp, opts, &rejects)
					if !ok {
						continue
					}
					ensureRes()
					ensureScope()
					emitLog(curIdx, lr, rowLR, &origin, resSchemaURL, scopeSchemaURL, resWire, scopeWire, refs, truncated)
				}
				sGlobal++
			}
		}
		return encoded, keptIndex, rejects, drops
	}

	var pre []preOffloadedLog
	if logCount > 1 {
		if conc := offloadConcurrency(opts.PayloadOffloader); conc > 1 {
			pre = preOffloadLogs(ctx, ld, opts, conc)
		}
	}

	deps := newLegacyOffloadDeps(opts.PayloadOffloader)
	idx := -1
	for _, rl := range ld.ResourceLogs().All() {
		resource := rl.Resource()
		var resPreBad *Violation
		if pre == nil {
			resPreBad = checkEnvelopeMap(opts, resource.Attributes(), "resource.attributes", false)
		}
		var resWire []byte
		var resTrunc bool
		resEncoded := false
		ensureRes := func() {
			if !resEncoded {
				effRes, cut := truncateResource(resource, opts.Limits, false)
				resTrunc = cut
				resWire = sink.EncodeLogResource(effRes.Attributes(), effRes.DroppedAttributesCount())
				if opts.onEncodeResource != nil {
					opts.onEncodeResource()
				}
				resEncoded = true
			}
		}
		var resPostChecked bool
		var resPostBad *Violation
		svc := sanitize(stringAttr(resource.Attributes(), serviceNameAttr))
		resSchemaURL := sanitize(rl.SchemaUrl())

		for _, sl := range rl.ScopeLogs().All() {
			scope := sl.Scope()
			var scopePreBad *Violation
			if pre == nil && resPreBad == nil {
				scopePreBad = checkEnvelopeMap(opts, scope.Attributes(), "instrumentation_scope.attributes", false)
			}
			var scopeWire []byte
			var scopeTrunc bool
			scopeEncoded := false
			ensureScope := func() {
				if !scopeEncoded {
					effScope, cut := truncateScope(scope, opts.Limits, false)
					scopeTrunc = cut
					scopeWire = sink.EncodeLogScope(sanitize(effScope.Name()), sanitize(effScope.Version()), effScope.Attributes(), effScope.DroppedAttributesCount())
					if opts.onEncodeScope != nil {
						opts.onEncodeScope()
					}
					scopeEncoded = true
				}
			}
			scopeSchemaURL := sanitize(sl.SchemaUrl())
			origin := logOrigin{
				resSchemaURL:   rl.SchemaUrl(),
				scopeSchemaURL: sl.SchemaUrl(),
				svc:            svc,
				rawRes:         resource,
				rawScope:       scope,
			}
			envCache := legacyEnvCache{
				resource:       resource,
				scope:          scope,
				resPreBad:      resPreBad,
				scopePreBad:    scopePreBad,
				resPostChecked: &resPostChecked,
				resPostBad:     &resPostBad,
			}

			for _, lr := range sl.LogRecords().All() {
				idx++
				prep := prepareLog(ctx, idx, lr, &envCache, opts, pre, deps, &rejects)
				if !prep.ok {
					continue
				}
				var rowResWire []byte
				rowResTrunc := false
				if prep.resMutated {
					rowResWire = sink.EncodeLogResource(prep.workRes.Attributes(), prep.workRes.DroppedAttributesCount())
					if opts.onEncodeResource != nil {
						opts.onEncodeResource()
					}
				} else {
					ensureRes()
					rowResWire = resWire
					rowResTrunc = resTrunc
				}
				var rowScopeWire []byte
				rowScopeTrunc := false
				if prep.scopeMutated {
					rowScopeWire = sink.EncodeLogScope(sanitize(prep.workScope.Name()), sanitize(prep.workScope.Version()), prep.workScope.Attributes(), prep.workScope.DroppedAttributesCount())
					if opts.onEncodeScope != nil {
						opts.onEncodeScope()
					}
				} else {
					ensureScope()
					rowScopeWire = scopeWire
					rowScopeTrunc = scopeTrunc
				}
				emitLog(idx, lr, prep.lr, &origin, resSchemaURL, scopeSchemaURL, rowResWire, rowScopeWire, prep.refs, prep.truncated || rowResTrunc || rowScopeTrunc)
			}
		}
	}
	return encoded, keptIndex, rejects, drops
}

// StreamMetricRows validates, redacts, fingerprints, and directly serializes
// metric data points into protobuf wire rows without allocating intermediate
// Row maps.
func StreamMetricRows(
	md pmetric.Metrics,
	opts Options,
	maxRowBytes int,
	sink MetricWireSink,
) (encoded [][]byte, keptIndex []int, rejects []Rejection, drops []QuarantineEntry) {
	md = opts.Redactor.Metrics(md)
	received := opts.now()
	receiveMicros := received.UnixMicro()
	receiveNano := received.UnixNano()
	pointCount := md.DataPointCount()
	encoded = make([][]byte, 0, pointCount)
	keptIndex = make([]int, 0, pointCount)
	v1Fingerprints := fingerprinterV1{}
	v1Hash := sha256.New()
	idx := -1

	emitPoint := func(
		ts, startTS pcommon.Timestamp,
		flags pmetric.DataPointFlags,
		attrs pcommon.Map,
		exemplars pmetric.ExemplarSlice,
		desc metricDescriptor,
		metaJSON []byte,
		origin metricOrigin,
		resWire, scopeWire []byte,
		resSchemaURL, scopeSchemaURL string,
		writeValue func(hash.Hash),
		in *MetricWireInput,
		envTrunc bool,
	) {
		// Peek without committing the ordinal until EncodeMetricWire accepts
		// the row: fp1: metric fingerprints have constant 68-byte wire width
		// across all ordinals, so a dropped ReasonRowBytes row must never
		// advance intra_batch_ordinal or shift surviving peers on retry.
		fp, fpKey := v1Fingerprints.peekMetricFingerprint(func(ordinal int) [32]byte {
			return hashMetricPointV1(v1Hash, ts, startTS, flags, attrs, exemplars, desc, origin, writeValue, ordinal)
		})
		effAttrs, attrsTrunc := truncateMap(attrs, opts.Limits)
		effExemplars, exTrunc := truncateExemplars(exemplars, opts.Limits)
		in.Timestamp = ts
		in.StartTimestamp = startTS
		in.ReceiveTimeMicros = receiveMicros
		in.ReceiveTimeUnixNano = receiveNano
		in.ServiceName = origin.svc
		in.MetricName = desc.name
		in.MetricDescription = desc.desc
		in.MetricUnit = desc.unit
		in.MetricType = desc.metricType
		in.AggregationTemporality = desc.temporality
		if desc.monotonic != nil {
			in.HasMonotonic = true
			in.IsMonotonic = *desc.monotonic
		}
		in.Flags = flags
		in.Attributes = effAttrs
		in.HasMetadata = desc.hasMeta
		in.MetadataJSON = metaJSON
		in.Exemplars = effExemplars
		in.ResourceWire = resWire
		in.ResourceSchemaURL = resSchemaURL
		in.ScopeWire = scopeWire
		in.ScopeSchemaURL = scopeSchemaURL
		in.PointFingerprint = fp
		in.IsTruncated = envTrunc || attrsTrunc || exTrunc

		if opts.onEncodeRecord != nil {
			opts.onEncodeRecord()
		}
		b, actualLen, oversized := sink.EncodeMetricWire(in, maxRowBytes)
		if oversized {
			drops = append(drops, QuarantineEntry{
				Rejection: Rejection{Index: idx, Reason: ReasonRowBytes, Limit: maxRowBytes, Actual: actualLen},
			})
			return
		}
		v1Fingerprints.commit(fpKey)
		encoded = append(encoded, b)
		keptIndex = append(keptIndex, idx)
	}

	for _, rm := range md.ResourceMetrics().All() {
		resource := rm.Resource()
		resBad := checkEnvelopeMap(opts, resource.Attributes(), "resource.attributes", true)
		var resWire []byte
		var resTrunc bool
		resEncoded := false
		ensureRes := func() {
			if !resEncoded {
				effRes, cut := truncateResource(resource, opts.Limits, false)
				resTrunc = cut
				resWire = sink.EncodeMetricResource(effRes.Attributes(), effRes.DroppedAttributesCount())
				if opts.onEncodeResource != nil {
					opts.onEncodeResource()
				}
				resEncoded = true
			}
		}
		svc, svcTrunc := truncateResolvedString(sanitize(stringAttr(resource.Attributes(), serviceNameAttr)), opts.Limits)
		resSchemaURL := sanitize(rm.SchemaUrl())

		for _, sm := range rm.ScopeMetrics().All() {
			scope := sm.Scope()
			var scopeBad *Violation
			if resBad == nil {
				scopeBad = checkEnvelopeMap(opts, scope.Attributes(), "instrumentation_scope.attributes", true)
			}
			var scopeWire []byte
			var scopeTrunc bool
			scopeSchemaURL := sanitize(sm.SchemaUrl())
			origin := metricOrigin{
				resSchemaURL:   rm.SchemaUrl(),
				scopeSchemaURL: sm.SchemaUrl(),
				svc:            svc,
			}
			scopeEncoded := false
			ensureOrigin := func() {
				ensureRes()
				if !scopeEncoded {
					effScope, cut := truncateScope(scope, opts.Limits, false)
					scopeTrunc = cut
					scopeWire = sink.EncodeMetricScope(sanitize(effScope.Name()), sanitize(effScope.Version()), effScope.Attributes(), effScope.DroppedAttributesCount())
					if opts.onEncodeScope != nil {
						opts.onEncodeScope()
					}
					origin.v1Digest = hashOriginV1(v1Hash, resource, rm.SchemaUrl(), scope, sm.SchemaUrl(), opts.onSHA256)
					scopeEncoded = true
				}
			}

			for _, m := range sm.Metrics().All() {
				hasMeta := m.Metadata().Len() > 0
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
					hasMeta: hasMeta,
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
				var metaJSON []byte
				var metaTrunc bool
				metaEncoded := false
				ensurePointReady := func() {
					ensureOrigin()
					if !metaEncoded {
						if hasMeta {
							effMeta, cut := truncateMap(m.Metadata(), opts.Limits)
							metaTrunc = cut
							metaJSON = otlpjson.AppendPlainMap(nil, effMeta)
						}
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
						var in MetricWireInput
						if !hasNoRecordedValue(dp.Flags()) {
							switch dp.ValueType() {
							case pmetric.NumberDataPointValueTypeDouble:
								in.ValueType = ScalarValueTypeDouble
								in.HasValueDouble = true
								in.ValueDouble = dp.DoubleValue()
							case pmetric.NumberDataPointValueTypeInt:
								in.ValueType = ScalarValueTypeInt64
								in.HasValueInt64 = true
								in.ValueInt64 = dp.IntValue()
							}
						}
						emitPoint(dp.Timestamp(), dp.StartTimestamp(), dp.Flags(), dp.Attributes(), dp.Exemplars(), desc, metaJSON, origin, resWire, scopeWire, resSchemaURL, scopeSchemaURL, func(hh hash.Hash) {
							writeHashNumberValueV1(hh, dp)
						}, &in, envelopeTrunc())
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
						var in MetricWireInput
						if !hasNoRecordedValue(dp.Flags()) {
							switch dp.ValueType() {
							case pmetric.NumberDataPointValueTypeDouble:
								in.ValueType = ScalarValueTypeDouble
								in.HasValueDouble = true
								in.ValueDouble = dp.DoubleValue()
							case pmetric.NumberDataPointValueTypeInt:
								in.ValueType = ScalarValueTypeInt64
								in.HasValueInt64 = true
								in.ValueInt64 = dp.IntValue()
							}
						}
						emitPoint(dp.Timestamp(), dp.StartTimestamp(), dp.Flags(), dp.Attributes(), dp.Exemplars(), desc, metaJSON, origin, resWire, scopeWire, resSchemaURL, scopeSchemaURL, func(hh hash.Hash) {
							writeHashNumberValueV1(hh, dp)
						}, &in, envelopeTrunc())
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
						var in MetricWireInput
						if !hasNoRecordedValue(dp.Flags()) {
							in.HasCount = true
							in.Count = int64(dp.Count())
							if dp.HasSum() {
								in.HasSum = true
								in.Sum = dp.Sum()
							}
							if dp.HasMin() {
								in.HasMin = true
								in.Min = dp.Min()
							}
							if dp.HasMax() {
								in.HasMax = true
								in.Max = dp.Max()
							}
							in.ExplicitBounds = dp.ExplicitBounds().AsRaw()
							in.BucketCounts = dp.BucketCounts().AsRaw()
						}
						emitPoint(dp.Timestamp(), dp.StartTimestamp(), dp.Flags(), dp.Attributes(), dp.Exemplars(), desc, metaJSON, origin, resWire, scopeWire, resSchemaURL, scopeSchemaURL, func(hh hash.Hash) {
							writeHashHistogramValueV1(hh, dp)
						}, &in, envelopeTrunc())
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
						var in MetricWireInput
						if !hasNoRecordedValue(dp.Flags()) {
							in.HasCount = true
							in.Count = int64(dp.Count())
							if dp.HasSum() {
								in.HasSum = true
								in.Sum = dp.Sum()
							}
							if dp.HasMin() {
								in.HasMin = true
								in.Min = dp.Min()
							}
							if dp.HasMax() {
								in.HasMax = true
								in.Max = dp.Max()
							}
							in.IsExpHistogram = true
							in.ExpScale = int64(dp.Scale())
							in.ExpZeroCount = int64(dp.ZeroCount())
							in.ExpZeroThreshold = dp.ZeroThreshold()
							in.ExpPositive = dp.Positive()
							in.ExpNegative = dp.Negative()
						}
						emitPoint(dp.Timestamp(), dp.StartTimestamp(), dp.Flags(), dp.Attributes(), dp.Exemplars(), desc, metaJSON, origin, resWire, scopeWire, resSchemaURL, scopeSchemaURL, func(hh hash.Hash) {
							writeHashExpHistogramValueV1(hh, dp)
						}, &in, envelopeTrunc())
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
						var in MetricWireInput
						if !hasNoRecordedValue(dp.Flags()) {
							in.HasCount = true
							in.Count = int64(dp.Count())
							in.HasSum = true
							in.Sum = dp.Sum()
							in.IsSummary = true
							in.SummaryQuantiles = dp.QuantileValues()
						}
						emitPoint(dp.Timestamp(), dp.StartTimestamp(), dp.Flags(), dp.Attributes(), pmetric.NewExemplarSlice(), desc, metaJSON, origin, resWire, scopeWire, resSchemaURL, scopeSchemaURL, func(hh hash.Hash) {
							writeHashSummaryValueV1(hh, dp)
						}, &in, envelopeTrunc())
					}
				}
			}
		}
	}
	return encoded, keptIndex, rejects, drops
}
