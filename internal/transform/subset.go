// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package transform // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"

import (
	"fmt"

	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/redact"
)

var defaultDepthCopier = mustDepthCopier(DefaultLimits().MaxNestingDepth)

func mustDepthCopier(maxDepth int) *redact.Redactor {
	r, err := redact.New(redact.Config{MaxNestingDepth: maxDepth})
	if err != nil {
		panic(fmt.Sprintf("transform: building depth-cap copier (maxDepth=%d): %v", maxDepth, err))
	}
	return r
}

// depthCopier returns a depth-only bounded copier (no blocked keys or value
// patterns) enforcing maxDepth. Values <= 0 fall back to
// DefaultLimits().MaxNestingDepth.
func depthCopier(maxDepth int) *redact.Redactor {
	if maxDepth <= 0 || maxDepth == DefaultLimits().MaxNestingDepth {
		return defaultDepthCopier
	}
	return mustDepthCopier(maxDepth)
}

// DepthCopier copies OTLP pdata batches and resource groups while capping
// nested maps and slices at maxDepth+1 (matching Limits.MaxNestingDepth).
// Values at depth <= maxDepth are copied verbatim without redacting keys or
// values, so routing attributes remain intact and over-depth payloads still
// trigger nesting-depth rejection during downstream transformation without
// recursing unboundedly.
type DepthCopier struct {
	r *redact.Redactor
}

// NewDepthCopier returns a DepthCopier enforcing maxDepth. Values <= 0 fall
// back to DefaultLimits().MaxNestingDepth.
func NewDepthCopier(maxDepth int) DepthCopier {
	return DepthCopier{r: depthCopier(maxDepth)}
}

func (c DepthCopier) redactor() *redact.Redactor {
	if c.r != nil {
		return c.r
	}
	return defaultDepthCopier
}

// CopyTraces returns a depth-bounded deep copy of td.
func (c DepthCopier) CopyTraces(td ptrace.Traces) ptrace.Traces {
	out := ptrace.NewTraces()
	for _, rs := range td.ResourceSpans().All() {
		c.CopyResourceSpans(out.ResourceSpans().AppendEmpty(), rs)
	}
	return out
}

// CopyResourceSpans copies src into dst while capping nested attribute depth.
func (c DepthCopier) CopyResourceSpans(dst, src ptrace.ResourceSpans) {
	r := c.redactor()
	r.CopyResource(dst.Resource(), src.Resource())
	dst.SetSchemaUrl(src.SchemaUrl())
	for _, ss := range src.ScopeSpans().All() {
		dstSS := dst.ScopeSpans().AppendEmpty()
		r.CopyScope(dstSS.Scope(), ss.Scope())
		dstSS.SetSchemaUrl(ss.SchemaUrl())
		for _, span := range ss.Spans().All() {
			r.CopySpan(dstSS.Spans().AppendEmpty(), span)
		}
	}
}

// CopyLogs returns a depth-bounded deep copy of ld.
func (c DepthCopier) CopyLogs(ld plog.Logs) plog.Logs {
	out := plog.NewLogs()
	for _, rl := range ld.ResourceLogs().All() {
		c.CopyResourceLogs(out.ResourceLogs().AppendEmpty(), rl)
	}
	return out
}

// CopyResourceLogs copies src into dst while capping nested attribute and body
// depth.
func (c DepthCopier) CopyResourceLogs(dst, src plog.ResourceLogs) {
	r := c.redactor()
	r.CopyResource(dst.Resource(), src.Resource())
	dst.SetSchemaUrl(src.SchemaUrl())
	for _, sl := range src.ScopeLogs().All() {
		dstSL := dst.ScopeLogs().AppendEmpty()
		r.CopyScope(dstSL.Scope(), sl.Scope())
		dstSL.SetSchemaUrl(sl.SchemaUrl())
		for _, lr := range sl.LogRecords().All() {
			r.CopyLogRecord(dstSL.LogRecords().AppendEmpty(), lr)
		}
	}
}

// CopyMetrics returns a depth-bounded deep copy of md.
func (c DepthCopier) CopyMetrics(md pmetric.Metrics) pmetric.Metrics {
	out := pmetric.NewMetrics()
	for _, rm := range md.ResourceMetrics().All() {
		c.CopyResourceMetrics(out.ResourceMetrics().AppendEmpty(), rm)
	}
	return out
}

// CopyResourceMetrics copies src into dst while capping nested attribute and
// metadata depth.
func (c DepthCopier) CopyResourceMetrics(dst, src pmetric.ResourceMetrics) {
	r := c.redactor()
	r.CopyResource(dst.Resource(), src.Resource())
	dst.SetSchemaUrl(src.SchemaUrl())
	for _, sm := range src.ScopeMetrics().All() {
		dstSM := dst.ScopeMetrics().AppendEmpty()
		r.CopyScope(dstSM.Scope(), sm.Scope())
		dstSM.SetSchemaUrl(sm.SchemaUrl())
		for _, m := range sm.Metrics().All() {
			dstM := dstSM.Metrics().AppendEmpty()
			copyMetricHeader(m, dstM, r)
			visitMetricPoints(m, func(_ int, pt metricPointRef) bool {
				pt.copyInto(dstM, r)
				return true
			})
		}
	}
}

// quarantineCopier returns opts.Redactor when it enforces redaction or depth
// bounds, and otherwise falls back to a depth-only bounded copier enforcing
// opts.Limits.MaxNestingDepth so quarantine serialization never recurses
// unboundedly through pdata.CopyTo even when redaction is disabled.
func quarantineCopier(opts Options) *redact.Redactor {
	if opts.Redactor != nil && opts.Redactor.MaxNestingDepth() > 0 {
		return opts.Redactor
	}
	return depthCopier(opts.Limits.MaxNestingDepth)
}

// SelectSpans rebuilds a traces payload containing only the spans at the given
// flattened indices, bounding nested attribute copies to
// DefaultLimits().MaxNestingDepth.
//
// The indices match the walk order of SpanRows, so a caller can turn "these
// rows still need delivering" into a payload to hand back to exporterhelper.
// Resource and scope grouping is preserved, since dropping it would change the
// resource attributes attached to a retried span.
func SelectSpans(td ptrace.Traces, indices []int) ptrace.Traces {
	return SelectSpansWithMaxDepth(td, indices, DefaultLimits().MaxNestingDepth)
}

// SelectSpansWithMaxDepth is SelectSpans with an explicit nesting depth ceiling
// (matching Limits.MaxNestingDepth). Values at depth <= maxDepth are copied
// verbatim without redacting keys or values; subtrees nested beyond maxDepth
// (such as an adversarial payload hidden under a blocked key) are capped at
// maxDepth+1 without recursing deeper. Values <= 0 default to
// DefaultLimits().MaxNestingDepth.
func SelectSpansWithMaxDepth(td ptrace.Traces, indices []int, maxDepth int) ptrace.Traces {
	out := ptrace.NewTraces()
	if len(indices) == 0 {
		return out
	}
	keep := indexSet(indices)
	copier := depthCopier(maxDepth)
	idx := -1

	for _, rs := range td.ResourceSpans().All() {
		var destRS ptrace.ResourceSpans
		rsStarted := false

		for _, ss := range rs.ScopeSpans().All() {
			var destSS ptrace.ScopeSpans
			ssStarted := false

			for _, span := range ss.Spans().All() {
				idx++
				if !keep[idx] {
					continue
				}
				if !rsStarted {
					destRS = out.ResourceSpans().AppendEmpty()
					copier.CopyResource(destRS.Resource(), rs.Resource())
					destRS.SetSchemaUrl(rs.SchemaUrl())
					rsStarted = true
				}
				if !ssStarted {
					destSS = destRS.ScopeSpans().AppendEmpty()
					copier.CopyScope(destSS.Scope(), ss.Scope())
					destSS.SetSchemaUrl(ss.SchemaUrl())
					ssStarted = true
				}
				copier.CopySpan(destSS.Spans().AppendEmpty(), span)
			}
		}
	}
	return out
}

// SelectLogs rebuilds a logs payload containing only the records at the given
// flattened indices, bounding nested attribute and body copies to
// DefaultLimits().MaxNestingDepth.
func SelectLogs(ld plog.Logs, indices []int) plog.Logs {
	return SelectLogsWithMaxDepth(ld, indices, DefaultLimits().MaxNestingDepth)
}

// SelectLogsWithMaxDepth is SelectLogs with an explicit nesting depth ceiling
// matching Limits.MaxNestingDepth; see SelectSpansWithMaxDepth.
func SelectLogsWithMaxDepth(ld plog.Logs, indices []int, maxDepth int) plog.Logs {
	out := plog.NewLogs()
	if len(indices) == 0 {
		return out
	}
	keep := indexSet(indices)
	copier := depthCopier(maxDepth)
	idx := -1

	for _, rl := range ld.ResourceLogs().All() {
		var destRL plog.ResourceLogs
		rlStarted := false

		for _, sl := range rl.ScopeLogs().All() {
			var destSL plog.ScopeLogs
			slStarted := false

			for _, lr := range sl.LogRecords().All() {
				idx++
				if !keep[idx] {
					continue
				}
				if !rlStarted {
					destRL = out.ResourceLogs().AppendEmpty()
					copier.CopyResource(destRL.Resource(), rl.Resource())
					destRL.SetSchemaUrl(rl.SchemaUrl())
					rlStarted = true
				}
				if !slStarted {
					destSL = destRL.ScopeLogs().AppendEmpty()
					copier.CopyScope(destSL.Scope(), sl.Scope())
					destSL.SetSchemaUrl(sl.SchemaUrl())
					slStarted = true
				}
				copier.CopyLogRecord(destSL.LogRecords().AppendEmpty(), lr)
			}
		}
	}
	return out
}

func indexSet(indices []int) map[int]bool {
	s := make(map[int]bool, len(indices))
	for _, i := range indices {
		s[i] = true
	}
	return s
}
