// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package backfill

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
)

// ParseTimeBound parses an RFC3339 or RFC3339Nano timestamp for -start-time
// or -end-time.
func ParseTimeBound(raw string) (time.Time, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return time.Time{}, errors.New("timestamp must be a non-empty RFC3339 value without surrounding whitespace")
	}
	ts, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("expected RFC3339 timestamp (for example 2026-01-15T00:00:00Z): %w", err)
	}
	return ts, nil
}

// timeWindow enforces an inclusive lower bound (ts >= start) and an exclusive
// upper bound (ts < end) on telemetry record timestamps.
type timeWindow struct {
	start *time.Time
	end   *time.Time
}

func (w timeWindow) active() bool {
	return w.start != nil || w.end != nil
}

// compareTimestamp compares an unsigned nanosecond Unix timestamp against a
// time.Time without int64 nanosecond overflow.
func compareTimestamp(ts pcommon.Timestamp, bound time.Time) int {
	boundSec := bound.Unix()
	if boundSec < 0 {
		// Any non-negative Unix timestamp is strictly after a pre-1970 bound.
		return 1
	}
	tsSec := uint64(ts) / 1_000_000_000
	tsNsec := uint64(ts) % 1_000_000_000
	bSec := uint64(boundSec)
	bNsec := uint64(bound.Nanosecond())
	switch {
	case tsSec < bSec:
		return -1
	case tsSec > bSec:
		return 1
	case tsNsec < bNsec:
		return -1
	case tsNsec > bNsec:
		return 1
	default:
		return 0
	}
}

// contains reports whether ts falls within [start, end). When any bound is
// active, a zero (unset) timestamp is excluded because it cannot be placed in
// the requested window.
func (w timeWindow) contains(ts pcommon.Timestamp) bool {
	if !w.active() {
		return true
	}
	if ts == 0 {
		return false
	}
	if w.start != nil && compareTimestamp(ts, *w.start) < 0 {
		return false
	}
	if w.end != nil && compareTimestamp(ts, *w.end) >= 0 {
		return false
	}
	return true
}

// filterTraces drops spans whose StartTimestamp falls outside w and prunes
// empty ScopeSpans and ResourceSpans. It returns the number of excluded spans.
func (w timeWindow) filterTraces(td ptrace.Traces) int64 {
	if !w.active() {
		return 0
	}
	var excluded int64
	td.ResourceSpans().RemoveIf(func(rs ptrace.ResourceSpans) bool {
		rs.ScopeSpans().RemoveIf(func(ss ptrace.ScopeSpans) bool {
			ss.Spans().RemoveIf(func(sp ptrace.Span) bool {
				if !w.contains(sp.StartTimestamp()) {
					excluded++
					return true
				}
				return false
			})
			return ss.Spans().Len() == 0
		})
		return rs.ScopeSpans().Len() == 0
	})
	return excluded
}

// filterLogs drops log records whose effective timestamp falls outside w and
// prunes empty ScopeLogs and ResourceLogs. The effective timestamp is
// Timestamp when non-zero, falling back to ObservedTimestamp; if both are
// zero, the record is excluded whenever any time bound is active.
func (w timeWindow) filterLogs(ld plog.Logs) int64 {
	if !w.active() {
		return 0
	}
	var excluded int64
	ld.ResourceLogs().RemoveIf(func(rl plog.ResourceLogs) bool {
		rl.ScopeLogs().RemoveIf(func(sl plog.ScopeLogs) bool {
			sl.LogRecords().RemoveIf(func(lr plog.LogRecord) bool {
				ts := lr.Timestamp()
				if ts == 0 {
					ts = lr.ObservedTimestamp()
				}
				if !w.contains(ts) {
					excluded++
					return true
				}
				return false
			})
			return sl.LogRecords().Len() == 0
		})
		return rl.ScopeLogs().Len() == 0
	})
	return excluded
}

// filterMetrics drops data points across all five OTLP metric types whose
// Timestamp falls outside w and prunes empty Metrics, ScopeMetrics, and
// ResourceMetrics. It returns the number of excluded data points.
func (w timeWindow) filterMetrics(md pmetric.Metrics) int64 {
	if !w.active() {
		return 0
	}
	var excluded int64
	md.ResourceMetrics().RemoveIf(func(rm pmetric.ResourceMetrics) bool {
		rm.ScopeMetrics().RemoveIf(func(sm pmetric.ScopeMetrics) bool {
			sm.Metrics().RemoveIf(func(m pmetric.Metric) bool {
				switch m.Type() {
				case pmetric.MetricTypeGauge:
					dps := m.Gauge().DataPoints()
					dps.RemoveIf(func(dp pmetric.NumberDataPoint) bool {
						if !w.contains(dp.Timestamp()) {
							excluded++
							return true
						}
						return false
					})
					return dps.Len() == 0
				case pmetric.MetricTypeSum:
					dps := m.Sum().DataPoints()
					dps.RemoveIf(func(dp pmetric.NumberDataPoint) bool {
						if !w.contains(dp.Timestamp()) {
							excluded++
							return true
						}
						return false
					})
					return dps.Len() == 0
				case pmetric.MetricTypeHistogram:
					dps := m.Histogram().DataPoints()
					dps.RemoveIf(func(dp pmetric.HistogramDataPoint) bool {
						if !w.contains(dp.Timestamp()) {
							excluded++
							return true
						}
						return false
					})
					return dps.Len() == 0
				case pmetric.MetricTypeExponentialHistogram:
					dps := m.ExponentialHistogram().DataPoints()
					dps.RemoveIf(func(dp pmetric.ExponentialHistogramDataPoint) bool {
						if !w.contains(dp.Timestamp()) {
							excluded++
							return true
						}
						return false
					})
					return dps.Len() == 0
				case pmetric.MetricTypeSummary:
					dps := m.Summary().DataPoints()
					dps.RemoveIf(func(dp pmetric.SummaryDataPoint) bool {
						if !w.contains(dp.Timestamp()) {
							excluded++
							return true
						}
						return false
					})
					return dps.Len() == 0
				default:
					return true
				}
			})
			return sm.Metrics().Len() == 0
		})
		return rm.ScopeMetrics().Len() == 0
	})
	return excluded
}
