// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"context"
	"time"

	bqi "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/metadata"
)

// writerObserver hands internal/bigquery the Telemetry recording methods it
// needs as method values. internal/bigquery never holds the
// *metadata.Telemetry itself, so it cannot reflect on it to reach the
// instrument fields and record around the methods that the README
// self-telemetry check reads.
type writerObserver struct {
	signal                string
	streamRole            string
	routeMode             string
	tableOverride         string
	inflightRequests      func(ctx context.Context, signal, streamRole string, delta int64)
	unresolvedResults     func(ctx context.Context, signal, streamRole string, delta int64)
	appendResultWait      func(ctx context.Context, signal, streamRole string, elapsed time.Duration)
	timeoutAfterDispatch  func(ctx context.Context, signal, streamRole string)
	streamRetirement      func(ctx context.Context, signal, streamRole string)
	backpressureLevel     func(ctx context.Context, signal, table string, level float64, routeMode string)
	effectiveRequestBytes func(ctx context.Context, signal, table string, bytes int64, routeMode string)
	backpressureEvent     func(ctx context.Context, signal, table, trigger, routeMode string)
}

var _ bqi.Observer = writerObserver{}

// newWriterObserver returns the writer observer of t bound to signal and
// streamRole ("primary" or "quarantine") for static single-destination writes.
// The Telemetry methods accept a nil receiver, so a nil t gives an observer
// that records nothing.
func newWriterObserver(t *metadata.Telemetry, signal, streamRole string) writerObserver {
	return newRoutedWriterObserver(t, signal, streamRole, metadata.RouteModeStatic, "")
}

// newRoutedWriterObserver returns a writer observer bound to routeMode
// ("static" or "dynamic") and an optional closed tableOverride (such as
// metadata.RoutedTableSentinel) for backpressure instruments.
func newRoutedWriterObserver(t *metadata.Telemetry, signal, streamRole, routeMode, tableOverride string) writerObserver {
	if routeMode == "" {
		routeMode = metadata.RouteModeStatic
	}
	return writerObserver{
		signal:                signal,
		streamRole:            streamRole,
		routeMode:             routeMode,
		tableOverride:         tableOverride,
		inflightRequests:      t.RecordInflightRequests,
		unresolvedResults:     t.RecordUnresolvedResults,
		appendResultWait:      t.RecordAppendResultWait,
		timeoutAfterDispatch:  t.RecordTimeoutAfterDispatch,
		streamRetirement:      t.RecordStreamRetirement,
		backpressureLevel:     t.RecordBackpressureLevel,
		effectiveRequestBytes: t.RecordEffectiveRequestBytes,
		backpressureEvent:     t.RecordBackpressureEvent,
	}
}

func (o writerObserver) effectiveTable(table string) string {
	if o.tableOverride != "" {
		return o.tableOverride
	}
	return table
}

func (o writerObserver) RecordInflightRequests(ctx context.Context, delta int64) {
	o.inflightRequests(ctx, o.signal, o.streamRole, delta)
}

func (o writerObserver) RecordUnresolvedResults(ctx context.Context, delta int64) {
	o.unresolvedResults(ctx, o.signal, o.streamRole, delta)
}

func (o writerObserver) RecordAppendResultWait(ctx context.Context, elapsed time.Duration) {
	o.appendResultWait(ctx, o.signal, o.streamRole, elapsed)
}

func (o writerObserver) RecordTimeoutAfterDispatch(ctx context.Context) {
	o.timeoutAfterDispatch(ctx, o.signal, o.streamRole)
}

func (o writerObserver) RecordStreamRetirement(ctx context.Context) {
	o.streamRetirement(ctx, o.signal, o.streamRole)
}

func (o writerObserver) RecordBackpressureLevel(ctx context.Context, signal, table string, level float64) {
	o.backpressureLevel(ctx, signal, o.effectiveTable(table), level, o.routeMode)
}

func (o writerObserver) RecordEffectiveRequestBytes(ctx context.Context, signal, table string, bytes int64) {
	o.effectiveRequestBytes(ctx, signal, o.effectiveTable(table), bytes, o.routeMode)
}

func (o writerObserver) RecordBackpressureEvent(ctx context.Context, signal, table, trigger string) {
	o.backpressureEvent(ctx, signal, o.effectiveTable(table), trigger, o.routeMode)
}
