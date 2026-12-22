// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"

import (
	"context"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/config/configtelemetry"
	"go.opentelemetry.io/collector/consumer/consumererror"
	"go.opentelemetry.io/collector/pdata/ptrace"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/diag"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/metadata"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

type tracesExporter struct {
	*signalExporter
}

func newTracesExporter(set component.TelemetrySettings, cfg *Config) (*tracesExporter, error) {
	return newTracesExporterWithLevel(set, cfg, configtelemetry.LevelDetailed)
}

func newTracesExporterWithLevel(set component.TelemetrySettings, cfg *Config, level configtelemetry.Level) (*tracesExporter, error) {
	if cfg == nil {
		return nil, errUnexpectedConfigType
	}
	tel, err := metadata.NewTelemetryWithLevel(set.MeterProvider, level)
	if err != nil {
		return nil, err
	}
	se := newSignalExporter(set, cfg, cfg.Traces.Table, schema.SpansTableSchemaForContract(cfg.tableContract()))
	se.tel = tel
	return &tracesExporter{se}, nil
}

func (e *tracesExporter) start(ctx context.Context, host component.Host) error {
	return e.signalExporter.start(ctx, host)
}

func (e *tracesExporter) shutdown(ctx context.Context) error {
	return e.signalExporter.shutdown(ctx)
}

// pushTraceData maps spans onto rows, appends the valid ones, and returns only
// telemetry that is both retryable and still unacknowledged.
//
// Permanently invalid spans are counted and dropped here. They are never
// routed back through consumererror, because exporterhelper treats a returned
// payload as retryable and would replay them forever. With quarantine
// enabled, each one is also written to the quarantine table, which never
// changes what this returns.
func (e *tracesExporter) pushTraceData(ctx context.Context, td ptrace.Traces) error {
	if e.routingEnabled() {
		return e.pushRoutedTraces(ctx, td)
	}
	return e.pushTraceBatch(ctx, td, e.activeWriter(), e.tableID(), "")
}

func (e *tracesExporter) pushTraceBatch(ctx context.Context, td ptrace.Traces, appender rowAppender, destID, intendedDest string) error {
	opID := diag.OperationID()

	var offloadFailedIndices []int
	var offloadFailures []offloadFailure
	opts := e.opts
	opts.Context = ctx
	opts.OnOffloadError = func(index int, err error) {
		offloadFailedIndices = append(offloadFailedIndices, index)
		offloadFailures = append(offloadFailures, offloadFailure{index: index, err: err})
	}

	transformStart := time.Now()
	var (
		encoded   [][]byte
		spanIndex []int
		rejects   []transform.Rejection
		drops     []transform.QuarantineEntry
		rowToSpan []int
	)
	if wireEnc, ok := e.enc.(*protoenc.Encoder); ok && wireEnc.SupportsStreaming(schema.SignalSpans) {
		encoded, spanIndex, rejects, drops = transform.StreamSpanRows(td, opts, e.cfg.Write.MaxRowBytes, wireEnc)
		e.recordRejections(ctx, destID, rejects, opID)
		e.recordEncodeDrops(ctx, destID, drops, opID)
	} else {
		rows, rj := transform.SpanRows(td, opts)
		rejects = rj
		e.recordRejections(ctx, destID, rejects, opID)

		var keptIndex []int
		encoded, keptIndex, drops = e.encodeRows(ctx, destID, rows, opID)

		// keptIndex is expressed in row positions; map it back to span positions
		// so a retry payload can be rebuilt from the original batch.
		spanIndex = make([]int, len(keptIndex))
		rowToSpan = rowPositionToRecordIndex(len(rows), rejects, offloadFailedIndices...)
		for i, ri := range keptIndex {
			spanIndex[i] = rowToSpan[ri]
		}
	}
	e.tel.RecordTransformDuration(ctx, schema.SignalSpans, time.Since(transformStart))

	decision := e.appendEncodedWith(ctx, appender, destID, intendedDest, encoded, spanIndex, opID)
	decision, _ = e.mergeOutcomeWithOffloadFailures(ctx, destID, decision, offloadFailures, opID)
	if (len(rejects) > 0 || len(drops) > 0 || len(decision.rowErrors) > 0) &&
		(e.quarantineEnabled() || e.activeQuarantine() != nil) {
		e.quarantineOrRecordDetached(ctx, rejects, drops, rowToSpan, decision.rowErrors, intendedDest, opID, func(entries []transform.QuarantineEntry, qOpts transform.Options) []transform.Row {
			return transform.SpanQuarantineRows(td, entries, qOpts)
		})
	}
	if decision.err == nil {
		return nil
	}
	if decision.permanent {
		return consumererror.NewPermanent(decision.err)
	}
	if len(decision.retryableIndices) == 0 {
		return decision.err
	}
	return consumererror.NewTraces(decision.err, transform.SelectSpansWithMaxDepth(td, decision.retryableIndices, e.opts.Limits.MaxNestingDepth))
}
