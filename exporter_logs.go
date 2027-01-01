// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"

import (
	"context"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/config/configtelemetry"
	"go.opentelemetry.io/collector/consumer/consumererror"
	"go.opentelemetry.io/collector/pdata/plog"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/diag"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/metadata"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

type logsExporter struct {
	*signalExporter
}

func newLogsExporter(set component.TelemetrySettings, cfg *Config) (*logsExporter, error) {
	return newLogsExporterWithLevel(set, cfg, configtelemetry.LevelDetailed)
}

func newLogsExporterWithLevel(set component.TelemetrySettings, cfg *Config, level configtelemetry.Level) (*logsExporter, error) {
	if cfg == nil {
		return nil, errUnexpectedConfigType
	}
	tel, err := metadata.NewTelemetryWithLevel(set.MeterProvider, level)
	if err != nil {
		return nil, err
	}
	se := newSignalExporter(set, cfg, cfg.Logs.Table, schema.LogsTableSchemaForContract(cfg.tableContract()))
	se.tel = tel
	return &logsExporter{se}, nil
}

func (e *logsExporter) start(ctx context.Context, host component.Host) error {
	return e.signalExporter.start(ctx, host)
}

func (e *logsExporter) shutdown(ctx context.Context) error {
	return e.signalExporter.shutdown(ctx)
}

func (e *logsExporter) pushLogData(ctx context.Context, ld plog.Logs) error {
	if e.routingEnabled() {
		return e.pushRoutedLogs(ctx, ld)
	}
	return e.pushLogBatch(ctx, ld, e.activeWriter(), e.tableID(), "")
}

func (e *logsExporter) pushLogBatch(ctx context.Context, ld plog.Logs, appender rowAppender, destID, intendedDest string) error {
	opID := diag.OperationID()

	var offloadFailedIndices []int
	var offloadFailures []offloadFailure
	opts := e.opts
	opts.Context = ctx
	opts.OnOffloadError = func(index int, err error) {
		offloadFailedIndices = append(offloadFailedIndices, index)
		offloadFailures = append(offloadFailures, offloadFailure{index: index, err: err})
	}
	if opts.SynthesizeInsertID {
		// A partial retry below widens ordinal peers by the redacted content
		// that the transform fingerprints, so this is gated on
		// SynthesizeInsertID (unlike metrics, where partial retries always
		// widen ordinal peers). When any value in the batch (including
		// resource/scope attributes or values exceeding MaxNestingDepth)
		// triggers redaction, the per-attempt remembering Redactor retains the
		// full step-0 redacted copy across the single in-flight Storage Write
		// Append call (including any in-call transport/stream wait), scaling
		// with sending_queue.num_consumers concurrent pushes and counting
		// against memory_limiter; unmatched batches hold no extra copy
		// (in == out). References become GC-eligible as soon as pushLogData
		// returns, before any exporterhelper retry_on_failure backoff begins
		// (which retains only the unredacted retry subset).
		opts.Redactor = opts.Redactor.Remembering()
	}

	transformStart := time.Now()
	var (
		encoded     [][]byte
		recordIndex []int
		rejects     []transform.Rejection
		drops       []transform.QuarantineEntry
		rowToRecord []int
	)
	if wireEnc, ok := e.enc.(*protoenc.Encoder); ok && wireEnc.SupportsStreaming(schema.SignalLogs) {
		encoded, recordIndex, rejects, drops = transform.StreamLogRows(ld, opts, e.cfg.Write.MaxRowBytes, wireEnc)
		e.recordRejections(ctx, destID, rejects, opID)
		e.recordEncodeDrops(ctx, destID, drops, opID)
	} else {
		rows, rj := transform.LogRows(ld, opts)
		rejects = rj
		e.recordRejections(ctx, destID, rejects, opID)

		var keptIndex []int
		encoded, keptIndex, drops = e.encodeRows(ctx, destID, rows, opID)

		recordIndex = make([]int, len(keptIndex))
		rowToRecord = rowPositionToRecordIndex(len(rows), rejects, offloadFailedIndices...)
		for i, ri := range keptIndex {
			recordIndex[i] = rowToRecord[ri]
		}
		if len(drops) > 0 && len(keptIndex) > 0 && opts.SynthesizeInsertID {
			encoded, recordIndex, drops = e.reconcileLogDropOrdinals(
				ctx, destID, opID, ld, opts, rows, encoded, keptIndex, recordIndex, drops,
			)
		}
	}
	e.tel.RecordTransformDuration(ctx, schema.SignalLogs, time.Since(transformStart))

	decision := e.appendEncodedWith(ctx, appender, destID, intendedDest, encoded, recordIndex, opID)
	decision, retryableOffloadIndices := e.mergeOutcomeWithOffloadFailures(ctx, destID, decision, offloadFailures, opID)
	if (len(rejects) > 0 || len(drops) > 0 || len(decision.rowErrors) > 0) &&
		(e.quarantineEnabled() || e.activeQuarantine() != nil) {
		e.quarantineOrRecordDetached(ctx, rejects, drops, rowToRecord, decision.rowErrors, intendedDest, opID, func(entries []transform.QuarantineEntry, qOpts transform.Options) []transform.Row {
			return transform.LogQuarantineRows(ld, entries, qOpts)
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
	// Acknowledged records normally stay out of the retry payload. The
	// exception is one identical to a retried record: the payload is
	// fingerprinted afresh, so a retried record keeps its intra_batch_ordinal,
	// and with it its insert_id, only if the identical records ahead of it
	// travel along.
	//
	// Permanently dropped ReasonRowBytes / ReasonSerialization rows never
	// advance intra_batch_ordinal and stay out of candidates so they are never
	// resurrected into consumererror.NewLogs retry payloads.
	//
	// When synthesize_insert_id is false or every retried record carries a
	// post-redaction explicit upstream insert_id, no retried record uses an
	// ordinal hash, so peer widening is skipped.
	var retry []int
	if !e.opts.SynthesizeInsertID {
		retry = decision.retryableIndices
	} else {
		ldForPeers := ld
		if opts.Redactor != nil {
			// Explicit insert_id truncation and peer fingerprints must see the
			// post-redaction content that LogRows/StreamLogRows hashed.
			// opts.Redactor hands back the batch it redacted for the transform
			// above: ld is not redacted again, OnRedact does not fire twice,
			// and the unredacted retry payload is left alone.
			ldForPeers = opts.Redactor.CloneLogs(ld)
		}
		peerOpts := e.opts
		peerOpts.Redactor = nil
		if transform.AllLogsHaveExplicitInsertIDWithLimits(ldForPeers, decision.retryableIndices, peerOpts.InsertIDAttribute, peerOpts.Limits) {
			retry = decision.retryableIndices
		} else {
			candidates := validRecordIndices(recordIndex, decision.rowErrors)
			if len(retryableOffloadIndices) > 0 {
				candidates = mergeSortedIndices(candidates, retryableOffloadIndices)
			}
			retry = transform.PreserveLogOrdinalPeersForContract(ldForPeers, candidates, decision.retryableIndices, peerOpts)
		}
	}
	return consumererror.NewLogs(decision.err, transform.SelectLogsWithMaxDepth(ld, retry, e.opts.Limits.MaxNestingDepth))
}

// reconcileLogDropOrdinals recomputes synthesized insert_id values across only
// the surviving rows when encodeRows dropped one or more rows on the
// non-streaming path, re-encoding only rows whose ordinal shifted.
func (e *logsExporter) reconcileLogDropOrdinals(
	ctx context.Context,
	destID, opID string,
	ld plog.Logs,
	opts transform.Options,
	rows []transform.Row,
	encoded [][]byte,
	keptIndex, recordIndex []int,
	drops []transform.QuarantineEntry,
) ([][]byte, []int, []transform.QuarantineEntry) {
	ldForID := ld
	if opts.Redactor != nil {
		ldForID = opts.Redactor.CloneLogs(ld)
	}
	idOpts := e.opts
	idOpts.Redactor = nil

	for len(keptIndex) > 0 {
		ids := transform.ResolveLogInsertIDsForIndices(ldForID, recordIndex, idOpts)
		var extraDropped bool
		nextEncoded := encoded[:0]
		nextKept := keptIndex[:0]
		nextRecord := recordIndex[:0]
		for i, ri := range keptIndex {
			newID := ids[i]
			oldID, _ := rows[ri]["insert_id"].(string)
			if newID == oldID {
				nextEncoded = append(nextEncoded, encoded[i])
				nextKept = append(nextKept, ri)
				nextRecord = append(nextRecord, recordIndex[i])
				continue
			}
			rows[ri]["insert_id"] = newID
			b, err := e.enc.Encode(rows[ri])
			if err != nil {
				e.tel.RecordRejected(ctx, schema.SignalLogs, string(transform.ReasonSerialization), 1, e.routeMode())
				e.logger.Debug("dropping row that failed serialization",
					diag.Rejection(destID, opID, ri, string(transform.ReasonSerialization), "unknown", 0, 0)...)
				drops = append(drops, transform.QuarantineEntry{
					Rejection: transform.Rejection{Index: ri, Reason: transform.ReasonSerialization},
					Detail:    err.Error(),
				})
				extraDropped = true
				continue
			}
			if len(b) > e.cfg.Write.MaxRowBytes {
				e.tel.RecordRejected(ctx, schema.SignalLogs, string(transform.ReasonRowBytes), 1, e.routeMode())
				e.logger.Debug("dropping oversized row",
					diag.Rejection(destID, opID, ri, string(transform.ReasonRowBytes), "unknown",
						e.cfg.Write.MaxRowBytes, len(b))...)
				drops = append(drops, transform.QuarantineEntry{
					Rejection: transform.Rejection{
						Index: ri, Reason: transform.ReasonRowBytes,
						Limit: e.cfg.Write.MaxRowBytes, Actual: len(b),
					},
				})
				extraDropped = true
				continue
			}
			nextEncoded = append(nextEncoded, b)
			nextKept = append(nextKept, ri)
			nextRecord = append(nextRecord, recordIndex[i])
		}
		encoded, keptIndex, recordIndex = nextEncoded, nextKept, nextRecord
		if !extraDropped {
			break
		}
	}
	return encoded, recordIndex, drops
}
