// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"

import (
	"context"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/config/configtelemetry"
	"go.opentelemetry.io/collector/consumer/consumererror"
	"go.opentelemetry.io/collector/pdata/pmetric"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/diag"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/metadata"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

type metricsExporter struct {
	*signalExporter
}

func newMetricsExporter(set component.TelemetrySettings, cfg *Config) (*metricsExporter, error) {
	return newMetricsExporterWithLevel(set, cfg, configtelemetry.LevelDetailed)
}

func newMetricsExporterWithLevel(set component.TelemetrySettings, cfg *Config, level configtelemetry.Level) (*metricsExporter, error) {
	if cfg == nil {
		return nil, errUnexpectedConfigType
	}
	tel, err := metadata.NewTelemetryWithLevel(set.MeterProvider, level)
	if err != nil {
		return nil, err
	}
	se := newSignalExporter(set, cfg, cfg.Metrics.Table, schema.MetricsTableSchemaForContract(cfg.tableContract()))
	se.tel = tel
	return &metricsExporter{se}, nil
}

func (e *metricsExporter) start(ctx context.Context, host component.Host) error {
	return e.signalExporter.start(ctx, host)
}

func (e *metricsExporter) shutdown(ctx context.Context) error {
	return e.signalExporter.shutdown(ctx)
}

func (e *metricsExporter) pushMetricsData(ctx context.Context, md pmetric.Metrics) error {
	if e.routingEnabled() {
		return e.pushRoutedMetrics(ctx, md)
	}
	return e.pushMetricBatch(ctx, md, e.activeWriter(), e.tableID(), "")
}

func (e *metricsExporter) pushMetricBatch(ctx context.Context, md pmetric.Metrics, appender rowAppender, destID, intendedDest string) error {
	opID := diag.OperationID()

	// A partial retry below always widens ordinal peers by the redacted
	// content that the transform fingerprints (unlike logs, which gate this on
	// SynthesizeInsertID), so Remembering is called unconditionally here. When
	// any value in the batch (including resource/scope attributes or values
	// exceeding MaxNestingDepth) triggers redaction, the per-attempt
	// remembering Redactor retains the full step-0 redacted copy across the
	// single in-flight Storage Write Append call (including any in-call
	// transport/stream wait), scaling with sending_queue.num_consumers
	// concurrent pushes and counting against memory_limiter; unmatched batches
	// hold no extra copy (in == out). References become GC-eligible as soon as
	// pushMetricsData returns, before any exporterhelper retry_on_failure
	// backoff begins (which retains only the unredacted retry subset).
	opts := e.opts
	opts.Redactor = opts.Redactor.Remembering()

	transformStart := time.Now()
	var (
		encoded    [][]byte
		pointIndex []int
		rejects    []transform.Rejection
		drops      []transform.QuarantineEntry
		rowToPoint []int
	)
	if wireEnc, ok := e.enc.(*protoenc.Encoder); ok && wireEnc.SupportsStreaming(schema.SignalMetrics) {
		encoded, pointIndex, rejects, drops = transform.StreamMetricRows(md, opts, e.cfg.Write.MaxRowBytes, wireEnc)
		e.recordRejections(ctx, destID, rejects, opID)
		e.recordEncodeDrops(ctx, destID, drops, opID)
	} else {
		rows, rj := transform.MetricRows(md, opts)
		rejects = rj
		e.recordRejections(ctx, destID, rejects, opID)

		var keptIndex []int
		encoded, keptIndex, drops = e.encodeRows(ctx, destID, rows, opID)

		pointIndex = make([]int, len(keptIndex))
		rowToPoint = rowPositionToRecordIndex(len(rows), rejects)
		for i, ri := range keptIndex {
			pointIndex[i] = rowToPoint[ri]
		}
		if len(drops) > 0 && len(keptIndex) > 0 {
			encoded, pointIndex, drops = e.reconcileMetricDropOrdinals(
				ctx, destID, opID, md, opts, rows, encoded, keptIndex, pointIndex, drops,
			)
		}
	}
	e.tel.RecordTransformDuration(ctx, schema.SignalMetrics, time.Since(transformStart))

	decision := e.appendEncodedWith(ctx, appender, destID, intendedDest, encoded, pointIndex, opID)
	if (len(rejects) > 0 || len(drops) > 0 || len(decision.rowErrors) > 0) &&
		(e.quarantineEnabled() || e.activeQuarantine() != nil) {
		e.quarantineOrRecordDetached(ctx, rejects, drops, rowToPoint, decision.rowErrors, intendedDest, opID, func(entries []transform.QuarantineEntry, qOpts transform.Options) []transform.Row {
			return transform.MetricQuarantineRows(md, entries, qOpts)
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
	// Permanently dropped ReasonRowBytes / ReasonSerialization rows never
	// advance intra_batch_ordinal and must stay out of candidates (built from
	// pointIndex) so they are never resurrected into consumererror.NewMetrics
	// retry payloads.
	candidates := validRecordIndices(pointIndex, decision.rowErrors)
	mdForPeers := md
	if opts.Redactor != nil {
		// Peer fingerprints must see the post-redaction content that MetricRows
		// hashed. opts.Redactor hands back the batch it redacted for the
		// transform above: md is not redacted again, OnRedact does not fire
		// twice, and the unredacted retry payload is left alone.
		mdForPeers = opts.Redactor.CloneMetrics(md)
	}
	peerOpts := e.opts
	peerOpts.Redactor = nil
	retry := transform.PreserveMetricOrdinalPeersForContract(mdForPeers, candidates, decision.retryableIndices, peerOpts)
	return consumererror.NewMetrics(decision.err, transform.SelectMetricsWithMaxDepth(md, retry, e.opts.Limits.MaxNestingDepth))
}

// reconcileMetricDropOrdinals recomputes point_fingerprint across only the
// surviving rows when encodeRows dropped one or more rows on the non-streaming
// path, re-encoding only rows whose ordinal shifted.
func (e *metricsExporter) reconcileMetricDropOrdinals(
	ctx context.Context,
	destID, opID string,
	md pmetric.Metrics,
	opts transform.Options,
	rows []transform.Row,
	encoded [][]byte,
	keptIndex, pointIndex []int,
	drops []transform.QuarantineEntry,
) ([][]byte, []int, []transform.QuarantineEntry) {
	mdForFP := md
	if opts.Redactor != nil {
		mdForFP = opts.Redactor.CloneMetrics(md)
	}
	fpOpts := e.opts
	fpOpts.Redactor = nil

	for len(keptIndex) > 0 {
		fps := transform.ResolveMetricPointFingerprintsForIndices(mdForFP, pointIndex, fpOpts)
		var extraDropped bool
		nextEncoded := encoded[:0]
		nextKept := keptIndex[:0]
		nextPoint := pointIndex[:0]
		for i, ri := range keptIndex {
			newFP := fps[i]
			oldFP, _ := rows[ri]["point_fingerprint"].(string)
			if newFP == "" || newFP == oldFP {
				nextEncoded = append(nextEncoded, encoded[i])
				nextKept = append(nextKept, ri)
				nextPoint = append(nextPoint, pointIndex[i])
				continue
			}
			rows[ri]["point_fingerprint"] = newFP
			b, err := e.enc.Encode(rows[ri])
			if err != nil {
				e.tel.RecordRejected(ctx, schema.SignalMetrics, string(transform.ReasonSerialization), 1, e.routeMode())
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
				e.tel.RecordRejected(ctx, schema.SignalMetrics, string(transform.ReasonRowBytes), 1, e.routeMode())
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
			nextPoint = append(nextPoint, pointIndex[i])
		}
		encoded, keptIndex, pointIndex = nextEncoded, nextKept, nextPoint
		if !extraDropped {
			break
		}
	}
	return encoded, pointIndex, drops
}
