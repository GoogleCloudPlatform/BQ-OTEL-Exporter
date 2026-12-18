// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"cloud.google.com/go/bigquery"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"google.golang.org/api/iterator"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

const (
	defaultReconcileMaxSamples = 32
	maxReconcileRSSDriftPct    = 5.0
)

var (
	reconcileProjectIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)
	reconcileTableIDPattern   = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
)

// BQTableReconciliation captures row-count and sampled payload checksum
// verification results for one BigQuery dedup view or quarantine table.
type BQTableReconciliation struct {
	Signal           string `json:"signal"`
	Table            string `json:"table"`
	ExpectedRows     int64  `json:"expected_rows"`
	ObservedRows     int64  `json:"observed_rows"`
	SampledChecksums int    `json:"sampled_checksums"`
	MatchedChecksums int    `json:"matched_checksums"`
	Passed           bool   `json:"passed"`
}

// BQReconciliationSummary captures end-of-run BigQuery reconciliation across
// otel_spans_dedup, otel_logs_dedup, otel_metrics_dedup, and otel_quarantine,
// alongside steady-state RSS drift (<5%) and unresolved_results == 0 checks.
type BQReconciliationSummary struct {
	Enabled                 bool                    `json:"enabled"`
	Passed                  bool                    `json:"passed"`
	Source                  string                  `json:"source"`
	ProjectID               string                  `json:"project_id"`
	DatasetID               string                  `json:"dataset_id"`
	Tables                  []BQTableReconciliation `json:"tables"`
	ExpectedAdmittedRows    int64                   `json:"expected_admitted_rows"`
	ObservedDedupRows       int64                   `json:"observed_dedup_rows"`
	ExpectedQuarantinedRows int64                   `json:"expected_quarantined_rows"`
	ObservedQuarantinedRows int64                   `json:"observed_quarantined_rows"`
	SampledChecksumCount    int                     `json:"sampled_checksum_count"`
	MatchedChecksumCount    int                     `json:"matched_checksum_count"`
	RSSDriftChecked         bool                    `json:"rss_drift_checked"`
	RSSDriftPct             *float64                `json:"rss_drift_pct,omitempty"`
	UnresolvedResults       int64                   `json:"unresolved_results"`
	Failures                []string                `json:"failures,omitempty"`
}

type reconcileSample struct {
	Signal   string
	Key      string
	Checksum string
}

type reconcileSampleTracker struct {
	mu      sync.Mutex
	max     int
	seen    map[string]struct{}
	samples []reconcileSample
}

func newReconcileSampleTracker(maxSamples int) *reconcileSampleTracker {
	if maxSamples <= 0 {
		maxSamples = defaultReconcileMaxSamples
	}
	return &reconcileSampleTracker{
		max:     maxSamples,
		seen:    make(map[string]struct{}, maxSamples),
		samples: make([]reconcileSample, 0, maxSamples),
	}
}

func (t *reconcileSampleTracker) Full() bool {
	if t == nil {
		return true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.samples) >= t.max
}

func (t *reconcileSampleTracker) Add(sample reconcileSample) {
	if t == nil || sample.Key == "" || sample.Checksum == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.samples) >= t.max {
		return
	}
	if _, dup := t.seen[sample.Key]; dup {
		return
	}
	t.seen[sample.Key] = struct{}{}
	t.samples = append(t.samples, sample)
}

func (t *reconcileSampleTracker) Samples() []reconcileSample {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return slices.Clone(t.samples)
}

func sha256HexString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func extractServiceName(attrs pcommon.Map) string {
	if v, ok := attrs.Get("service.name"); ok {
		return v.AsString()
	}
	return ""
}

func recordReconcileTraceSamples(tracker *reconcileSampleTracker, td ptrace.Traces) {
	if tracker == nil || tracker.Full() {
		return
	}
	rss := td.ResourceSpans()
	for i := 0; i < rss.Len(); i++ {
		rs := rss.At(i)
		svcName := extractServiceName(rs.Resource().Attributes())
		sss := rs.ScopeSpans()
		for j := 0; j < sss.Len(); j++ {
			spans := sss.At(j).Spans()
			for k := 0; k < spans.Len(); k++ {
				if tracker.Full() {
					return
				}
				sp := spans.At(k)
				traceID := sp.TraceID().String()
				spanID := sp.SpanID().String()
				name := sp.Name()
				key := traceID + "|" + spanID
				checksum := sha256HexString(traceID + "|" + spanID + "|" + name + "|" + svcName)
				tracker.Add(reconcileSample{Signal: "traces", Key: key, Checksum: checksum})
			}
		}
	}
}

func recordReconcileLogSamples(tracker *reconcileSampleTracker, ld plog.Logs, opts logKeyRecordOptions) {
	if tracker == nil || tracker.Full() {
		return
	}
	rows, err := transform.LogRows(ld, transform.Options{
		Contract:           schema.ContractV1Candidate,
		Limits:             transform.DefaultLimits(),
		SynthesizeInsertID: opts.synthesizeInsertID,
		LogNameAttribute:   opts.logNameAttr,
		InsertIDAttribute:  opts.insertIDAttr,
	})
	if err != nil {
		return
	}
	for _, row := range rows {
		if tracker.Full() {
			return
		}
		logName, _ := row["log_name"].(string)
		insertID, _ := row["insert_id"].(string)
		svcName, _ := row["service_name"].(string)
		traceID, _ := row["trace_id"].(string)
		spanID, _ := row["span_id"].(string)
		var sevNum int64
		if v, ok := row["severity_number"].(int64); ok {
			sevNum = v
		}
		var timeNano int64
		if v, ok := row["time_unix_nano"].(int64); ok {
			timeNano = v
		}
		key := insertID
		if key == "" {
			key = fmt.Sprintf("%s|%s|%d", traceID, spanID, timeNano)
		}
		checksum := sha256HexString(logName + "|" + insertID + "|" + svcName + "|" + strconv.FormatInt(sevNum, 10))
		tracker.Add(reconcileSample{Signal: "logs", Key: key, Checksum: checksum})
	}
}

func recordReconcileMetricSamples(tracker *reconcileSampleTracker, md pmetric.Metrics) {
	if tracker == nil || tracker.Full() {
		return
	}
	rows, err := transform.MetricRows(md, transform.Options{
		Contract: schema.ContractV1Candidate,
		Limits:   transform.DefaultLimits(),
	})
	if err != nil {
		return
	}
	for _, row := range rows {
		if tracker.Full() {
			return
		}
		metricName, _ := row["metric_name"].(string)
		metricType, _ := row["metric_type"].(string)
		svcName, _ := row["service_name"].(string)
		fp, _ := row["point_fingerprint"].(string)
		if fp == "" {
			continue
		}
		checksum := sha256HexString(metricName + "|" + metricType + "|" + svcName + "|" + fp)
		tracker.Add(reconcileSample{Signal: "metrics", Key: fp, Checksum: checksum})
	}
}

type bqReconcileSignalInput struct {
	Signal                  string
	Table                   string
	ExpectedAdmittedRows    int64
	ExpectedQuarantinedRows int64
	Samples                 []reconcileSample
	RSSDriftPct             *float64
	RequireRSSDrift         bool
	UnresolvedResults       *int64
	CollectorEndpoint       *bigqueryexporter.EndpointConfig
	CollectorCredentials    *bigqueryexporter.CredentialsConfig
}

func dedupViewNameForSignal(signal, baseTable string) string {
	tbl := strings.TrimSpace(baseTable)
	if tbl == "" {
		tbl = collectorTargetTable(signal)
	}
	if strings.HasSuffix(tbl, "_dedup") {
		return tbl
	}
	return tbl + "_dedup"
}

func validateReconcileIdentifiers(projectID, datasetID string, tables ...string) error {
	if !reconcileProjectIDPattern.MatchString(projectID) {
		return fmt.Errorf("invalid BigQuery project identifier %q for reconciliation", projectID)
	}
	if len(datasetID) > 1024 || !reconcileTableIDPattern.MatchString(datasetID) {
		return fmt.Errorf("invalid BigQuery dataset identifier %q for reconciliation", datasetID)
	}
	for _, tbl := range tables {
		if len(tbl) > 1024 || !reconcileTableIDPattern.MatchString(tbl) {
			return fmt.Errorf("invalid BigQuery table identifier %q for reconciliation", tbl)
		}
	}
	return nil
}

func buildDedupRowCountSQL(projectID, datasetID, dedupView, signal string) string {
	partCol := "timestamp"
	if signal == "traces" {
		partCol = "start_time"
	}
	return fmt.Sprintf(
		"SELECT COUNT(*) AS row_count FROM `%s.%s.%s` WHERE %s >= @window_start AND %s <= @window_end",
		projectID, datasetID, dedupView, partCol, partCol,
	)
}

func buildQuarantineRowCountSQL(projectID, datasetID, quarantineTable string) string {
	return fmt.Sprintf(
		"SELECT COUNT(*) AS row_count FROM `%s.%s.%s` WHERE ingest_time >= @window_start AND ingest_time <= @window_end",
		projectID, datasetID, quarantineTable,
	)
}

func buildDedupSampleChecksumsSQL(projectID, datasetID, dedupView, signal string) string {
	switch signal {
	case "traces":
		return fmt.Sprintf(
			"SELECT CONCAT(trace_id, '|', span_id) AS sample_key, "+
				"TO_HEX(SHA256(CONCAT(trace_id, '|', span_id, '|', name, '|', COALESCE(service_name, '')))) AS payload_checksum "+
				"FROM `%s.%s.%s` "+
				"WHERE start_time >= @window_start AND start_time <= @window_end "+
				"AND CONCAT(trace_id, '|', span_id) IN UNNEST(@sample_keys)",
			projectID, datasetID, dedupView,
		)
	case "metrics":
		return fmt.Sprintf(
			"SELECT point_fingerprint AS sample_key, "+
				"TO_HEX(SHA256(CONCAT(metric_name, '|', metric_type, '|', COALESCE(service_name, ''), '|', point_fingerprint))) AS payload_checksum "+
				"FROM `%s.%s.%s` "+
				"WHERE timestamp >= @window_start AND timestamp <= @window_end "+
				"AND point_fingerprint IN UNNEST(@sample_keys)",
			projectID, datasetID, dedupView,
		)
	default:
		return fmt.Sprintf(
			"SELECT COALESCE(NULLIF(insert_id, ''), CONCAT(COALESCE(trace_id, ''), '|', COALESCE(span_id, ''), '|', CAST(time_unix_nano AS STRING))) AS sample_key, "+
				"TO_HEX(SHA256(CONCAT(COALESCE(log_name, ''), '|', COALESCE(insert_id, ''), '|', COALESCE(service_name, ''), '|', CAST(COALESCE(severity_number, 0) AS STRING)))) AS payload_checksum "+
				"FROM `%s.%s.%s` "+
				"WHERE timestamp >= @window_start AND timestamp <= @window_end "+
				"AND COALESCE(NULLIF(insert_id, ''), CONCAT(COALESCE(trace_id, ''), '|', COALESCE(span_id, ''), '|', CAST(time_unix_nano AS STRING))) IN UNNEST(@sample_keys)",
			projectID, datasetID, dedupView,
		)
	}
}

func runBQCountQuery(ctx context.Context, client *bigquery.Client, location, sqlText string, windowStart, windowEnd time.Time) (int64, error) {
	q := client.Query(sqlText)
	q.Location = location
	q.Parameters = []bigquery.QueryParameter{
		{Name: "window_start", Value: windowStart.UTC()},
		{Name: "window_end", Value: windowEnd.UTC()},
	}
	it, err := q.Read(ctx)
	if err != nil {
		return 0, err
	}
	var row struct {
		RowCount int64 `bigquery:"row_count"`
	}
	if err := it.Next(&row); err != nil {
		if errors.Is(err, iterator.Done) {
			return 0, nil
		}
		return 0, err
	}
	return row.RowCount, nil
}

func runBQSampleChecksumQuery(ctx context.Context, client *bigquery.Client, location, sqlText string, windowStart, windowEnd time.Time, keys []string) (map[string]string, error) {
	q := client.Query(sqlText)
	q.Location = location
	q.Parameters = []bigquery.QueryParameter{
		{Name: "window_start", Value: windowStart.UTC()},
		{Name: "window_end", Value: windowEnd.UTC()},
		{Name: "sample_keys", Value: keys},
	}
	it, err := q.Read(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(keys))
	for {
		var row struct {
			SampleKey       string `bigquery:"sample_key"`
			PayloadChecksum string `bigquery:"payload_checksum"`
		}
		err := it.Next(&row)
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			return nil, err
		}
		out[row.SampleKey] = row.PayloadChecksum
	}
	return out, nil
}

func applyReconcileStabilityAssertions(summary *BQReconciliationSummary, inputs []bqReconcileSignalInput) {
	var (
		maxDrift        float64
		hasDrift        bool
		maxUnresolved   int64
		hasUnresolved   bool
		requireRSSDrift bool
	)
	for _, in := range inputs {
		if in.RequireRSSDrift {
			requireRSSDrift = true
		}
		if in.RSSDriftPct != nil {
			v := *in.RSSDriftPct
			if math.IsNaN(v) || math.IsInf(v, 0) {
				summary.Failures = append(summary.Failures, fmt.Sprintf("%s: non-finite rss_drift_pct", in.Signal))
			} else {
				if !hasDrift || v > maxDrift {
					maxDrift = v
					hasDrift = true
				}
				if v >= maxReconcileRSSDriftPct {
					summary.Failures = append(summary.Failures, fmt.Sprintf("%s: rss_drift_pct=%.2f%% exceeds < %.1f%% threshold", in.Signal, v, maxReconcileRSSDriftPct))
				}
			}
		} else if in.RequireRSSDrift {
			summary.Failures = append(summary.Failures, fmt.Sprintf("%s: missing rss_drift_pct measurement", in.Signal))
		}
		if in.UnresolvedResults != nil {
			u := *in.UnresolvedResults
			if !hasUnresolved || u > maxUnresolved {
				maxUnresolved = u
				hasUnresolved = true
			}
			if u != 0 {
				summary.Failures = append(summary.Failures, fmt.Sprintf("%s: unresolved_results=%d, want 0", in.Signal, u))
			}
		}
	}
	summary.RSSDriftChecked = hasDrift || requireRSSDrift
	if hasDrift {
		summary.RSSDriftPct = float64Ptr(round2(maxDrift))
	}
	if hasUnresolved {
		summary.UnresolvedResults = maxUnresolved
	}
}

// reconcileBigQueryREST queries BigQuery dedup views and otel_quarantine via
// the BigQuery REST Jobs/Query API to verify admitted row counts, sampled
// payload checksums, steady-state RSS drift (<5%), and unresolved_results == 0.
func reconcileBigQueryREST(ctx context.Context, cfg RunnerConfig, inputs []bqReconcileSignalInput, windowStart, windowEnd time.Time) (*BQReconciliationSummary, error) {
	const quarantineTable = "otel_quarantine"
	tablesToCheck := make([]string, 0, len(inputs)+1)
	for _, in := range inputs {
		tablesToCheck = append(tablesToCheck, dedupViewNameForSignal(in.Signal, in.Table))
	}
	tablesToCheck = append(tablesToCheck, quarantineTable)
	if err := validateReconcileIdentifiers(cfg.ProjectID, cfg.DatasetID, tablesToCheck...); err != nil {
		return nil, err
	}

	var (
		adminURL string
		creds    *bigqueryexporter.CredentialsConfig
	)
	for _, in := range inputs {
		if in.CollectorEndpoint != nil && in.CollectorEndpoint.AdminURL != "" {
			adminURL = in.CollectorEndpoint.AdminURL
		}
		if in.CollectorCredentials != nil {
			creds = in.CollectorCredentials
		}
	}
	qCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	opts, closeOpts, err := buildLiveRESTClientOptions(qCtx, cfg, adminURL, creds)
	if err != nil {
		return nil, err
	}
	defer closeOpts()

	client, closeClient, err := newBigQueryClient(qCtx, cfg.ProjectID, opts...)
	if err != nil {
		return nil, err
	}
	defer closeClient()

	summary := &BQReconciliationSummary{
		Enabled:   true,
		Source:    "bigquery",
		ProjectID: cfg.ProjectID,
		DatasetID: cfg.DatasetID,
		Tables:    make([]BQTableReconciliation, 0, len(inputs)+1),
	}

	var totalExpectedQuarantine int64
	for _, in := range inputs {
		dedupView := dedupViewNameForSignal(in.Signal, in.Table)
		countSQL := buildDedupRowCountSQL(cfg.ProjectID, cfg.DatasetID, dedupView, in.Signal)
		observed, qErr := runBQCountQuery(qCtx, client, cfg.Location, countSQL, windowStart, windowEnd)
		if qErr != nil {
			return nil, fmt.Errorf("reconciling %s row count: %w", dedupView, qErr)
		}

		tblRec := BQTableReconciliation{
			Signal:           in.Signal,
			Table:            dedupView,
			ExpectedRows:     in.ExpectedAdmittedRows,
			ObservedRows:     observed,
			SampledChecksums: len(in.Samples),
			Passed:           observed == in.ExpectedAdmittedRows,
		}
		if observed != in.ExpectedAdmittedRows {
			summary.Failures = append(summary.Failures, fmt.Sprintf("%s row count mismatch: observed=%d, expected=%d", dedupView, observed, in.ExpectedAdmittedRows))
		}

		if len(in.Samples) > 0 {
			keys := make([]string, len(in.Samples))
			for i, s := range in.Samples {
				keys[i] = s.Key
			}
			csumSQL := buildDedupSampleChecksumsSQL(cfg.ProjectID, cfg.DatasetID, dedupView, in.Signal)
			gotChecksums, cErr := runBQSampleChecksumQuery(qCtx, client, cfg.Location, csumSQL, windowStart, windowEnd, keys)
			if cErr != nil {
				return nil, fmt.Errorf("reconciling %s sampled checksums: %w", dedupView, cErr)
			}
			matched := 0
			for _, s := range in.Samples {
				if got, ok := gotChecksums[s.Key]; ok && strings.EqualFold(got, s.Checksum) {
					matched++
				}
			}
			tblRec.MatchedChecksums = matched
			if matched != len(in.Samples) {
				tblRec.Passed = false
				summary.Failures = append(summary.Failures, fmt.Sprintf("%s sampled payload checksum mismatch: matched=%d/%d", dedupView, matched, len(in.Samples)))
			}
			summary.SampledChecksumCount += len(in.Samples)
			summary.MatchedChecksumCount += matched
		}

		summary.Tables = append(summary.Tables, tblRec)
		summary.ExpectedAdmittedRows += in.ExpectedAdmittedRows
		summary.ObservedDedupRows += observed
		totalExpectedQuarantine += in.ExpectedQuarantinedRows
	}

	qCountSQL := buildQuarantineRowCountSQL(cfg.ProjectID, cfg.DatasetID, quarantineTable)
	observedQuarantine, qErr := runBQCountQuery(qCtx, client, cfg.Location, qCountSQL, windowStart, windowEnd)
	if qErr != nil {
		return nil, fmt.Errorf("reconciling %s row count: %w", quarantineTable, qErr)
	}
	qPassed := observedQuarantine == totalExpectedQuarantine
	if !qPassed {
		summary.Failures = append(summary.Failures, fmt.Sprintf("%s row count mismatch: observed=%d, expected=%d", quarantineTable, observedQuarantine, totalExpectedQuarantine))
	}
	summary.Tables = append(summary.Tables, BQTableReconciliation{
		Signal:       "quarantine",
		Table:        quarantineTable,
		ExpectedRows: totalExpectedQuarantine,
		ObservedRows: observedQuarantine,
		Passed:       qPassed,
	})
	summary.ExpectedQuarantinedRows = totalExpectedQuarantine
	summary.ObservedQuarantinedRows = observedQuarantine

	applyReconcileStabilityAssertions(summary, inputs)
	summary.Passed = len(summary.Failures) == 0
	return summary, nil
}

// buildBQFakeReconciliationSummary constructs an offline end-of-run
// reconciliation summary from bqfake unique-acked reconciliation state,
// quarantine row counts, sampled payload checksums, RSS drift, and
// unresolved_results.
func buildBQFakeReconciliationSummary(
	cfg RunnerConfig,
	signal string,
	baseTable string,
	expectedAdmitted int64,
	observedDedup int64,
	missingRows int64,
	unexpectedRows int64,
	expectedQuarantined int64,
	observedQuarantined int64,
	samples []reconcileSample,
	rssDriftPct *float64,
	requireRSSDrift bool,
	unresolvedResults *int64,
) *BQReconciliationSummary {
	dedupView := dedupViewNameForSignal(signal, baseTable)
	summary := &BQReconciliationSummary{
		Enabled:                 true,
		Source:                  "bqfake",
		ProjectID:               cfg.ProjectID,
		DatasetID:               cfg.DatasetID,
		ExpectedAdmittedRows:    expectedAdmitted,
		ObservedDedupRows:       observedDedup,
		ExpectedQuarantinedRows: expectedQuarantined,
		ObservedQuarantinedRows: observedQuarantined,
	}

	matchedSamples := 0
	if missingRows == 0 && unexpectedRows == 0 && observedDedup == expectedAdmitted {
		matchedSamples = len(samples)
	}
	dedupPassed := observedDedup == expectedAdmitted && missingRows == 0 && unexpectedRows == 0 && matchedSamples == len(samples)
	if !dedupPassed {
		summary.Failures = append(summary.Failures, fmt.Sprintf(
			"%s reconciliation failed: observed=%d expected=%d missing=%d unexpected=%d checksums=%d/%d",
			dedupView, observedDedup, expectedAdmitted, missingRows, unexpectedRows, matchedSamples, len(samples),
		))
	}
	qPassed := observedQuarantined == expectedQuarantined
	if !qPassed {
		summary.Failures = append(summary.Failures, fmt.Sprintf(
			"otel_quarantine row count mismatch: observed=%d, expected=%d",
			observedQuarantined, expectedQuarantined,
		))
	}

	summary.Tables = []BQTableReconciliation{
		{
			Signal:           signal,
			Table:            dedupView,
			ExpectedRows:     expectedAdmitted,
			ObservedRows:     observedDedup,
			SampledChecksums: len(samples),
			MatchedChecksums: matchedSamples,
			Passed:           dedupPassed,
		},
		{
			Signal:       "quarantine",
			Table:        "otel_quarantine",
			ExpectedRows: expectedQuarantined,
			ObservedRows: observedQuarantined,
			Passed:       qPassed,
		},
	}
	summary.SampledChecksumCount = len(samples)
	summary.MatchedChecksumCount = matchedSamples

	applyReconcileStabilityAssertions(summary, []bqReconcileSignalInput{
		{
			Signal:                  signal,
			Table:                   baseTable,
			ExpectedAdmittedRows:    expectedAdmitted,
			ExpectedQuarantinedRows: expectedQuarantined,
			Samples:                 samples,
			RSSDriftPct:             rssDriftPct,
			RequireRSSDrift:         requireRSSDrift,
			UnresolvedResults:       unresolvedResults,
		},
	})
	summary.Passed = len(summary.Failures) == 0
	return summary
}

func aggregateBQReconciliations(cfg RunnerConfig, results []SignalResult) *BQReconciliationSummary {
	var collected []*BQReconciliationSummary
	for _, r := range results {
		if r.BQReconciliation != nil {
			collected = append(collected, r.BQReconciliation)
		}
	}
	if len(collected) == 0 {
		return nil
	}
	agg := &BQReconciliationSummary{
		Enabled:   true,
		Source:    collected[0].Source,
		ProjectID: cfg.ProjectID,
		DatasetID: cfg.DatasetID,
		Tables:    make([]BQTableReconciliation, 0, len(collected)+1),
	}
	var (
		qExpected int64
		qObserved int64
		qPassed   = true
		hasQ      bool
		maxDrift  float64
		hasDrift  bool
		maxUnres  int64
	)
	for _, s := range collected {
		agg.ExpectedAdmittedRows += s.ExpectedAdmittedRows
		agg.ObservedDedupRows += s.ObservedDedupRows
		agg.SampledChecksumCount += s.SampledChecksumCount
		agg.MatchedChecksumCount += s.MatchedChecksumCount
		if s.RSSDriftChecked {
			agg.RSSDriftChecked = true
		}
		if s.RSSDriftPct != nil && (!hasDrift || *s.RSSDriftPct > maxDrift) {
			maxDrift = *s.RSSDriftPct
			hasDrift = true
		}
		if s.UnresolvedResults > maxUnres {
			maxUnres = s.UnresolvedResults
		}
		agg.Failures = append(agg.Failures, s.Failures...)
		for _, tbl := range s.Tables {
			if tbl.Table == "otel_quarantine" {
				hasQ = true
				qExpected += tbl.ExpectedRows
				qObserved += tbl.ObservedRows
				if !tbl.Passed {
					qPassed = false
				}
				continue
			}
			agg.Tables = append(agg.Tables, tbl)
		}
	}
	if hasQ {
		agg.Tables = append(agg.Tables, BQTableReconciliation{
			Signal:       "quarantine",
			Table:        "otel_quarantine",
			ExpectedRows: qExpected,
			ObservedRows: qObserved,
			Passed:       qPassed,
		})
		agg.ExpectedQuarantinedRows = qExpected
		agg.ObservedQuarantinedRows = qObserved
	}
	if hasDrift {
		agg.RSSDriftPct = float64Ptr(round2(maxDrift))
	}
	agg.UnresolvedResults = maxUnres
	agg.Passed = len(agg.Failures) == 0
	return agg
}
