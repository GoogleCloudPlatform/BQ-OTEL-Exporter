// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	mathrand "math/rand/v2"
	"net/http"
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
	"google.golang.org/api/googleapi"
	"google.golang.org/api/iterator"
	"google.golang.org/protobuf/reflect/protoreflect"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/offload"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

const (
	defaultReconcileMaxSamples = 32
	maxReconcileRSSDriftPct    = 5.0
)

var (
	reconcileProjectIDPattern       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)
	reconcileTableIDPattern         = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	offloadedBodyDigestPattern      = regexp.MustCompile(`^<offloaded:[^>]*/([0-9a-f]{64})(?:\.[A-Za-z0-9]+)?>$`)
	reconcileQueryTimeout           = 10 * time.Minute
	reconcileDatasetMetadataTimeout = 15 * time.Second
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
	UnresolvedResults       *int64                  `json:"unresolved_results,omitempty"`
	Failures                []string                `json:"failures,omitempty"`
	discoveredLocation      string
}

type reconcileSample struct {
	Signal   string
	Key      string
	Checksum string
}

type pendingSampleSlot struct {
	slotIdx int // -1 means append (while len < max), >=0 means replace slotIdx
	sample  reconcileSample
}

type reconcileSampleTracker struct {
	mu              sync.Mutex
	signal          string
	targetTableKey  string
	max             int
	seenCount       int64
	rng             *mathrand.Rand
	samples         []reconcileSample
	sampleKeys      map[string]int    // key -> index in samples
	inflightKeys    map[string]int    // key -> active pending refcount
	observed        map[string]string // key -> checksum computed from bqfake committed row
	hasEventBounds  bool
	minEventTime    time.Time
	maxEventTime    time.Time
	warmupCollision bool
}

func newReconcileSampleTrackerForSignal(signal, targetTableKey string, maxSamples int) *reconcileSampleTracker {
	if maxSamples <= 0 {
		maxSamples = defaultReconcileMaxSamples
	}
	return &reconcileSampleTracker{
		signal:         signal,
		targetTableKey: targetTableKey,
		max:            maxSamples,
		rng:            mathrand.New(mathrand.NewPCG(0x62716f74656c736f, 0x616b7265636f6e63)),
		samples:        make([]reconcileSample, 0, maxSamples),
		sampleKeys:     make(map[string]int, maxSamples),
		inflightKeys:   make(map[string]int),
		observed:       make(map[string]string, maxSamples),
	}
}

func (t *reconcileSampleTracker) RecordEventTime(ts time.Time) {
	if t == nil || ts.IsZero() {
		return
	}
	u := ts.UTC()
	t.mu.Lock()
	if u.UnixMicro()%100 != 0 {
		t.warmupCollision = true
	}
	if !t.hasEventBounds {
		t.hasEventBounds = true
		t.minEventTime = u
		t.maxEventTime = u
	} else {
		if u.Before(t.minEventTime) {
			t.minEventTime = u
		}
		if u.After(t.maxEventTime) {
			t.maxEventTime = u
		}
	}
	t.mu.Unlock()
}

func (t *reconcileSampleTracker) HasWarmupCollision() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.warmupCollision
}

func (t *reconcileSampleTracker) EventTimeBounds() (minTS, maxTS time.Time, ok bool) {
	if t == nil {
		return time.Time{}, time.Time{}, false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.minEventTime, t.maxEventTime, t.hasEventBounds
}

// selectReservoirSlots applies deterministic Algorithm R across batchLen
// admitted steady-state rows (already transformed and validated so quarantined
// records never advance seenCount) and returns the (itemOffset, reservoirSlot)
// pairs selected for checksum sampling.
type selectedReservoirItem struct {
	itemOffset int
	slotIdx    int // -1 means append if room, >=0 means replace slot
}

func (t *reconcileSampleTracker) selectReservoirSlots(batchLen int) []selectedReservoirItem {
	if t == nil || batchLen <= 0 {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	var picks []selectedReservoirItem
	for offset := range batchLen {
		n := t.seenCount
		t.seenCount++
		if n < int64(t.max) {
			picks = append(picks, selectedReservoirItem{itemOffset: offset, slotIdx: -1})
			continue
		}
		j := t.rng.Int64N(n + 1)
		if j < int64(t.max) {
			picks = append(picks, selectedReservoirItem{itemOffset: offset, slotIdx: int(j)})
		}
	}
	return picks
}

// RegisterPending registers candidate samples BEFORE sending a batch so that
// synchronous bqfake commits can record observed row checksums while the call
// is in flight. Call CommitPending on success or DiscardPending on failure.
func (t *reconcileSampleTracker) RegisterPending(pending []pendingSampleSlot) {
	if t == nil || len(pending) == 0 {
		return
	}
	t.mu.Lock()
	for _, p := range pending {
		if p.sample.Key != "" {
			t.inflightKeys[p.sample.Key]++
		}
	}
	t.mu.Unlock()
}

// CommitPending finalizes previously registered pending samples into the
// reservoir after the batch succeeds.
func (t *reconcileSampleTracker) CommitPending(pending []pendingSampleSlot) {
	if t == nil || len(pending) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, p := range pending {
		if p.sample.Key == "" || p.sample.Checksum == "" {
			continue
		}
		t.decrementInflightLocked(p.sample.Key)
		if _, dup := t.sampleKeys[p.sample.Key]; dup {
			continue
		}
		if len(t.samples) < t.max {
			idx := len(t.samples)
			t.samples = append(t.samples, p.sample)
			t.sampleKeys[p.sample.Key] = idx
			continue
		}
		slot := p.slotIdx
		if slot < 0 || slot >= len(t.samples) {
			slot = int(t.rng.Int64N(int64(len(t.samples))))
		}
		evicted := t.samples[slot].Key
		delete(t.sampleKeys, evicted)
		if t.inflightKeys[evicted] == 0 {
			delete(t.observed, evicted)
		}
		t.samples[slot] = p.sample
		t.sampleKeys[p.sample.Key] = slot
	}
}

// DiscardPending releases pending sample keys for a failed or partially
// rejected batch without placing them into the reservoir.
func (t *reconcileSampleTracker) DiscardPending(pending []pendingSampleSlot) {
	if t == nil || len(pending) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, p := range pending {
		if p.sample.Key == "" {
			continue
		}
		t.decrementInflightLocked(p.sample.Key)
		if _, inRes := t.sampleKeys[p.sample.Key]; !inRes && t.inflightKeys[p.sample.Key] == 0 {
			delete(t.observed, p.sample.Key)
		}
	}
}

func (t *reconcileSampleTracker) decrementInflightLocked(key string) {
	if cnt := t.inflightKeys[key]; cnt <= 1 {
		delete(t.inflightKeys, key)
	} else {
		t.inflightKeys[key] = cnt - 1
	}
}

// Add inserts sample directly into the tracker using Algorithm R (used in unit tests).
func (t *reconcileSampleTracker) Add(sample reconcileSample) {
	if t == nil || sample.Key == "" || sample.Checksum == "" {
		return
	}
	picks := t.selectReservoirSlots(1)
	if len(picks) == 0 {
		return
	}
	pending := []pendingSampleSlot{{slotIdx: picks[0].slotIdx, sample: sample}}
	t.RegisterPending(pending)
	t.CommitPending(pending)
}

func (t *reconcileSampleTracker) Samples() []reconcileSample {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return slices.Clone(t.samples)
}

// ObserveCommittedRow inspects a decoded protobuf row committed to bqfake and,
// if its logical key is tracked in the reservoir or currently in-flight,
// computes and stores the exact payload checksum matching the BigQuery SQL
// formula.
func (t *reconcileSampleTracker) ObserveCommittedRow(table string, msg protoreflect.Message) {
	if t == nil || msg == nil {
		return
	}
	if t.targetTableKey != "" && table != "" && table != t.targetTableKey {
		return
	}
	key, checksum, ok := extractCommittedRowChecksum(t.signal, msg)
	if !ok || key == "" {
		return
	}
	t.mu.Lock()
	_, inRes := t.sampleKeys[key]
	inFlight := t.inflightKeys[key] > 0
	if inRes || inFlight {
		t.observed[key] = checksum
	}
	t.mu.Unlock()
}

// VerifyObservedChecksums compares every sampled expected checksum against the
// actual checksums observed from bqfake's committed rows.
func (t *reconcileSampleTracker) VerifyObservedChecksums() (samples []reconcileSample, matched int) {
	if t == nil {
		return nil, 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	samples = slices.Clone(t.samples)
	for _, s := range samples {
		if got, ok := t.observed[s.Key]; ok && strings.EqualFold(got, s.Checksum) {
			matched++
		}
	}
	return samples, matched
}

func sha256HexString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// canonicalOffloadOrTextDigest returns the lowercase 64-hex SHA-256 of s, or
// extracts the content-addressed 64-hex SHA-256 directly when s is an offload
// URI placeholder ("<offloaded:gs://.../<sha256>[.ext]>") so inline and
// GCS-offloaded rows produce identical digests across Go and BigQuery SQL.
func canonicalOffloadOrTextDigest(s string) string {
	if m := offloadedBodyDigestPattern.FindStringSubmatch(s); len(m) == 2 {
		return m[1]
	}
	return sha256HexString(s)
}

func jsonScalarToString(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	// Match BigQuery JSON_VALUE on scalar non-string primitives (number/bool);
	// arrays and objects return "" (NULL coalesced to '').
	if trimmed[0] == '{' || trimmed[0] == '[' {
		return ""
	}
	return trimmed
}

// canonicalLogBodyDigest computes a deterministic digest over a log record's
// JSON-encoded body that matches the BigQuery SQL CASE expression in
// buildDedupSampleChecksumsSQL identically for both inline and GCS-offloaded
// rows. Supported body shapes:
//   - empty / NULL -> ""
//   - JSON string -> "str:<sha256-or-offloaded-sha256>"
//   - JSON object with a JSON string "content" field -> "obj:<sha256(role|model|<content-sha256-or-offloaded-sha256>)>"
//   - all other JSON shapes (including {"content": null} or non-string content) -> "json:<sha256(raw)>"
func canonicalLogBodyDigest(bodyJSON string) string {
	trimmed := strings.TrimSpace(bodyJSON)
	if trimmed == "" {
		return ""
	}
	switch trimmed[0] {
	case '"':
		var s string
		if err := json.Unmarshal([]byte(trimmed), &s); err == nil {
			return "str:" + canonicalOffloadOrTextDigest(s)
		}
	case '{':
		var obj map[string]json.RawMessage
		if err := json.Unmarshal([]byte(trimmed), &obj); err == nil {
			if rawContent, ok := obj["content"]; ok {
				contentTrimmed := strings.TrimSpace(string(rawContent))
				// Match BigQuery SQL JSON_TYPE(body.content) = 'string':
				// JSON null, numbers, booleans, arrays, and objects must take
				// the fallback "json:" branch rather than unmarshaling into "".
				if len(contentTrimmed) > 0 && contentTrimmed[0] == '"' {
					var content string
					if err := json.Unmarshal([]byte(contentTrimmed), &content); err == nil {
						role := jsonScalarToString(obj["role"])
						model := jsonScalarToString(obj["model"])
						return "obj:" + sha256HexString(role+"|"+model+"|"+canonicalOffloadOrTextDigest(content))
					}
				}
			}
		}
	}
	return "json:" + sha256HexString(trimmed)
}

// formatCanonicalFloat64 renders an optional float64 identically to the
// BigQuery SQL FORMAT('%.6f', ...) expression used in metric payload checksums.
func formatCanonicalFloat64(v float64, present bool) string {
	if !present {
		return ""
	}
	if math.IsNaN(v) {
		return "NaN"
	}
	if math.IsInf(v, 1) {
		return "+Inf"
	}
	if math.IsInf(v, -1) {
		return "-Inf"
	}
	if v == 0 {
		v = 0 // normalize -0.0 -> +0.0
	}
	return fmt.Sprintf("%.6f", v)
}

func tracePayloadChecksum(
	traceID, spanID, parentSpanID, name, serviceName string,
	kind, statusCode int64,
	statusMessage string,
	startTimeNano, endTimeNano, durationNano int64,
) string {
	return sha256HexString(
		traceID + "|" + spanID + "|" + parentSpanID + "|" +
			name + "|" + serviceName + "|" +
			strconv.FormatInt(kind, 10) + "|" +
			strconv.FormatInt(statusCode, 10) + "|" +
			statusMessage + "|" +
			strconv.FormatInt(startTimeNano, 10) + "|" +
			strconv.FormatInt(endTimeNano, 10) + "|" +
			strconv.FormatInt(durationNano, 10),
	)
}

func logPayloadChecksum(
	logName, insertID, serviceName string,
	severityNumber int64,
	severityText, eventName, traceID, spanID string,
	timeUnixNano int64,
	bodyDigest string,
) string {
	return sha256HexString(
		logName + "|" + insertID + "|" + serviceName + "|" +
			strconv.FormatInt(severityNumber, 10) + "|" +
			severityText + "|" + eventName + "|" +
			traceID + "|" + spanID + "|" +
			strconv.FormatInt(timeUnixNano, 10) + "|" +
			bodyDigest,
	)
}

func metricPayloadChecksum(
	metricName, metricType, serviceName, pointFingerprint string,
	timeUnixNano, startTimeUnixNano int64,
	valueType string,
	valueInt64 int64,
	valueDoubleCanonical string,
	count int64,
	sumCanonical string,
) string {
	return sha256HexString(
		metricName + "|" + metricType + "|" + serviceName + "|" + pointFingerprint + "|" +
			strconv.FormatInt(timeUnixNano, 10) + "|" +
			strconv.FormatInt(startTimeUnixNano, 10) + "|" +
			valueType + "|" +
			strconv.FormatInt(valueInt64, 10) + "|" +
			valueDoubleCanonical + "|" +
			strconv.FormatInt(count, 10) + "|" +
			sumCanonical,
	)
}

func protoFieldString(msg protoreflect.Message, name protoreflect.Name) string {
	fd := msg.Descriptor().Fields().ByName(name)
	if fd == nil || !msg.Has(fd) {
		return ""
	}
	return msg.Get(fd).String()
}

func protoFieldInt64(msg protoreflect.Message, name protoreflect.Name) int64 {
	fd := msg.Descriptor().Fields().ByName(name)
	if fd == nil || !msg.Has(fd) {
		return 0
	}
	return msg.Get(fd).Int()
}

func protoFieldFloat64(msg protoreflect.Message, name protoreflect.Name) (float64, bool) {
	fd := msg.Descriptor().Fields().ByName(name)
	if fd == nil || !msg.Has(fd) {
		return 0, false
	}
	return msg.Get(fd).Float(), true
}

func protoFieldMessage(msg protoreflect.Message, name protoreflect.Name) protoreflect.Message {
	fd := msg.Descriptor().Fields().ByName(name)
	if fd == nil || !msg.Has(fd) {
		return nil
	}
	return msg.Get(fd).Message()
}

func extractCommittedRowChecksum(signal string, msg protoreflect.Message) (key, checksum string, ok bool) {
	switch signal {
	case "traces":
		traceID := protoFieldString(msg, "trace_id")
		spanID := protoFieldString(msg, "span_id")
		if traceID == "" || spanID == "" {
			return "", "", false
		}
		parentSpanID := protoFieldString(msg, "parent_span_id")
		name := protoFieldString(msg, "name")
		svcName := protoFieldString(msg, "service_name")
		kind := protoFieldInt64(msg, "kind")
		var statusCode int64
		var statusMsg string
		if st := protoFieldMessage(msg, "status"); st != nil {
			statusCode = protoFieldInt64(st, "code")
			statusMsg = protoFieldString(st, "message")
		}
		startNano := protoFieldInt64(msg, "start_time_unix_nano")
		endNano := protoFieldInt64(msg, "end_time_unix_nano")
		durNano := protoFieldInt64(msg, "duration_nano")
		return traceID + "|" + spanID, tracePayloadChecksum(
			traceID, spanID, parentSpanID, name, svcName,
			kind, statusCode, statusMsg, startNano, endNano, durNano,
		), true
	case "metrics":
		fp := protoFieldString(msg, "point_fingerprint")
		if fp == "" {
			return "", "", false
		}
		metricName := protoFieldString(msg, "metric_name")
		metricType := protoFieldString(msg, "metric_type")
		svcName := protoFieldString(msg, "service_name")
		timeNano := protoFieldInt64(msg, "time_unix_nano")
		startNano := protoFieldInt64(msg, "start_time_unix_nano")
		valueType := protoFieldString(msg, "value_type")
		valueInt64 := protoFieldInt64(msg, "value_int64")
		valDouble, hasValDouble := protoFieldFloat64(msg, "value_double")
		count := protoFieldInt64(msg, "count")
		sumVal, hasSum := protoFieldFloat64(msg, "sum")
		return fp, metricPayloadChecksum(
			metricName, metricType, svcName, fp,
			timeNano, startNano, valueType, valueInt64,
			formatCanonicalFloat64(valDouble, hasValDouble),
			count,
			formatCanonicalFloat64(sumVal, hasSum),
		), true
	default:
		logName := protoFieldString(msg, "log_name")
		insertID := protoFieldString(msg, "insert_id")
		svcName := protoFieldString(msg, "service_name")
		traceID := protoFieldString(msg, "trace_id")
		spanID := protoFieldString(msg, "span_id")
		sevNum := protoFieldInt64(msg, "severity_number")
		sevText := protoFieldString(msg, "severity_text")
		eventName := protoFieldString(msg, "event_name")
		timeNano := protoFieldInt64(msg, "time_unix_nano")
		bodyDigest := canonicalLogBodyDigest(protoFieldString(msg, "body"))
		k := insertID
		if k == "" {
			k = fmt.Sprintf("%s|%s|%d", traceID, spanID, timeNano)
		}
		return k, logPayloadChecksum(
			logName, insertID, svcName, sevNum, sevText, eventName, traceID, spanID, timeNano, bodyDigest,
		), true
	}
}

func recordTracesEventBounds(tracker *reconcileSampleTracker, td ptrace.Traces) {
	if tracker == nil {
		return
	}
	var minTS, maxTS time.Time
	has := false
	for _, rs := range td.ResourceSpans().All() {
		for _, ss := range rs.ScopeSpans().All() {
			for _, sp := range ss.Spans().All() {
				raw := sp.StartTimestamp()
				if raw == 0 {
					continue
				}
				ts := raw.AsTime().UTC()
				if !has {
					minTS, maxTS, has = ts, ts, true
				} else {
					if ts.Before(minTS) {
						minTS = ts
					}
					if ts.After(maxTS) {
						maxTS = ts
					}
				}
			}
		}
	}
	if has {
		tracker.RecordEventTime(minTS)
		tracker.RecordEventTime(maxTS)
	}
}

func recordLogsEventBounds(tracker *reconcileSampleTracker, ld plog.Logs) {
	if tracker == nil {
		return
	}
	var minTS, maxTS time.Time
	has := false
	for _, rs := range ld.ResourceLogs().All() {
		for _, ss := range rs.ScopeLogs().All() {
			for _, lr := range ss.LogRecords().All() {
				raw := lr.Timestamp()
				if raw == 0 {
					raw = lr.ObservedTimestamp()
				}
				if raw == 0 {
					continue
				}
				ts := raw.AsTime().UTC()
				if !has {
					minTS, maxTS, has = ts, ts, true
				} else {
					if ts.Before(minTS) {
						minTS = ts
					}
					if ts.After(maxTS) {
						maxTS = ts
					}
				}
			}
		}
	}
	if has {
		tracker.RecordEventTime(minTS)
		tracker.RecordEventTime(maxTS)
	}
}

func recordMetricsEventBounds(tracker *reconcileSampleTracker, md pmetric.Metrics) {
	if tracker == nil {
		return
	}
	var minTS, maxTS time.Time
	has := false
	observe := func(raw pcommon.Timestamp) {
		if raw == 0 {
			return
		}
		ts := raw.AsTime().UTC()
		if !has {
			minTS, maxTS, has = ts, ts, true
		} else {
			if ts.Before(minTS) {
				minTS = ts
			}
			if ts.After(maxTS) {
				maxTS = ts
			}
		}
	}
	for _, rm := range md.ResourceMetrics().All() {
		for _, sm := range rm.ScopeMetrics().All() {
			for _, m := range sm.Metrics().All() {
				switch m.Type() {
				case pmetric.MetricTypeGauge:
					for _, dp := range m.Gauge().DataPoints().All() {
						observe(dp.Timestamp())
					}
				case pmetric.MetricTypeSum:
					for _, dp := range m.Sum().DataPoints().All() {
						observe(dp.Timestamp())
					}
				case pmetric.MetricTypeHistogram:
					for _, dp := range m.Histogram().DataPoints().All() {
						observe(dp.Timestamp())
					}
				case pmetric.MetricTypeExponentialHistogram:
					for _, dp := range m.ExponentialHistogram().DataPoints().All() {
						observe(dp.Timestamp())
					}
				case pmetric.MetricTypeSummary:
					for _, dp := range m.Summary().DataPoints().All() {
						observe(dp.Timestamp())
					}
				}
			}
		}
	}
	if has {
		tracker.RecordEventTime(minTS)
		tracker.RecordEventTime(maxTS)
	}
}

// noopDigestBlobStore satisfies offload.BlobStore with zero network or disk
// I/O so reconciliation sample preparation can run the exact production
// offload.Offloader (EnvelopePayloadOffloader) locally to predict
// <offloaded:gs://.../<sha256>[.ext]> markers and accept payloads up to
// MaxObjectBytes (e.g. 64 MiB) before Collector export.
type noopDigestBlobStore struct{}

func (noopDigestBlobStore) WriteObject(context.Context, string, string, string, []byte) (string, error) {
	return "1", nil
}

func transformLimitsFromExporterConfig(cfg bigqueryexporter.LimitsConfig) *transform.Limits {
	lim := transform.DefaultLimits()
	if cfg.MaxAttributeCount > 0 {
		lim.MaxAttributeCount = cfg.MaxAttributeCount
	}
	if cfg.MaxEventCount > 0 {
		lim.MaxEventCount = cfg.MaxEventCount
	}
	if cfg.MaxLinkCount > 0 {
		lim.MaxLinkCount = cfg.MaxLinkCount
	}
	if cfg.MaxNestingDepth > 0 {
		lim.MaxNestingDepth = cfg.MaxNestingDepth
	}
	if cfg.MaxCollectionSize > 0 {
		lim.MaxCollectionSize = cfg.MaxCollectionSize
	}
	if cfg.MaxAttributeKeyBytes > 0 {
		lim.MaxAttributeKeyBytes = cfg.MaxAttributeKeyBytes
	}
	if cfg.MaxValueBytes > 0 {
		lim.MaxValueBytes = cfg.MaxValueBytes
	}
	if cfg.OnOversize != "" {
		lim.OnOversize = cfg.OnOversize
	}
	return &lim
}

func effectiveReconcileLimits(lim *transform.Limits) transform.Limits {
	if lim != nil {
		return *lim
	}
	return transform.DefaultLimits()
}

func newDigestOnlyPayloadOffloader(cfg bigqueryexporter.OffloadConfig) transform.PayloadOffloader {
	if !cfg.Enabled || strings.TrimSpace(cfg.Bucket) == "" {
		return nil
	}
	minBytes := cfg.MinBytes
	maxObjBytes := cfg.MaxObjectBytes
	if minBytes <= 0 || maxObjBytes <= 0 {
		if defCfg, ok := bigqueryexporter.NewFactory().CreateDefaultConfig().(*bigqueryexporter.Config); ok {
			if minBytes <= 0 {
				minBytes = defCfg.Offload.MinBytes
			}
			if maxObjBytes <= 0 {
				maxObjBytes = defCfg.Offload.MaxObjectBytes
			}
		}
	}
	if maxObjBytes < minBytes {
		maxObjBytes = minBytes
	}
	off, err := offload.New(noopDigestBlobStore{}, offload.Options{
		Bucket:         cfg.Bucket,
		Prefix:         cfg.Prefix,
		Authorizer:     cfg.Authorizer,
		MinBytes:       minBytes,
		MaxObjectBytes: maxObjBytes,
		MaxConcurrency: 1,
		CacheSize:      0,
	})
	if err != nil {
		return nil
	}
	return off
}

func prepareReconcileTraceSamples(tracker *reconcileSampleTracker, td ptrace.Traces, opts traceKeyRecordOptions) []pendingSampleSlot {
	if tracker == nil || td.SpanCount() == 0 {
		return nil
	}
	if len(opts.attrOps) > 0 {
		td = applyCollectorAttrOpsToTraces(td, opts.attrOps)
	}
	if opts.redactor != nil {
		td = opts.redactor.Traces(td)
	}
	// Transform and validate FIRST so rejected/quarantined spans never enter
	// the otel_spans_dedup reservoir and reservoir offsets align 1:1 with
	// admitted rows.
	rows, _ := transform.SpanRows(td, transform.Options{
		Contract:         schema.ContractV1Candidate,
		Limits:           effectiveReconcileLimits(opts.limits),
		PayloadOffloader: opts.payloadOffloader,
	})
	if len(rows) == 0 {
		return nil
	}
	picks := tracker.selectReservoirSlots(len(rows))
	if len(picks) == 0 {
		return nil
	}
	out := make([]pendingSampleSlot, 0, len(picks))
	for _, p := range picks {
		if p.itemOffset < 0 || p.itemOffset >= len(rows) {
			continue
		}
		row := rows[p.itemOffset]
		traceID, _ := row["trace_id"].(string)
		spanID, _ := row["span_id"].(string)
		if traceID == "" || spanID == "" {
			continue
		}
		parentSpanID, _ := row["parent_span_id"].(string)
		name, _ := row["name"].(string)
		svcName, _ := row["service_name"].(string)
		kind, _ := row["kind"].(int64)
		var statusCode int64
		var statusMsg string
		if st, ok := row["status"].(transform.Row); ok && st != nil {
			statusCode, _ = st["code"].(int64)
			statusMsg, _ = st["message"].(string)
		}
		startNano, _ := row["start_time_unix_nano"].(int64)
		endNano, _ := row["end_time_unix_nano"].(int64)
		durNano, _ := row["duration_nano"].(int64)
		key := traceID + "|" + spanID
		out = append(out, pendingSampleSlot{
			slotIdx: p.slotIdx,
			sample: reconcileSample{
				Signal: "traces",
				Key:    key,
				Checksum: tracePayloadChecksum(
					traceID, spanID, parentSpanID, name, svcName,
					kind, statusCode, statusMsg, startNano, endNano, durNano,
				),
			},
		})
	}
	tracker.RegisterPending(out)
	return out
}

func prepareReconcileLogSamples(tracker *reconcileSampleTracker, ld plog.Logs, opts logKeyRecordOptions) []pendingSampleSlot {
	if tracker == nil || ld.LogRecordCount() == 0 {
		return nil
	}
	if len(opts.attrOps) > 0 {
		ld = applyCollectorAttrOpsToLogs(ld, opts.attrOps)
	}
	if opts.redactor != nil {
		ld = opts.redactor.Logs(ld)
	}
	// Transform and validate FIRST so mixed valid+quarantined batches retain
	// every admitted row and reservoir offsets align 1:1 with admitted rows.
	rows, _ := transform.LogRows(ld, transform.Options{
		Contract:           schema.ContractV1Candidate,
		Limits:             effectiveReconcileLimits(opts.limits),
		PayloadOffloader:   opts.payloadOffloader,
		SynthesizeInsertID: opts.synthesizeInsertID,
		LogNameAttribute:   opts.logNameAttr,
		InsertIDAttribute:  opts.insertIDAttr,
	})
	if len(rows) == 0 {
		return nil
	}
	picks := tracker.selectReservoirSlots(len(rows))
	if len(picks) == 0 {
		return nil
	}
	out := make([]pendingSampleSlot, 0, len(picks))
	for _, p := range picks {
		if p.itemOffset < 0 || p.itemOffset >= len(rows) {
			continue
		}
		row := rows[p.itemOffset]
		logName, _ := row["log_name"].(string)
		insertID, _ := row["insert_id"].(string)
		svcName, _ := row["service_name"].(string)
		traceID, _ := row["trace_id"].(string)
		spanID, _ := row["span_id"].(string)
		sevText, _ := row["severity_text"].(string)
		eventName, _ := row["event_name"].(string)
		bodyJSON, _ := row["body"].(string)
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
		out = append(out, pendingSampleSlot{
			slotIdx: p.slotIdx,
			sample: reconcileSample{
				Signal: "logs",
				Key:    key,
				Checksum: logPayloadChecksum(
					logName, insertID, svcName, sevNum, sevText, eventName, traceID, spanID, timeNano,
					canonicalLogBodyDigest(bodyJSON),
				),
			},
		})
	}
	tracker.RegisterPending(out)
	return out
}

func prepareReconcileMetricSamples(tracker *reconcileSampleTracker, md pmetric.Metrics, opts metricKeyRecordOptions) []pendingSampleSlot {
	if tracker == nil || md.DataPointCount() == 0 {
		return nil
	}
	if len(opts.attrOps) > 0 {
		md = applyCollectorAttrOpsToMetrics(md, opts.attrOps)
	}
	if opts.redactor != nil {
		md = opts.redactor.Metrics(md)
	}
	// Transform and validate FIRST so mixed valid+quarantined batches retain
	// every admitted row and reservoir offsets align 1:1 with admitted rows.
	rows, _ := transform.MetricRows(md, transform.Options{
		Contract: schema.ContractV1Candidate,
		Limits:   effectiveReconcileLimits(opts.limits),
	})
	if len(rows) == 0 {
		return nil
	}
	picks := tracker.selectReservoirSlots(len(rows))
	if len(picks) == 0 {
		return nil
	}
	out := make([]pendingSampleSlot, 0, len(picks))
	for _, p := range picks {
		if p.itemOffset < 0 || p.itemOffset >= len(rows) {
			continue
		}
		row := rows[p.itemOffset]
		metricName, _ := row["metric_name"].(string)
		metricType, _ := row["metric_type"].(string)
		svcName, _ := row["service_name"].(string)
		fp, _ := row["point_fingerprint"].(string)
		if fp == "" {
			continue
		}
		timeNano, _ := row["time_unix_nano"].(int64)
		startNano, _ := row["start_time_unix_nano"].(int64)
		valueType, _ := row["value_type"].(string)
		valueInt64, _ := row["value_int64"].(int64)
		valDouble, hasValDouble := row["value_double"].(float64)
		count, _ := row["count"].(int64)
		sumVal, hasSum := row["sum"].(float64)
		out = append(out, pendingSampleSlot{
			slotIdx: p.slotIdx,
			sample: reconcileSample{
				Signal: "metrics",
				Key:    fp,
				Checksum: metricPayloadChecksum(
					metricName, metricType, svcName, fp,
					timeNano, startNano, valueType, valueInt64,
					formatCanonicalFloat64(valDouble, hasValDouble),
					count,
					formatCanonicalFloat64(sumVal, hasSum),
				),
			},
		})
	}
	tracker.RegisterPending(out)
	return out
}

type bqReconcileSignalInput struct {
	Signal                  string
	Table                   string
	QuarantineEnabled       bool
	QuarantineTable         string
	ExpectedAdmittedRows    int64
	ExpectedQuarantinedRows int64
	WindowStart             time.Time
	WindowEnd               time.Time
	Samples                 []reconcileSample
	RSSDriftPct             *float64
	RequireRSSDrift         bool
	UnresolvedResults       *int64
	CollectorEndpoint       *bigqueryexporter.EndpointConfig
	CollectorCredentials    *bigqueryexporter.CredentialsConfig
	CollectorLocation       string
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

func quarantineSignalValue(signal string) string {
	switch signal {
	case "traces":
		return schema.SignalSpans
	case "logs":
		return schema.SignalLogs
	case "metrics":
		return schema.SignalMetrics
	default:
		return signal
	}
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
	// Steady-state generated rows sit on exact 100us boundaries relative to a
	// whole-second baseTime (MOD(UNIX_MICROS(partCol), 100) = 0), while warmup
	// rows carry a +50us substep offset (MOD = 50; matching isWarmupEventTime).
	return fmt.Sprintf(
		"SELECT COUNT(*) AS row_count FROM `%s.%s.%s` WHERE %s >= @window_start AND %s <= @window_end AND MOD(UNIX_MICROS(%s), 100) = 0",
		projectID, datasetID, dedupView, partCol, partCol, partCol,
	)
}

func buildQuarantineRowCountSQL(projectID, datasetID, quarantineTable string) string {
	return fmt.Sprintf(
		"SELECT COUNT(*) AS row_count FROM `%s.%s.%s` WHERE ingest_time >= @window_start AND ingest_time <= @window_end AND signal = @signal",
		projectID, datasetID, quarantineTable,
	)
}

func buildDedupSampleChecksumsSQL(projectID, datasetID, dedupView, signal string) string {
	switch signal {
	case "traces":
		return fmt.Sprintf(
			"SELECT CONCAT(COALESCE(trace_id, ''), '|', COALESCE(span_id, '')) AS sample_key, "+
				"TO_HEX(SHA256(CONCAT("+
				"COALESCE(trace_id, ''), '|', COALESCE(span_id, ''), '|', COALESCE(parent_span_id, ''), '|', "+
				"COALESCE(name, ''), '|', COALESCE(service_name, ''), '|', "+
				"CAST(COALESCE(kind, 0) AS STRING), '|', "+
				"CAST(COALESCE(status.code, 0) AS STRING), '|', "+
				"COALESCE(status.message, ''), '|', "+
				"CAST(COALESCE(start_time_unix_nano, 0) AS STRING), '|', "+
				"CAST(COALESCE(end_time_unix_nano, 0) AS STRING), '|', "+
				"CAST(COALESCE(duration_nano, 0) AS STRING)"+
				"))) AS payload_checksum "+
				"FROM `%s.%s.%s` "+
				"WHERE start_time >= @window_start AND start_time <= @window_end "+
				"AND MOD(UNIX_MICROS(start_time), 100) = 0 "+
				"AND CONCAT(COALESCE(trace_id, ''), '|', COALESCE(span_id, '')) IN UNNEST(@sample_keys)",
			projectID, datasetID, dedupView,
		)
	case "metrics":
		return fmt.Sprintf(
			"SELECT COALESCE(point_fingerprint, '') AS sample_key, "+
				"TO_HEX(SHA256(CONCAT("+
				"COALESCE(metric_name, ''), '|', COALESCE(metric_type, ''), '|', COALESCE(service_name, ''), '|', COALESCE(point_fingerprint, ''), '|', "+
				"CAST(COALESCE(time_unix_nano, 0) AS STRING), '|', "+
				"CAST(COALESCE(start_time_unix_nano, 0) AS STRING), '|', "+
				"COALESCE(value_type, ''), '|', "+
				"CAST(COALESCE(value_int64, 0) AS STRING), '|', "+
				"CASE WHEN value_double IS NULL THEN '' WHEN IS_NAN(value_double) THEN 'NaN' WHEN IS_INF(value_double) THEN IF(value_double > 0, '+Inf', '-Inf') ELSE FORMAT('%%.6f', IF(value_double = 0, 0.0, value_double)) END, '|', "+
				"CAST(COALESCE(count, 0) AS STRING), '|', "+
				"CASE WHEN sum IS NULL THEN '' WHEN IS_NAN(sum) THEN 'NaN' WHEN IS_INF(sum) THEN IF(sum > 0, '+Inf', '-Inf') ELSE FORMAT('%%.6f', IF(sum = 0, 0.0, sum)) END"+
				"))) AS payload_checksum "+
				"FROM `%s.%s.%s` "+
				"WHERE timestamp >= @window_start AND timestamp <= @window_end "+
				"AND MOD(UNIX_MICROS(timestamp), 100) = 0 "+
				"AND COALESCE(point_fingerprint, '') IN UNNEST(@sample_keys)",
			projectID, datasetID, dedupView,
		)
	default:
		return fmt.Sprintf(
			"SELECT COALESCE(NULLIF(insert_id, ''), CONCAT(COALESCE(trace_id, ''), '|', COALESCE(span_id, ''), '|', CAST(COALESCE(time_unix_nano, 0) AS STRING))) AS sample_key, "+
				"TO_HEX(SHA256(CONCAT("+
				"COALESCE(log_name, ''), '|', COALESCE(insert_id, ''), '|', COALESCE(service_name, ''), '|', "+
				"CAST(COALESCE(severity_number, 0) AS STRING), '|', "+
				"COALESCE(severity_text, ''), '|', COALESCE(event_name, ''), '|', "+
				"COALESCE(trace_id, ''), '|', COALESCE(span_id, ''), '|', "+
				"CAST(COALESCE(time_unix_nano, 0) AS STRING), '|', "+
				"CASE "+
				"WHEN body IS NULL THEN '' "+
				"WHEN JSON_TYPE(body) = 'string' THEN CONCAT('str:', COALESCE(REGEXP_EXTRACT(JSON_VALUE(body), r'^<offloaded:[^>]*/([0-9a-f]{64})(?:\\.[A-Za-z0-9]+)?>$'), TO_HEX(SHA256(JSON_VALUE(body))))) "+
				"WHEN JSON_TYPE(body) = 'object' AND JSON_TYPE(body.content) = 'string' THEN CONCAT('obj:', TO_HEX(SHA256(CONCAT(COALESCE(JSON_VALUE(body.role), ''), '|', COALESCE(JSON_VALUE(body.model), ''), '|', COALESCE(REGEXP_EXTRACT(JSON_VALUE(body.content), r'^<offloaded:[^>]*/([0-9a-f]{64})(?:\\.[A-Za-z0-9]+)?>$'), TO_HEX(SHA256(JSON_VALUE(body.content)))))))) "+
				"ELSE CONCAT('json:', TO_HEX(SHA256(TO_JSON_STRING(body)))) "+
				"END"+
				"))) AS payload_checksum "+
				"FROM `%s.%s.%s` "+
				"WHERE timestamp >= @window_start AND timestamp <= @window_end "+
				"AND MOD(UNIX_MICROS(timestamp), 100) = 0 "+
				"AND COALESCE(NULLIF(insert_id, ''), CONCAT(COALESCE(trace_id, ''), '|', COALESCE(span_id, ''), '|', CAST(COALESCE(time_unix_nano, 0) AS STRING))) IN UNNEST(@sample_keys)",
			projectID, datasetID, dedupView,
		)
	}
}

func runBQJobWithCancel(ctx context.Context, q *bigquery.Query, consume func(*bigquery.RowIterator) error) error {
	qCtx, cancel := context.WithTimeout(ctx, reconcileQueryTimeout)
	defer cancel()

	job, err := q.Run(qCtx)
	if err != nil {
		return err
	}
	cancelJobIfCtxDone := func() {
		if qCtx.Err() != nil {
			cancelCtx, cancelDone := context.WithTimeout(context.Background(), 5*time.Second)
			_ = job.Cancel(cancelCtx)
			cancelDone()
		}
	}
	status, err := job.Wait(qCtx)
	if err != nil {
		cancelJobIfCtxDone()
		return err
	}
	if status != nil && status.Err() != nil {
		return status.Err()
	}
	it, err := job.Read(qCtx)
	if err != nil {
		cancelJobIfCtxDone()
		return err
	}
	if err := consume(it); err != nil {
		cancelJobIfCtxDone()
		return err
	}
	return nil
}

func runBQCountQuery(ctx context.Context, client *bigquery.Client, location, sqlText string, params []bigquery.QueryParameter) (int64, error) {
	q := client.Query(sqlText)
	q.Location = location
	q.Parameters = params
	var rowCount int64
	err := runBQJobWithCancel(ctx, q, func(it *bigquery.RowIterator) error {
		var row struct {
			RowCount int64 `bigquery:"row_count"`
		}
		if err := it.Next(&row); err != nil {
			if errors.Is(err, iterator.Done) {
				return nil
			}
			return err
		}
		rowCount = row.RowCount
		return nil
	})
	if err != nil {
		return 0, err
	}
	return rowCount, nil
}

func runBQSampleChecksumQuery(ctx context.Context, client *bigquery.Client, location, sqlText string, windowStart, windowEnd time.Time, keys []string) (map[string]string, error) {
	q := client.Query(sqlText)
	q.Location = location
	q.Parameters = []bigquery.QueryParameter{
		{Name: "window_start", Value: windowStart.UTC()},
		{Name: "window_end", Value: windowEnd.UTC()},
		{Name: "sample_keys", Value: keys},
	}
	out := make(map[string]string, len(keys))
	err := runBQJobWithCancel(ctx, q, func(it *bigquery.RowIterator) error {
		for {
			var row struct {
				SampleKey       string `bigquery:"sample_key"`
				PayloadChecksum string `bigquery:"payload_checksum"`
			}
			err := it.Next(&row)
			if errors.Is(err, iterator.Done) {
				return nil
			}
			if err != nil {
				return err
			}
			out[row.SampleKey] = row.PayloadChecksum
		}
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func isBQNotFoundError(err error) bool {
	var apiErr *googleapi.Error
	return errors.As(err, &apiErr) && apiErr.Code == http.StatusNotFound
}

// mergeUnresolvedResults aggregates per-signal unresolved_results measurements
// without masking negative anomalies behind 0: positive leaks (>0) take highest
// priority (keeping the largest positive leak), followed by negative anomalies
// (<0, keeping the most negative value), followed by 0.
func mergeUnresolvedResults(cur int64, hasCur bool, candidate int64) (int64, bool) {
	if !hasCur {
		return candidate, true
	}
	if candidate > 0 {
		if cur <= 0 || candidate > cur {
			return candidate, true
		}
		return cur, true
	}
	if candidate < 0 {
		if cur == 0 || (cur < 0 && candidate < cur) {
			return candidate, true
		}
		return cur, true
	}
	return cur, true
}

func applyReconcileStabilityAssertions(summary *BQReconciliationSummary, inputs []bqReconcileSignalInput) {
	var (
		maxDrift             float64
		hasDrift             bool
		worstUnresolved      int64
		hasUnresolved        bool
		allHaveUnresolved    = len(inputs) > 0
		anyNonZeroUnresolved bool
	)
	for _, in := range inputs {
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
			worstUnresolved, hasUnresolved = mergeUnresolvedResults(worstUnresolved, hasUnresolved, u)
			if u != 0 {
				anyNonZeroUnresolved = true
				summary.Failures = append(summary.Failures, fmt.Sprintf("%s: unresolved_results=%d, want 0", in.Signal, u))
			}
		} else {
			allHaveUnresolved = false
		}
	}
	summary.RSSDriftChecked = hasDrift
	if hasDrift {
		summary.RSSDriftPct = float64Ptr(round2(maxDrift))
	}
	if hasUnresolved && (allHaveUnresolved || anyNonZeroUnresolved) {
		summary.UnresolvedResults = int64Ptr(worstUnresolved)
	}
}

// reconcileBigQueryREST queries BigQuery dedup views and otel_quarantine via
// the BigQuery REST Jobs/Query API to verify admitted row counts, sampled
// payload checksums, steady-state RSS drift (<5%), and unresolved_results == 0.
func reconcileBigQueryREST(ctx context.Context, cfg RunnerConfig, inputs []bqReconcileSignalInput, quarantineWindowStart, quarantineWindowEnd time.Time) (*BQReconciliationSummary, error) {
	tablesToCheck := make([]string, 0, len(inputs)*2)
	for _, in := range inputs {
		tablesToCheck = append(tablesToCheck, dedupViewNameForSignal(in.Signal, in.Table))
		qTbl := strings.TrimSpace(in.QuarantineTable)
		if qTbl == "" {
			qTbl = "otel_quarantine"
		}
		tablesToCheck = append(tablesToCheck, qTbl)
	}
	if err := validateReconcileIdentifiers(cfg.ProjectID, cfg.DatasetID, tablesToCheck...); err != nil {
		return nil, err
	}

	var (
		epOverride *bigqueryexporter.EndpointConfig
		creds      *bigqueryexporter.CredentialsConfig
	)
	for _, in := range inputs {
		if in.CollectorEndpoint != nil {
			epCopy := *in.CollectorEndpoint
			epOverride = &epCopy
		}
		if in.CollectorCredentials != nil {
			creds = in.CollectorCredentials
		}
	}

	opts, closeOpts, err := buildLiveRESTClientOptionsWithEndpoint(ctx, cfg, epOverride, creds)
	if err != nil {
		return nil, err
	}
	defer closeOpts()

	client, closeClient, err := newBigQueryClient(ctx, cfg.ProjectID, opts...)
	if err != nil {
		return nil, err
	}
	defer closeClient()

	queryLocation := strings.TrimSpace(cfg.Location)
	if queryLocation == "" {
		queryLocation = strings.TrimSpace(cfg.ephemeralDatasetLocation)
	}
	if queryLocation == "" {
		mdCtx, mdCancel := context.WithTimeout(ctx, reconcileDatasetMetadataTimeout)
		md, mdErr := client.Dataset(cfg.DatasetID).Metadata(mdCtx)
		mdCancel()
		if mdErr == nil && md != nil {
			queryLocation = strings.TrimSpace(md.Location)
		} else if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if queryLocation == "" {
		for _, in := range inputs {
			if loc := strings.TrimSpace(in.CollectorLocation); loc != "" {
				queryLocation = loc
				break
			}
		}
	}
	if queryLocation == "" {
		queryLocation = strings.TrimSpace(cfg.collectorLocation)
	}

	summary := &BQReconciliationSummary{
		Enabled:            true,
		Source:             "bigquery",
		ProjectID:          cfg.ProjectID,
		DatasetID:          cfg.DatasetID,
		Tables:             make([]BQTableReconciliation, 0, len(inputs)+1),
		discoveredLocation: queryLocation,
	}

	var (
		totalExpectedQuarantine int64
		totalObservedQuarantine int64
		quarantineChecked       bool
		quarantinePassed        = true
		quarantineTableName     = "otel_quarantine"
	)

	for _, in := range inputs {
		dedupView := dedupViewNameForSignal(in.Signal, in.Table)
		qTbl := strings.TrimSpace(in.QuarantineTable)
		if qTbl == "" {
			qTbl = "otel_quarantine"
		}
		quarantineTableName = qTbl

		sigWinStart := in.WindowStart
		sigWinEnd := in.WindowEnd
		if sigWinStart.IsZero() || sigWinEnd.IsZero() {
			sigWinStart = quarantineWindowStart
			sigWinEnd = quarantineWindowEnd
		}

		expectedDedup := max(int64(0), in.ExpectedAdmittedRows-in.ExpectedQuarantinedRows)
		countSQL := buildDedupRowCountSQL(cfg.ProjectID, cfg.DatasetID, dedupView, in.Signal)
		observedDedup, qErr := runBQCountQuery(ctx, client, queryLocation, countSQL, []bigquery.QueryParameter{
			{Name: "window_start", Value: sigWinStart.UTC()},
			{Name: "window_end", Value: sigWinEnd.UTC()},
		})
		if qErr != nil {
			return nil, fmt.Errorf("reconciling %s row count: %w", dedupView, qErr)
		}

		tblRec := BQTableReconciliation{
			Signal:           in.Signal,
			Table:            dedupView,
			ExpectedRows:     expectedDedup,
			ObservedRows:     observedDedup,
			SampledChecksums: len(in.Samples),
			Passed:           observedDedup == expectedDedup,
		}
		if observedDedup != expectedDedup {
			summary.Failures = append(summary.Failures, fmt.Sprintf("%s row count mismatch: observed=%d, expected=%d", dedupView, observedDedup, expectedDedup))
		}

		if len(in.Samples) > 0 {
			keys := make([]string, len(in.Samples))
			for i, s := range in.Samples {
				keys[i] = s.Key
			}
			csumSQL := buildDedupSampleChecksumsSQL(cfg.ProjectID, cfg.DatasetID, dedupView, in.Signal)
			gotChecksums, cErr := runBQSampleChecksumQuery(ctx, client, queryLocation, csumSQL, sigWinStart, sigWinEnd, keys)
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
		} else if expectedDedup > 0 {
			tblRec.Passed = false
			summary.Failures = append(summary.Failures, fmt.Sprintf("%s sampled payload checksums missing: expected_rows=%d, samples=0", dedupView, expectedDedup))
		}

		// Query otel_quarantine filtered by AND signal = @signal so sequential
		// signals never double-count. When quarantine is disabled on the
		// exporter and no quarantined rows were expected, tolerate a 404
		// (table not provisioned); when quarantine IS enabled (or rows were
		// quarantined), fail closed on 404 or any query error.
		var observedSigQuarantine int64
		qCountSQL := buildQuarantineRowCountSQL(cfg.ProjectID, cfg.DatasetID, qTbl)
		obsQ, qCountErr := runBQCountQuery(ctx, client, queryLocation, qCountSQL, []bigquery.QueryParameter{
			{Name: "window_start", Value: quarantineWindowStart.UTC()},
			{Name: "window_end", Value: quarantineWindowEnd.UTC()},
			{Name: "signal", Value: quarantineSignalValue(in.Signal)},
		})
		if qCountErr != nil {
			if !in.QuarantineEnabled && in.ExpectedQuarantinedRows == 0 && isBQNotFoundError(qCountErr) {
				obsQ = 0
			} else {
				return nil, fmt.Errorf("reconciling %s (%s) row count: %w", qTbl, in.Signal, qCountErr)
			}
		} else {
			quarantineChecked = true
		}
		observedSigQuarantine = obsQ
		if observedSigQuarantine != in.ExpectedQuarantinedRows {
			quarantinePassed = false
			summary.Failures = append(summary.Failures, fmt.Sprintf("%s (%s) row count mismatch: observed=%d, expected=%d", qTbl, in.Signal, observedSigQuarantine, in.ExpectedQuarantinedRows))
		}
		if observedDedup+observedSigQuarantine != in.ExpectedAdmittedRows {
			tblRec.Passed = false
			summary.Failures = append(summary.Failures, fmt.Sprintf("%s admitted accounting mismatch: observed_dedup(%d) + observed_quarantine(%d) != expected_admitted(%d)", dedupView, observedDedup, observedSigQuarantine, in.ExpectedAdmittedRows))
		}

		summary.Tables = append(summary.Tables, tblRec)
		summary.ExpectedAdmittedRows += in.ExpectedAdmittedRows
		summary.ObservedDedupRows += observedDedup
		totalExpectedQuarantine += in.ExpectedQuarantinedRows
		totalObservedQuarantine += observedSigQuarantine
		if in.QuarantineEnabled || in.ExpectedQuarantinedRows > 0 {
			quarantineChecked = true
		}
	}

	if quarantineChecked || totalExpectedQuarantine > 0 || totalObservedQuarantine > 0 {
		summary.Tables = append(summary.Tables, BQTableReconciliation{
			Signal:       "quarantine",
			Table:        quarantineTableName,
			ExpectedRows: totalExpectedQuarantine,
			ObservedRows: totalObservedQuarantine,
			Passed:       quarantinePassed && totalObservedQuarantine == totalExpectedQuarantine,
		})
	}
	summary.ExpectedQuarantinedRows = totalExpectedQuarantine
	summary.ObservedQuarantinedRows = totalObservedQuarantine

	applyReconcileStabilityAssertions(summary, inputs)
	summary.Passed = len(summary.Failures) == 0
	return summary, nil
}

// buildBQFakeReconciliationSummary constructs an offline end-of-run
// reconciliation summary from bqfake unique-acked reconciliation state,
// quarantine row counts, verified sampled payload checksums against bqfake's
// committed rows, RSS drift, and unresolved_results.
func buildBQFakeReconciliationSummary(
	cfg RunnerConfig,
	signal string,
	baseTable string,
	quarantineTable string,
	expectedAdmitted int64,
	observedDedup int64,
	missingRows int64,
	unexpectedRows int64,
	expectedQuarantined int64,
	observedQuarantined int64,
	samples []reconcileSample,
	matchedSamples int,
	rssDriftPct *float64,
	requireRSSDrift bool,
	unresolvedResults *int64,
) *BQReconciliationSummary {
	dedupView := dedupViewNameForSignal(signal, baseTable)
	qTable := strings.TrimSpace(quarantineTable)
	if qTable == "" {
		qTable = "otel_quarantine"
	}
	expectedDedup := max(int64(0), expectedAdmitted-expectedQuarantined)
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

	dedupPassed := observedDedup == expectedDedup &&
		observedDedup+observedQuarantined == expectedAdmitted &&
		missingRows == 0 &&
		unexpectedRows == 0 &&
		matchedSamples == len(samples) &&
		(expectedDedup == 0 || len(samples) > 0)
	if !dedupPassed {
		summary.Failures = append(summary.Failures, fmt.Sprintf(
			"%s reconciliation failed: observed=%d expected=%d missing=%d unexpected=%d checksums=%d/%d",
			dedupView, observedDedup, expectedDedup, missingRows, unexpectedRows, matchedSamples, len(samples),
		))
	}
	qPassed := observedQuarantined == expectedQuarantined
	if !qPassed {
		summary.Failures = append(summary.Failures, fmt.Sprintf(
			"%s row count mismatch: observed=%d, expected=%d",
			qTable, observedQuarantined, expectedQuarantined,
		))
	}

	summary.Tables = []BQTableReconciliation{
		{
			Signal:           signal,
			Table:            dedupView,
			ExpectedRows:     expectedDedup,
			ObservedRows:     observedDedup,
			SampledChecksums: len(samples),
			MatchedChecksums: matchedSamples,
			Passed:           dedupPassed,
		},
		{
			Signal:       "quarantine",
			Table:        qTable,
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
		qExpected            int64
		qObserved            int64
		qPassed              = true
		qTable               = "otel_quarantine"
		hasQ                 bool
		maxDrift             float64
		hasDrift             bool
		worstUnres           int64
		hasUnres             bool
		allHaveUnresolved    = true
		anyNonZeroUnresolved bool
	)
	for _, s := range collected {
		agg.ExpectedAdmittedRows += s.ExpectedAdmittedRows
		agg.ObservedDedupRows += s.ObservedDedupRows
		agg.SampledChecksumCount += s.SampledChecksumCount
		agg.MatchedChecksumCount += s.MatchedChecksumCount
		if s.RSSDriftPct != nil && (!hasDrift || *s.RSSDriftPct > maxDrift) {
			maxDrift = *s.RSSDriftPct
			hasDrift = true
		}
		if s.UnresolvedResults != nil {
			worstUnres, hasUnres = mergeUnresolvedResults(worstUnres, hasUnres, *s.UnresolvedResults)
			if *s.UnresolvedResults != 0 {
				anyNonZeroUnresolved = true
			}
		} else {
			allHaveUnresolved = false
		}
		agg.Failures = append(agg.Failures, s.Failures...)
		for _, tbl := range s.Tables {
			if tbl.Signal == "quarantine" {
				hasQ = true
				qTable = tbl.Table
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
			Table:        qTable,
			ExpectedRows: qExpected,
			ObservedRows: qObserved,
			Passed:       qPassed,
		})
		agg.ExpectedQuarantinedRows = qExpected
		agg.ObservedQuarantinedRows = qObserved
	}
	agg.RSSDriftChecked = hasDrift
	if hasDrift {
		agg.RSSDriftPct = float64Ptr(round2(maxDrift))
	}
	if hasUnres && (allHaveUnresolved || anyNonZeroUnresolved) {
		agg.UnresolvedResults = int64Ptr(worstUnres)
	}
	agg.Passed = len(agg.Failures) == 0
	return agg
}
