// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

// Package quarantinereplay reads rows exported from the BigQuery
// otel_quarantine table, filters them by signal, error_code, and time window,
// reconstructs ptrace.Traces and plog.Logs from raw_payload (or payload_ref),
// and replays them into a configurable Sink.
//
// Rows can also be read straight from the table (ReplayBigQuery) and
// replayed to an OTLP/HTTP or OTLP/gRPC receiver (OTLPHTTPSink, OTLPGRPCSink).
// A RateLimiter paces a run, and a CheckpointConfig makes it resumable after a crash.
package quarantinereplay // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/quarantinereplay"

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"google.golang.org/api/option"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/clientinfo"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/googlehttp"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
)

const (
	// DefaultBatchSize is the default number of contiguous same-signal records
	// coalesced into a single Sink export call.
	DefaultBatchSize = 1
	// MaxBatchSize is the maximum supported BatchSize.
	MaxBatchSize = 10000

	// DefaultGCSObjectMaxBytes is the default maximum size of a downloaded GCS
	// object payload (64 MiB), matching the exporter's default
	// offload.max_object_bytes limit.
	DefaultGCSObjectMaxBytes int64 = 64 * 1024 * 1024
	// DefaultGCSObjectFetchTimeout is the default per-object timeout applied
	// to GCS payload downloads.
	DefaultGCSObjectFetchTimeout = 60 * time.Second

	defaultGCSEndpoint                      = "https://storage.googleapis.com"
	gcsReadOnlyScope                        = "https://www.googleapis.com/auth/devstorage.read_only"
	defaultGCSObjectErrorDrainBytes         = 64 * 1024
	defaultGCSObjectErrorDrainTimeout       = 5 * time.Second
	maxJSONLLineBytes                       = 64 * 1024 * 1024
	maxJSONArrayElementBytes          int64 = maxJSONLLineBytes
	maxCheckpointFileBytes            int64 = 64 << 20
	outputDigestWindowBytes                 = 64 * 1024
	outputScanChunkBytes                    = 64 * 1024
)

// checkpointMaxBytes is the enforced byte limit for reading checkpoint files.
// Tests override it to exercise limit enforcement without allocating 64 MiB.
var checkpointMaxBytes = maxCheckpointFileBytes

// jsonArrayElementMaxBytes is the enforced per-element byte budget when
// streaming JSON array inputs. Tests override it to verify bounded decoding
// without allocating 64 MiB.
var jsonArrayElementMaxBytes = maxJSONArrayElementBytes

var errJSONArrayElementTooLarge = errors.New("JSON array element exceeds maximum size")

// CanonicalSignal normalizes a signal alias ("spans", "traces", "otel_spans",
// "logs", "otel_logs", "metrics", "otel_metrics") to its canonical
// otel_quarantine signal name ("spans", "logs", or "metrics"), or returns ""
// if unrecognized.
func CanonicalSignal(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case schema.SignalSpans, "traces", "otel_spans":
		return schema.SignalSpans
	case schema.SignalLogs, "otel_logs":
		return schema.SignalLogs
	case schema.SignalMetrics, "otel_metrics":
		return schema.SignalMetrics
	default:
		return ""
	}
}

// ParseSignals parses a comma-separated signal filter string into canonical
// signal names ("spans", "logs", "metrics"), returning an error if any token
// is unrecognized.
func ParseSignals(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		token := strings.TrimSpace(part)
		if token == "" {
			continue
		}
		canon := CanonicalSignal(token)
		if canon == "" {
			return nil, fmt.Errorf("unknown signal %q (valid: spans, traces, logs, metrics)", token)
		}
		if !slices.Contains(out, canon) {
			out = append(out, canon)
		}
	}
	return out, nil
}

// ObjectRef mirrors the BigQuery ObjectRef STRUCT stored in payload_ref.
type ObjectRef struct {
	URI        string `json:"uri"`
	Version    string `json:"version,omitempty"`
	Authorizer string `json:"authorizer,omitempty"`
	Details    any    `json:"details,omitempty"`
}

// Record represents a single row exported from otel_quarantine (either via
// `bq extract --destination_format=NEWLINE_DELIMITED_JSON` or
// `bq query --format=json`).
type Record struct {
	IngestTime   any        `json:"ingest_time"`
	Signal       string     `json:"signal"`
	ErrorCode    string     `json:"error_code"`
	ErrorMessage string     `json:"error_message"`
	ServiceName  string     `json:"service_name"`
	TraceID      string     `json:"trace_id"`
	SpanID       string     `json:"span_id"`
	RawPayload   string     `json:"raw_payload"`
	PayloadRef   *ObjectRef `json:"payload_ref"`
}

// ParsedIngestTime parses IngestTime from RFC3339 strings, BigQuery timestamp
// strings ("2006-01-02 15:04:05.999999 UTC"), or integer/float Unix
// microseconds / seconds.
func (r Record) ParsedIngestTime() (time.Time, bool) {
	switch v := r.IngestTime.(type) {
	case nil:
		return time.Time{}, false
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return time.Time{}, false
		}
		for _, layout := range []string{
			time.RFC3339Nano,
			time.RFC3339,
			"2006-01-02 15:04:05.999999 UTC",
			"2006-01-02 15:04:05 UTC",
			"2006-01-02T15:04:05.999999",
		} {
			if t, err := time.Parse(layout, s); err == nil {
				return t.UTC(), true
			}
		}
		return parseNumericStringToTime(s)
	case json.Number:
		return parseNumericStringToTime(string(v))
	case float64:
		return floatToTime(v)
	case int64:
		return microsOrSecondsToTime(v), true
	}
	return time.Time{}, false
}

const minInt64AbsDecimal = "9223372036854775808"

func parseNumericStringToTime(s string) (time.Time, bool) {
	if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
		return microsOrSecondsToTime(iv), true
	}
	// Fall through on any ParseInt error (including ErrRange, which ParseInt
	// returns eagerly when a scientific-notation mantissa prefix exceeds
	// uint64 before reading the negative exponent). Out-of-range integers
	// still fail closed below: >= 2^63 rounds to >= +0x1p63 or overflows
	// ParseFloat, <= -2^63-1025 rounds below -0x1p63, and [-2^63-1024, -2^63)
	// rounds to -0x1p63 and is rejected by numericStringAtLeastMinInt64.
	fv, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return time.Time{}, false
	}
	if fv == -0x1p63 && !numericStringAtLeastMinInt64(s) {
		return time.Time{}, false
	}
	return floatToTime(fv)
}

func numericStringAtLeastMinInt64(s string) bool {
	if !strings.HasPrefix(s, "-") {
		return false
	}
	body := s[1:]
	if strings.HasPrefix(body, "0x") || strings.HasPrefix(body, "0X") {
		return hexFloatMagnitudeAtMost2p63(body[2:])
	}
	return decFloatMagnitudeAtMost2p63(body)
}

func decFloatMagnitudeAtMost2p63(body string) bool {
	mantissa := body
	var exp int64
	if idx := strings.IndexAny(body, "eE"); idx >= 0 {
		mantissa = body[:idx]
		expStr := strings.ReplaceAll(body[idx+1:], "_", "")
		v, err := strconv.ParseInt(expStr, 10, 64)
		if err != nil {
			return false
		}
		exp = v
	}

	seenDot := false
	firstIdx := -1
	firstBeforeDot := false
	var intDigitsAfterFirst int64
	var fracZerosBeforeFirst int64
	for i := 0; i < len(mantissa); i++ {
		c := mantissa[i]
		switch {
		case c == '_':
			continue
		case c == '.':
			if seenDot {
				return false
			}
			seenDot = true
		case c >= '0' && c <= '9':
			if firstIdx < 0 {
				if c == '0' {
					if seenDot {
						fracZerosBeforeFirst++
					}
					continue
				}
				firstIdx = i
				firstBeforeDot = !seenDot
			} else if !seenDot {
				intDigitsAfterFirst++
			}
		default:
			return false
		}
	}
	if firstIdx < 0 {
		return true
	}

	var pow10 int64
	if firstBeforeDot {
		pow10 = intDigitsAfterFirst + exp
	} else {
		pow10 = -(fracZerosBeforeFirst + 1) + exp
	}
	if pow10 < 18 {
		return true
	}
	if pow10 > 18 {
		return false
	}

	sigPos := 0
	for i := firstIdx; i < len(mantissa); i++ {
		c := mantissa[i]
		if c == '_' || c == '.' {
			continue
		}
		if sigPos < len(minInt64AbsDecimal) {
			if c < minInt64AbsDecimal[sigPos] {
				return true
			}
			if c > minInt64AbsDecimal[sigPos] {
				return false
			}
			sigPos++
			continue
		}
		if c != '0' {
			return false
		}
	}
	return true
}

func hexFloatMagnitudeAtMost2p63(body string) bool {
	idx := strings.IndexAny(body, "pP")
	if idx < 0 {
		return false
	}
	mantissa := body[:idx]
	expStr := strings.ReplaceAll(body[idx+1:], "_", "")
	exp, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil {
		return false
	}

	seenDot := false
	firstIdx := -1
	firstBeforeDot := false
	var firstVal byte
	var intHexAfterFirst int64
	var fracZeroHexBeforeFirst int64
	for i := 0; i < len(mantissa); i++ {
		c := mantissa[i]
		switch c {
		case '_':
			continue
		case '.':
			if seenDot {
				return false
			}
			seenDot = true
		default:
			val, ok := hexDigitValue(c)
			if !ok {
				return false
			}
			if firstIdx < 0 {
				if val == 0 {
					if seenDot {
						fracZeroHexBeforeFirst++
					}
					continue
				}
				firstIdx = i
				firstBeforeDot = !seenDot
				firstVal = val
			} else if !seenDot {
				intHexAfterFirst++
			}
		}
	}
	if firstIdx < 0 {
		return true
	}

	var bitOffset int64
	switch {
	case firstVal >= 8:
		bitOffset = 3
	case firstVal >= 4:
		bitOffset = 2
	case firstVal >= 2:
		bitOffset = 1
	}

	var msbPow int64
	if firstBeforeDot {
		msbPow = intHexAfterFirst*4 + bitOffset + exp
	} else {
		msbPow = -(fracZeroHexBeforeFirst+1)*4 + bitOffset + exp
	}
	if msbPow < 63 {
		return true
	}
	if msbPow > 63 {
		return false
	}
	if firstVal&(firstVal-1) != 0 {
		return false
	}
	for i := firstIdx + 1; i < len(mantissa); i++ {
		c := mantissa[i]
		if c == '_' || c == '.' {
			continue
		}
		if c != '0' {
			return false
		}
	}
	return true
}

func hexDigitValue(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

func microsOrSecondsToTime(v int64) time.Time {
	// Values >= 1e12 are Unix microseconds (Storage Write API format).
	if v >= 1_000_000_000_000 {
		return time.UnixMicro(v).UTC()
	}
	return time.Unix(v, 0).UTC()
}

func floatToTime(v float64) (time.Time, bool) {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < -0x1p63 || v >= 0x1p63 {
		return time.Time{}, false
	}
	if v >= 1e12 {
		return time.UnixMicro(int64(v)).UTC(), true
	}
	sec := int64(v)
	nsec := int64((v - float64(sec)) * 1e9)
	return time.Unix(sec, nsec).UTC(), true
}

// Filter selects which quarantine records should be replayed.
type Filter struct {
	// Signal restricts replay to one or more comma-separated signals ("spans",
	// "logs", "metrics", or aliases such as "traces") when non-empty.
	Signal string
	// ErrorCodes restricts replay to records whose error_code is in the list
	// when non-empty.
	ErrorCodes []string
	// Since restricts replay to records with ingest_time >= Since when non-zero.
	Since time.Time
	// Until restricts replay to records with ingest_time <= Until when non-zero.
	Until time.Time
}

// Validate checks that f's time window is not inverted.
func (f Filter) Validate() error {
	if !f.Since.IsZero() && !f.Until.IsZero() && f.Since.After(f.Until) {
		return fmt.Errorf(
			"invalid time window: since (%s) must not be after until (%s)",
			f.Since.UTC().Format(time.RFC3339Nano),
			f.Until.UTC().Format(time.RFC3339Nano),
		)
	}
	return nil
}

func (f Filter) matchesSignalAndErrorCode(rec Record) bool {
	if strings.TrimSpace(f.Signal) != "" {
		recCanon := CanonicalSignal(rec.Signal)
		matchedSignal := false
		for _, part := range strings.Split(f.Signal, ",") {
			token := strings.TrimSpace(part)
			if token == "" {
				continue
			}
			tokCanon := CanonicalSignal(token)
			if (tokCanon != "" && tokCanon == recCanon) || strings.EqualFold(token, rec.Signal) {
				matchedSignal = true
				break
			}
		}
		if !matchedSignal {
			return false
		}
	}
	if len(f.ErrorCodes) > 0 {
		matched := slices.ContainsFunc(f.ErrorCodes, func(code string) bool {
			return strings.EqualFold(strings.TrimSpace(code), rec.ErrorCode)
		})
		if !matched {
			return false
		}
	}
	return true
}

// Matches reports whether rec satisfies f.
func (f Filter) Matches(rec Record) bool {
	if !f.matchesSignalAndErrorCode(rec) {
		return false
	}
	if !f.Since.IsZero() || !f.Until.IsZero() {
		ts, ok := rec.ParsedIngestTime()
		if !ok {
			return false
		}
		if !f.Since.IsZero() && ts.Before(f.Since) {
			return false
		}
		if !f.Until.IsZero() && ts.After(f.Until) {
			return false
		}
	}
	return true
}

// Sink receives reconstructed OTLP traces, logs, and metrics batches.
type Sink interface {
	ExportTraces(ctx context.Context, td ptrace.Traces) error
	ExportLogs(ctx context.Context, ld plog.Logs) error
	ExportMetrics(ctx context.Context, md pmetric.Metrics) error
}

// ObjectFetcher resolves an offloaded payload URI (for example,
// "gs://bucket/path/to/object.json") to its raw bytes.
type ObjectFetcher func(ctx context.Context, uri string) ([]byte, error)

// Options configures a Replay run.
type Options struct {
	Filter        Filter
	ObjectFetcher ObjectFetcher
	// RateLimiter, when non-nil, paces the run: Replay waits for a token
	// before it hands each reconstructed batch to the sink, so the sink
	// receives at most the limiter's rate of records per second. Records
	// that are filtered out, carry no payload, or fail to decode do not
	// wait.
	RateLimiter *RateLimiter
	// Checkpoint, when non-nil, makes the run resumable after a crash. See
	// CheckpointConfig.
	Checkpoint *CheckpointConfig
	// BatchSize bounds how many contiguous matching records of the same signal
	// are coalesced into a single Sink export call. Zero means 1.
	BatchSize int
}

// Summary counts the outcome of a Replay run.
type Summary struct {
	TotalRead        int
	Matched          int
	ReplayedSpans    int
	ReplayedLogs     int
	ReplayedMetrics  int
	SkippedFiltered  int
	SkippedNoPayload int
	FailedUnmarshal  int
	FailedExport     int
	// SkippedCheckpointed counts records that an earlier run sharing
	// Options.Checkpoint already handled. They are not part of TotalRead.
	SkippedCheckpointed int
}

// Replay reads quarantine records from r (either JSONL/NDJSON or a JSON array),
// filters them according to opts.Filter, reconstructs ptrace.Traces,
// plog.Logs, or pmetric.Metrics, and forwards each record to sink.
//
// Both JSONL and JSON array inputs are streamed incrementally: valid prefix
// records (including any buffered batch flushed before aborting) may be
// delivered to sink, written to an output file (replacing preexisting
// non-checkpointed output once the first batch writes), and recorded in
// opts.Checkpoint before a later decode, element-size, or trailing-data error
// aborts the run. Non-context parse or read aborts preserve prior per-record
// errors accumulated in the run via errors.Join.
//
// With opts.Checkpoint set, a record's position is its index among the
// input's records, so a resumed run must read the same input.
func Replay(ctx context.Context, r io.Reader, sink Sink, opts Options) (Summary, error) {
	if sink == nil {
		return Summary{}, errors.New("sink must not be nil")
	}
	if err := opts.Filter.Validate(); err != nil {
		return Summary{}, err
	}
	rp, err := newReplayer(ctx, sink, opts, checkpointKindFile)
	if err != nil {
		return Summary{}, err
	}

	br := bufio.NewReader(r)
	first, err := peekNonSpaceByte(br)
	if errors.Is(err, io.EOF) {
		return Summary{}, nil
	}
	if err != nil {
		return Summary{}, fmt.Errorf("reading quarantine input: %w", err)
	}

	if first == '[' {
		return replayJSONArray(ctx, br, rp, jsonArrayElementMaxBytes)
	}

	scanner := bufio.NewScanner(br)
	scanner.Buffer(make([]byte, 0, 64*1024), maxJSONLLineBytes)
	recordIdx := 0
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return rp.sum, err
		}
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		rec, err := decodeJSONLRecord(line, recordIdx)
		if err != nil {
			return rp.flushAndStop(err)
		}
		if err := rp.process(recordIdx, recordPosition{index: int64(recordIdx)}, rec); err != nil {
			return rp.sum, rp.stop(err)
		}
		recordIdx++
	}
	if err := scanner.Err(); err != nil {
		return rp.flushAndStop(fmt.Errorf("reading quarantine JSONL input: %w", err))
	}
	if err := rp.flush(); err != nil {
		return rp.sum, rp.stop(err)
	}

	return rp.sum, errors.Join(rp.errs...)
}

// boundedJSONArrayReader enforces a resettable byte read budget over an
// underlying io.Reader so json.Decoder cannot buffer an unbounded JSON array
// element or inter-element run into memory.
type boundedJSONArrayReader struct {
	r         io.Reader
	totalRead int64
	remaining int64
	exceeded  bool
}

func (b *boundedJSONArrayReader) setBudget(n int64) {
	if n < 0 {
		n = 0
	}
	b.remaining = n
	b.exceeded = false
}

func (b *boundedJSONArrayReader) Read(p []byte) (int, error) {
	if b.remaining <= 0 {
		b.exceeded = true
		return 0, errJSONArrayElementTooLarge
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.r.Read(p)
	b.totalRead += int64(n)
	b.remaining -= int64(n)
	return n, err
}

func replayJSONArray(ctx context.Context, br *bufio.Reader, rp *replayer, maxElementBytes int64) (Summary, error) {
	limit := maxElementBytes
	if limit <= 0 {
		limit = maxJSONArrayElementBytes
	}
	if err := ctx.Err(); err != nil {
		return rp.sum, err
	}

	lr := &boundedJSONArrayReader{r: br}
	dec := json.NewDecoder(lr)
	dec.UseNumber()

	lr.setBudget(limit + 1)
	tok, err := dec.Token()
	if err != nil {
		return rp.sum, fmt.Errorf("decoding JSON array of quarantine records: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '[' {
		return rp.sum, fmt.Errorf("decoding JSON array of quarantine records: expected '[', got %v", tok)
	}

	recordIdx := 0
	for {
		if err := ctx.Err(); err != nil {
			return rp.sum, err
		}
		startOff := dec.InputOffset()
		lr.setBudget((limit + 1) - (lr.totalRead - startOff))
		if !dec.More() {
			break
		}
		var rec *Record
		if err := dec.Decode(&rec); err != nil {
			if errors.Is(err, errJSONArrayElementTooLarge) || lr.exceeded {
				return rp.flushAndStop(fmt.Errorf(
					"decoding quarantine JSON array record %d: %w (limit %d bytes)",
					recordIdx, errJSONArrayElementTooLarge, limit,
				))
			}
			return rp.flushAndStop(fmt.Errorf(
				"decoding JSON array of quarantine records (record %d): %w",
				recordIdx, err,
			))
		}
		if elemBytes := dec.InputOffset() - startOff; elemBytes > limit {
			return rp.flushAndStop(fmt.Errorf(
				"decoding quarantine JSON array record %d: %w (%d bytes, limit %d bytes)",
				recordIdx, errJSONArrayElementTooLarge, elemBytes, limit,
			))
		}
		if rec == nil {
			return rp.flushAndStop(fmt.Errorf(
				"decoding JSON array of quarantine records (record %d): unexpected null record",
				recordIdx,
			))
		}
		if err := rp.process(recordIdx, recordPosition{index: int64(recordIdx)}, *rec); err != nil {
			return rp.sum, rp.stop(err)
		}
		recordIdx++
	}

	if lr.exceeded {
		return rp.flushAndStop(fmt.Errorf(
			"decoding quarantine JSON array record %d: %w (limit %d bytes)",
			recordIdx, errJSONArrayElementTooLarge, limit,
		))
	}

	lr.setBudget((limit + 1) - (lr.totalRead - dec.InputOffset()))
	endTok, err := dec.Token()
	if err != nil {
		if errors.Is(err, errJSONArrayElementTooLarge) || lr.exceeded {
			return rp.flushAndStop(fmt.Errorf(
				"decoding JSON array of quarantine records: %w (limit %d bytes)",
				errJSONArrayElementTooLarge, limit,
			))
		}
		return rp.flushAndStop(fmt.Errorf("decoding JSON array of quarantine records: %w", err))
	}
	if delim, ok := endTok.(json.Delim); !ok || delim != ']' {
		return rp.flushAndStop(fmt.Errorf(
			"decoding JSON array of quarantine records: expected ']', got %v",
			endTok,
		))
	}

	lr.setBudget((limit + 1) - (lr.totalRead - dec.InputOffset()))
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return rp.flushAndStop(errors.New(
				"decoding JSON array of quarantine records: unexpected trailing data after JSON array",
			))
		}
		if errors.Is(err, errJSONArrayElementTooLarge) || lr.exceeded {
			return rp.flushAndStop(fmt.Errorf(
				"decoding JSON array of quarantine records: trailing data exceeds limit %d bytes: %w",
				limit, errJSONArrayElementTooLarge,
			))
		}
		return rp.flushAndStop(fmt.Errorf(
			"decoding JSON array of quarantine records: unexpected trailing data after JSON array: %w",
			err,
		))
	}

	if err := rp.flush(); err != nil {
		return rp.sum, rp.stop(err)
	}
	return rp.sum, errors.Join(rp.errs...)
}

type pendingRecord struct {
	index   int
	pos     recordPosition
	signal  string
	traces  ptrace.Traces
	logs    plog.Logs
	metrics pmetric.Metrics
}

// replayer replays records (coalescing up to batchSize contiguous same-signal
// records per export) and keeps the run's counts, errors, and checkpoint.
type replayer struct {
	ctx               context.Context
	sink              Sink
	opts              Options
	batchSize         int
	batch             []pendingRecord
	cp                *checkpointer
	sum               Summary
	errs              []error
	traceUnmarshaler  ptrace.JSONUnmarshaler
	logUnmarshaler    plog.JSONUnmarshaler
	metricUnmarshaler pmetric.JSONUnmarshaler
}

func newReplayer(ctx context.Context, sink Sink, opts Options, kind string) (*replayer, error) {
	batchSize := opts.BatchSize
	if batchSize == 0 {
		batchSize = DefaultBatchSize
	}
	if batchSize < 1 || batchSize > MaxBatchSize {
		return nil, fmt.Errorf("batch size must be between 1 and %d, got %d", MaxBatchSize, opts.BatchSize)
	}
	rp := &replayer{
		ctx:       ctx,
		sink:      sink,
		opts:      opts,
		batchSize: batchSize,
		batch:     make([]pendingRecord, 0, min(batchSize, 64)),
	}
	if opts.Checkpoint != nil {
		cp, err := openCheckpoint(*opts.Checkpoint, kind, opts.Filter, sink)
		if err != nil {
			return nil, err
		}
		rp.cp = cp
	}
	return rp, nil
}

// recordPosition locates a record in its source for the checkpoint: its
// index among a file's records, or its sort key in the BigQuery query.
type recordPosition struct {
	index        int64
	ingestMicros int64
	fingerprint  int64
	ordinal      int64
	// canonicalKey is the row's canonical JSON content key (row_key),
	// written into v2 BigQuery cursors and checked alongside ordinal when
	// resuming inside the cursor's (ingest_time, row_fp) group. If the
	// current group no longer has canonicalKey at ordinal (for example,
	// because earlier rows in the group were deleted or a cursor carries a
	// mismatched key), both the query and the client rewind that
	// (ingest_time, row_fp) group to replay it at-least-once.
	canonicalKey string
	// groupSize is the total number of rows in the row's (ingest_time, row_fp)
	// group as reported by the query or boundary-group reconciliation.
	groupSize int
	// prefixSHA256 is the lowercase hex SHA-256 digest of the length-delimited
	// canonical row_key values for ordinals 0..ordinal in the row's
	// (ingest_time, row_fp) group.
	prefixSHA256 string
	// groupSHA256 is the lowercase hex SHA-256 digest of the length-delimited
	// canonical row_key values across all ordinals 0..groupSize-1 in the row's
	// (ingest_time, row_fp) group.
	groupSHA256 string
}

// after reports whether p sorts after the BigQuery cursor c. Within the
// cursor's (ingest_time, row_fp) group, a v2 cursor with a non-empty
// CanonicalRowKey only treats a position at or before DuplicateOrdinal as
// already handled when its canonicalKey is consistent with c.CanonicalRowKey
// (equal at DuplicateOrdinal, and <= c.CanonicalRowKey before it).
func (p recordPosition) after(c bigQueryCursor) bool {
	if p.ingestMicros != c.IngestTimeMicros {
		return p.ingestMicros > c.IngestTimeMicros
	}
	if c.DuplicateOrdinal < 0 || c.CanonicalRowKey == "" {
		return true
	}
	if p.fingerprint != c.RowFingerprint {
		return p.fingerprint > c.RowFingerprint
	}
	if p.ordinal == c.DuplicateOrdinal {
		return p.canonicalKey != c.CanonicalRowKey
	}
	if p.ordinal < c.DuplicateOrdinal {
		return p.canonicalKey > c.CanonicalRowKey
	}
	return true
}

// process replays or buffers rec, the record numbered i at pos. A non-nil
// error means the run must stop; permanent failures of individual records are
// counted and collected in rp.errs instead.
func (rp *replayer) process(i int, pos recordPosition, rec Record) error {
	if rp.cp != nil && rp.cp.handled(pos) {
		if err := rp.flush(); err != nil {
			return err
		}
		rp.sum.SkippedCheckpointed++
		return nil
	}

	f := rp.opts.Filter
	if !f.matchesSignalAndErrorCode(rec) {
		if err := rp.flush(); err != nil {
			return err
		}
		rp.sum.TotalRead++
		rp.sum.SkippedFiltered++
		return rp.advanceOne(pos)
	}
	if !f.Since.IsZero() || !f.Until.IsZero() {
		ts, ok := rec.ParsedIngestTime()
		if !ok {
			if err := rp.flush(); err != nil {
				return err
			}
			rp.sum.TotalRead++
			rp.sum.FailedUnmarshal++
			rp.errs = append(rp.errs, fmt.Errorf("record %d: unparseable ingest_time %v", i, rec.IngestTime))
			return rp.advanceOne(pos)
		}
		if (!f.Since.IsZero() && ts.Before(f.Since)) ||
			(!f.Until.IsZero() && ts.After(f.Until)) {
			if err := rp.flush(); err != nil {
				return err
			}
			rp.sum.TotalRead++
			rp.sum.SkippedFiltered++
			return rp.advanceOne(pos)
		}
	}

	payload, ok, fetchErr := resolvePayload(rp.ctx, rec, rp.opts.ObjectFetcher)
	if fetchErr != nil {
		if err := rp.flush(); err != nil {
			return err
		}
		rp.failUnmarshal(fmt.Errorf("record %d: fetching payload_ref: %w", i, fetchErr))
		if !isPermanent(fetchErr) {
			return rp.stopRetryableRecord(i)
		}
		return rp.advanceOne(pos)
	}
	if !ok {
		if err := rp.flush(); err != nil {
			return err
		}
		rp.countMatched()
		rp.sum.SkippedNoPayload++
		return rp.advanceOne(pos)
	}

	canon := CanonicalSignal(rec.Signal)
	item := pendingRecord{
		index:  i,
		pos:    pos,
		signal: canon,
	}
	switch canon {
	case schema.SignalSpans:
		td, uerr := rp.traceUnmarshaler.UnmarshalTraces(payload)
		if uerr != nil {
			if err := rp.flush(); err != nil {
				return err
			}
			rp.failUnmarshal(fmt.Errorf("record %d: unmarshaling traces: %w", i, uerr))
			return rp.advanceOne(pos)
		}
		item.traces = td

	case schema.SignalLogs:
		ld, uerr := rp.logUnmarshaler.UnmarshalLogs(payload)
		if uerr != nil {
			if err := rp.flush(); err != nil {
				return err
			}
			rp.failUnmarshal(fmt.Errorf("record %d: unmarshaling logs: %w", i, uerr))
			return rp.advanceOne(pos)
		}
		item.logs = ld

	case schema.SignalMetrics:
		md, uerr := rp.metricUnmarshaler.UnmarshalMetrics(payload)
		if uerr != nil {
			if err := rp.flush(); err != nil {
				return err
			}
			rp.failUnmarshal(fmt.Errorf("record %d: unmarshaling metrics: %w", i, uerr))
			return rp.advanceOne(pos)
		}
		item.metrics = md

	default:
		if err := rp.flush(); err != nil {
			return err
		}
		rp.failUnmarshal(fmt.Errorf("record %d: unsupported signal %q", i, rec.Signal))
		return rp.advanceOne(pos)
	}

	if len(rp.batch) > 0 && rp.batch[0].signal != canon {
		if err := rp.flush(); err != nil {
			return err
		}
	}
	if rp.opts.RateLimiter != nil {
		if err := rp.opts.RateLimiter.Wait(rp.ctx); err != nil {
			return err
		}
	}
	rp.batch = append(rp.batch, item)
	if len(rp.batch) >= rp.batchSize {
		return rp.flush()
	}
	return nil
}

func (rp *replayer) advanceOne(pos recordPosition) error {
	if rp.cp == nil {
		return nil
	}
	return rp.cp.advance(pos)
}

func (rp *replayer) stopRetryableRecord(index int) error {
	if err := rp.ctx.Err(); err != nil {
		return err
	}
	if rp.cp == nil {
		return nil
	}
	return fmt.Errorf("record %d: replay stopped at a recoverable failure; rerun with checkpoint %q to retry from this record", index, rp.cp.path)
}

// flush exports and checkpoints any buffered pending records, resetting
// rp.batch before invoking deliverSlice.
func (rp *replayer) flush() error {
	if len(rp.batch) == 0 {
		return nil
	}
	items := rp.batch
	rp.batch = rp.batch[:0]
	return rp.deliverSlice(items)
}

// deliverSlice exports items as one coalesced OTLP batch. When a multi-record
// batch fails with a PermanentError (such as HTTP 400, gRPC
// InvalidArgument/FailedPrecondition, or OTLP partial_success with rejected
// items) or a splittable batch-size overflow (HTTP 413, gRPC ResourceExhausted
// message size exceeded, or L7 HTTP/2 proxy 413), deliverSlice recursively
// binary-bisects items in left-to-right order so valid sibling records are
// delivered and checkpointed monotonically while only genuinely poison-pill
// single records are counted in FailedExport. Auth and transient/quota errors
// are never bisected and never advance the checkpoint.
func (rp *replayer) deliverSlice(items []pendingRecord) error {
	if len(items) == 0 {
		return nil
	}
	if err := rp.ctx.Err(); err != nil {
		return err
	}
	eerr := rp.exportPending(items)
	if eerr == nil {
		n := len(items)
		rp.sum.TotalRead += n
		rp.sum.Matched += n
		switch items[0].signal {
		case schema.SignalSpans:
			rp.sum.ReplayedSpans += n
		case schema.SignalLogs:
			rp.sum.ReplayedLogs += n
		case schema.SignalMetrics:
			rp.sum.ReplayedMetrics += n
		}
		if rp.cp != nil {
			positions := make([]recordPosition, n)
			for i := range items {
				positions[i] = items[i].pos
			}
			return rp.cp.advanceBatch(positions)
		}
		return nil
	}
	if err := rp.ctx.Err(); err != nil {
		return err
	}

	if len(items) > 1 && (isPermanent(eerr) || isSplittableBatch(eerr)) {
		mid := len(items) / 2
		if err := rp.deliverSlice(items[:mid]); err != nil {
			return err
		}
		if err := rp.ctx.Err(); err != nil {
			return err
		}
		return rp.deliverSlice(items[mid:])
	}

	n := len(items)
	rp.sum.TotalRead += n
	rp.sum.Matched += n
	rp.sum.FailedExport += n
	noun := signalExportNoun(items[0].signal)
	if n == 1 {
		rp.errs = append(rp.errs, fmt.Errorf("record %d: exporting %s: %w", items[0].index, noun, eerr))
	} else {
		rp.errs = append(rp.errs, fmt.Errorf("records %d..%d: exporting %s batch (%d records): %w", items[0].index, items[n-1].index, noun, n, eerr))
	}
	if isPermanent(eerr) {
		return rp.advanceOne(items[0].pos)
	}
	return rp.stopRetryableRecord(items[0].index)
}

func (rp *replayer) exportPending(items []pendingRecord) error {
	switch items[0].signal {
	case schema.SignalSpans:
		return rp.sink.ExportTraces(rp.ctx, coalesceTraces(items))
	case schema.SignalLogs:
		return rp.sink.ExportLogs(rp.ctx, coalesceLogs(items))
	case schema.SignalMetrics:
		return rp.sink.ExportMetrics(rp.ctx, coalesceMetrics(items))
	default:
		return &PermanentError{Err: fmt.Errorf("unsupported signal %q", items[0].signal)}
	}
}

func signalExportNoun(canon string) string {
	switch canon {
	case schema.SignalSpans:
		return "traces"
	case schema.SignalLogs:
		return "logs"
	case schema.SignalMetrics:
		return "metrics"
	default:
		return canon
	}
}

func coalesceTraces(items []pendingRecord) ptrace.Traces {
	if len(items) == 1 {
		return items[0].traces
	}
	out := ptrace.NewTraces()
	dst := out.ResourceSpans()
	total := 0
	for i := range items {
		total += items[i].traces.ResourceSpans().Len()
	}
	dst.EnsureCapacity(total)
	for i := range items {
		src := items[i].traces.ResourceSpans()
		for j := range src.Len() {
			src.At(j).CopyTo(dst.AppendEmpty())
		}
	}
	return out
}

func coalesceLogs(items []pendingRecord) plog.Logs {
	if len(items) == 1 {
		return items[0].logs
	}
	out := plog.NewLogs()
	dst := out.ResourceLogs()
	total := 0
	for i := range items {
		total += items[i].logs.ResourceLogs().Len()
	}
	dst.EnsureCapacity(total)
	for i := range items {
		src := items[i].logs.ResourceLogs()
		for j := range src.Len() {
			src.At(j).CopyTo(dst.AppendEmpty())
		}
	}
	return out
}

func coalesceMetrics(items []pendingRecord) pmetric.Metrics {
	if len(items) == 1 {
		return items[0].metrics
	}
	out := pmetric.NewMetrics()
	dst := out.ResourceMetrics()
	total := 0
	for i := range items {
		total += items[i].metrics.ResourceMetrics().Len()
	}
	dst.EnsureCapacity(total)
	for i := range items {
		src := items[i].metrics.ResourceMetrics()
		for j := range src.Len() {
			src.At(j).CopyTo(dst.AppendEmpty())
		}
	}
	return out
}

// stop is what a run returns when process stops it: a context error alone,
// as a canceled run always returns, and anything else after the record
// errors collected so far.
func (rp *replayer) stop(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return errors.Join(append(rp.errs, err)...)
}

// flushAndStop flushes any buffered prefix records before stopping with err.
// If flushing fails, the flush failure takes precedence; in either case prior
// record errors collected in rp.errs are preserved via rp.stop.
func (rp *replayer) flushAndStop(err error) (Summary, error) {
	if ferr := rp.flush(); ferr != nil {
		return rp.sum, rp.stop(ferr)
	}
	return rp.sum, rp.stop(err)
}

// countMatched counts a record that passed the filters.
func (rp *replayer) countMatched() {
	rp.sum.TotalRead++
	rp.sum.Matched++
}

// failUnmarshal counts a matched record whose payload could not be fetched
// or decoded.
func (rp *replayer) failUnmarshal(err error) {
	rp.countMatched()
	rp.sum.FailedUnmarshal++
	rp.errs = append(rp.errs, err)
}

// PermanentError marks a failure that retrying the same record cannot fix,
// such as an OTLP receiver rejecting a payload with HTTP 400, or an offloaded
// payload object that no longer exists. A checkpointed run counts such a
// record as failed and moves past it; any other fetch or export failure
// stops a checkpointed run so that the next run retries the record.
type PermanentError struct {
	Err error
}

func (e *PermanentError) Error() string { return e.Err.Error() }

func (e *PermanentError) Unwrap() error { return e.Err }

func isPermanent(err error) bool {
	var pe *PermanentError
	return errors.As(err, &pe)
}

// RateLimiter is a token bucket that admits at most a fixed number of
// records per second on average. The bucket holds up to one second's worth
// of tokens (at least one) and starts with a single token, so a run never
// opens with a burst, and the average rate over any window of a second or
// more stays at or below the limit.
type RateLimiter struct {
	mu     sync.Mutex
	rate   float64
	burst  float64
	tokens float64
	last   time.Time
	now    func() time.Time
	sleep  func(context.Context, time.Duration) error
}

// NewRateLimiter returns a RateLimiter that admits perSecond records per
// second.
func NewRateLimiter(perSecond float64) (*RateLimiter, error) {
	if !(perSecond > 0) || math.IsInf(perSecond, 0) {
		return nil, fmt.Errorf("rate limit must be a positive, finite number of records per second, got %v", perSecond)
	}
	return newRateLimiter(perSecond, time.Now, sleepContext), nil
}

func newRateLimiter(perSecond float64, now func() time.Time, sleep func(context.Context, time.Duration) error) *RateLimiter {
	return &RateLimiter{
		rate:   perSecond,
		burst:  math.Max(1, perSecond),
		tokens: 1,
		now:    now,
		sleep:  sleep,
	}
}

// Wait blocks until the bucket holds a token, then takes it. It returns the
// context's error if ctx ends first.
func (l *RateLimiter) Wait(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		l.mu.Lock()
		now := l.now()
		if l.last.IsZero() {
			l.last = now
		} else if elapsed := now.Sub(l.last); elapsed > 0 {
			l.tokens = math.Min(l.burst, l.tokens+elapsed.Seconds()*l.rate)
			l.last = now
		}
		if l.tokens >= 1 {
			l.tokens--
			l.mu.Unlock()
			return nil
		}
		wait := rateLimitWait(1-l.tokens, l.rate)
		l.mu.Unlock()
		if err := l.sleep(ctx, wait); err != nil {
			return err
		}
	}
}

func rateLimitWait(deficit, rate float64) time.Duration {
	if deficit <= 0 {
		return 0
	}
	ns := math.Ceil(deficit / rate * float64(time.Second))
	if ns >= float64(math.MaxInt64) || math.IsInf(ns, 1) || math.IsNaN(ns) {
		return time.Duration(math.MaxInt64)
	}
	return time.Duration(ns)
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

const (
	checkpointVersion      = 1
	checkpointKindFile     = "file"
	checkpointKindBigQuery = "bigquery"
	// cursorOrderVersionCanonical is the row-ordering version a BigQuery
	// cursor is written with. Version 1 (or 0, the zero value for a legacy
	// checkpoint that predates the field) used an unordered ROW_NUMBER()
	// assignment whose duplicate_ordinal may not match the canonical
	// row_key ordering the current query uses. Version 2 cursors carry the
	// canonical row_key so the resume position is unambiguous.
	cursorOrderVersionCanonical = 2
)

// CheckpointConfig makes a replay resumable. After every record it handles,
// the run records its position in Path, replacing the file atomically: it
// writes a temporary file in the same directory, syncs it, renames it over
// Path, and syncs the directory. For file inputs and unchanged v2 BigQuery
// cursors, a run that finds Path skips the records an earlier run handled, so
// after a crash only the record in flight can be replayed twice (at-least-once
// delivery). For BigQuery checkpoints whose cursor is legacy
// (cursor_order_version 0 or 1), carries an empty canonical_row_key, or cannot
// reconcile its saved (canonical_row_key, duplicate_ordinal, group_count,
// prefix_sha256, group_sha256) with the current (ingest_time, row_fp) group
// (because the group's cardinality, 0..duplicate_ordinal prefix digest, or
// full-group 0..group_count-1 ordered row_key digest changed), the run rewinds
// and replays the whole cursor ingest_time microsecond bucket across all row_fp
// groups (including a row from the cursor's group whose row_fp changed to an
// earlier value at the same ingest_time) at least once while keeping earlier
// ingest_time values excluded and later ingest_time values proceeding normally.
// Because ReplayBigQuery reads the live table with @since raised to the cursor
// ingest_time rather than a multi-run point-in-time snapshot and
// otel_quarantine has no unique row identifiers, checkpoint resume assumes
// quarantine rows are immutable once written; it cannot detect replacing an
// already-delivered duplicate with a byte-identical row that leaves the
// cursor's (ingest_time, row_fp) group's ordered row_key multiset unchanged,
// mutating or inserting rows outside the cursor's (ingest_time, row_fp) group
// to sort before the cursor while leaving the cursor's group unchanged, or
// rewriting a pending row's ingest_time to an earlier timestamp before @cursor_time.
//
// A record counts as handled once it is replayed, filtered out, or fails in
// a way a retry cannot fix (no payload, an unparseable payload or time, an
// unsupported signal, or a PermanentError). Any other fetch or export
// failure stops the run at that record, so the next run retries it.
//
// Before each update the run flushes a sink that supports it (see
// JSONWriterSink.Sync), so the checkpoint never runs ahead of the output.
type CheckpointConfig struct {
	// Path is the checkpoint file.
	Path string
	// Source names the input, for example "file:/abs/path/quarantine.jsonl".
	// ReplayBigQuery fills it in from the table when it is empty. A
	// checkpoint written for another source or filter is refused rather
	// than applied to records it does not describe.
	Source string
}

// checkpointState is the checkpoint file's content.
type checkpointState struct {
	Version int    `json:"version"`
	Kind    string `json:"kind"`
	Source  string `json:"source"`
	Filter  string `json:"filter"`
	// OutputTarget binds the checkpoint to a canonical sink destination
	// (such as "file:/abs/path/out.jsonl", "handle:<name>", or
	// "otlp:http://host:4318") when the sink identifies a concrete target.
	OutputTarget string `json:"output_target,omitempty"`
	// Next is the index of the first record a file source has not handled.
	Next int64 `json:"next,omitempty"`
	// Cursor is the sort key of the last row a BigQuery source handled.
	Cursor *bigQueryCursor `json:"cursor,omitempty"`
	// Handled counts the records handled by every run sharing the file.
	Handled int64 `json:"handled"`
	// OutputBytes records the regular output file byte length committed through
	// this checkpoint when the sink writes to a trackable regular file.
	OutputBytes *int64 `json:"output_bytes,omitempty"`
	// OutputDigest records a SHA-256 boundary digest over [0..OutputBytes)
	// when the output prefix is readable at checkpoint time.
	OutputDigest string `json:"output_digest,omitempty"`
	// OutputNeedsNewline records whether the output writer needed a leading
	// newline separator before the next envelope write when OutputBytes was
	// recorded.
	OutputNeedsNewline *bool     `json:"output_needs_newline,omitempty"`
	UpdatedAt          time.Time `json:"updated_at"`
}

// bigQueryCursor is the (ingest_time, row_fp, row_ord) sort key of a
// quarantine row read by ReplayBigQuery. CursorOrderVersion records the
// row-ordering version the cursor was written under: version 2 cursors carry a
// validated CanonicalRowKey, GroupCount, PrefixSHA256, and GroupSHA256 and use
// the canonical row_key ordering, skipping handled rows when CanonicalRowKey
// still sits at DuplicateOrdinal and the current (ingest_time, row_fp) group's
// total cardinality, 0..DuplicateOrdinal prefix digest, and full-group
// 0..GroupCount-1 ordered digest still match GroupCount, PrefixSHA256, and
// GroupSHA256, and rewinding the cursor's ingest_time bucket across all row_fp
// groups at-least-once if the cursor group's ordered row_key sequence or
// cardinality changed; legacy version 0 or 1 cursors (or a version 2 cursor
// with an empty CanonicalRowKey and no group metadata) are rewound before any
// delivery. Negative or unknown CursorOrderVersion values and malformed or
// partially populated CanonicalRowKey, GroupCount, PrefixSHA256, or GroupSHA256
// values are rejected before querying.
type bigQueryCursor struct {
	IngestTimeMicros int64 `json:"ingest_time_micros"`
	RowFingerprint   int64 `json:"row_fingerprint"`
	DuplicateOrdinal int64 `json:"duplicate_ordinal,omitempty"`
	// CursorOrderVersion is the row-ordering version this cursor was
	// written under (supported: legacy 0 or 1, and current
	// cursorOrderVersionCanonical = 2).
	CursorOrderVersion int    `json:"cursor_order_version,omitempty"`
	CanonicalRowKey    string `json:"canonical_row_key,omitempty"`
	// GroupCount is the total number of rows in the cursor's
	// (ingest_time, row_fp) group when the checkpoint was written.
	GroupCount int `json:"group_count,omitempty"`
	// PrefixSHA256 is the lowercase hex SHA-256 digest of the length-delimited
	// canonical row_key values for ordinals 0..DuplicateOrdinal in the
	// cursor's (ingest_time, row_fp) group.
	PrefixSHA256 string `json:"prefix_sha256,omitempty"`
	// GroupSHA256 is the lowercase hex SHA-256 digest of the length-delimited
	// canonical row_key values across all ordinals 0..GroupCount-1 in the
	// cursor's (ingest_time, row_fp) group.
	GroupSHA256 string `json:"group_sha256,omitempty"`
}

// checkpointTempFile is the temporary file seam checkpointer.save uses.
type checkpointTempFile interface {
	Name() string
	Write([]byte) (int, error)
	Sync() error
	Close() error
}

// checkpointFS holds the filesystem operations checkpointer uses so tests can
// observe durability ordering, exercise TOCTOU guards, and inject faults.
type checkpointFS struct {
	lstat      func(name string) (fs.FileInfo, error)
	sameFile   func(fi1, fi2 fs.FileInfo) bool
	open       func(name string) (*os.File, error)
	createTemp func(dir, pattern string) (checkpointTempFile, error)
	rename     func(oldpath, newpath string) error
	remove     func(name string) error
	syncDir    func(dir string) error
}

var defaultCheckpointFS = checkpointFS{
	lstat:    os.Lstat,
	sameFile: os.SameFile,
	// openOTLPCAFile uses O_NONBLOCK on Unix so a TOCTOU swap to a FIFO
	// between Lstat and Open cannot block before f.Stat() rejects it.
	open: openOTLPCAFile,
	createTemp: func(dir, pattern string) (checkpointTempFile, error) {
		return os.CreateTemp(dir, pattern)
	},
	rename:  os.Rename,
	remove:  os.Remove,
	syncDir: syncDir,
}

var checkpointHooks = defaultCheckpointFS

// checkpointer loads, advances, and saves a checkpoint.
type checkpointer struct {
	path        string
	sink        Sink
	state       checkpointState
	fs          checkpointFS
	hasGroup    bool
	groupIngest int64
	groupFP     int64
	groupKeys   []string
}

type trailingLineRepairer interface {
	TruncateIncompleteTrailingLine() error
}

type outputTargetIdentifier interface {
	outputTarget() (string, bool, error)
}

type checkpointOutputRecoverer interface {
	recoverOutput(committedBytes *int64, committedDigest string, committedNeedsNewline *bool) error
}

type outputStateRecorder interface {
	snapshotOutputState() (bytes int64, digest string, needsNewline bool, hasState bool, err error)
}

func sinkOutputTarget(sink Sink) (string, bool, error) {
	id, ok := sink.(outputTargetIdentifier)
	if !ok {
		return "", false, nil
	}
	return id.outputTarget()
}

func recoverSinkOutput(sink Sink, committedBytes *int64, committedDigest string, committedNeedsNewline *bool) error {
	if rec, ok := sink.(checkpointOutputRecoverer); ok {
		return rec.recoverOutput(committedBytes, committedDigest, committedNeedsNewline)
	}
	if repairer, ok := sink.(trailingLineRepairer); ok {
		return repairer.TruncateIncompleteTrailingLine()
	}
	return nil
}

func readBoundedCheckpointFile(path string, maxBytes int64, hooks checkpointFS) ([]byte, bool, error) {
	lstatFn := hooks.lstat
	if lstatFn == nil {
		lstatFn = os.Lstat
	}
	sameFileFn := hooks.sameFile
	if sameFileFn == nil {
		sameFileFn = os.SameFile
	}
	openFn := hooks.open
	if openFn == nil {
		openFn = openOTLPCAFile
	}
	limit := maxBytes
	if limit <= 0 {
		limit = maxCheckpointFileBytes
	}

	// Lstat before Open so non-regular paths such as directories, symlinks, or
	// FIFOs fail immediately instead of following links or blocking on open(2).
	info, err := lstatFn(path)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("stat checkpoint %q: %w", path, err)
	}
	if info.IsDir() {
		return nil, true, fmt.Errorf("checkpoint %q is a directory", path)
	}
	if !info.Mode().IsRegular() {
		return nil, true, fmt.Errorf("checkpoint %q is not a regular file", path)
	}
	if info.Size() > limit {
		return nil, true, fmt.Errorf("checkpoint %q size %d exceeds maximum of %d bytes", path, info.Size(), limit)
	}

	// Prime info's file identity before openFn runs: on Windows, os.Lstat on a
	// non-reparse regular file defers loading (vol, idxhi, idxlo) from path
	// until the first os.SameFile call.
	if !sameFileFn(info, info) {
		return nil, true, fmt.Errorf("checkpoint %q changed or is not a regular file", path)
	}

	f, err := openFn(path)
	if err != nil {
		return nil, true, fmt.Errorf("opening checkpoint %q: %w", path, err)
	}
	defer func() {
		_ = f.Close()
	}()

	fInfo, err := f.Stat()
	if err != nil {
		return nil, true, fmt.Errorf("stat checkpoint %q: %w", path, err)
	}
	if !fInfo.Mode().IsRegular() || !sameFileFn(info, fInfo) {
		return nil, true, fmt.Errorf("checkpoint %q changed or is not a regular file", path)
	}
	if fInfo.Size() > limit {
		return nil, true, fmt.Errorf("checkpoint %q size %d exceeds maximum of %d bytes", path, fInfo.Size(), limit)
	}

	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, true, fmt.Errorf("reading checkpoint %q: %w", path, err)
	}
	if int64(len(data)) > limit {
		return nil, true, fmt.Errorf("checkpoint %q exceeds maximum size of %d bytes", path, limit)
	}
	return data, true, nil
}

func openCheckpoint(cfg CheckpointConfig, kind string, f Filter, sink Sink) (*checkpointer, error) {
	if strings.TrimSpace(cfg.Path) == "" {
		return nil, errors.New("checkpoint path must not be empty")
	}
	wantTarget, hasWantTarget, targetErr := sinkOutputTarget(sink)
	if targetErr != nil {
		return nil, fmt.Errorf("identifying quarantine output for checkpoint %q: %w", cfg.Path, targetErr)
	}
	want := checkpointState{
		Version:      checkpointVersion,
		Kind:         kind,
		Source:       cfg.Source,
		Filter:       f.fingerprint(),
		OutputTarget: wantTarget,
	}
	c := &checkpointer{path: cfg.Path, sink: sink, state: want, fs: checkpointHooks}
	data, exists, err := readBoundedCheckpointFile(cfg.Path, checkpointMaxBytes, c.fs)
	if err != nil {
		return nil, err
	}
	if !exists {
		if repairErr := recoverSinkOutput(sink, nil, "", nil); repairErr != nil {
			return nil, fmt.Errorf("preparing quarantine output for checkpoint %q: %w", cfg.Path, repairErr)
		}
		if snapErr := c.captureSinkOutputState(); snapErr != nil {
			return nil, fmt.Errorf("measuring initial quarantine output for checkpoint %q: %w", cfg.Path, snapErr)
		}
		return c, nil
	}
	var got checkpointState
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&got); err != nil {
		return nil, fmt.Errorf("parsing checkpoint %q: %w", cfg.Path, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parsing checkpoint %q: unexpected trailing data after JSON object", cfg.Path)
	}
	if got.Version != checkpointVersion {
		return nil, fmt.Errorf("checkpoint %q has version %d, want %d", cfg.Path, got.Version, checkpointVersion)
	}
	if got.Kind != want.Kind || got.Source != want.Source || got.Filter != want.Filter {
		return nil, fmt.Errorf(
			"checkpoint %q was written for %s source %q with filter %s, but this run reads %s source %q with filter %s; remove it or choose another checkpoint file",
			cfg.Path, got.Kind, got.Source, got.Filter, want.Kind, want.Source, want.Filter)
	}
	if got.OutputTarget != "" {
		if !hasWantTarget || got.OutputTarget != wantTarget {
			wantDesc := wantTarget
			if !hasWantTarget {
				wantDesc = "an unidentifiable output"
			}
			return nil, fmt.Errorf(
				"checkpoint %q was written for output %q, but this run writes to %q; remove it or choose another checkpoint file",
				cfg.Path, got.OutputTarget, wantDesc)
		}
	} else if hasWantTarget {
		got.OutputTarget = wantTarget
	}
	if got.Next < 0 || got.Handled < 0 || (got.OutputBytes != nil && *got.OutputBytes < 0) || (got.Cursor != nil && (got.Cursor.DuplicateOrdinal < 0 || got.Cursor.GroupCount < 0)) {
		return nil, fmt.Errorf("checkpoint %q holds a negative position", cfg.Path)
	}
	if got.OutputDigest != "" {
		if got.OutputBytes == nil || *got.OutputBytes == 0 {
			return nil, fmt.Errorf("checkpoint %q has output_digest set without positive output_bytes", cfg.Path)
		}
		if err := validateHexSHA256(got.OutputDigest); err != nil {
			return nil, fmt.Errorf("checkpoint %q has invalid output_digest: %w", cfg.Path, err)
		}
	}
	if got.Kind == checkpointKindBigQuery && got.Cursor != nil {
		switch got.Cursor.CursorOrderVersion {
		case 0, 1:
			// A BigQuery cursor written with an earlier row-ordering version
			// (before canonical row_key ordering was introduced) has
			// CursorOrderVersion 0 or 1. Its DuplicateOrdinal was assigned by
			// an unordered ROW_NUMBER(), so resuming after it can skip
			// undelivered rows in the same (ingest_time, row_fp) group.
			// Rewind it to replay the whole group under canonical ordering
			// at-least-once.
			got.Cursor.DuplicateOrdinal = -1
			got.Cursor.CursorOrderVersion = cursorOrderVersionCanonical
			got.Cursor.CanonicalRowKey = ""
			got.Cursor.GroupCount = 0
			got.Cursor.PrefixSHA256 = ""
			got.Cursor.GroupSHA256 = ""
		case cursorOrderVersionCanonical:
			hasCount := got.Cursor.GroupCount > 0
			hasPrefix := got.Cursor.PrefixSHA256 != ""
			hasGroup := got.Cursor.GroupSHA256 != ""
			if hasCount != hasPrefix || hasCount != hasGroup {
				return nil, fmt.Errorf(
					"checkpoint %q has mismatched group_count (%d), prefix_sha256 (%q), and group_sha256 (%q)",
					cfg.Path, got.Cursor.GroupCount, got.Cursor.PrefixSHA256, got.Cursor.GroupSHA256)
			}
			if hasCount {
				if got.Cursor.CanonicalRowKey == "" {
					return nil, fmt.Errorf("checkpoint %q has group metadata with an empty canonical_row_key", cfg.Path)
				}
				if int64(got.Cursor.GroupCount) <= got.Cursor.DuplicateOrdinal {
					return nil, fmt.Errorf("checkpoint %q has group_count %d <= duplicate_ordinal %d", cfg.Path, got.Cursor.GroupCount, got.Cursor.DuplicateOrdinal)
				}
				if err := validateHexSHA256(got.Cursor.PrefixSHA256); err != nil {
					return nil, fmt.Errorf("checkpoint %q has invalid prefix_sha256: %w", cfg.Path, err)
				}
				if err := validateHexSHA256(got.Cursor.GroupSHA256); err != nil {
					return nil, fmt.Errorf("checkpoint %q has invalid group_sha256: %w", cfg.Path, err)
				}
			}
			if got.Cursor.CanonicalRowKey == "" {
				// An explicit v2 cursor with an empty CanonicalRowKey and no
				// group metadata cannot be reconciled with a specific row in
				// its group; rewind the group to replay it at-least-once.
				got.Cursor.DuplicateOrdinal = -1
			} else if err := validateCanonicalRowKey(got.Cursor.CanonicalRowKey); err != nil {
				return nil, fmt.Errorf("checkpoint %q has invalid canonical_row_key: %w", cfg.Path, err)
			}
		default:
			return nil, fmt.Errorf(
				"checkpoint %q has unsupported cursor_order_version %d (supported: 0, 1, %d)",
				cfg.Path, got.Cursor.CursorOrderVersion, cursorOrderVersionCanonical)
		}
	}
	if err := recoverSinkOutput(sink, got.OutputBytes, got.OutputDigest, got.OutputNeedsNewline); err != nil {
		return nil, fmt.Errorf("repairing quarantine output on resume from checkpoint %q: %w", cfg.Path, err)
	}
	c.state = got
	return c, nil
}

var allowedCanonicalRowKeyFields = map[string]bool{
	"signal":              true,
	"error_code":          true,
	"error_message":       true,
	"service_name":        true,
	"trace_id":            true,
	"span_id":             true,
	"raw_payload":         true,
	"payload_ref_uri":     true,
	"payload_ref_version": true,
}

var nonNullableCanonicalRowKeyFields = []string{
	"signal",
	"error_code",
	"error_message",
}

func validateCanonicalRowKey(raw string) error {
	dec := json.NewDecoder(strings.NewReader(raw))
	var fields map[string]json.RawMessage
	if err := dec.Decode(&fields); err != nil {
		return fmt.Errorf("not a JSON object: %w", err)
	}
	if fields == nil {
		return errors.New("not a JSON object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing data after JSON object")
	}
	if !json.Valid([]byte(raw)) {
		return errors.New("not valid JSON")
	}
	for k, v := range fields {
		if !allowedCanonicalRowKeyFields[k] {
			return fmt.Errorf("unexpected field %q", k)
		}
		if string(v) == "null" {
			if slices.Contains(nonNullableCanonicalRowKeyFields, k) {
				return fmt.Errorf("non-nullable field %q must not be null", k)
			}
			continue
		}
		var s string
		if err := json.Unmarshal(v, &s); err != nil {
			return fmt.Errorf("field %q is not a string: %w", k, err)
		}
	}
	for _, req := range []string{"signal", "error_code", "error_message", "raw_payload"} {
		if _, ok := fields[req]; !ok {
			return fmt.Errorf("missing required field %q", req)
		}
	}
	return nil
}

func validateHexSHA256(raw string) error {
	if len(raw) != sha256.Size*2 {
		return fmt.Errorf("want %d hex chars, got %d", sha256.Size*2, len(raw))
	}
	if _, err := hex.DecodeString(raw); err != nil {
		return err
	}
	return nil
}

// prefixDigest returns the lowercase 64-character hex SHA-256 digest over the
// length-delimited canonical row_key values in keys (`<byte_len>:<row_key>`).
func prefixDigest(keys []string) string {
	h := sha256.New()
	for _, k := range keys {
		_, _ = fmt.Fprintf(h, "%d:%s", len(k), k)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// rewindCursorGroup rewinds the BigQuery cursor's current ingest_time bucket
// when its saved (CanonicalRowKey, DuplicateOrdinal, GroupCount,
// PrefixSHA256, GroupSHA256) no longer matches the cursor's (ingest_time,
// row_fp) group, so every row in that ingest_time bucket (including a row from
// the cursor's group whose row_fp moved to an earlier value at the same
// ingest_time) is replayed at-least-once.
func (c *checkpointer) rewindCursorGroup() {
	if c != nil && c.state.Kind == checkpointKindBigQuery && c.state.Cursor != nil {
		c.state.Cursor.RowFingerprint = math.MinInt64
		c.state.Cursor.DuplicateOrdinal = -1
		c.state.Cursor.CanonicalRowKey = ""
		c.state.Cursor.GroupCount = 0
		c.state.Cursor.PrefixSHA256 = ""
		c.state.Cursor.GroupSHA256 = ""
		c.hasGroup = false
		c.groupKeys = nil
	}
}

// handled reports whether an earlier run already handled the record at pos.
func (c *checkpointer) handled(pos recordPosition) bool {
	if c.state.Kind == checkpointKindBigQuery {
		return c.state.Cursor != nil && !pos.after(*c.state.Cursor)
	}
	return pos.index < c.state.Next
}

// advance records the record at pos as handled and saves the checkpoint.
func (c *checkpointer) advance(pos recordPosition) error {
	return c.advanceBatch([]recordPosition{pos})
}

// advanceBatch records positions (in monotonic source order) as handled and
// saves the checkpoint atomically once at the end of the slice.
func (c *checkpointer) advanceBatch(positions []recordPosition) error {
	if len(positions) == 0 {
		return nil
	}
	prevState := c.state
	if c.state.Cursor != nil {
		cursorCopy := *c.state.Cursor
		prevState.Cursor = &cursorCopy
	}
	if c.state.OutputBytes != nil {
		outputBytesCopy := *c.state.OutputBytes
		prevState.OutputBytes = &outputBytesCopy
	}
	if c.state.OutputNeedsNewline != nil {
		needsNewlineCopy := *c.state.OutputNeedsNewline
		prevState.OutputNeedsNewline = &needsNewlineCopy
	}
	prevHasGroup := c.hasGroup
	prevGroupIngest := c.groupIngest
	prevGroupFP := c.groupFP
	prevGroupKeys := slices.Clone(c.groupKeys)
	restore := func() {
		c.state = prevState
		c.hasGroup = prevHasGroup
		c.groupIngest = prevGroupIngest
		c.groupFP = prevGroupFP
		c.groupKeys = prevGroupKeys
	}
	committed := false
	defer func() {
		if !committed {
			restore()
		}
	}()

	for _, pos := range positions {
		if c.state.Kind == checkpointKindBigQuery {
			if !c.hasGroup || c.groupIngest != pos.ingestMicros || c.groupFP != pos.fingerprint || pos.ordinal == 0 {
				c.hasGroup = true
				c.groupIngest = pos.ingestMicros
				c.groupFP = pos.fingerprint
				c.groupKeys = nil
			}
			c.groupKeys = append(c.groupKeys, pos.canonicalKey)
			if c.state.Cursor == nil || pos.after(*c.state.Cursor) {
				var grpCnt int
				var pfx, grpSHA string
				if pos.canonicalKey != "" {
					grpCnt = pos.groupSize
					if grpCnt <= int(pos.ordinal) {
						grpCnt = int(pos.ordinal) + 1
					}
					if len(c.groupKeys) == int(pos.ordinal)+1 {
						pfx = prefixDigest(c.groupKeys)
					} else {
						pfx = pos.prefixSHA256
					}
					if pfx == "" {
						pfx = prefixDigest(c.groupKeys)
					}
					grpSHA = pos.groupSHA256
					if grpSHA == "" {
						grpSHA = pfx
					}
				}
				c.state.Cursor = &bigQueryCursor{
					IngestTimeMicros:   pos.ingestMicros,
					RowFingerprint:     pos.fingerprint,
					DuplicateOrdinal:   pos.ordinal,
					CursorOrderVersion: cursorOrderVersionCanonical,
					CanonicalRowKey:    pos.canonicalKey,
					GroupCount:         grpCnt,
					PrefixSHA256:       pfx,
					GroupSHA256:        grpSHA,
				}
			}
		} else if pos.index >= c.state.Next {
			c.state.Next = pos.index + 1
		}
		c.state.Handled++
	}
	if err := syncSink(c.sink); err != nil {
		return fmt.Errorf("flushing replay output before updating checkpoint %q: %w", c.path, err)
	}
	if err := c.captureSinkOutputState(); err != nil {
		return fmt.Errorf("measuring replay output before updating checkpoint %q: %w", c.path, err)
	}
	if err := c.save(); err != nil {
		return err
	}
	committed = true
	return nil
}

func (c *checkpointer) captureSinkOutputState() error {
	rec, ok := c.sink.(outputStateRecorder)
	if !ok {
		return nil
	}
	size, digest, needsNL, hasState, err := rec.snapshotOutputState()
	if err != nil {
		return err
	}
	if hasState {
		c.state.OutputBytes = &size
		c.state.OutputDigest = digest
		c.state.OutputNeedsNewline = &needsNL
	} else {
		c.state.OutputBytes = nil
		c.state.OutputDigest = ""
		c.state.OutputNeedsNewline = nil
	}
	return nil
}

// save replaces the checkpoint file atomically and durably.
func (c *checkpointer) save() error {
	c.state.UpdatedAt = time.Now().UTC()
	data, err := json.MarshalIndent(c.state, "", "  ")
	if err != nil {
		return fmt.Errorf("encoding checkpoint %q: %w", c.path, err)
	}
	data = append(data, '\n')
	dir := filepath.Dir(c.path)
	tmp, err := c.fs.createTemp(dir, "."+filepath.Base(c.path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("creating temporary checkpoint file: %w", err)
	}
	tmpName := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = c.fs.remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("writing checkpoint %q: %w", c.path, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("syncing checkpoint %q: %w", c.path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("closing checkpoint %q: %w", c.path, err)
	}
	if err := c.fs.rename(tmpName, c.path); err != nil {
		return fmt.Errorf("replacing checkpoint %q: %w", c.path, err)
	}
	renamed = true
	return c.fs.syncDir(dir)
}

// syncDir syncs dir so that a rename inside it survives a power loss.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		// Windows NTFS does not support FlushFileBuffers on directory handles
		// (returns ERROR_ACCESS_DENIED). Skip directory syncing on Windows.
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("opening checkpoint directory: %w", err)
	}
	serr := d.Sync()
	cerr := d.Close()
	if serr != nil && !ignorableSyncError(serr) {
		return fmt.Errorf("syncing checkpoint directory: %w", serr)
	}
	if cerr != nil {
		return fmt.Errorf("closing checkpoint directory: %w", cerr)
	}
	return nil
}

// ignorableSyncError reports whether err only says that the file cannot be
// synced at all, as a pipe or a terminal cannot.
func ignorableSyncError(err error) bool {
	if runtime.GOOS == "windows" && (errors.Is(err, syscall.EACCES) || errors.Is(err, fs.ErrPermission)) {
		return true
	}
	return errors.Is(err, syscall.EINVAL) || errors.Is(err, syscall.ENOTSUP) || errors.Is(err, errors.ErrUnsupported)
}

// syncer is implemented by sinks and writers whose output can be flushed to
// stable storage.
type syncer interface {
	Sync() error
}

func syncSink(s Sink) error {
	if sy, ok := s.(syncer); ok {
		return sy.Sync()
	}
	return nil
}

// fingerprint describes f canonically, so that equivalent spellings of a
// filter (such as "traces,logs" and "logs,spans") compare equal, and a
// checkpoint is never applied under a filter that selects other records.
func (f Filter) fingerprint() string {
	var signals []string
	for _, part := range strings.Split(f.Signal, ",") {
		token := strings.TrimSpace(part)
		if token == "" {
			continue
		}
		if canon := CanonicalSignal(token); canon != "" {
			token = canon
		}
		signals = append(signals, token)
	}
	slices.Sort(signals)
	signals = slices.Compact(signals)
	var codes []string
	for _, code := range f.ErrorCodes {
		codes = append(codes, strings.TrimSpace(code))
	}
	slices.Sort(codes)
	codes = slices.Compact(codes)
	desc := struct {
		Signals    []string `json:"signals,omitempty"`
		ErrorCodes []string `json:"error_codes,omitempty"`
		Since      string   `json:"since,omitempty"`
		Until      string   `json:"until,omitempty"`
	}{Signals: signals, ErrorCodes: codes}
	if !f.Since.IsZero() {
		desc.Since = f.Since.UTC().Format(time.RFC3339Nano)
	}
	if !f.Until.IsZero() {
		desc.Until = f.Until.UTC().Format(time.RFC3339Nano)
	}
	b, err := json.Marshal(desc)
	if err != nil {
		// Marshaling strings and string slices cannot fail.
		return fmt.Sprintf("%+v", desc)
	}
	return string(b)
}

func resolvePayload(ctx context.Context, rec Record, fetcher ObjectFetcher) ([]byte, bool, error) {
	if strings.TrimSpace(rec.RawPayload) != "" {
		return []byte(rec.RawPayload), true, nil
	}
	if rec.PayloadRef != nil && strings.TrimSpace(rec.PayloadRef.URI) != "" {
		if fetcher == nil {
			return nil, false, fmt.Errorf("payload_ref %q requires an ObjectFetcher", rec.PayloadRef.URI)
		}
		uri := strings.TrimSpace(rec.PayloadRef.URI)
		if ver := strings.TrimSpace(rec.PayloadRef.Version); ver != "" && !hasGenerationParam(uri) {
			sep := "?"
			if strings.Contains(uri, "?") {
				sep = "&"
			}
			uri = uri + sep + "generation=" + url.QueryEscape(ver)
		}
		b, err := fetcher(ctx, uri)
		if err != nil {
			return nil, false, err
		}
		return b, true, nil
	}
	return nil, false, nil
}

func hasGenerationParam(uri string) bool {
	_, rawQuery, ok := strings.Cut(uri, "?")
	if !ok {
		return false
	}
	vals, err := url.ParseQuery(rawQuery)
	return err == nil && strings.TrimSpace(vals.Get("generation")) != ""
}

func decodeJSONLRecord(line []byte, recordIdx int) (Record, error) {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	var rec *Record
	if err := dec.Decode(&rec); err != nil {
		return Record{}, fmt.Errorf("decoding quarantine JSONL record %d: %w", recordIdx, err)
	}
	if rec == nil {
		return Record{}, fmt.Errorf("decoding quarantine JSONL record %d: unexpected null record", recordIdx)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return Record{}, fmt.Errorf("decoding quarantine JSONL record %d: unexpected trailing data after JSON record", recordIdx)
		}
		return Record{}, fmt.Errorf("decoding quarantine JSONL record %d: unexpected trailing data after JSON record: %w", recordIdx, err)
	}
	return *rec, nil
}

// ReadRecords parses quarantine records from either a JSON array (such as
// `bq query --format=json`) or newline-delimited JSON (`bq extract`).
func ReadRecords(r io.Reader) ([]Record, error) {
	br := bufio.NewReader(r)
	first, err := peekNonSpaceByte(br)
	if errors.Is(err, io.EOF) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading quarantine input: %w", err)
	}

	if first == '[' {
		dec := json.NewDecoder(br)
		dec.UseNumber()
		var rawRecords []*Record
		if err := dec.Decode(&rawRecords); err != nil {
			return nil, fmt.Errorf("decoding JSON array of quarantine records: %w", err)
		}
		if _, err := dec.Token(); !errors.Is(err, io.EOF) {
			if err == nil {
				return nil, errors.New("decoding JSON array of quarantine records: unexpected trailing data after JSON array")
			}
			return nil, fmt.Errorf("decoding JSON array of quarantine records: unexpected trailing data after JSON array: %w", err)
		}
		records := make([]Record, len(rawRecords))
		for i, rec := range rawRecords {
			if rec == nil {
				return nil, fmt.Errorf("decoding JSON array of quarantine records (record %d): unexpected null record", i)
			}
			records[i] = *rec
		}
		return records, nil
	}

	scanner := bufio.NewScanner(br)
	scanner.Buffer(make([]byte, 0, 64*1024), maxJSONLLineBytes)
	var records []Record
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		rec, err := decodeJSONLRecord(line, len(records))
		if err != nil {
			return nil, err
		}
		records = append(records, rec)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("reading quarantine JSONL input: %w", err)
	}
	return records, nil
}

func peekNonSpaceByte(br *bufio.Reader) (byte, error) {
	for {
		b, err := br.ReadByte()
		if err != nil {
			return 0, err
		}
		if b != ' ' && b != '\t' && b != '\r' && b != '\n' {
			if uerr := br.UnreadByte(); uerr != nil {
				return 0, uerr
			}
			return b, nil
		}
	}
}

// JSONWriterSink writes replayed OTLP JSON requests as newline-delimited JSON
// envelopes (`{"signal":"spans|logs|metrics","otlp":{...}}`).
type JSONWriterSink struct {
	mu            sync.Mutex
	w             io.Writer
	needsNewline  bool
	traceMarshal  ptrace.JSONMarshaler
	logMarshal    plog.JSONMarshaler
	metricMarshal pmetric.JSONMarshaler
}

// NewJSONWriterSink creates a JSONWriterSink writing to w.
func NewJSONWriterSink(w io.Writer) *JSONWriterSink {
	return &JSONWriterSink{w: w}
}

// ExportTraces marshals td as OTLP JSON and writes one envelope line.
func (s *JSONWriterSink) ExportTraces(_ context.Context, td ptrace.Traces) error {
	raw, err := s.traceMarshal.MarshalTraces(td)
	if err != nil {
		return err
	}
	return s.writeEnvelope(schema.SignalSpans, raw)
}

// ExportLogs marshals ld as OTLP JSON and writes one envelope line.
func (s *JSONWriterSink) ExportLogs(_ context.Context, ld plog.Logs) error {
	raw, err := s.logMarshal.MarshalLogs(ld)
	if err != nil {
		return err
	}
	return s.writeEnvelope(schema.SignalLogs, raw)
}

// ExportMetrics marshals md as OTLP JSON and writes one envelope line.
func (s *JSONWriterSink) ExportMetrics(_ context.Context, md pmetric.Metrics) error {
	raw, err := s.metricMarshal.MarshalMetrics(md)
	if err != nil {
		return err
	}
	return s.writeEnvelope(schema.SignalMetrics, raw)
}

type fileTruncater interface {
	Truncate(int64) error
}

// truncateWriter resizes w via tr.Truncate(size), falling back to a fresh
// os.O_WRONLY handle verified with os.SameFile when tr.Truncate returns an error.
// On Windows, *os.File handles opened with os.O_APPEND lack FILE_WRITE_DATA and
// reject SetEndOfFile/SetFileInformationByHandle with Access is denied, while an
// O_WRONLY handle without O_APPEND succeeds. Using O_WRONLY rather than O_RDWR
// also keeps truncation working for write-only files (mode 0200).
func truncateWriter(tr fileTruncater, w io.Writer, size int64) error {
	err := tr.Truncate(size)
	if err == nil {
		return nil
	}
	named, hasName := w.(interface{ Name() string })
	statter, hasStat := w.(interface{ Stat() (fs.FileInfo, error) })
	if !hasName || !hasStat {
		return err
	}
	origFI, statErr := statter.Stat()
	if statErr != nil || !origFI.Mode().IsRegular() {
		return err
	}
	wf, wfFI, openErr := openOutputWriteOnly(named.Name())
	if openErr != nil {
		return err
	}
	if !wfFI.Mode().IsRegular() || !os.SameFile(origFI, wfFI) {
		_ = wf.Close()
		return err
	}
	truncErr := wf.Truncate(size)
	closeErr := wf.Close()
	if truncErr != nil {
		return truncErr
	}
	if closeErr != nil {
		return closeErr
	}
	return nil
}

var errOutputNotReadable = errors.New("quarantine output writer supports Truncate but is not readable for tail repair")

func isIgnorableProbeReadError(err error) bool {
	return errors.Is(err, errOutputNotReadable) || errors.Is(err, fs.ErrPermission) || errors.Is(err, syscall.EBADF)
}

func (s *OTLPHTTPSink) outputTarget() (string, bool, error) {
	if s == nil {
		return "", false, nil
	}
	target := strings.TrimSpace(s.display)
	if target == "" {
		target = strings.TrimSpace(s.endpoint)
	}
	if target == "" {
		return "", false, nil
	}
	return "otlp:" + target, true, nil
}

func (s *JSONWriterSink) outputTarget() (string, bool, error) {
	if s == nil || s.w == nil {
		return "", false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	named, hasName := s.w.(interface{ Name() string })
	if !hasName {
		return "", false, nil
	}
	name := strings.TrimSpace(named.Name())
	if name == "" {
		return "", false, nil
	}
	var (
		fi      fs.FileInfo
		hasStat bool
	)
	if st, ok := s.w.(interface{ Stat() (fs.FileInfo, error) }); ok {
		info, err := st.Stat()
		if err != nil {
			return "", false, fmt.Errorf("stat quarantine output target %q: %w", name, err)
		}
		fi = info
		hasStat = true
	}
	if (!hasStat || !fi.Mode().IsRegular()) && isStdoutWriter(s.w, name) {
		return "", false, nil
	}
	if hasStat && fi.Mode().IsRegular() {
		diskFI, statErr := os.Stat(name)
		if statErr != nil || !os.SameFile(fi, diskFI) {
			return "handle:" + name, true, nil
		}
	}
	canonical, err := canonicalOutputPath(name)
	if err != nil {
		return "", false, fmt.Errorf("resolving quarantine output path %q: %w", name, err)
	}
	if hasStat && fi.Mode().IsRegular() {
		return "file:" + canonical, true, nil
	}
	return "path:" + canonical, true, nil
}

func isStdoutWriter(w io.Writer, name string) bool {
	if w == os.Stdout || name == "/dev/stdout" {
		return true
	}
	if os.Stdout != nil && name == os.Stdout.Name() {
		return true
	}
	return false
}

func canonicalOutputPath(name string) (string, error) {
	abs, err := filepath.Abs(name)
	if err != nil {
		return "", err
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(resolved), nil
	}
	dir := filepath.Dir(abs)
	if resolvedDir, err := filepath.EvalSymlinks(dir); err == nil {
		return filepath.Join(filepath.Clean(resolvedDir), filepath.Base(abs)), nil
	}
	return filepath.Clean(abs), nil
}

func (s *JSONWriterSink) measureWriterSize(requireAtEnd bool) (size int64, statInfo fs.FileInfo, hasStat, trackable bool, err error) {
	if _, ok := s.w.(fileTruncater); !ok {
		return 0, nil, false, false, nil
	}
	if st, ok := s.w.(interface{ Stat() (fs.FileInfo, error) }); ok {
		fi, serr := st.Stat()
		if serr != nil {
			return 0, nil, false, false, fmt.Errorf("stat quarantine output before resume: %w", serr)
		}
		if !fi.Mode().IsRegular() {
			return 0, nil, false, false, nil
		}
		return fi.Size(), fi, true, true, nil
	}
	if seeker, ok := s.w.(io.Seeker); ok {
		var cur int64
		if requireAtEnd {
			cur, err = seeker.Seek(0, io.SeekCurrent)
			if err != nil {
				return 0, nil, false, false, err
			}
		}
		end, serr := seeker.Seek(0, io.SeekEnd)
		if serr != nil {
			if requireAtEnd {
				_, _ = seeker.Seek(cur, io.SeekStart)
			}
			return 0, nil, false, false, fmt.Errorf("seek quarantine output before resume: %w", serr)
		}
		if requireAtEnd && cur != end {
			_, _ = seeker.Seek(cur, io.SeekStart)
			return 0, nil, false, false, nil
		}
		return end, nil, false, true, nil
	}
	return 0, nil, false, false, nil
}

func (s *JSONWriterSink) newOutputReaderAt(statInfo fs.FileInfo, hasStat bool, usedSeek *bool) func(offset int64, dst []byte) error {
	return func(offset int64, dst []byte) error {
		if ra, ok := s.w.(io.ReaderAt); ok {
			err := readFullAt(ra, dst, offset)
			if err == nil {
				return nil
			}
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return fmt.Errorf("reading quarantine output tail at offset %d: %w", offset, err)
			}
			named, hasName := s.w.(interface{ Name() string })
			if !hasName || !hasStat {
				return fmt.Errorf("%w: reading quarantine output at offset %d: %w", errOutputNotReadable, offset, err)
			}
			ro, roInfo, openErr := openOutputReadOnly(named.Name())
			if openErr != nil {
				return fmt.Errorf("%w: reopening quarantine output %q failed (%w) after direct read error (%w)", errOutputNotReadable, named.Name(), openErr, err)
			}
			if !roInfo.Mode().IsRegular() || !os.SameFile(statInfo, roInfo) {
				_ = ro.Close()
				return fmt.Errorf("%w: quarantine output %q does not match open handle (%w)", errOutputNotReadable, named.Name(), err)
			}
			roErr := readFullAt(ro, dst, offset)
			_ = ro.Close()
			if roErr == nil {
				return nil
			}
			if errors.Is(roErr, io.EOF) || errors.Is(roErr, io.ErrUnexpectedEOF) {
				return fmt.Errorf("reading reopened quarantine output %q tail at offset %d: %w", named.Name(), offset, roErr)
			}
			return fmt.Errorf("%w: reading reopened quarantine output %q at offset %d: %w", errOutputNotReadable, named.Name(), offset, roErr)
		}
		if rs, ok := s.w.(io.ReadSeeker); ok {
			*usedSeek = true
			if _, err := rs.Seek(offset, io.SeekStart); err != nil {
				if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
					return fmt.Errorf("seeking quarantine output to %d: %w", offset, err)
				}
				return fmt.Errorf("%w: seeking quarantine output to %d: %w", errOutputNotReadable, offset, err)
			}
			if _, err := io.ReadFull(rs, dst); err != nil {
				if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
					return fmt.Errorf("reading quarantine output at offset %d: %w", offset, err)
				}
				return fmt.Errorf("%w: reading quarantine output at offset %d: %w", errOutputNotReadable, offset, err)
			}
			return nil
		}
		return errOutputNotReadable
	}
}

func computeOutputBoundaryDigest(readExact func(offset int64, dst []byte) error, length int64) (string, error) {
	if length <= 0 {
		return "", nil
	}
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%d:", length)
	win := min(length, outputDigestWindowBytes)
	buf := make([]byte, int(win))
	if err := readExact(0, buf); err != nil {
		return "", err
	}
	_, _ = h.Write(buf)
	if length > win {
		if err := readExact(length-win, buf); err != nil {
			return "", err
		}
	}
	_, _ = h.Write(buf)
	return hex.EncodeToString(h.Sum(nil)), nil
}

const maxJSONNestingDepth = 10000

const (
	jsonStateObjectStart uint8 = iota
	jsonStateObjectKey
	jsonStateObjectColon
	jsonStateObjectValue
	jsonStateObjectComma
	jsonStateArrayStart
	jsonStateArrayValue
	jsonStateArrayComma
)

type chunkLineScanner struct {
	readExact func(offset int64, dst []byte) error
	size      int64
	buf       []byte
	off       int
	n         int
	filePos   int64
}

func newChunkLineScanner(readExact func(offset int64, dst []byte) error, start, size int64) *chunkLineScanner {
	return newChunkLineScannerWithChunkSize(readExact, start, size, outputScanChunkBytes)
}

func newChunkLineScannerWithChunkSize(readExact func(offset int64, dst []byte) error, start, size int64, chunkSize int) *chunkLineScanner {
	if chunkSize <= 0 {
		chunkSize = outputScanChunkBytes
	}
	return &chunkLineScanner{
		readExact: readExact,
		size:      size,
		buf:       make([]byte, chunkSize),
		filePos:   start,
	}
}

func (sc *chunkLineScanner) ensure() (bool, error) {
	if sc.off < sc.n {
		return true, nil
	}
	if sc.filePos >= sc.size {
		return false, nil
	}
	rem := sc.size - sc.filePos
	toRead := int(min(int64(len(sc.buf)), rem))
	if err := sc.readExact(sc.filePos, sc.buf[:toRead]); err != nil {
		return false, err
	}
	sc.off = 0
	sc.n = toRead
	return true, nil
}

func (sc *chunkLineScanner) nextLineByte() (b byte, hasByte, foundNL bool, err error) {
	ok, err := sc.ensure()
	if err != nil {
		return 0, false, false, err
	}
	if !ok {
		return 0, false, false, nil
	}
	b = sc.buf[sc.off]
	sc.off++
	sc.filePos++
	if b == '\n' {
		return '\n', false, true, nil
	}
	return b, true, false, nil
}

func (sc *chunkLineScanner) skipLineLeadingWhitespace() (blankLine, foundNL bool, err error) {
	for {
		ok, err := sc.ensure()
		if err != nil {
			return false, false, err
		}
		if !ok {
			return true, false, nil
		}
		for sc.off < sc.n {
			b := sc.buf[sc.off]
			if b == '\n' {
				sc.off++
				sc.filePos++
				return true, true, nil
			}
			if b != ' ' && b != '\t' && b != '\r' {
				return false, false, nil
			}
			sc.off++
			sc.filePos++
		}
	}
}

func (sc *chunkLineScanner) nextNonSpaceLineByte() (b byte, hasByte, foundNL bool, err error) {
	blank, foundNL, err := sc.skipLineLeadingWhitespace()
	if err != nil || blank {
		return 0, false, foundNL, err
	}
	b = sc.buf[sc.off]
	sc.off++
	sc.filePos++
	return b, true, false, nil
}

func (sc *chunkLineScanner) drainToLineEnd() (bool, error) {
	for {
		ok, err := sc.ensure()
		if err != nil {
			return false, err
		}
		if !ok {
			return false, nil
		}
		avail := sc.buf[sc.off:sc.n]
		if idx := bytes.IndexByte(avail, '\n'); idx >= 0 {
			sc.off += idx + 1
			sc.filePos += int64(idx) + 1
			return true, nil
		}
		sc.off += len(avail)
		sc.filePos += int64(len(avail))
	}
}

func isJSONHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func scanJSONEscape(sc *chunkLineScanner) (ok, foundNL bool, err error) {
	b, hasByte, foundNL, err := sc.nextLineByte()
	if err != nil || !hasByte {
		return false, foundNL, err
	}
	switch b {
	case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
		return true, false, nil
	case 'u':
		for range 4 {
			hx, hasByte, foundNL, err := sc.nextLineByte()
			if err != nil || !hasByte {
				return false, foundNL, err
			}
			if !isJSONHexByte(hx) {
				foundNL, err = sc.drainToLineEnd()
				return false, foundNL, err
			}
		}
		return true, false, nil
	default:
		foundNL, err = sc.drainToLineEnd()
		return false, foundNL, err
	}
}

func scanJSONString(sc *chunkLineScanner) (ok, foundNL bool, err error) {
	for {
		ok, err := sc.ensure()
		if err != nil || !ok {
			return false, false, err
		}
		buf := sc.buf
		off := sc.off
		n := sc.n
		for off < n {
			c := buf[off]
			if c == '"' {
				off++
				sc.filePos += int64(off - sc.off)
				sc.off = off
				return true, false, nil
			}
			if c == '\\' {
				if off+1 < n {
					switch buf[off+1] {
					case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
						off += 2
						continue
					case 'u':
						if off+5 < n &&
							isJSONHexByte(buf[off+2]) &&
							isJSONHexByte(buf[off+3]) &&
							isJSONHexByte(buf[off+4]) &&
							isJSONHexByte(buf[off+5]) {
							off += 6
							continue
						}
					}
				}
				off++
				sc.filePos += int64(off - sc.off)
				sc.off = off
				escOK, foundNL, err := scanJSONEscape(sc)
				if err != nil || !escOK {
					return false, foundNL, err
				}
				buf = sc.buf
				off = sc.off
				n = sc.n
				continue
			}
			if c < 0x20 {
				if c == '\n' {
					off++
					sc.filePos += int64(off - sc.off)
					sc.off = off
					return false, true, nil
				}
				sc.filePos += int64(off - sc.off)
				sc.off = off
				foundNL, err := sc.drainToLineEnd()
				return false, foundNL, err
			}
			off++
		}
		sc.filePos += int64(off - sc.off)
		sc.off = off
	}
}

func scanJSONLiteral(sc *chunkLineScanner, literal string) (ok, foundNL bool, err error) {
	for i := 1; i < len(literal); i++ {
		b, hasByte, foundNL, err := sc.nextLineByte()
		if err != nil || !hasByte {
			return false, foundNL, err
		}
		if b != literal[i] {
			foundNL, err = sc.drainToLineEnd()
			return false, foundNL, err
		}
	}
	return true, false, nil
}

func scanJSONNumber(sc *chunkLineScanner, first byte) (valid bool, nextByte byte, hasNext, foundNL bool, err error) {
	c := first
	if c == '-' {
		c, hasNext, foundNL, err = sc.nextLineByte()
		if err != nil || !hasNext {
			return false, 0, false, foundNL, err
		}
		if c < '0' || c > '9' {
			foundNL, err = sc.drainToLineEnd()
			return false, 0, false, foundNL, err
		}
	}

	if c == '0' {
		c, hasNext, foundNL, err = sc.nextLineByte()
		if err != nil || !hasNext {
			return err == nil, 0, false, foundNL, err
		}
		if c >= '0' && c <= '9' {
			foundNL, err = sc.drainToLineEnd()
			return false, 0, false, foundNL, err
		}
	} else {
		for {
			c, hasNext, foundNL, err = sc.nextLineByte()
			if err != nil || !hasNext {
				return err == nil, 0, false, foundNL, err
			}
			if c < '0' || c > '9' {
				break
			}
		}
	}

	if c == '.' {
		c, hasNext, foundNL, err = sc.nextLineByte()
		if err != nil || !hasNext {
			return false, 0, false, foundNL, err
		}
		if c < '0' || c > '9' {
			foundNL, err = sc.drainToLineEnd()
			return false, 0, false, foundNL, err
		}
		for {
			c, hasNext, foundNL, err = sc.nextLineByte()
			if err != nil || !hasNext {
				return err == nil, 0, false, foundNL, err
			}
			if c < '0' || c > '9' {
				break
			}
		}
	}

	if c == 'e' || c == 'E' {
		c, hasNext, foundNL, err = sc.nextLineByte()
		if err != nil || !hasNext {
			return false, 0, false, foundNL, err
		}
		if c == '+' || c == '-' {
			c, hasNext, foundNL, err = sc.nextLineByte()
			if err != nil || !hasNext {
				return false, 0, false, foundNL, err
			}
		}
		if c < '0' || c > '9' {
			foundNL, err = sc.drainToLineEnd()
			return false, 0, false, foundNL, err
		}
		for {
			c, hasNext, foundNL, err = sc.nextLineByte()
			if err != nil || !hasNext {
				return err == nil, 0, false, foundNL, err
			}
			if c < '0' || c > '9' {
				break
			}
		}
	}

	return true, c, true, false, nil
}

func markJSONValueCompleted(stack []uint8) {
	if len(stack) == 0 {
		return
	}
	switch stack[len(stack)-1] {
	case jsonStateObjectValue:
		stack[len(stack)-1] = jsonStateObjectComma
	case jsonStateArrayStart, jsonStateArrayValue:
		stack[len(stack)-1] = jsonStateArrayComma
	}
}

func scanJSONObjectLine(sc *chunkLineScanner) (valid, foundNL bool, err error) {
	first, hasByte, foundNL, err := sc.nextNonSpaceLineByte()
	if err != nil || !hasByte {
		return false, foundNL, err
	}
	if first != '{' {
		foundNL, err = sc.drainToLineEnd()
		return false, foundNL, err
	}

	stack := make([]uint8, 1, 16)
	stack[0] = jsonStateObjectStart
	var (
		pending    byte
		hasPending bool
	)

	for len(stack) > 0 {
		var c byte
		if hasPending {
			c = pending
			hasPending = false
			if c == ' ' || c == '\t' || c == '\r' {
				c, hasByte, foundNL, err = sc.nextNonSpaceLineByte()
				if err != nil || !hasByte {
					return false, foundNL, err
				}
			}
		} else {
			c, hasByte, foundNL, err = sc.nextNonSpaceLineByte()
			if err != nil || !hasByte {
				return false, foundNL, err
			}
		}

		top := len(stack) - 1
		state := stack[top]

		switch state {
		case jsonStateObjectStart, jsonStateObjectKey:
			if c == '}' && state == jsonStateObjectStart {
				stack = stack[:top]
				markJSONValueCompleted(stack)
				continue
			}
			if c != '"' {
				foundNL, err = sc.drainToLineEnd()
				return false, foundNL, err
			}
			ok, foundNL, err := scanJSONString(sc)
			if err != nil || !ok {
				return false, foundNL, err
			}
			stack[top] = jsonStateObjectColon

		case jsonStateObjectColon:
			if c != ':' {
				foundNL, err = sc.drainToLineEnd()
				return false, foundNL, err
			}
			stack[top] = jsonStateObjectValue

		case jsonStateObjectComma:
			switch c {
			case ',':
				stack[top] = jsonStateObjectKey
			case '}':
				stack = stack[:top]
				markJSONValueCompleted(stack)
			default:
				foundNL, err = sc.drainToLineEnd()
				return false, foundNL, err
			}

		case jsonStateArrayComma:
			switch c {
			case ',':
				stack[top] = jsonStateArrayValue
			case ']':
				stack = stack[:top]
				markJSONValueCompleted(stack)
			default:
				foundNL, err = sc.drainToLineEnd()
				return false, foundNL, err
			}

		case jsonStateObjectValue, jsonStateArrayStart, jsonStateArrayValue:
			if c == ']' && state == jsonStateArrayStart {
				stack = stack[:top]
				markJSONValueCompleted(stack)
				continue
			}
			switch c {
			case '{':
				if len(stack) >= maxJSONNestingDepth {
					foundNL, err = sc.drainToLineEnd()
					return false, foundNL, err
				}
				stack = append(stack, jsonStateObjectStart)
			case '[':
				if len(stack) >= maxJSONNestingDepth {
					foundNL, err = sc.drainToLineEnd()
					return false, foundNL, err
				}
				stack = append(stack, jsonStateArrayStart)
			case '"':
				ok, foundNL, err := scanJSONString(sc)
				if err != nil || !ok {
					return false, foundNL, err
				}
				markJSONValueCompleted(stack)
			case 't':
				ok, foundNL, err := scanJSONLiteral(sc, "true")
				if err != nil || !ok {
					return false, foundNL, err
				}
				markJSONValueCompleted(stack)
			case 'f':
				ok, foundNL, err := scanJSONLiteral(sc, "false")
				if err != nil || !ok {
					return false, foundNL, err
				}
				markJSONValueCompleted(stack)
			case 'n':
				ok, foundNL, err := scanJSONLiteral(sc, "null")
				if err != nil || !ok {
					return false, foundNL, err
				}
				markJSONValueCompleted(stack)
			default:
				if c == '-' || (c >= '0' && c <= '9') {
					numOK, nextByte, hasNext, foundNL, err := scanJSONNumber(sc, c)
					if err != nil || !numOK {
						return false, foundNL, err
					}
					markJSONValueCompleted(stack)
					if !hasNext {
						return false, foundNL, nil
					}
					pending = nextByte
					hasPending = true
					continue
				}
				foundNL, err = sc.drainToLineEnd()
				return false, foundNL, err
			}
		}
	}

	blank, foundNL, err := sc.skipLineLeadingWhitespace()
	if err != nil {
		return false, false, err
	}
	if !blank {
		foundNL, err = sc.drainToLineEnd()
		return false, foundNL, err
	}
	return true, foundNL, nil
}

func scanCommittedTrailingJSONL(
	readExact func(offset int64, dst []byte) error,
	start, size int64,
	startEndedWithNewline bool,
) (keepEnd int64, needsNewline bool, err error) {
	keepEnd = start
	keepEndedWithNewline := startEndedWithNewline
	atLineStart := startEndedWithNewline
	sc := newChunkLineScanner(readExact, start, size)

	for sc.filePos < size {
		lineStart := sc.filePos
		blank, foundNL, err := sc.skipLineLeadingWhitespace()
		if err != nil {
			return 0, false, err
		}
		if blank {
			if !foundNL {
				break
			}
			if !atLineStart {
				// Separator newline written after an unterminated committed
				// prefix; require a valid record after it before advancing keepEnd.
				atLineStart = true
				continue
			}
			if keepEndedWithNewline {
				keepEnd = sc.filePos
			}
			continue
		}

		if !atLineStart {
			// Corrupt same-line suffix appended without a leading newline.
			// Fail closed if anything follows this line; only trim when it is
			// the final line at EOF.
			foundNL, err := sc.drainToLineEnd()
			if err != nil {
				return 0, false, err
			}
			if foundNL && sc.filePos < size {
				return 0, false, fmt.Errorf("unexpected trailing data after concatenated line at offset %d", lineStart)
			}
			break
		}

		valid, foundNL, err := scanJSONObjectLine(sc)
		if err != nil {
			return 0, false, err
		}
		if valid {
			if foundNL {
				keepEnd = sc.filePos
				keepEndedWithNewline = true
				atLineStart = true
				continue
			}
			keepEnd = size
			keepEndedWithNewline = false
			break
		}
		if foundNL {
			return 0, false, fmt.Errorf("unexpected non-JSON-object line at offset %d", lineStart)
		}
		// Single incomplete trailing fragment at EOF without a newline.
		break
	}

	return keepEnd, keepEnd > 0 && !keepEndedWithNewline, nil
}

func (s *JSONWriterSink) snapshotOutputState() (int64, string, bool, bool, error) {
	if s == nil || s.w == nil {
		return 0, "", false, false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	size, statInfo, hasStat, trackable, err := s.measureWriterSize(true)
	if err != nil || !trackable {
		return 0, "", false, false, err
	}
	var digest string
	if size > 0 {
		usedSeek := false
		readExact := s.newOutputReaderAt(statInfo, hasStat, &usedSeek)
		d, derr := computeOutputBoundaryDigest(readExact, size)
		if usedSeek {
			if seeker, ok := s.w.(io.Seeker); ok {
				_, _ = seeker.Seek(size, io.SeekStart)
			}
		}
		if derr != nil {
			if errors.Is(derr, io.EOF) || errors.Is(derr, io.ErrUnexpectedEOF) {
				return 0, "", false, false, derr
			}
		} else {
			digest = d
		}
	}
	return size, digest, s.needsNewline, true, nil
}

// TruncateIncompleteTrailingLine trims any partial trailing record left behind
// by a mid-write crash or write error when the sink wraps a regular seekable
// file or truncatable writer. Any complete newline-terminated lines before the
// fragment are preserved, and a syntactically complete final JSON value without
// a trailing newline is kept intact with a newline separator prepended on the
// next write. Incomplete trailing fragments are truncated back to the preceding
// newline (or zero bytes if none precedes them). Non-regular destinations (such
// as stdout, pipes, or in-memory buffers) are left untouched.
func (s *JSONWriterSink) TruncateIncompleteTrailingLine() error {
	return s.recoverOutput(nil, "", nil)
}

func (s *JSONWriterSink) recoverOutput(committedBytes *int64, committedDigest string, committedNeedsNewline *bool) error {
	if s == nil || s.w == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.needsNewline = false

	trunc, ok := s.w.(fileTruncater)
	if !ok {
		return nil
	}
	size, statInfo, hasStat, trackable, err := s.measureWriterSize(false)
	if err != nil || !trackable {
		return err
	}

	usedSeek := false
	readExact := s.newOutputReaderAt(statInfo, hasStat, &usedSeek)

	if committedBytes != nil {
		want := *committedBytes
		if want < 0 {
			return fmt.Errorf("invalid negative committed output byte count %d", want)
		}
		if size < want {
			return fmt.Errorf("quarantine output has %d bytes, fewer than checkpointed %d bytes", size, want)
		}

		var last [1]byte
		readable := true
		if want > 0 {
			if err := readExact(want-1, last[:]); err != nil {
				if !isIgnorableProbeReadError(err) {
					return err
				}
				readable = false
			}
		} else if size > 0 {
			var first [1]byte
			if err := readExact(0, first[:]); err != nil {
				if !isIgnorableProbeReadError(err) {
					return err
				}
				readable = false
			}
		}

		if !readable {
			if size > want {
				return fmt.Errorf("quarantine output has %d bytes beyond checkpointed %d bytes and is not readable to verify prefix or trailing records; grant read permission before resuming", size-want, want)
			}
			if committedNeedsNewline != nil {
				s.needsNewline = *committedNeedsNewline
			} else if want > 0 {
				s.needsNewline = true
			}
			if seeker, ok := s.w.(io.Seeker); ok {
				if _, err := seeker.Seek(want, io.SeekStart); err != nil {
					return fmt.Errorf("seek quarantine output to committed offset %d: %w", want, err)
				}
			}
			return nil
		}

		if want > 0 {
			if committedDigest != "" {
				actualDigest, err := computeOutputBoundaryDigest(readExact, want)
				if err != nil {
					return fmt.Errorf("verifying quarantine output prefix digest: %w", err)
				}
				if actualDigest != committedDigest {
					return fmt.Errorf("quarantine output prefix does not match checkpoint digest (got %s, want %s)", actualDigest, committedDigest)
				}
			} else if committedNeedsNewline != nil && *committedNeedsNewline != (last[0] != '\n') {
				return errors.New("quarantine output boundary newline state does not match checkpoint")
			}
		}

		if size == want {
			if want > 0 && last[0] != '\n' {
				s.needsNewline = true
			}
			if seeker, ok := s.w.(io.Seeker); ok {
				if _, err := seeker.Seek(want, io.SeekStart); err != nil {
					return fmt.Errorf("seek quarantine output to committed offset %d: %w", want, err)
				}
			}
			return nil
		}

		keepEnd, needsNL, err := scanCommittedTrailingJSONL(readExact, want, size, want == 0 || last[0] == '\n')
		if err != nil {
			return fmt.Errorf("scanning quarantine output beyond offset %d: %w", want, err)
		}
		if keepEnd < size {
			if want > 0 && committedDigest == "" {
				return fmt.Errorf("quarantine output has %d uncommitted or incomplete trailing bytes beyond offset %d and cannot be truncated without a checkpoint output_digest", size-keepEnd, keepEnd)
			}
			if err := truncateWriter(trunc, s.w, keepEnd); err != nil {
				return fmt.Errorf("truncate uncommitted trailing quarantine output to %d: %w", keepEnd, err)
			}
		}
		s.needsNewline = needsNL
		if seeker, ok := s.w.(io.Seeker); ok {
			if _, err := seeker.Seek(keepEnd, io.SeekStart); err != nil {
				return fmt.Errorf("seek quarantine output to offset %d: %w", keepEnd, err)
			}
		}
		return nil
	}

	if size <= 0 {
		return nil
	}

	const chunkSize int64 = 64 * 1024
	var (
		lineStart       int64
		singleChunkTail []byte
	)
	buf := make([]byte, chunkSize)
	for end := size; end > 0; {
		start := end - chunkSize
		if start < 0 {
			start = 0
		}
		n := int(end - start)
		if err := readExact(start, buf[:n]); err != nil {
			return err
		}
		if end == size && buf[n-1] == '\n' {
			if usedSeek {
				if seeker, ok := s.w.(io.Seeker); ok {
					if _, err := seeker.Seek(size, io.SeekStart); err != nil {
						return fmt.Errorf("seek quarantine output to end %d: %w", size, err)
					}
				}
			}
			return nil
		}
		if idx := bytes.LastIndexByte(buf[:n], '\n'); idx >= 0 {
			lineStart = start + int64(idx) + 1
			if end == size {
				singleChunkTail = slices.Clone(buf[idx+1 : n])
			}
			break
		}
		if end == size && start == 0 {
			singleChunkTail = slices.Clone(buf[:n])
		}
		end = start
	}

	if tailLen := size - lineStart; tailLen > 0 {
		var sc *chunkLineScanner
		if singleChunkTail != nil {
			sc = &chunkLineScanner{
				size: int64(len(singleChunkTail)),
				buf:  singleChunkTail,
				n:    len(singleChunkTail),
			}
		} else {
			sc = newChunkLineScanner(readExact, lineStart, size)
		}
		valid, _, scanErr := scanJSONObjectLine(sc)
		if scanErr != nil {
			return scanErr
		}
		if valid {
			s.needsNewline = true
			if seeker, ok := s.w.(io.Seeker); ok {
				if _, err := seeker.Seek(size, io.SeekStart); err != nil {
					return fmt.Errorf("seek quarantine output after valid trailing line to %d: %w", size, err)
				}
			}
			return nil
		}
	}

	if err := truncateWriter(trunc, s.w, lineStart); err != nil {
		return fmt.Errorf("truncate incomplete trailing quarantine line to %d: %w", lineStart, err)
	}
	if seeker, ok := s.w.(io.Seeker); ok {
		if _, err := seeker.Seek(lineStart, io.SeekStart); err != nil {
			return fmt.Errorf("seek after truncating incomplete trailing quarantine line to %d: %w", lineStart, err)
		}
	}
	return nil
}

func readFullAt(ra io.ReaderAt, dst []byte, offset int64) error {
	for len(dst) > 0 {
		n, err := ra.ReadAt(dst, offset)
		dst = dst[n:]
		offset += int64(n)
		if err != nil {
			if len(dst) == 0 && errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
	return nil
}

func (s *JSONWriterSink) writeEnvelope(signal string, rawOTLP []byte) error {
	env := struct {
		Signal string          `json:"signal"`
		OTLP   json.RawMessage `json:"otlp"`
	}{
		Signal: signal,
		OTLP:   json.RawMessage(bytes.TrimSpace(rawOTLP)),
	}
	line, err := json.Marshal(env)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	s.mu.Lock()
	defer s.mu.Unlock()
	payload := line
	if s.needsNewline {
		payload = make([]byte, 1+len(line))
		payload[0] = '\n'
		copy(payload[1:], line)
	}
	var (
		trunc     fileTruncater
		startSize int64
		canReset  bool
	)
	if t, ok := s.w.(fileTruncater); ok {
		if st, hasStat := s.w.(interface{ Stat() (fs.FileInfo, error) }); hasStat {
			if fi, statErr := st.Stat(); statErr == nil && fi.Mode().IsRegular() {
				trunc = t
				startSize = fi.Size()
				canReset = true
			}
		} else if seeker, hasSeek := s.w.(io.Seeker); hasSeek {
			if cur, curErr := seeker.Seek(0, io.SeekCurrent); curErr == nil && cur >= 0 {
				if end, endErr := seeker.Seek(0, io.SeekEnd); endErr == nil {
					if cur == end {
						trunc = t
						startSize = cur
						canReset = true
					} else {
						_, _ = seeker.Seek(cur, io.SeekStart)
					}
				} else {
					_, _ = seeker.Seek(cur, io.SeekStart)
				}
			}
		}
	}
	n, err := s.w.Write(payload)
	if err == nil && n < len(payload) {
		err = io.ErrShortWrite
	}
	if err != nil {
		if canReset {
			if truncErr := truncateWriter(trunc, s.w, startSize); truncErr != nil {
				return fmt.Errorf("%w (rollback truncate to %d bytes also failed: %w)", err, startSize, truncErr)
			}
			if seeker, hasSeek := s.w.(io.Seeker); hasSeek {
				if _, seekErr := seeker.Seek(startSize, io.SeekStart); seekErr != nil {
					return fmt.Errorf("%w (rollback seek to %d bytes also failed: %w)", err, startSize, seekErr)
				}
			}
		}
		return err
	}
	s.needsNewline = false
	return nil
}

// Sync flushes the underlying writer to stable storage when it supports
// Sync, as *os.File does. A checkpointed run calls it before recording
// progress, so a crash cannot leave the checkpoint ahead of the output. A
// writer that cannot be synced at all, such as a pipe, is not an error.
func (s *JSONWriterSink) Sync() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	sy, ok := s.w.(syncer)
	if !ok {
		return nil
	}
	if st, ok := s.w.(interface{ Stat() (fs.FileInfo, error) }); ok {
		fi, err := st.Stat()
		if err != nil {
			return err
		}
		if !fi.Mode().IsRegular() {
			return nil
		}
	}
	if err := sy.Sync(); err != nil && !ignorableSyncError(err) {
		return err
	}
	return nil
}

type nopSink struct{}

// NewNopSink returns a Sink that discards all replayed batches (for dry runs).
func NewNopSink() Sink { return nopSink{} }

func (nopSink) ExportTraces(context.Context, ptrace.Traces) error    { return nil }
func (nopSink) ExportLogs(context.Context, plog.Logs) error          { return nil }
func (nopSink) ExportMetrics(context.Context, pmetric.Metrics) error { return nil }

// MemorySink records replayed traces, logs, and metrics batches in memory for tests.
type MemorySink struct {
	mu      sync.Mutex
	Traces  []ptrace.Traces
	Logs    []plog.Logs
	Metrics []pmetric.Metrics
}

// NewMemorySink returns an empty MemorySink.
func NewMemorySink() *MemorySink { return &MemorySink{} }

// ExportTraces appends a copy of td to s.Traces.
func (s *MemorySink) ExportTraces(_ context.Context, td ptrace.Traces) error {
	cp := ptrace.NewTraces()
	td.CopyTo(cp)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Traces = append(s.Traces, cp)
	return nil
}

// ExportLogs appends a copy of ld to s.Logs.
func (s *MemorySink) ExportLogs(_ context.Context, ld plog.Logs) error {
	cp := plog.NewLogs()
	ld.CopyTo(cp)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Logs = append(s.Logs, cp)
	return nil
}

// ExportMetrics appends a copy of md to s.Metrics.
func (s *MemorySink) ExportMetrics(_ context.Context, md pmetric.Metrics) error {
	cp := pmetric.NewMetrics()
	md.CopyTo(cp)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Metrics = append(s.Metrics, cp)
	return nil
}

// GCSObjectFetcherOptions configures limits on GCS payload downloads performed
// by NewGCSObjectFetcherWithOptions. Zero fields select the package defaults
// (DefaultGCSObjectMaxBytes and DefaultGCSObjectFetchTimeout).
type GCSObjectFetcherOptions struct {
	// MaxObjectBytes bounds the maximum response body size accepted from GCS.
	// Zero defaults to DefaultGCSObjectMaxBytes (64 MiB). Negative values and
	// math.MaxInt64 are rejected.
	MaxObjectBytes int64
	// FetchTimeout bounds the per-object GCS request and body read duration
	// (or any shorter deadline on the caller's context). Zero defaults to
	// DefaultGCSObjectFetchTimeout (60s). Negative values are rejected.
	FetchTimeout time.Duration
}

// NewGCSObjectFetcher returns an ObjectFetcher that downloads gs://bucket/object
// URIs over the Google Cloud Storage JSON media API, plus a cleanup function.
//
// Each object download is bounded by DefaultGCSObjectFetchTimeout (60s, or any
// shorter deadline on the caller's context) and DefaultGCSObjectMaxBytes
// (64 MiB). Objects exceeding the size limit or hitting the per-object fetch
// timeout return a non-permanent error so checkpointed replays stop without
// advancing past recoverable records; use NewGCSObjectFetcherWithOptions (or
// -gcs-max-object-bytes and -gcs-fetch-timeout) to raise those limits.
func NewGCSObjectFetcher(ctx context.Context, opts ...option.ClientOption) (ObjectFetcher, func(), error) {
	return NewGCSObjectFetcherWithOptions(ctx, GCSObjectFetcherOptions{}, opts...)
}

// NewGCSObjectFetcherWithOptions returns an ObjectFetcher that downloads
// gs://bucket/object URIs over the Google Cloud Storage JSON media API with the
// configured size and timeout limits, plus a cleanup function.
//
// Zero fields in fetchOpts select DefaultGCSObjectMaxBytes and
// DefaultGCSObjectFetchTimeout. Negative values and MaxObjectBytes ==
// math.MaxInt64 are rejected. Objects exceeding MaxObjectBytes or hitting
// FetchTimeout fail with a non-permanent error so checkpointed replays can
// resume after raising those limits; malformed gs:// URIs and HTTP 404/410
// responses fail with a *PermanentError.
func NewGCSObjectFetcherWithOptions(
	ctx context.Context,
	fetchOpts GCSObjectFetcherOptions,
	clientOpts ...option.ClientOption,
) (ObjectFetcher, func(), error) {
	if fetchOpts.MaxObjectBytes < 0 || fetchOpts.MaxObjectBytes == math.MaxInt64 {
		return nil, nil, fmt.Errorf("invalid GCS max object bytes %d: want a positive value less than math.MaxInt64 (or 0 for default)", fetchOpts.MaxObjectBytes)
	}
	if fetchOpts.FetchTimeout < 0 {
		return nil, nil, fmt.Errorf("invalid GCS fetch timeout %s: want a non-negative duration (0 for default)", fetchOpts.FetchTimeout)
	}
	maxBytes := fetchOpts.MaxObjectBytes
	if maxBytes == 0 {
		maxBytes = DefaultGCSObjectMaxBytes
	}
	fetchTimeout := fetchOpts.FetchTimeout
	if fetchTimeout == 0 {
		fetchTimeout = DefaultGCSObjectFetchTimeout
	}
	return newGCSObjectFetcherWithLimits(
		ctx,
		maxBytes,
		fetchTimeout,
		defaultGCSObjectErrorDrainBytes,
		defaultGCSObjectErrorDrainTimeout,
		clientOpts...,
	)
}

func newGCSObjectFetcherWithLimits(
	ctx context.Context,
	maxBytes int64,
	fetchTimeout time.Duration,
	errorDrainBytes int64,
	errorDrainTimeout time.Duration,
	opts ...option.ClientOption,
) (ObjectFetcher, func(), error) {
	if maxBytes <= 0 || maxBytes == math.MaxInt64 {
		maxBytes = DefaultGCSObjectMaxBytes
	}
	if fetchTimeout <= 0 {
		fetchTimeout = DefaultGCSObjectFetchTimeout
	}
	if errorDrainBytes <= 0 || errorDrainBytes == math.MaxInt64 {
		errorDrainBytes = defaultGCSObjectErrorDrainBytes
	}
	if errorDrainTimeout <= 0 {
		errorDrainTimeout = defaultGCSObjectErrorDrainTimeout
	}
	allOpts := make([]option.ClientOption, 0, len(opts)+1)
	allOpts = append(allOpts, option.WithUserAgent(clientinfo.Agent(clientinfo.ReplayToken, "")))
	allOpts = append(allOpts, opts...)
	client, endpoint, cleanup, err := googlehttp.NewClient(ctx, []string{gcsReadOnlyScope}, allOpts...)
	if err != nil {
		return nil, nil, fmt.Errorf("creating GCS HTTP client: %w", err)
	}
	base := strings.TrimRight(endpoint, "/")
	if base == "" {
		base = defaultGCSBaseURL(allOpts)
	} else if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		base = "https://" + base
	}

	fetcher := func(reqCtx context.Context, uri string) ([]byte, error) {
		if reqCtx == nil {
			return nil, errors.New("GCS download requires a non-nil context")
		}
		bucket, object, generation, perr := parseGSURI(uri)
		if perr != nil {
			return nil, &PermanentError{Err: perr}
		}
		downloadURL := fmt.Sprintf(
			"%s/storage/v1/b/%s/o/%s?alt=media",
			base,
			url.PathEscape(bucket),
			url.PathEscape(object),
		)
		if generation != "" {
			downloadURL += "&generation=" + url.QueryEscape(generation)
		}
		fetchCtx, cancel := context.WithTimeout(reqCtx, fetchTimeout)
		defer cancel()
		wrapDownloadErr := func(err error) error {
			if errors.Is(reqCtx.Err(), context.DeadlineExceeded) {
				if errors.Is(err, context.DeadlineExceeded) {
					return fmt.Errorf("GCS download %q timed out: %w", uri, err)
				}
				return fmt.Errorf("GCS download %q timed out: %w (%w)", uri, reqCtx.Err(), err)
			}
			if reqCtx.Err() == nil && errors.Is(fetchCtx.Err(), context.DeadlineExceeded) {
				if errors.Is(err, context.DeadlineExceeded) {
					return fmt.Errorf("GCS download %q timed out after %s; raise -gcs-fetch-timeout for slower downloads: %w", uri, fetchTimeout, err)
				}
				return fmt.Errorf("GCS download %q timed out after %s; raise -gcs-fetch-timeout for slower downloads: %w (%w)", uri, fetchTimeout, fetchCtx.Err(), err)
			}
			return fmt.Errorf("GCS download %q failed: %w", uri, err)
		}
		req, rerr := http.NewRequestWithContext(fetchCtx, http.MethodGet, downloadURL, nil)
		if rerr != nil {
			return nil, fmt.Errorf("GCS download %q failed: %w", uri, rerr)
		}
		resp, derr := client.Do(req)
		if derr != nil {
			return nil, wrapDownloadErr(derr)
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			if resp.ContentLength <= errorDrainBytes {
				drainTimer := time.AfterFunc(errorDrainTimeout, cancel)
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, errorDrainBytes+1))
				drainTimer.Stop()
			}
			err := fmt.Errorf("GCS download %q returned HTTP %d", uri, resp.StatusCode)
			if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
				// The object is gone (for example, expired by a lifecycle
				// rule); no retry can bring it back.
				return nil, &PermanentError{Err: err}
			}
			return nil, err
		}
		if resp.ContentLength > maxBytes {
			return nil, fmt.Errorf(
				"GCS download %q exceeds maximum size of %d bytes (Content-Length %d); raise -gcs-max-object-bytes to replay larger objects",
				uri,
				maxBytes,
				resp.ContentLength,
			)
		}
		data, rerr := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
		if rerr != nil {
			return nil, wrapDownloadErr(rerr)
		}
		if int64(len(data)) > maxBytes {
			return nil, fmt.Errorf(
				"GCS download %q exceeds maximum size of %d bytes; raise -gcs-max-object-bytes to replay larger objects",
				uri,
				maxBytes,
			)
		}
		return data, nil
	}
	return fetcher, cleanup, nil
}

func parseGSURI(uri string) (bucket, object, generation string, err error) {
	if !strings.HasPrefix(uri, "gs://") {
		return "", "", "", fmt.Errorf("unsupported URI scheme in %q (expected gs://)", uri)
	}
	rest := strings.TrimPrefix(uri, "gs://")
	var rawQuery string
	if pathPart, q, hasQuery := strings.Cut(rest, "?"); hasQuery {
		rest = pathPart
		rawQuery = q
	}
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 || slash == len(rest)-1 {
		return "", "", "", fmt.Errorf("invalid gs:// URI %q", uri)
	}
	if rawQuery != "" {
		vals, qerr := url.ParseQuery(rawQuery)
		if qerr != nil {
			return "", "", "", fmt.Errorf("invalid query in gs:// URI %q: %w", uri, qerr)
		}
		generation = strings.TrimSpace(vals.Get("generation"))
	}
	return rest[:slash], rest[slash+1:], generation, nil
}

func defaultGCSBaseURL(opts []option.ClientOption) string {
	var universe string
	for _, opt := range opts {
		if rt := reflect.TypeOf(opt); rt != nil && rt.Name() == "withUniverseDomain" {
			if u := strings.TrimSpace(reflect.ValueOf(opt).String()); u != "" {
				universe = u
			}
		}
	}
	if universe == "" {
		universe = strings.TrimSpace(os.Getenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN"))
	}
	if universe != "" && !strings.EqualFold(universe, "googleapis.com") {
		return "https://storage." + strings.ToLower(universe)
	}
	return defaultGCSEndpoint
}
