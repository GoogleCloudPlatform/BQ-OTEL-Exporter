// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

// Package backfill appends historical OTLP JSON archives held in Cloud
// Storage to the exporter's BigQuery tables.
//
// Every object under a gs:// prefix whose name ends in .jsonl or .jsonl.gz is
// read line by line. Each line is one OTLP/JSON export request, the format
// the Collector's file exporter writes: {"resourceSpans": [...]},
// {"resourceLogs": [...]}, or {"resourceMetrics": [...]}. Compression is
// detected from the gzip magic number rather than from the name, so an object
// that Cloud Storage serves decompressed (one stored with Content-Encoding:
// gzip) reads correctly too.
//
// Records go through the exporter's own pipeline: redaction as step 0, then
// the internal/transform row builders with the default structural limits,
// then the protobuf encoder for the compiled table schema, then the Storage
// Write API _default stream through internal/bigquery. Rows keep the times
// the telemetry carries. Spans partition on start_time and logs and metrics
// on timestamp, so a backfill writes into the historical partitions those
// times select; receive_time records when the backfill appended the row. A
// log record with neither an event time nor an observed time falls back to
// the receive time, as it does in the exporter.
//
// Three consequences follow. A table's partition_expiration_days applies:
// rows older than the expiration fall in partitions that have already
// expired, and BigQuery does not keep them, so check the expiration before
// backfilling older data. Delivery is at-least-once: an append whose
// acknowledgement was lost is sent again, and running a backfill again
// appends its rows again. The shipped _dedup views collapse those copies,
// because span identity and the log and metric fingerprints come from the
// telemetry, not from when it was appended. Finally, the destination tables
// must already exist; bq-otel-validate checks them.
//
// A dry run (Config.DryRun) previews a backfill without performing it. It
// lists and reads the same objects and takes every record through the same
// redaction, row building, and row encoding, then reports per signal the
// rows a real run would append and the records it would reject. It creates
// no Storage Write API client, opens no stream, and appends nothing, so it
// needs no BigQuery credentials or permissions. What only the service can
// decide is beyond it: a missing table, a schema mismatch, a missing
// permission, or a row the service refuses.
package backfill // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/backfill"

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"cloud.google.com/go/auth/credentials"
	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"cloud.google.com/go/bigquery/storage/managedwriter"
	"go.opentelemetry.io/collector/config/configopaque"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	bigqueryapi "google.golang.org/api/bigquery/v2"
	"google.golang.org/api/option"

	bqi "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/clientinfo"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/googlehttp"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/redact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

// Values for Config.Signal.
const (
	SignalTraces  = "traces"
	SignalLogs    = "logs"
	SignalMetrics = "metrics"
	// SignalAuto appends every signal found, line by line.
	SignalAuto = "auto"
)

// Defaults for the zero values of Config fields.
const (
	DefaultTracesTable     = "otel_spans"
	DefaultLogsTable       = "otel_logs"
	DefaultMetricsTable    = "otel_metrics"
	DefaultBatchSize       = 500
	DefaultMaxWorkers      = 4
	DefaultStreamPoolSize  = 1
	MaxStreamPoolSize      = 16
	DefaultMaxLineBytes    = 64 << 20
	DefaultMaxAttempts     = 5
	DefaultRetryBackoff    = time.Second
	DefaultRetryMaxBackoff = 30 * time.Second
)

// Write settings. They are the exporter's defaults; MaxRowBytes is the
// encoded size above which the exporter drops a row.
const (
	maxRowBytes         = 1 << 20
	maxRequestBytes     = 8 << 20
	maxInflightRequests = 8
	maxInflightBytes    = 64 << 20
	writeTraceID        = clientinfo.BackfillToken

	gcsReadOnlyScope   = "https://www.googleapis.com/auth/devstorage.read_only"
	defaultGCSEndpoint = "https://storage.googleapis.com"

	// defaultSinkCloseTimeout bounds the deferred Storage Write API writer-close
	// phase returned by openSinks (run after worker shutdown completes) so a
	// stalled close cannot hang process teardown indefinitely.
	defaultSinkCloseTimeout = 30 * time.Second

	// defaultGCSListMaxResponseBytes caps one Cloud Storage object-list JSON
	// page so a malformed or hostile response cannot exhaust memory.
	defaultGCSListMaxResponseBytes = 16 << 20

	// defaultGCSListPageTimeout bounds each Cloud Storage object-list page HTTP
	// attempt (headers plus error-body read inside getWithAttemptTimeout, or
	// headers plus the single-attempt 2xx body read in listPage). Scoping it per
	// attempt in List lets high retry counts complete across backoff sleeps
	// without hiding the last completed HTTP error behind a shared page
	// deadline, while streaming Open downloads remain governed by the caller's
	// context once response headers arrive.
	defaultGCSListPageTimeout = 60 * time.Second

	// defaultGCSOpenResponseHeaderTimeout bounds how long each Cloud Storage
	// object Open attempt waits for response headers (and any non-2xx error
	// body) before aborting the attempt and retrying. Once 2xx response headers
	// arrive, streaming body reads remain governed by the caller's context.
	defaultGCSOpenResponseHeaderTimeout = 60 * time.Second

	// maxListedFailures caps Report.Failures; Report.FailureCount keeps
	// the total.
	maxListedFailures = 100
)

// allSignals fixes the order signals are flushed and reported in.
var allSignals = []string{SignalTraces, SignalLogs, SignalMetrics}

// Config configures one backfill run.
type Config struct {
	// Source is the gs://bucket/prefix whose .jsonl and .jsonl.gz objects
	// are appended. As in Cloud Storage listings, the prefix matches names
	// that start with it, so end it with "/" to select one folder.
	Source string
	// Project and Dataset name the destination dataset.
	Project string
	Dataset string
	// Signal selects what is appended: SignalTraces, SignalLogs,
	// SignalMetrics, or SignalAuto (the default) for all three. Lines of a
	// signal that is not selected are counted and skipped.
	Signal string
	// TracesTable, LogsTable, and MetricsTable name the destination tables.
	// Empty means the exporter's defaults.
	TracesTable  string
	LogsTable    string
	MetricsTable string
	// BatchSize caps the rows in one append. Zero means DefaultBatchSize.
	BatchSize int
	// MaxWorkers is how many objects are read and appended at once. Zero
	// means DefaultMaxWorkers.
	MaxWorkers int
	// StreamPoolSize sets the number of default-stream ManagedStream slots
	// opened per destination table (1..16). Zero means DefaultStreamPoolSize.
	StreamPoolSize int
	// DryRun previews the run instead of performing it: the archive is
	// listed, read, redacted, and transformed as usual, and the report
	// counts per signal the rows a real run would append and the records
	// it would reject, but no Storage Write API client is created and
	// nothing is appended. WriteClientOptions is not used, so a dry run
	// needs no BigQuery credentials.
	DryRun bool
	// CheckpointFile, when non-empty, points to an append-only JSONL
	// checkpoint ledger recording completed GCS object names for this run's
	// scope. Restarted runs skip objects already recorded in the ledger and
	// append each newly completed object (only when the object finished with
	// zero failures). Under DryRun, an existing checkpoint file is read to
	// skip already completed objects, and the file is never created or
	// modified.
	CheckpointFile string
	// StartTime, when non-nil, keeps only telemetry records whose effective
	// timestamp is >= *StartTime.
	StartTime *time.Time
	// EndTime, when non-nil, keeps only telemetry records whose effective
	// timestamp is < *EndTime.
	EndTime *time.Time
	// Limits overrides the structural transform limits applied before
	// serialization (the exporter's limits.*). Nil means
	// transform.DefaultLimits().
	Limits *transform.Limits
	// SynthesizeInsertID overrides the exporter's logs.synthesize_insert_id
	// setting. Nil defaults to true, matching the exporter default.
	SynthesizeInsertID *bool

	// Redact enables client-side redaction (the exporter's
	// redaction.enabled, which defaults to false). Like the live exporter,
	// Redact is authoritative: when Redact is false, redaction stays
	// disabled even if other redaction fields (such as MaskReplacement or
	// BlockedKeys copied from a deployment config) are populated.
	//
	// BlockedKeys are attribute keys masked in addition to
	// redact.DefaultBlockedKeys (unless DisableDefaultKeys is true),
	// matched case-insensitively; '*' is a glob.
	// DisableDefaultKeys disables redact.DefaultBlockedKeys so only
	// BlockedKeys apply (the exporter's redaction.disable_default_keys).
	// BlockedValuePatterns are RE2 expressions whose matches are masked
	// inside string values, MaskReplacement is the replacement text
	// (defaulting to redact.DefaultMaskReplacement), and RedactLogBody
	// applies value patterns to log bodies. PseudonymizeKeys are attribute
	// keys whose whole value is replaced by an HMAC-SHA256 pseudonym under
	// HMACKey (at least 16 bytes) instead of MaskReplacement, labeled with
	// HMACKeyID when it is set (the exporter's redaction.pseudonymize_keys,
	// redaction.hmac_key, and redaction.hmac_key_id). ParseJSONStrings,
	// MaxJSONParseBytes, and MaxJSONParseDepth mirror the exporter's
	// redaction.parse_json_strings, redaction.max_json_parse_bytes, and
	// redaction.max_json_parse_depth settings for bounded JSON-string
	// scrubbing. Use the deployment's redaction settings, including its key,
	// so backfilled rows look like exported ones and their pseudonyms join
	// with exported ones.
	Redact               bool
	BlockedKeys          []string
	DisableDefaultKeys   bool
	BlockedValuePatterns []string
	MaskReplacement      string
	RedactLogBody        bool
	HMACKey              configopaque.String
	HMACKeyID            string
	PseudonymizeKeys     []string
	ParseJSONStrings     bool
	MaxJSONParseBytes    int
	MaxJSONParseDepth    int
	// LogNameAttribute and InsertIDAttribute are the exporter's
	// logs.log_name_attribute and logs.insert_id_attribute. Use the
	// deployment's values so backfilled logs get the same identity.
	LogNameAttribute  string
	InsertIDAttribute string

	// MaxLineBytes bounds one line; a longer line is reported and skipped.
	// Zero means DefaultMaxLineBytes.
	MaxLineBytes int
	// MaxAttempts bounds the attempts at one append and at one Cloud
	// Storage request. Zero means DefaultMaxAttempts.
	MaxAttempts int
	// RetryBackoff is the first wait between attempts. It doubles up to
	// RetryMaxBackoff. Zero means the defaults.
	RetryBackoff    time.Duration
	RetryMaxBackoff time.Duration

	// Store reads the archive. Nil means Cloud Storage through its JSON
	// API, configured by StorageClientOptions; with no options it uses
	// Application Default Credentials.
	Store                ObjectStore
	StorageClientOptions []option.ClientOption
	// WriteClientOptions configure the Storage Write API client. Nil uses
	// Application Default Credentials.
	WriteClientOptions []option.ClientOption

	// OnObject, when set, is called as each object finishes, whether read
	// to the end or stopped early. Calls are serialized.
	OnObject func(ObjectResult)
	// OnWarning, when set, receives startup warnings such as redaction and
	// log-identity fallback collisions.
	OnWarning func(string)
	// Now supplies the receive time stamped on every row. Nil means
	// time.Now.
	Now func() time.Time
}

// ParseSource splits a gs://bucket/prefix URL. An empty prefix selects the
// whole bucket.
func ParseSource(source string) (bucket, prefix string, err error) {
	rest, ok := strings.CutPrefix(source, "gs://")
	if !ok {
		return "", "", fmt.Errorf("source %q: want gs://bucket/prefix", source)
	}
	bucket, prefix, _ = strings.Cut(rest, "/")
	if bucket == "" {
		return "", "", fmt.Errorf("source %q names no bucket", source)
	}
	return bucket, prefix, nil
}

// Validate reports the first problem with c. It leaves c unchanged.
func (c Config) Validate() error {
	return c.normalize()
}

func (c *Config) normalize() error {
	if _, _, err := ParseSource(c.Source); err != nil {
		return err
	}
	if c.Project == "" {
		return errors.New("project is required")
	}
	if c.Dataset == "" {
		return errors.New("dataset is required")
	}
	switch c.Signal {
	case "":
		c.Signal = SignalAuto
	case SignalTraces, SignalLogs, SignalMetrics, SignalAuto:
	default:
		return fmt.Errorf("signal %q: want traces, logs, metrics, or auto", c.Signal)
	}
	for _, t := range []struct {
		field *string
		def   string
	}{
		{&c.TracesTable, DefaultTracesTable},
		{&c.LogsTable, DefaultLogsTable},
		{&c.MetricsTable, DefaultMetricsTable},
	} {
		if *t.field == "" {
			*t.field = t.def
		}
	}
	for _, n := range []struct {
		name  string
		field *int
		def   int
	}{
		{"batch size", &c.BatchSize, DefaultBatchSize},
		{"max workers", &c.MaxWorkers, DefaultMaxWorkers},
		{"max line bytes", &c.MaxLineBytes, DefaultMaxLineBytes},
		{"max attempts", &c.MaxAttempts, DefaultMaxAttempts},
	} {
		switch {
		case *n.field == 0:
			*n.field = n.def
		case *n.field < 0:
			return fmt.Errorf("%s must be positive, got %d", n.name, *n.field)
		}
	}
	switch {
	case c.StreamPoolSize == 0:
		c.StreamPoolSize = DefaultStreamPoolSize
	case c.StreamPoolSize < 1 || c.StreamPoolSize > MaxStreamPoolSize:
		return fmt.Errorf("stream_pool_size %d must be between 1 and %d", c.StreamPoolSize, MaxStreamPoolSize)
	}
	for _, d := range []struct {
		name  string
		field *time.Duration
		def   time.Duration
	}{
		{"retry backoff", &c.RetryBackoff, DefaultRetryBackoff},
		{"retry max backoff", &c.RetryMaxBackoff, DefaultRetryMaxBackoff},
	} {
		switch {
		case *d.field == 0:
			*d.field = d.def
		case *d.field < 0:
			return fmt.Errorf("%s must be positive, got %v", d.name, *d.field)
		}
	}
	if c.RetryMaxBackoff < c.RetryBackoff {
		c.RetryMaxBackoff = c.RetryBackoff
	}
	if err := validateCheckpointPath(c.CheckpointFile); err != nil {
		return err
	}
	if c.StartTime != nil && c.EndTime != nil && !c.StartTime.Before(*c.EndTime) {
		return fmt.Errorf("start_time (%s) must be before end_time (%s)",
			c.StartTime.UTC().Format(time.RFC3339Nano), c.EndTime.UTC().Format(time.RFC3339Nano))
	}
	if c.Limits != nil {
		if err := c.Limits.Validate(); err != nil {
			return err
		}
	}
	if _, err := c.redactor(); err != nil {
		return fmt.Errorf("redaction: %w", err)
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return nil
}

func (c *Config) redactor() (*redact.Redactor, error) {
	if _, err := redact.CompilePatterns(c.BlockedValuePatterns); err != nil {
		return nil, err
	}
	for i, k := range c.BlockedKeys {
		if strings.TrimSpace(k) == "" {
			return nil, fmt.Errorf("blocked_keys[%d] is empty", i)
		}
	}
	for i, k := range c.PseudonymizeKeys {
		if strings.TrimSpace(k) == "" {
			return nil, fmt.Errorf("pseudonymize_keys[%d] is empty", i)
		}
	}
	// These errors, like those of redact.New, never include the key.
	if c.HMACKeyID != "" && !redact.ValidHMACKeyID(c.HMACKeyID) {
		return nil, errors.New("hmac_key_id must be 1 to 32 ASCII letters, digits, '_', or '-'")
	}
	if c.HMACKey != "" && len(c.HMACKey) < redact.MinHMACKeyBytes {
		return nil, fmt.Errorf("hmac_key must be at least %d bytes", redact.MinHMACKeyBytes)
	}
	if redact.HMACKeyMalformed(string(c.HMACKey)) {
		return nil, errors.New("hmac_key must not contain NUL bytes or start or end with whitespace")
	}
	if c.MaxJSONParseBytes < 0 || c.MaxJSONParseBytes > redact.MaxAllowedJSONParseBytes {
		return nil, fmt.Errorf("max_json_parse_bytes must be between 0 and %d (got %d)",
			redact.MaxAllowedJSONParseBytes, c.MaxJSONParseBytes)
	}
	if c.MaxJSONParseDepth < 0 || c.MaxJSONParseDepth > redact.MaxAllowedJSONParseDepth {
		return nil, fmt.Errorf("max_json_parse_depth must be between 0 and %d (got %d)",
			redact.MaxAllowedJSONParseDepth, c.MaxJSONParseDepth)
	}
	if !c.Redact {
		return nil, nil
	}
	var keys []string
	if !c.DisableDefaultKeys {
		keys = append(keys, redact.DefaultBlockedKeys()...)
	}
	keys = append(keys, c.BlockedKeys...)
	if len(keys) == 0 && len(c.BlockedValuePatterns) == 0 && len(c.PseudonymizeKeys) == 0 {
		return nil, errors.New("redact is enabled but disable_default_keys leaves no blocked_keys and no blocked_value_patterns, and pseudonymize_keys is empty")
	}
	mask := c.MaskReplacement
	if mask == "" {
		mask = redact.DefaultMaskReplacement
	}
	var maxNestingDepth int
	if c.Limits != nil {
		maxNestingDepth = c.Limits.MaxNestingDepth
	}
	// redact.New also refuses pseudonymize_keys without a long enough
	// hmac_key and a pseudonymize entry that overlaps the blocked list.
	rd, err := redact.New(redact.Config{
		BlockedKeys:          keys,
		BlockedValuePatterns: c.BlockedValuePatterns,
		MaskReplacement:      mask,
		RedactLogBody:        c.RedactLogBody,
		MaxNestingDepth:      maxNestingDepth,
		HMACKey:              string(c.HMACKey),
		HMACKeyID:            c.HMACKeyID,
		PseudonymizeKeys:     c.PseudonymizeKeys,
		ParseJSONStrings:     c.ParseJSONStrings,
		MaxJSONParseBytes:    c.MaxJSONParseBytes,
		MaxJSONParseDepth:    c.MaxJSONParseDepth,
	})
	if err != nil {
		return nil, err
	}
	// A masked log identity attribute would give every record the same
	// insert_id or log_name, and a pseudonymized one would stop matching the
	// upstream value and change with hmac_key, so refuse both, as the
	// exporter does.
	for _, item := range []struct{ field, key string }{
		{"insert_id_attribute", c.InsertIDAttribute},
		{"log_name_attribute", c.LogNameAttribute},
	} {
		switch {
		case item.key == "":
		case rd.KeyBlocked(item.key):
			return nil, fmt.Errorf("%s %q matches a blocked redaction key (built-in or blocked_keys) and would be masked on every record", item.field, item.key)
		case rd.KeyPseudonymized(item.key):
			return nil, fmt.Errorf("%s %q matches pseudonymize_keys and would be replaced by a pseudonym on every record", item.field, item.key)
		}
	}
	return rd, nil
}

// fallbackWarning is the OnWarning text for a fallback collision. It names
// an attribute list only when the list has entries.
func fallbackWarning(c transform.RedactionFallbackCollision) string {
	var lists []string
	if len(c.MatchedAttributes) > 0 {
		lists = append(lists, "matched_attributes="+strings.Join(c.MatchedAttributes, ","))
	}
	if len(c.PseudonymizedAttributes) > 0 {
		lists = append(lists, "pseudonymized_attributes="+strings.Join(c.PseudonymizedAttributes, ","))
	}
	if len(lists) == 0 {
		return c.Message()
	}
	return fmt.Sprintf("%s (%s)", c.Message(), strings.Join(lists, " "))
}

func (c *Config) signals() []string {
	if c.Signal == SignalAuto {
		return allSignals
	}
	return []string{c.Signal}
}

func (c *Config) table(signal string) string {
	switch signal {
	case SignalTraces:
		return c.TracesTable
	case SignalLogs:
		return c.LogsTable
	default:
		return c.MetricsTable
	}
}

func tableSchema(signal string) (*storagepb.TableSchema, string) {
	return tableSchemaForContract(signal, schema.ContractV1)
}

func tableSchemaForContract(signal string, contract schema.Contract) (*storagepb.TableSchema, string) {
	switch signal {
	case SignalTraces:
		return schema.SpansTableSchemaForContract(contract), schema.SignalSpans
	case SignalLogs:
		return schema.LogsTableSchemaForContract(contract), schema.SignalLogs
	default:
		return schema.MetricsTableSchemaForContract(contract), schema.SignalMetrics
	}
}

func (c *Config) tableContract() schema.Contract {
	if c != nil && c.Limits != nil && c.Limits.OnOversize == transform.OnOversizeTruncate {
		return schema.ContractV1_1
	}
	return schema.ContractV1
}

func recordUnit(signal string) string {
	switch signal {
	case SignalTraces:
		return "spans"
	case SignalLogs:
		return "log records"
	default:
		return "data points"
	}
}

// Object is one archive object.
type Object struct {
	Name string
	// Generation pins the version read, so an object overwritten during
	// the run is read as it was listed. Empty reads the live version.
	Generation string
	Size       int64
}

// ObjectStore lists and reads archive objects.
type ObjectStore interface {
	// List calls fn for every object whose name starts with prefix, in
	// name order, and stops at the first error fn returns.
	List(ctx context.Context, bucket, prefix string, fn func(Object) error) error
	// Open returns the object's bytes as served, compressed or not.
	Open(ctx context.Context, bucket string, obj Object) (io.ReadCloser, error)
}

// Report summarizes a run.
type Report struct {
	Source  string `json:"source"`
	Project string `json:"project"`
	Dataset string `json:"dataset"`
	// DryRun marks the report of a dry run (Config.DryRun): nothing was
	// appended, and each signal's WouldAppend says what a real run would
	// append.
	DryRun bool `json:"dry_run,omitempty"`
	// Objects counts the .jsonl and .jsonl.gz objects found,
	// SkippedCheckpointed counts archive objects skipped because they were
	// already recorded in Config.CheckpointFile, and Skipped counts the
	// other (non-archive) objects under the prefix. FailedObjects counts
	// objects with at least one failure.
	Objects             int `json:"objects"`
	SkippedCheckpointed int `json:"skipped_checkpointed,omitempty"`
	Skipped             int `json:"skipped"`
	FailedObjects       int `json:"failed_objects"`
	// Lines counts the non-blank lines read. MalformedLines counts those
	// that were not an OTLP JSON export request, and OtherSignalLines
	// those of a signal Config.Signal did not select.
	Lines            int64 `json:"lines"`
	MalformedLines   int64 `json:"malformed_lines"`
	OtherSignalLines int64 `json:"other_signal_lines"`
	// Signals has one entry per selected signal.
	Signals []SignalReport `json:"signals"`
	// Failures lists the first problems found, in the order found.
	// FailureCount counts all of them.
	Failures     []Failure `json:"failures"`
	FailureCount int       `json:"failure_count"`
	// Error is why the run stopped before reading every object, if it
	// did. Run returns the same error.
	Error string `json:"error,omitempty"`
}

// SignalReport counts one signal's records.
type SignalReport struct {
	Signal string `json:"signal"`
	Table  string `json:"table"`
	// Records counts the spans, log records, or metric data points read.
	Records int64 `json:"records"`
	// Filtered counts records excluded by Config.StartTime / Config.EndTime
	// before transformation and append.
	Filtered int64 `json:"filtered,omitempty"`
	// Appended counts the rows BigQuery acknowledged. A dry run appends
	// nothing, so there it is zero.
	Appended int64 `json:"appended"`
	// WouldAppend is set only in the report of a dry run: the rows a real
	// run would send to BigQuery.
	WouldAppend *AppendPreview `json:"would_append,omitempty"`
	// Rejected counts, by reason, records that were not appended and never
	// will be: the transform's reasons (structural limits, invalid IDs,
	// missing timestamps), "serialization" and "row_bytes" for rows that
	// could not be encoded or exceeded the 1 MiB row limit, and
	// "row_error" for rows the service refused. The exporter rejects the
	// same records. A dry run reports every reason but "row_error", which
	// only the service can decide.
	Rejected map[string]int64 `json:"rejected,omitempty"`
	// Unwritten counts rows that were built but neither appended nor
	// refused because their object failed or the run stopped. In a dry run
	// they are the rows a real run would have left unwritten for the same
	// reason, and they are not part of WouldAppend.
	Unwritten int64 `json:"unwritten"`
}

// AppendPreview is what a dry run found a real run would append for one
// signal.
type AppendPreview struct {
	// Rows counts the rows that passed every local check (the transform's
	// limits, the row encoder, and the 1 MiB row limit) and reached a
	// batch a real run would have sent.
	Rows int64 `json:"rows"`
	// Bytes is the encoded protobuf row payload size of those rows
	// (excluding Storage Write API framing and descriptors; not a BigQuery
	// billing estimate).
	Bytes int64 `json:"bytes"`
}

// Failure is a problem confined to one object.
type Failure struct {
	Object string `json:"object"`
	// Line is the 1-based line number, or 0 when the problem is not tied to
	// one line.
	Line  int64  `json:"line,omitempty"`
	Error string `json:"error"`
}

// ObjectResult describes a finished object, for Config.OnObject.
type ObjectResult struct {
	// Object is the gs:// URL.
	Object   string
	Lines    int64
	Appended int64
	// WouldAppend counts, in a dry run, the rows a real run would have
	// appended from the object.
	WouldAppend int64
	// Failures counts the object's failures, including Err.
	Failures int
	// Err is the problem that stopped the object early, if any.
	Err error
}

// Complete reports whether the run found nothing to fix: it read every
// object to the end, every line was an OTLP JSON export request, and every
// row that could be built was appended (in a dry run, would be appended).
// Rejected records do not count against it, because the exporter rejects
// them too.
func (r *Report) Complete() bool {
	return r.Error == "" && r.FailureCount == 0
}

// WriteText writes a human-readable summary.
func (r *Report) WriteText(w io.Writer) error {
	var b strings.Builder
	fmt.Fprintf(&b, "backfill %s -> %s.%s\n", r.Source, r.Project, r.Dataset)
	if r.DryRun {
		b.WriteString("DRY RUN  nothing is appended to BigQuery\n")
	}
	if r.SkippedCheckpointed > 0 {
		fmt.Fprintf(&b, "objects  %d archives, %d checkpointed skipped, %d other objects skipped, %d with failures\n",
			r.Objects, r.SkippedCheckpointed, r.Skipped, r.FailedObjects)
	} else {
		fmt.Fprintf(&b, "objects  %d archives, %d other objects skipped, %d with failures\n",
			r.Objects, r.Skipped, r.FailedObjects)
	}
	fmt.Fprintf(&b, "lines    %d read, %d malformed, %d of other signals\n",
		r.Lines, r.MalformedLines, r.OtherSignalLines)
	// rows totals the rows appended or, in a dry run, the rows that would
	// be.
	var rows int64
	for _, s := range r.Signals {
		var rejected int64
		reasons := make([]string, 0, len(s.Rejected))
		for reason, n := range s.Rejected {
			rejected += n
			reasons = append(reasons, fmt.Sprintf("%s %d", reason, n))
		}
		sort.Strings(reasons)
		detail := ""
		if len(reasons) > 0 {
			detail = " (" + strings.Join(reasons, ", ") + ")"
		}
		sent := fmt.Sprintf("%d appended", s.Appended)
		if r.DryRun {
			var would AppendPreview
			if s.WouldAppend != nil {
				would = *s.WouldAppend
			}
			rows += would.Rows
			sent = fmt.Sprintf("%d would be appended (%d bytes)", would.Rows, would.Bytes)
		} else {
			rows += s.Appended
		}
		filtered := ""
		if s.Filtered > 0 {
			filtered = fmt.Sprintf(", %d filtered", s.Filtered)
		}
		fmt.Fprintf(&b, "%-8s %s: %d %s%s, %s, %d rejected%s, %d unwritten\n",
			s.Signal, s.Table, s.Records, recordUnit(s.Signal), filtered, sent, rejected, detail, s.Unwritten)
	}
	for _, f := range r.Failures {
		where := f.Object
		if f.Line > 0 {
			where += fmt.Sprintf(" line %d", f.Line)
		}
		fmt.Fprintf(&b, "FAIL     %s: %s\n", where, f.Error)
	}
	if more := r.FailureCount - len(r.Failures); more > 0 {
		fmt.Fprintf(&b, "FAIL     ... and %d more\n", more)
	}
	if r.Error != "" {
		fmt.Fprintf(&b, "STOPPED  %s\n", r.Error)
	}
	prefix, verb := "", "appended"
	if r.DryRun {
		prefix, verb = "DRY RUN ", "would be appended"
	}
	if r.Complete() {
		fmt.Fprintf(&b, "%sCOMPLETE: %d rows %s\n", prefix, rows, verb)
	} else {
		fmt.Fprintf(&b, "%sINCOMPLETE: %d rows %s, %d failures\n", prefix, rows, verb, r.FailureCount)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// WriteJSON writes the report as indented JSON.
func (r *Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// PermanentError is an append failure that retrying cannot fix, such as a
// missing table, a schema mismatch, or a missing permission. Every later
// append would fail the same way, so it stops the run.
type PermanentError struct {
	Table string
	// Label is the failure kind, from internal/bigquery's error matrix.
	Label string
	Err   error
}

func (e *PermanentError) Error() string {
	if e.Label == bqi.LabelPermission {
		return bqi.PermissionHint(e.Table) + ": " + e.Err.Error()
	}
	return fmt.Sprintf("append to %s failed permanently (%s): %v", e.Table, e.Label, e.Err)
}

func (e *PermanentError) Unwrap() error {
	return e.Err
}

// Run appends every archive object under cfg.Source and reports what
// happened. With cfg.DryRun it appends nothing and reports what it would
// have appended.
//
// It returns an error, with the partial report, when the source cannot be
// listed, when an append fails permanently, or when ctx ends. Problems
// confined to one object (an unreadable object, a malformed line, an append
// that kept failing after MaxAttempts) are recorded in Report.Failures and
// the run goes on.
func Run(ctx context.Context, cfg Config) (*Report, error) {
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	bucket, prefix, _ := ParseSource(cfg.Source)
	rd, err := cfg.redactor()
	if err != nil {
		return nil, fmt.Errorf("redaction: %w", err)
	}
	if cfg.OnWarning != nil && rd != nil && (cfg.Signal == SignalLogs || cfg.Signal == SignalAuto) {
		for _, c := range transform.RedactionFallbackCollisions(rd, cfg.InsertIDAttribute, cfg.LogNameAttribute) {
			cfg.OnWarning(fallbackWarning(c))
		}
	}

	var cp *checkpoint
	if cfg.CheckpointFile != "" {
		cp, err = openCheckpoint(cfg.CheckpointFile, scopeFromConfig(cfg), cfg.DryRun, cfg.Now)
		if err != nil {
			return nil, err
		}
	}

	store := cfg.Store
	if store == nil {
		gs, err := newGCSStore(ctx, cfg, cfg.StorageClientOptions...)
		if err != nil {
			return nil, err
		}
		defer gs.close()
		store = gs
	}
	var (
		sinks      map[string]*sink
		closeSinks = func() {}
	)
	if cfg.DryRun {
		sinks, err = dryRunSinks(cfg)
	} else {
		sinks, closeSinks, err = openSinks(cfg)
	}
	if err != nil {
		return nil, err
	}
	// Every append has been acknowledged or reported by the time the sinks
	// close, so a close error loses nothing.
	defer closeSinks()

	limits := transform.DefaultLimits()
	if cfg.Limits != nil {
		limits = *cfg.Limits
	}
	synthInsertID := true
	if cfg.SynthesizeInsertID != nil {
		synthInsertID = *cfg.SynthesizeInsertID
	}

	r := &run{
		cfg:        cfg,
		store:      store,
		bucket:     bucket,
		sinks:      sinks,
		checkpoint: cp,
		window:     timeWindow{start: cfg.StartTime, end: cfg.EndTime},
		opts: transform.Options{
			Limits:             limits,
			LogNameAttribute:   cfg.LogNameAttribute,
			InsertIDAttribute:  cfg.InsertIDAttribute,
			SynthesizeInsertID: synthInsertID,
			MaxRowBytes:        maxRowBytes,
			Now:                cfg.Now,
			Redactor:           rd,
		},
		totals: map[string]*signalStats{},
		report: Report{
			Source:   cfg.Source,
			Project:  cfg.Project,
			Dataset:  cfg.Dataset,
			DryRun:   cfg.DryRun,
			Failures: []Failure{},
		},
	}
	err = r.execute(ctx, prefix)
	rep := r.finish()
	if err != nil {
		rep.Error = err.Error()
	}
	return rep, err
}

// sink is one destination table.
type sink struct {
	table string
	enc   *protoenc.Encoder
	// writer appends to the table. A dry run has none.
	writer *bqi.Writer
}

// newWriteClient creates the Storage Write API client. Tests replace it to
// observe the client options openSinks passes.
var newWriteClient = managedwriter.NewClient

// newWriteCredentials builds default Storage Write API credentials when
// Config.WriteClientOptions is nil. Tests replace it to observe the detection
// options and universe domain passed by openSinks.
var newWriteCredentials = googlehttp.CredentialsForUniverse

// sinkCloseTimeout bounds how long the deferred writer-close teardown returned
// by openSinks waits for Storage Write API writers to close (after worker
// shutdown) before canceling lifetimeCtx and closing the shared client. Tests
// override it to keep timeout tests fast.
var sinkCloseTimeout = defaultSinkCloseTimeout

type sinkCloser interface {
	CloseContext(context.Context) error
}

// closeSinksWithTimeout shuts all sink writers down concurrently under one
// shared teardown deadline. When any writer times out, lifetimeCtx is canceled
// before clientClose so hung gRPC streams abort cleanly; otherwise clientClose
// runs first to preserve graceful shutdown order. closeCreds always runs last.
func closeSinksWithTimeout(closers []sinkCloser, clientClose func() error, cancel context.CancelFunc, closeCreds func(), timeout time.Duration) {
	if timeout <= 0 {
		timeout = defaultSinkCloseTimeout
	}
	var cancelOnce sync.Once
	runCancel := func() {
		if cancel != nil {
			cancelOnce.Do(cancel)
		}
	}

	var nonNil []sinkCloser
	for _, c := range closers {
		if c != nil {
			nonNil = append(nonNil, c)
		}
	}

	timedOut := false
	if len(nonNil) > 0 {
		closeCtx, closeCancel := context.WithTimeout(context.Background(), timeout)
		defer closeCancel()

		stopCancel := context.AfterFunc(closeCtx, runCancel)

		var (
			wg        sync.WaitGroup
			anyTimedO atomic.Bool
		)
		for _, closer := range nonNil {
			wg.Add(1)
			go func(c sinkCloser) {
				defer wg.Done()
				if err := c.CloseContext(closeCtx); err != nil && errors.Is(err, context.DeadlineExceeded) {
					anyTimedO.Store(true)
				}
			}(closer)
		}
		wg.Wait()
		stopCancel()
		timedOut = anyTimedO.Load() || closeCtx.Err() != nil
	}

	if timedOut {
		runCancel()
		if clientClose != nil {
			_ = clientClose()
		}
	} else {
		if clientClose != nil {
			_ = clientClose()
		}
		runCancel()
	}
	if closeCreds != nil {
		closeCreds()
	}
}

func backfillClientAgent() string {
	return clientinfo.Agent(writeTraceID, "")
}

// writeClientOptions returns the Storage Write API client options for a
// stream pool of poolSize. It puts option.WithUserAgent (and, when poolSize is
// above 1, option.WithGRPCConnectionPool) FIRST, ahead of opts, so defaults
// apply whether opts are the detected default credentials or caller-supplied
// WriteClientOptions (a custom endpoint, credentials or transport), while an
// explicit option the caller passes still wins because the later option
// overrides the earlier one. opts itself is never modified.
func writeClientOptions(poolSize int, opts []option.ClientOption) []option.ClientOption {
	extra := 1
	if poolSize > 1 {
		extra++
	}
	out := make([]option.ClientOption, 0, len(opts)+extra)
	out = append(out, option.WithUserAgent(backfillClientAgent()))
	if poolSize > 1 {
		out = append(out, option.WithGRPCConnectionPool(poolSize))
	}
	return append(out, opts...)
}

// rowEncoder returns the encoder for the rows of signal's table and the
// table schema's signal label. Real and dry runs both encode with it, so a
// dry run measures exactly the rows a real run sends.
func rowEncoder(signal string, contract schema.Contract) (*protoenc.Encoder, string, error) {
	ts, label := tableSchemaForContract(signal, contract)
	enc, err := protoenc.New(ts)
	if err != nil {
		return nil, "", fmt.Errorf("building the %s row encoder: %w", signal, err)
	}
	return enc, label, nil
}

// dryRunSinks returns the sinks of a dry run: one per selected signal, with
// its row encoder and no writer. It loads no credentials and creates no
// Storage Write API client, so a dry run has nothing to append with.
func dryRunSinks(cfg Config) (map[string]*sink, error) {
	sinks := map[string]*sink{}
	contract := cfg.tableContract()
	for _, signal := range cfg.signals() {
		enc, _, err := rowEncoder(signal, contract)
		if err != nil {
			return nil, err
		}
		sinks[signal] = &sink{table: cfg.table(signal), enc: enc}
	}
	return sinks, nil
}

// openSinks opens one writer per selected signal on a shared client. The
// writers open their streams on first use.
func openSinks(cfg Config) (map[string]*sink, func(), error) {
	opts := cfg.WriteClientOptions
	closeCreds := func() {}
	if opts == nil {
		universe, err := resolveUniverseDomainEnv()
		if err != nil {
			return nil, nil, err
		}
		// Leave DetectOptions.UniverseDomain empty so ADC keeps its declared
		// universe_domain and fails closed on mismatch; pass universe as
		// clientUniverse so metadata-server credentials verify it too.
		creds, cleanup, err := newWriteCredentials(credentials.DetectOptions{
			Scopes:           []string{bigqueryapi.BigqueryInsertdataScope},
			UseSelfSignedJWT: true,
		}, nil, nil, universe)
		if err != nil {
			return nil, nil, fmt.Errorf("loading credentials for the Storage Write API: %w", err)
		}
		closeCreds = cleanup
		opts = []option.ClientOption{option.WithAuthCredentials(creds)}
		if universe != "" {
			opts = append(opts, option.WithUniverseDomain(universe))
		}
	}
	opts = writeClientOptions(cfg.StreamPoolSize, opts)
	// managedwriter keeps the constructor context for background work, so
	// it gets a lifetime of its own that outlasts a cancelled run until the
	// writers have closed.
	lifetimeCtx, cancel := context.WithCancel(context.Background())
	client, err := newWriteClient(lifetimeCtx, cfg.Project, opts...)
	if err != nil {
		cancel()
		closeCreds()
		return nil, nil, fmt.Errorf("creating the Storage Write API client: %w", err)
	}
	sinks := map[string]*sink{}
	closeAll := func() {
		closers := make([]sinkCloser, 0, len(sinks))
		for _, s := range sinks {
			if s != nil && s.writer != nil {
				closers = append(closers, s.writer)
			}
		}
		closeSinksWithTimeout(closers, client.Close, cancel, closeCreds, sinkCloseTimeout)
	}
	contract := cfg.tableContract()
	for _, signal := range cfg.signals() {
		enc, label, err := rowEncoder(signal, contract)
		if err != nil {
			closeAll()
			return nil, nil, err
		}
		sinks[signal] = &sink{
			table: cfg.table(signal),
			enc:   enc,
			writer: bqi.NewWriter(lifetimeCtx, client, bqi.WriterOptions{
				Project:             cfg.Project,
				Dataset:             cfg.Dataset,
				Table:               cfg.table(signal),
				Signal:              label,
				Descriptor:          enc.Descriptor(),
				MaxRequestBytes:     maxRequestBytes,
				MaxInflightRequests: maxInflightRequests,
				MaxInflightBytes:    maxInflightBytes,
				StreamPoolSize:      cfg.StreamPoolSize,
				TraceID:             backfillClientAgent(),
			}),
		}
	}
	return sinks, closeAll, nil
}

// run is the state of one Run call.
type run struct {
	cfg        Config
	store      ObjectStore
	bucket     string
	sinks      map[string]*sink
	checkpoint *checkpoint
	window     timeWindow
	opts       transform.Options

	mu     sync.Mutex
	report Report
	totals map[string]*signalStats
	fatal  error
	cancel context.CancelFunc
}

func (r *run) execute(parent context.Context, prefix string) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	r.cancel = cancel

	jobs := make(chan Object)
	var wg sync.WaitGroup
	for range r.cfg.MaxWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for obj := range jobs {
				r.object(ctx, obj)
			}
		}()
	}
	listErr := r.store.List(ctx, r.bucket, prefix, func(obj Object) error {
		if !isArchive(obj.Name) {
			r.mu.Lock()
			r.report.Skipped++
			r.mu.Unlock()
			return nil
		}
		if r.checkpoint != nil && r.checkpoint.isCompleted(obj.Name) {
			r.mu.Lock()
			r.report.SkippedCheckpointed++
			r.mu.Unlock()
			return nil
		}
		r.mu.Lock()
		r.report.Objects++
		r.mu.Unlock()
		select {
		case jobs <- obj:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	close(jobs)
	wg.Wait()

	r.mu.Lock()
	fatal := r.fatal
	r.mu.Unlock()
	switch {
	case fatal != nil:
		return fatal
	case parent.Err() != nil:
		return parent.Err()
	case listErr != nil:
		return fmt.Errorf("listing gs://%s/%s: %w", r.bucket, prefix, listErr)
	}
	return nil
}

// isArchive reports whether name is an object the run reads.
func isArchive(name string) bool {
	return strings.HasSuffix(name, ".jsonl") || strings.HasSuffix(name, ".jsonl.gz")
}

// abort records the error that stops the run and stops the other workers.
func (r *run) abort(err error) {
	r.mu.Lock()
	if r.fatal == nil {
		r.fatal = err
	}
	r.mu.Unlock()
	r.cancel()
}

// signalStats counts one signal, for one object or for the whole run.
type signalStats struct {
	records  int64
	filtered int64
	encoded  int64
	appended int64
	// wouldAppend and wouldAppendBytes count, in a dry run, the rows of the
	// batches a real run would have appended and their encoded size.
	wouldAppend      int64
	wouldAppendBytes int64
	rejected         map[string]int64
}

func (s *signalStats) reject(reason string, n int64) {
	if s.rejected == nil {
		s.rejected = map[string]int64{}
	}
	s.rejected[reason] += n
}

// objectStats counts one object. Only its own worker touches it.
type objectStats struct {
	url          string
	lines        int64
	malformed    int64
	otherSignal  int64
	signals      map[string]*signalStats
	failures     []Failure
	failureCount int
}

func (st *objectStats) signal(name string) *signalStats {
	s, ok := st.signals[name]
	if !ok {
		s = &signalStats{}
		st.signals[name] = s
	}
	return s
}

func (st *objectStats) fail(line int64, err error) {
	st.failureCount++
	if len(st.failures) < maxListedFailures {
		st.failures = append(st.failures, Failure{Object: st.url, Line: line, Error: err.Error()})
	}
}

func (r *run) object(ctx context.Context, obj Object) {
	if ctx.Err() != nil {
		return
	}
	var reserved int64
	if r.checkpoint != nil && !r.cfg.DryRun {
		n, err := r.checkpoint.reserveCapacity(obj.Name)
		if err != nil {
			r.abort(fmt.Errorf("reserving checkpoint capacity for %s: %w", obj.Name, err))
			return
		}
		reserved = n
	}
	st := &objectStats{
		url:     "gs://" + r.bucket + "/" + obj.Name,
		signals: map[string]*signalStats{},
	}
	err := r.readObject(ctx, obj, st)
	var permanent *PermanentError
	committed := false
	switch {
	case err == nil:
		if r.checkpoint != nil && !r.cfg.DryRun && st.failureCount == 0 && ctx.Err() == nil {
			committed = true
			if saveErr := r.checkpoint.completeReserved(obj.Name, reserved); saveErr != nil {
				r.abort(fmt.Errorf("saving checkpoint for %s: %w", obj.Name, saveErr))
			}
		}
	case errors.As(err, &permanent):
		// Run returns it; recording it once per object would only repeat it.
		r.abort(err)
	case ctx.Err() != nil:
		// The run is stopping, and Run reports why.
	default:
		st.fail(0, err)
	}
	if !committed && reserved > 0 {
		r.checkpoint.releaseReservation(reserved)
	}
	r.merge(st, err)
}

func (r *run) merge(st *objectStats, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	rep := &r.report
	rep.Lines += st.lines
	rep.MalformedLines += st.malformed
	rep.OtherSignalLines += st.otherSignal
	var appended, wouldAppend int64
	for name, s := range st.signals {
		total, ok := r.totals[name]
		if !ok {
			total = &signalStats{}
			r.totals[name] = total
		}
		total.records += s.records
		total.filtered += s.filtered
		total.encoded += s.encoded
		total.appended += s.appended
		total.wouldAppend += s.wouldAppend
		total.wouldAppendBytes += s.wouldAppendBytes
		for reason, n := range s.rejected {
			total.reject(reason, n)
		}
		appended += s.appended
		wouldAppend += s.wouldAppend
	}
	if st.failureCount > 0 {
		rep.FailedObjects++
		rep.FailureCount += st.failureCount
		room := max(0, maxListedFailures-len(rep.Failures))
		rep.Failures = append(rep.Failures, st.failures[:min(room, len(st.failures))]...)
	}
	if r.cfg.OnObject != nil {
		r.cfg.OnObject(ObjectResult{
			Object:      st.url,
			Lines:       st.lines,
			Appended:    appended,
			WouldAppend: wouldAppend,
			Failures:    st.failureCount,
			Err:         err,
		})
	}
}

func (r *run) finish() *Report {
	r.mu.Lock()
	defer r.mu.Unlock()
	rep := r.report
	rep.Failures = slices.Clone(r.report.Failures)
	rep.Signals = make([]SignalReport, 0, len(r.sinks))
	for _, name := range allSignals {
		if _, ok := r.sinks[name]; !ok {
			continue
		}
		s := r.totals[name]
		if s == nil {
			s = &signalStats{}
		}
		sr := SignalReport{
			Signal:   name,
			Table:    r.cfg.table(name),
			Records:  s.records,
			Filtered: s.filtered,
			Appended: s.appended,
			// The built rows that were neither appended (in a dry run,
			// counted as rows a real run would append) nor refused by the
			// service.
			Unwritten: s.encoded - s.appended - s.wouldAppend - s.rejected[string(transform.ReasonRowError)],
		}
		if r.cfg.DryRun {
			sr.WouldAppend = &AppendPreview{Rows: s.wouldAppend, Bytes: s.wouldAppendBytes}
		}
		if len(s.rejected) > 0 {
			sr.Rejected = map[string]int64{}
			for reason, n := range s.rejected {
				sr.Rejected[reason] = n
			}
		}
		rep.Signals = append(rep.Signals, sr)
	}
	return &rep
}

// readObject streams one object through the pipeline. It returns the error
// that stopped the object early, if any; line-level problems are recorded
// in st and do not stop it.
func (r *run) readObject(ctx context.Context, obj Object, st *objectStats) error {
	rc, err := r.store.Open(ctx, r.bucket, obj)
	if err != nil {
		return fmt.Errorf("opening the object: %w", err)
	}
	defer func() { _ = rc.Close() }()
	src, err := decompress(rc)
	if err != nil {
		return err
	}
	if c, ok := src.(io.Closer); ok {
		defer func() { _ = c.Close() }()
	}
	lines := &lineReader{r: bufio.NewReaderSize(src, 256<<10), max: r.cfg.MaxLineBytes}
	b := &batcher{run: r, st: st, rows: map[string][][]byte{}}
	for {
		line, err := lines.next()
		if errors.Is(err, io.EOF) {
			break
		}
		if errors.Is(err, errLineTooLong) {
			st.lines++
			st.malformed++
			st.fail(lines.n, fmt.Errorf("line longer than %d bytes", r.cfg.MaxLineBytes))
			continue
		}
		if err != nil {
			return fmt.Errorf("reading line %d: %w", lines.n, err)
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		st.lines++
		if err := r.line(ctx, st, b, lines.n, line); err != nil {
			return err
		}
	}
	return b.flushAll(ctx, lines.n)
}

// decompress sniffs the gzip magic number, so objects that Cloud Storage
// serves decompressed read correctly whatever their name says.
func decompress(r io.Reader) (io.Reader, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	magic, err := br.Peek(2)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("reading the object: %w", err)
	}
	if len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		zr, err := gzip.NewReader(br)
		if err != nil {
			return nil, fmt.Errorf("reading the gzip header: %w", err)
		}
		return zr, nil
	}
	return br, nil
}

// errLineTooLong reports a line over Config.MaxLineBytes.
var errLineTooLong = errors.New("line too long")

// lineReader splits a stream into lines without holding more than max bytes
// of one line.
type lineReader struct {
	r   *bufio.Reader
	max int
	buf []byte
	// n is the 1-based number of the line last returned.
	n int64
}

func (l *lineReader) next() ([]byte, error) {
	l.buf = l.buf[:0]
	tooLong := false
	for {
		frag, err := l.r.ReadSlice('\n')
		if !tooLong {
			if len(l.buf)+len(bytes.TrimSuffix(frag, []byte("\n"))) > l.max {
				tooLong = true
				l.buf = l.buf[:0]
			} else {
				l.buf = append(l.buf, frag...)
			}
		}
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF):
			if !tooLong && len(l.buf) == 0 {
				return nil, io.EOF
			}
		case err != nil:
			l.n++
			return nil, err
		}
		l.n++
		if tooLong {
			return nil, errLineTooLong
		}
		return l.buf, nil
	}
}

// errNotExportRequest reports valid JSON that carries no telemetry.
var errNotExportRequest = errors.New("not an OTLP JSON export request: no resourceSpans, resourceLogs, or resourceMetrics")

// detectSignal validates that line is a single JSON object with no trailing
// non-whitespace data and names the signal of the export request from its
// first recognized top-level key.
func detectSignal(line []byte) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(line))
	tok, err := dec.Token()
	if err != nil {
		return "", fmt.Errorf("not valid JSON: %w", err)
	}
	if tok != json.Delim('{') {
		return "", errors.New("not a JSON object")
	}
	var signal string
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return "", fmt.Errorf("not valid JSON: %w", err)
		}
		if signal == "" {
			switch key, _ := tok.(string); key {
			case "resourceSpans", "resource_spans":
				signal = SignalTraces
			case "resourceLogs", "resource_logs":
				signal = SignalLogs
			case "resourceMetrics", "resource_metrics":
				signal = SignalMetrics
			}
		}
		var skip json.RawMessage
		if err := dec.Decode(&skip); err != nil {
			return "", fmt.Errorf("not valid JSON: %w", err)
		}
	}
	tok, err = dec.Token()
	if err != nil {
		return "", fmt.Errorf("not valid JSON: %w", err)
	}
	if tok != json.Delim('}') {
		return "", errors.New("not a JSON object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		if err != nil {
			return "", fmt.Errorf("not valid JSON: %w", err)
		}
		return "", errors.New("not valid JSON: trailing data after JSON object")
	}
	if !json.Valid(line) {
		return "", errors.New("not valid JSON: trailing data after JSON object")
	}
	if signal == "" {
		return "", errNotExportRequest
	}
	return signal, nil
}

// line converts one export request and queues its rows. It returns only
// errors that stop the object.
func (r *run) line(ctx context.Context, st *objectStats, b *batcher, n int64, line []byte) error {
	signal, err := detectSignal(line)
	if err != nil {
		st.malformed++
		st.fail(n, err)
		return nil
	}
	if _, ok := r.sinks[signal]; !ok {
		st.otherSignal++
		return nil
	}
	s := st.signal(signal)
	var (
		rows    []transform.Row
		rejects []transform.Rejection
	)
	switch signal {
	case SignalTraces:
		td, uerr := (&ptrace.JSONUnmarshaler{}).UnmarshalTraces(line)
		if uerr != nil {
			err = fmt.Errorf("decoding OTLP JSON traces: %w", uerr)
			break
		}
		s.records += int64(td.SpanCount())
		if r.window.active() {
			s.filtered += r.window.filterTraces(td)
			if td.SpanCount() == 0 {
				return nil
			}
		}
		rows, rejects = transform.SpanRows(td, r.opts)
	case SignalLogs:
		ld, uerr := (&plog.JSONUnmarshaler{}).UnmarshalLogs(line)
		if uerr != nil {
			err = fmt.Errorf("decoding OTLP JSON logs: %w", uerr)
			break
		}
		s.records += int64(ld.LogRecordCount())
		if r.window.active() {
			s.filtered += r.window.filterLogs(ld)
			if ld.LogRecordCount() == 0 {
				return nil
			}
		}
		rows, rejects = transform.LogRows(ld, r.opts)
	default:
		md, uerr := (&pmetric.JSONUnmarshaler{}).UnmarshalMetrics(line)
		if uerr != nil {
			err = fmt.Errorf("decoding OTLP JSON metrics: %w", uerr)
			break
		}
		s.records += int64(md.DataPointCount())
		if r.window.active() {
			s.filtered += r.window.filterMetrics(md)
			if md.DataPointCount() == 0 {
				return nil
			}
		}
		rows, rejects = transform.MetricRows(md, r.opts)
	}
	if err != nil {
		st.malformed++
		st.fail(n, err)
		return nil
	}
	for _, rej := range rejects {
		s.reject(string(rej.Reason), 1)
	}
	return b.add(ctx, signal, rows, n)
}

// batcher holds one object's encoded rows until a batch fills.
type batcher struct {
	run  *run
	st   *objectStats
	rows map[string][][]byte
}

func (b *batcher) add(ctx context.Context, signal string, rows []transform.Row, line int64) error {
	sk := b.run.sinks[signal]
	s := b.st.signal(signal)
	for _, row := range rows {
		enc, err := sk.enc.Encode(row)
		if err != nil {
			s.reject(string(transform.ReasonSerialization), 1)
			continue
		}
		if len(enc) > maxRowBytes {
			s.reject(string(transform.ReasonRowBytes), 1)
			continue
		}
		s.encoded++
		b.rows[signal] = append(b.rows[signal], enc)
		if len(b.rows[signal]) >= b.run.cfg.BatchSize {
			if err := b.flush(ctx, signal, line); err != nil {
				return err
			}
		}
	}
	return nil
}

func (b *batcher) flush(ctx context.Context, signal string, line int64) error {
	rows := b.rows[signal]
	if len(rows) == 0 {
		return nil
	}
	b.rows[signal] = nil
	if b.run.cfg.DryRun {
		return b.preview(ctx, signal, rows)
	}
	sk := b.run.sinks[signal]
	acked, refused, err := b.run.appendRows(ctx, sk, rows)
	s := b.st.signal(signal)
	s.appended += int64(acked)
	if refused > 0 {
		s.reject(string(transform.ReasonRowError), int64(refused))
	}
	if err != nil {
		var permanent *PermanentError
		if errors.As(err, &permanent) {
			return err
		}
		return fmt.Errorf("appending %s rows read by line %d to %s: %w", signal, line, sk.table, err)
	}
	return nil
}

func (b *batcher) flushAll(ctx context.Context, line int64) error {
	for _, signal := range allSignals {
		if err := b.flush(ctx, signal, line); err != nil {
			return err
		}
	}
	return nil
}

// preview is a dry run's flush: it counts the batch a real run would append
// at this point and sends nothing. It sums each row's encoded protobuf row
// payload bytes (excluding Storage Write API framing and descriptors; not a
// BigQuery billing estimate). Like an append, it fails once ctx has ended, so
// a dry run stops where a real run would and leaves the same rows unwritten.
func (b *batcher) preview(ctx context.Context, signal string, rows [][]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s := b.st.signal(signal)
	s.wouldAppend += int64(len(rows))
	for _, row := range rows {
		s.wouldAppendBytes += int64(len(row))
	}
	return nil
}

// appendRows appends rows and returns how many the service acknowledged and
// how many it refused row by row.
//
// A request refused for some of its rows appended none of them, so the
// valid rest is sent again at once. Transient failures are retried with
// backoff up to MaxAttempts. A failure that tells the writer to rebuild its
// stream gets up to StreamPoolSize consecutive retries without progress so
// every expired slot in the pool can be retired and replaced by a fresh
// stream, stopping early once a freshly opened stream in the active failure
// streak also fails (before tripping the writer's recreation cooldown); a
// permanent failure returns a *PermanentError.
func (r *run) appendRows(ctx context.Context, sk *sink, rows [][]byte) (acked, refused int, err error) {
	pending := rows
	backoff := r.cfg.RetryBackoff
	attempts := 0
	rebuilds := 0
	maxRebuilds := max(r.cfg.StreamPoolSize, 1)
	for {
		out := sk.writer.Append(ctx, pending)
		invalid := make(map[int]bool, len(out.RowErrors))
		for _, re := range out.RowErrors {
			if i := int(re.Index); i >= 0 && i < len(pending) {
				invalid[i] = true
			}
		}
		refused += len(invalid)
		var rest [][]byte
		ackedNow := 0
		for i, row := range pending {
			switch {
			case invalid[i]:
			case out.IsAcked(i):
				acked++
				ackedNow++
			default:
				rest = append(rest, row)
			}
		}
		pending = rest
		if ackedNow > 0 {
			rebuilds = 0
		}
		if v := out.Verdict; out.Err != nil && (v.Class == bqi.Permanent || (out.SingleRecreateExhausted && ackedNow == 0)) {
			if v.Class == bqi.Permanent && v.StreamRecreate && rebuilds < maxRebuilds && len(pending) > 0 && !sk.writer.ImmediateStreamRecreatesExhausted() {
				if cerr := ctx.Err(); cerr != nil {
					return acked, refused, cerr
				}
				rebuilds++
				continue
			}
			return acked, refused, &PermanentError{Table: sk.table, Label: v.Label, Err: out.Err}
		}
		if len(pending) == 0 {
			return acked, refused, nil
		}
		if out.Err == nil && len(invalid) > 0 {
			continue
		}
		if cerr := ctx.Err(); cerr != nil {
			return acked, refused, cerr
		}
		cause := out.Err
		if cause == nil {
			cause = errors.New("the service acknowledged only part of the batch")
		}
		attempts++
		if attempts >= r.cfg.MaxAttempts {
			return acked, refused, fmt.Errorf("giving up after %d attempts: %w", attempts, cause)
		}
		if err := sleep(ctx, backoff); err != nil {
			return acked, refused, err
		}
		backoff = min(2*backoff, r.cfg.RetryMaxBackoff)
	}
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// gcsStore is an ObjectStore over the Cloud Storage JSON API.
type gcsStore struct {
	client                      *http.Client
	baseURL                     string
	cleanup                     func()
	attempts                    int
	backoff                     time.Duration
	maxBackoff                  time.Duration
	listMaxResponseBytes        int64
	listPageTimeout             time.Duration
	openHeaderTimeout           time.Duration
	ownedTransportHeaderTimeout bool
}

type gcsListPage struct {
	Items []struct {
		Name       string `json:"name"`
		Generation string `json:"generation"`
		Size       string `json:"size"`
	} `json:"items"`
	NextPageToken string `json:"nextPageToken"`
}

// universeDomainPattern matches bare domain names accepted for
// GOOGLE_CLOUD_UNIVERSE_DOMAIN (mirroring internal/cliauth).
var universeDomainPattern = regexp.MustCompile(`^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$`)

func resolveUniverseDomainEnv() (string, error) {
	raw := os.Getenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN")
	if raw == "" {
		return "", nil
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("invalid GOOGLE_CLOUD_UNIVERSE_DOMAIN: value must not be blank")
	}
	if !universeDomainPattern.MatchString(trimmed) {
		return "", fmt.Errorf("invalid GOOGLE_CLOUD_UNIVERSE_DOMAIN %q: expected a bare domain name such as googleapis.com", raw)
	}
	return strings.ToLower(trimmed), nil
}

func explicitUniverseDomainOpt(opts []option.ClientOption) (string, bool) {
	var (
		universe string
		found    bool
	)
	for _, opt := range opts {
		if rt := reflect.TypeOf(opt); rt != nil && rt.PkgPath() == "google.golang.org/api/option" &&
			rt.Name() == "withUniverseDomain" && rt.Kind() == reflect.String {
			u := strings.TrimSpace(reflect.ValueOf(opt).String())
			universe = u
			found = u != ""
		}
	}
	return universe, found
}

func hasHTTPClientOption(opts []option.ClientOption) bool {
	return googlehttp.HasHTTPClientOption(opts)
}

func newGCSStore(ctx context.Context, cfg Config, opts ...option.ClientOption) (*gcsStore, error) {
	openHeaderTimeout := defaultGCSOpenResponseHeaderTimeout
	if d := googlehttp.ConfiguredResponseHeaderTimeout(opts); d > 0 {
		openHeaderTimeout = d
	}
	hasCustomHTTPClient := hasHTTPClientOption(opts)
	resolvedUniverse, hasExplicitUniverse := explicitUniverseDomainOpt(opts)
	if !hasExplicitUniverse {
		envUniverse, err := resolveUniverseDomainEnv()
		if err != nil {
			return nil, err
		}
		resolvedUniverse = envUniverse
	}
	allOpts := make([]option.ClientOption, 0, len(opts)+3)
	allOpts = append(allOpts, option.WithUserAgent(backfillClientAgent()))
	if !hasCustomHTTPClient {
		allOpts = append(allOpts, googlehttp.WithResponseHeaderTimeout(defaultGCSOpenResponseHeaderTimeout))
		if !hasExplicitUniverse && resolvedUniverse != "" {
			allOpts = append(allOpts, option.WithUniverseDomain(resolvedUniverse))
		}
	}
	allOpts = append(allOpts, opts...)
	client, endpoint, cleanup, err := googlehttp.NewClient(ctx, []string{gcsReadOnlyScope}, allOpts...)
	if err != nil {
		return nil, fmt.Errorf("creating the Cloud Storage client: %w", err)
	}
	base := strings.TrimRight(endpoint, "/")
	switch {
	case base == "":
		base = defaultGCSBaseURL(resolvedUniverse)
	case !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://"):
		base = "https://" + base
	}
	return &gcsStore{
		client:                      client,
		baseURL:                     base,
		cleanup:                     cleanup,
		attempts:                    cfg.MaxAttempts,
		backoff:                     cfg.RetryBackoff,
		maxBackoff:                  cfg.RetryMaxBackoff,
		listMaxResponseBytes:        defaultGCSListMaxResponseBytes,
		listPageTimeout:             defaultGCSListPageTimeout,
		openHeaderTimeout:           openHeaderTimeout,
		ownedTransportHeaderTimeout: !hasCustomHTTPClient,
	}, nil
}

func defaultGCSBaseURL(universe string) string {
	if universe != "" && !strings.EqualFold(universe, "googleapis.com") {
		return "https://storage." + strings.ToLower(universe)
	}
	return defaultGCSEndpoint
}

func (s *gcsStore) close() {
	s.cleanup()
}

func (s *gcsStore) maxListResponseBytes() int64 {
	if s.listMaxResponseBytes > 0 {
		return s.listMaxResponseBytes
	}
	return defaultGCSListMaxResponseBytes
}

func (s *gcsStore) pageListTimeout() time.Duration {
	if s.listPageTimeout > 0 {
		return s.listPageTimeout
	}
	return defaultGCSListPageTimeout
}

func (s *gcsStore) openResponseHeaderTimeout() time.Duration {
	if s.openHeaderTimeout > 0 {
		return s.openHeaderTimeout
	}
	return defaultGCSOpenResponseHeaderTimeout
}

func (s *gcsStore) List(ctx context.Context, bucket, prefix string, fn func(Object) error) error {
	token := ""
	for {
		page, err := s.listPage(ctx, bucket, prefix, token)
		if err != nil {
			return err
		}
		for _, it := range page.Items {
			size, _ := strconv.ParseInt(it.Size, 10, 64)
			if err := fn(Object{Name: it.Name, Generation: it.Generation, Size: size}); err != nil {
				return err
			}
		}
		if page.NextPageToken == "" {
			return nil
		}
		token = page.NextPageToken
	}
}

func (s *gcsStore) listPage(ctx context.Context, bucket, prefix, token string) (gcsListPage, error) {
	q := url.Values{}
	q.Set("fields", "items(name,generation,size),nextPageToken")
	if prefix != "" {
		q.Set("prefix", prefix)
	}
	if token != "" {
		q.Set("pageToken", token)
	}
	u := fmt.Sprintf("%s/storage/v1/b/%s/o?%s", s.baseURL, url.PathEscape(bucket), q.Encode())
	pageTimeout := s.pageListTimeout()
	res, err := s.getWithAttemptTimeout(ctx, u, pageTimeout, false)
	if err != nil {
		return gcsListPage{}, err
	}
	// Close resp.Body and release the attempt timeout context on return (LIFO).
	defer res.cancel()
	defer func() { _ = res.resp.Body.Close() }()

	maxBytes := s.maxListResponseBytes()
	raw, err := io.ReadAll(io.LimitReader(res.resp.Body, maxBytes+1))
	if err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return gcsListPage{}, fmt.Errorf("reading the object list: %w", cerr)
		}
		if aerr := res.ctx.Err(); aerr != nil {
			if res.lastStatusErr != nil {
				return gcsListPage{}, fmt.Errorf(
					"reading the object list (attempt %d/%d timed out after %v): %w (last HTTP error: %w)",
					res.attempt, res.totalAttempts, pageTimeout, aerr, res.lastStatusErr,
				)
			}
			return gcsListPage{}, fmt.Errorf(
				"reading the object list (attempt %d/%d timed out after %v): %w",
				res.attempt, res.totalAttempts, pageTimeout, aerr,
			)
		}
		if res.lastStatusErr != nil {
			return gcsListPage{}, fmt.Errorf(
				"reading the object list: %w (last HTTP error: %w)",
				err, res.lastStatusErr,
			)
		}
		return gcsListPage{}, fmt.Errorf("reading the object list: %w", err)
	}
	if int64(len(raw)) > maxBytes {
		return gcsListPage{}, fmt.Errorf("object list page exceeds maximum response size of %d bytes", maxBytes)
	}

	var page gcsListPage
	if err := json.Unmarshal(raw, &page); err != nil {
		if res.lastStatusErr != nil {
			return gcsListPage{}, fmt.Errorf(
				"decoding the object list: %w (last HTTP error: %w)",
				err, res.lastStatusErr,
			)
		}
		return gcsListPage{}, fmt.Errorf("decoding the object list: %w", err)
	}
	return page, nil
}

type cancelOnCloseReadCloser struct {
	io.ReadCloser
	cancel func()
}

func (c *cancelOnCloseReadCloser) Close() error {
	err := c.ReadCloser.Close()
	if c.cancel != nil {
		c.cancel()
	}
	return err
}

func (s *gcsStore) Open(ctx context.Context, bucket string, obj Object) (io.ReadCloser, error) {
	u := fmt.Sprintf("%s/storage/v1/b/%s/o/%s?alt=media", s.baseURL, url.PathEscape(bucket), url.PathEscape(obj.Name))
	if obj.Generation != "" {
		u += "&generation=" + url.QueryEscape(obj.Generation)
	}
	res, err := s.getWithAttemptTimeout(ctx, u, s.openResponseHeaderTimeout(), true)
	if err != nil {
		return nil, err
	}
	return &cancelOnCloseReadCloser{
		ReadCloser: res.resp.Body,
		cancel:     res.cancel,
	}, nil
}

// gcsAttemptResponse carries a successful 2xx response together with the
// attempt context and metadata needed for post-header body-read or decode
// diagnostics.
// lastStatusErr holds the latest retryable raw HTTP status seen on an earlier
// attempt of this request, or nil when none occurred.
type gcsAttemptResponse struct {
	resp          *http.Response
	ctx           context.Context
	cancel        func()
	attempt       int
	totalAttempts int
	lastStatusErr error
}

// getWithAttemptTimeout sends a GET and retries transport failures,
// per-attempt timeouts (except when a non-retryable HTTP status has already
// been received, where definite 4xx responses fail immediately), and retryable
// HTTP statuses until a 2xx response arrives or attempts are exhausted. When
// attemptTimeout > 0 and headersOnly is false, each HTTP attempt gets its own
// child timeout context covering both response headers and body read while
// backoff sleeps remain governed by ctx. When attemptTimeout > 0 and
// headersOnly is true, the per-attempt timer cancels attemptCtx only if
// response headers (or a non-2xx error body) fail to arrive within
// attemptTimeout; once 2xx response headers arrive, the timer is disarmed so
// streaming body reads remain governed by ctx until cancel runs on body Close.
// Each call tracks the latest retryable raw HTTP status locally in
// lastStatusErr (reset per call) and surfaces it on the returned
// gcsAttemptResponse so post-header body-read or decode failures can report
// prior retryable statuses. On 2xx success, the caller performs the
// single-attempt body read outside the retry loop under the returned attempt
// context, and must close resp.Body and invoke cancel.
func (s *gcsStore) getWithAttemptTimeout(
	ctx context.Context,
	u string,
	attemptTimeout time.Duration,
	headersOnly bool,
) (gcsAttemptResponse, error) {
	totalAttempts := max(s.attempts, 1)
	backoff := s.backoff
	var lastStatusErr error
	for attempt := 1; ; attempt++ {
		attemptCtx := ctx
		attemptCancel := func() {}
		disarmHeaderTimer := func() bool { return false }
		if attemptTimeout > 0 {
			if headersOnly {
				attemptCtx, attemptCancel = context.WithCancel(ctx)
				var (
					headerMu       sync.Mutex
					headersDone    bool
					headerTimedOut bool
				)
				headerTimer := time.AfterFunc(attemptTimeout, func() {
					headerMu.Lock()
					if !headersDone {
						headerTimedOut = true
						attemptCancel()
					}
					headerMu.Unlock()
				})
				disarmHeaderTimer = func() bool {
					headerMu.Lock()
					headersDone = true
					timedOut := headerTimedOut
					headerMu.Unlock()
					headerTimer.Stop()
					return timedOut
				}
			} else {
				attemptCtx, attemptCancel = context.WithTimeout(ctx, attemptTimeout)
			}
		}
		req, err := http.NewRequestWithContext(attemptCtx, http.MethodGet, u, nil)
		if err != nil {
			disarmHeaderTimer()
			attemptCancel()
			return gcsAttemptResponse{}, err
		}
		resp, err := s.client.Do(req)
		switch {
		case err != nil:
			headerTimedOut := disarmHeaderTimer()
			attemptErr := attemptCtx.Err()
			attemptCancel()
			if cerr := ctx.Err(); cerr != nil {
				return gcsAttemptResponse{}, cerr
			}
			switch {
			case headerTimedOut:
				err = formatHeaderTimeoutError(attempt, totalAttempts, attemptTimeout, context.DeadlineExceeded, lastStatusErr)
			case attemptErr != nil:
				if attempt >= totalAttempts && lastStatusErr != nil {
					err = fmt.Errorf(
						"attempt %d/%d timed out after %v: %w (last HTTP error: %w)",
						attempt, totalAttempts, attemptTimeout, attemptErr, lastStatusErr,
					)
				} else {
					err = fmt.Errorf(
						"attempt %d/%d timed out after %v: %w",
						attempt, totalAttempts, attemptTimeout, attemptErr,
					)
				}
			case isResponseHeaderTimeout(err):
				timeout := s.effectiveTransportHeaderTimeout(attemptTimeout)
				err = formatHeaderTimeoutError(attempt, totalAttempts, timeout, err, lastStatusErr)
			case errors.Is(err, context.DeadlineExceeded) || isNetTimeout(err):
				err = formatTransportTimeoutError(attempt, totalAttempts, err, lastStatusErr)
			}
		case resp.StatusCode >= 200 && resp.StatusCode < 300:
			if disarmHeaderTimer() {
				_ = resp.Body.Close()
				attemptCancel()
				if cerr := ctx.Err(); cerr != nil {
					return gcsAttemptResponse{}, cerr
				}
				err = formatHeaderTimeoutError(attempt, totalAttempts, attemptTimeout, context.DeadlineExceeded, lastStatusErr)
				break
			}
			return gcsAttemptResponse{
				resp:          resp,
				ctx:           attemptCtx,
				cancel:        attemptCancel,
				attempt:       attempt,
				totalAttempts: totalAttempts,
				lastStatusErr: lastStatusErr,
			}, nil
		default:
			statusErr, readErr := statusError(resp)
			err = statusErr
			headerTimedOut := disarmHeaderTimer()
			attemptErr := attemptCtx.Err()
			attemptCancel()
			if cerr := ctx.Err(); cerr != nil {
				return gcsAttemptResponse{}, cerr
			}
			if readErr != nil && (headerTimedOut || attemptErr != nil) {
				timeoutCause := attemptErr
				if headerTimedOut {
					timeoutCause = context.DeadlineExceeded
				}
				err = fmt.Errorf(
					"%w (error body read timed out on attempt %d/%d after %v: %w)",
					err, attempt, totalAttempts, attemptTimeout, timeoutCause,
				)
			}
			if !retryableStatus(resp.StatusCode) {
				return gcsAttemptResponse{}, err
			}
			lastStatusErr = statusErr
		}
		if attempt >= totalAttempts {
			return gcsAttemptResponse{}, err
		}
		if serr := sleep(ctx, backoff); serr != nil {
			return gcsAttemptResponse{}, serr
		}
		backoff = min(2*backoff, s.maxBackoff)
	}
}

func retryableStatus(code int) bool {
	switch code {
	case http.StatusRequestTimeout, http.StatusTooManyRequests, http.StatusInternalServerError,
		http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

func (s *gcsStore) effectiveTransportHeaderTimeout(attemptTimeout time.Duration) time.Duration {
	var timeout time.Duration
	if s.ownedTransportHeaderTimeout && s.openHeaderTimeout > 0 {
		timeout = s.openHeaderTimeout
	}
	if s.client != nil {
		if tr, ok := s.client.Transport.(*http.Transport); ok && tr.ResponseHeaderTimeout > 0 &&
			(timeout == 0 || tr.ResponseHeaderTimeout < timeout) {
			timeout = tr.ResponseHeaderTimeout
		}
		if s.client.Timeout > 0 && (timeout == 0 || s.client.Timeout < timeout) {
			timeout = s.client.Timeout
		}
	}
	if timeout > 0 && attemptTimeout > 0 && attemptTimeout < timeout {
		timeout = attemptTimeout
	}
	return timeout
}

func isNetTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func isResponseHeaderTimeout(err error) bool {
	return isNetTimeout(err) && strings.Contains(err.Error(), "timeout awaiting response headers")
}

func formatTransportTimeoutError(attempt, totalAttempts int, cause, lastStatusErr error) error {
	if attempt >= totalAttempts && lastStatusErr != nil {
		return fmt.Errorf(
			"attempt %d/%d timed out: %w (last HTTP error: %w)",
			attempt, totalAttempts, cause, lastStatusErr,
		)
	}
	return fmt.Errorf("attempt %d/%d timed out: %w", attempt, totalAttempts, cause)
}

func formatHeaderTimeoutError(attempt, totalAttempts int, timeout time.Duration, cause, lastStatusErr error) error {
	if timeout > 0 {
		if attempt >= totalAttempts && lastStatusErr != nil {
			return fmt.Errorf(
				"attempt %d/%d timed out awaiting response headers after %v: %w (last HTTP error: %w)",
				attempt, totalAttempts, timeout, cause, lastStatusErr,
			)
		}
		return fmt.Errorf(
			"attempt %d/%d timed out awaiting response headers after %v: %w",
			attempt, totalAttempts, timeout, cause,
		)
	}
	if attempt >= totalAttempts && lastStatusErr != nil {
		return fmt.Errorf(
			"attempt %d/%d timed out awaiting response headers: %w (last HTTP error: %w)",
			attempt, totalAttempts, cause, lastStatusErr,
		)
	}
	return fmt.Errorf(
		"attempt %d/%d timed out awaiting response headers: %w",
		attempt, totalAttempts, cause,
	)
}

// statusError reads and closes an error response, keeping the service's
// message when it sends one. readErr reports any failure while reading the
// error body (for example, a per-attempt deadline cutting the body short).
func statusError(resp *http.Response) (err, readErr error) {
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	var e struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &e) == nil && e.Error.Message != "" {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, e.Error.Message), readErr
	}
	return fmt.Errorf("HTTP %d", resp.StatusCode), readErr
}
