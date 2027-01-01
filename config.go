// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"net"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"go.opentelemetry.io/collector/config/configopaque"
	"go.opentelemetry.io/collector/config/configoptional"
	"go.opentelemetry.io/collector/config/configretry"
	"go.opentelemetry.io/collector/config/configtls"
	"go.opentelemetry.io/collector/exporter/exporterhelper"
	"golang.org/x/oauth2/google"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/clientinfo"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/offload"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/redact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

// apiRequestLimitBytes is the hard per-AppendRows request limit imposed by the
// BigQuery Storage Write API. It is not configurable; Write.MaxRequestBytes is
// our own headroom threshold beneath it.
const (
	apiRequestLimitBytes    = 10 * 1000 * 1000
	maxCredentialsFileBytes = 1 << 20 // 1 MiB upper bound for credentials JSON and CA bundle files
)

func readBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, &fs.PathError{Op: "open", Path: path, Err: errors.New("path is not a regular file")}
	}
	if info.Size() > maxBytes {
		return nil, &fs.PathError{Op: "open", Path: path, Err: fmt.Errorf("file size %d exceeds maximum size of %d bytes", info.Size(), maxBytes)}
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fInfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fInfo.Mode().IsRegular() {
		return nil, &fs.PathError{Op: "open", Path: path, Err: errors.New("path is not a regular file")}
	}
	if fInfo.Size() > maxBytes {
		return nil, &fs.PathError{Op: "open", Path: path, Err: fmt.Errorf("file size %d exceeds maximum size of %d bytes", fInfo.Size(), maxBytes)}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, &fs.PathError{Op: "read", Path: path, Err: fmt.Errorf("content exceeds maximum size of %d bytes", maxBytes)}
	}
	return data, nil
}

var (
	// Dataset and table IDs accept letters, numbers and underscores.
	idPattern = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
	// Project IDs are lowercase letters, digits and hyphens, with an optional
	// organization domain prefix (e.g. "example.com:my-project").
	projectPattern = regexp.MustCompile(`^(?:[a-z0-9.-]+\.[a-z]{2,}:)?[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	// KMSKeyName must be a Cloud KMS CryptoKey resource path.
	kmsKeyPattern = regexp.MustCompile(`^projects/[^/\s]+/locations/[^/\s]+/keyRings/[^/\s]+/cryptoKeys/[^/\s]+$`)
	// BigQuery label keys and values follow Google Cloud resource label rules.
	labelKeyPattern   = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,62}$`)
	labelValuePattern = regexp.MustCompile(`^[a-z0-9_-]{0,63}$`)

	// ownedCompanionViewNames lists every companion view managed when
	// auto_create.companion_views is enabled.
	ownedCompanionViewNames = []string{
		schema.SpansAsAllSpansViewName,
		schema.LogsAsAllLogsViewName,
		schema.GenAISpansViewName,
		schema.GenAILogsViewName,
		schema.GenAIMetricsViewName,
		schema.GenAIMetricExemplarsViewName,
		schema.GenAIModelCostsViewName,
		schema.GenAISessionsViewName,
		schema.GenAIToolUsageViewName,
		schema.GenAIAgentTrajectoryViewName,
		schema.MCPSpansViewName,
		schema.MCPToolUsageViewName,
		schema.ServiceSpansViewName,
		schema.HTTPRequestsViewName,
		schema.ErrorSummaryViewName,
	}

	// ownedCompanionTVFNames lists every companion TVF managed when
	// auto_create.companion_tvfs is enabled.
	ownedCompanionTVFNames = []string{
		schema.GenAILogsTVFName,
		schema.GenAIMetricExemplarsTVFName,
		schema.GenAIAgentTrajectoryTVFName,
	}
)

const (
	maxBigQueryLabels      = schema.MaxBigQueryLabels
	maxStreamPoolSize      = 16
	maxRoutingDestinations = 1024
	minTableStaleness      = time.Second
	maxTableStaleness      = 7 * 24 * time.Hour
)

// Config defines configuration for the BigQuery exporter.
//
// There is no mode enum: one schema, one exporter. A mode switch would turn
// the schema contract into a family of contracts, and every downstream query
// would have to know which one it was reading.
type Config struct {
	TimeoutSettings exporterhelper.TimeoutConfig                             `mapstructure:",squash"`
	QueueSettings   configoptional.Optional[exporterhelper.QueueBatchConfig] `mapstructure:"sending_queue"`
	BackOffConfig   configretry.BackOffConfig                                `mapstructure:"retry_on_failure"`

	// Project is the Google Cloud project owning the destination dataset.
	Project string `mapstructure:"project"`
	// Dataset is the destination BigQuery dataset ID.
	Dataset string `mapstructure:"dataset"`
	// Location is the dataset location. Required when creating a dataset;
	// for the static dataset it also serves as the DDL job location fallback
	// when dataset metadata is unreadable and neither table creation nor
	// table metadata yields a location (never applied to dynamically routed
	// foreign datasets, except when auto_create.dataset loses a creation race
	// and dataset metadata remains unreadable).
	Location string `mapstructure:"location"`
	// KMSKeyName is the default Cloud KMS key resource name
	// (projects/{p}/locations/{l}/keyRings/{r}/cryptoKeys/{k}) applied to
	// auto-created datasets and tables unless overridden per table.
	KMSKeyName string `mapstructure:"kms_key_name"`
	// Labels are default Google Cloud resource labels applied to auto-created
	// datasets, tables, and views, merged with any per-table labels.
	Labels map[string]string `mapstructure:"labels"`
	// UserAgent is an optional RFC 9110 product/comment suffix appended after
	// the primary otel-bigqueryexporter[/<version>] token in outbound
	// User-Agent headers and Storage Write API trace_id values.
	UserAgent string `mapstructure:"user_agent"`

	// Traces, Logs, and Metrics configure the three signal pipelines.
	Traces  SignalConfig `mapstructure:"traces"`
	Logs    LogsConfig   `mapstructure:"logs"`
	Metrics SignalConfig `mapstructure:"metrics"`

	// Credentials selects how the exporter authenticates.
	Credentials CredentialsConfig `mapstructure:"credentials"`

	// Endpoint overrides the Storage Write API and REST v2 control-plane endpoints.
	Endpoint EndpointConfig `mapstructure:"endpoint"`

	// AutoCreate governs dataset and table creation. Creation is a separate
	// control-plane concern; leaving it off keeps the exporter on a
	// write-only IAM path.
	AutoCreate AutoCreateConfig `mapstructure:"auto_create"`

	// Write holds Storage Write API tuning.
	Write WriteConfig `mapstructure:"write"`

	// Limits are the structural bounds applied before serialization.
	Limits LimitsConfig `mapstructure:"limits"`

	// Quarantine routes records the signal tables cannot take to an opt-in
	// dead-letter table instead of only counting them.
	Quarantine QuarantineConfig `mapstructure:"quarantine"`

	// Offload routes oversized span/log values and quarantine payloads to
	// Google Cloud Storage and records ObjectRef references in BigQuery.
	Offload OffloadConfig `mapstructure:"offload"`

	// Redaction scrubs sensitive attribute keys and string values from
	// telemetry before any offload, size check, fingerprint, or quarantine
	// serialization sees it.
	Redaction RedactionConfig `mapstructure:"redaction"`

	// Routing configures bounded dynamic multi-destination routing based on a
	// resource attribute value matched against an explicit allowlist.
	Routing RoutingConfig `mapstructure:"routing"`

	// deprecations records the deprecated keys that Unmarshal rewrote (see
	// config_deprecation.go) so the first exporter built from this
	// configuration can warn once per key. Shallow copies of Config share
	// this pointer and its sync.Once. It is not a configuration key.
	deprecations *configDeprecations `mapstructure:"-"`

	// redactionFallbackWarn deduplicates identical fallback identity warnings
	// (keyed by column, explicit attribute, and matched fallback keys) across
	// logs exporters or shallow Config copies sharing this block. Direct Config
	// struct literals leave it nil and warn on every construction. It is not a
	// configuration key.
	redactionFallbackWarn *redactionFallbackWarnState `mapstructure:"-"`
}

// SearchIndexConfig configures the single create-only BigQuery search index
// created on a signal table when auto_create.search_indexes is enabled.
// BigQuery limits each base table to one search index and one analyzer; edits
// apply only to initial index creation and never drop or rebuild an existing
// index at startup.
type SearchIndexConfig struct {
	Columns  []string `mapstructure:"columns"`
	Analyzer string   `mapstructure:"analyzer"`
}

func (s SearchIndexConfig) toSchema() schema.SearchIndexConfig {
	return schema.SearchIndexConfig{
		Columns:  s.Columns,
		Analyzer: s.Analyzer,
	}
}

// SignalConfig is the per-signal destination, partition lifecycle, and
// governance policy.
type SignalConfig struct {
	Table                   string            `mapstructure:"table"`
	PartitionGranularity    string            `mapstructure:"partition_granularity"`
	Clustering              []string          `mapstructure:"clustering"`
	PartitionExpirationDays int               `mapstructure:"partition_expiration_days"`
	RequirePartitionFilter  bool              `mapstructure:"require_partition_filter"`
	KMSKeyName              string            `mapstructure:"kms_key_name"`
	Labels                  map[string]string `mapstructure:"labels"`
	MaxStaleness            string            `mapstructure:"max_staleness"`
	SearchIndex             SearchIndexConfig `mapstructure:"search_index"`
}

// LogsConfig adds the log-only record identity settings.
type LogsConfig struct {
	Table                   string            `mapstructure:"table"`
	PartitionGranularity    string            `mapstructure:"partition_granularity"`
	Clustering              []string          `mapstructure:"clustering"`
	PartitionExpirationDays int               `mapstructure:"partition_expiration_days"`
	RequirePartitionFilter  bool              `mapstructure:"require_partition_filter"`
	KMSKeyName              string            `mapstructure:"kms_key_name"`
	Labels                  map[string]string `mapstructure:"labels"`
	MaxStaleness            string            `mapstructure:"max_staleness"`
	SearchIndex             SearchIndexConfig `mapstructure:"search_index"`

	// LogNameAttribute names a string log record attribute that carries the
	// log_name column. When unset, or absent on a record, log_name falls back
	// to well-known log name attributes, then to the service name, then to
	// "default".
	LogNameAttribute string `mapstructure:"log_name_attribute"`

	// InsertIDAttribute names a string log record attribute that carries an
	// upstream record ID for the insert_id column. When unset, or absent on a
	// record, insert_id falls back to well-known insert ID attributes, then to
	// a synthesized content hash when SynthesizeInsertID is true.
	//
	// The dedup view treats insert_id as record identity within a log stream
	// and timestamp, so only name an attribute whose values are unique per
	// record.
	InsertIDAttribute string `mapstructure:"insert_id_attribute"`

	// SynthesizeInsertID controls whether the exporter derives a compact
	// content-hash insert_id for log records lacking an upstream insert_id
	// attribute. Defaults to true so retry deduplication works out of the box;
	// setting false emits NULL for insert_id on ID-less logs under the v1
	// contract and withdraws retry deduplication guarantees for those records.
	SynthesizeInsertID bool `mapstructure:"synthesize_insert_id"`
}

// CredentialsConfig selects an authentication method and optional enterprise
// project/domain overrides. At most one explicit credential source (file, json,
// or impersonate_service_account) may be set; the default is application
// default credentials.
type CredentialsConfig struct {
	// File is a path to a Google credentials JSON file. The file's type must be
	// one of service_account, authorized_user, external_account,
	// external_account_authorized_user, impersonated_service_account, or
	// gdch_service_account.
	File string `mapstructure:"file"`
	// JSON is an inline credential JSON payload, masked when formatted.
	JSON configopaque.String `mapstructure:"json"`
	// ImpersonateServiceAccount is the target principal for impersonation,
	// using the ambient credentials as the source.
	ImpersonateServiceAccount string `mapstructure:"impersonate_service_account"`
	// ImpersonateDelegates is an optional chain of intermediate service
	// account principals for delegated impersonation. Requires
	// ImpersonateServiceAccount.
	ImpersonateDelegates []string `mapstructure:"impersonate_delegates"`
	// QuotaProject overrides the project billed and charged for API quota.
	QuotaProject string `mapstructure:"quota_project"`
	// UniverseDomain overrides the Google Cloud universe domain (default
	// "googleapis.com") for Sovereign Cloud / Trusted Partner Cloud
	// deployments. When unset, any universe_domain embedded in credentials.file
	// or credentials.json is propagated automatically; conflicts with
	// credentials.universe_domain or GOOGLE_CLOUD_UNIVERSE_DOMAIN fail startup.
	UniverseDomain string `mapstructure:"universe_domain"`
	// STSAudience is the target Security Token Service audience sent when
	// exchanging tokens for gdch_service_account credentials. Required when
	// using gdch_service_account credentials; unused by other credential
	// types, though any non-empty value is still validated.
	STSAudience string `mapstructure:"sts_audience"`
}

// EndpointConfig overrides the service endpoints for emulator, Private Google
// Access, Private Service Connect, and Sovereign Cloud use.
//
// Insecure transport and disabled authentication are separate explicit flags
// rather than an inferred consequence of setting an endpoint. Someone pointing
// at an internal proxy with real credentials should not silently lose TLS.
type EndpointConfig struct {
	// URL is the alternate Storage Write API gRPC endpoint.
	URL string `mapstructure:"url"`
	// AdminURL is the alternate BigQuery REST v2 control-plane endpoint
	// used during startup metadata validation and DDL execution.
	AdminURL string `mapstructure:"admin_url"`
	// StorageURL is the alternate Cloud Storage REST API endpoint used for
	// oversized payload offloading.
	StorageURL string `mapstructure:"storage_url"`
	// Insecure disables TLS. Refused unless the endpoint is a loopback
	// address.
	Insecure bool `mapstructure:"insecure"`
	// WithoutAuthentication sends no credentials. Refused unless the
	// endpoint is a loopback address.
	WithoutAuthentication bool `mapstructure:"without_authentication"`
	// TLS configures custom root CAs, mTLS client certificates, server name
	// overrides, and TLS version/cipher constraints for Storage Write gRPC,
	// BigQuery REST metadata, and HTTPS GCS offload connections.
	TLS configtls.ClientConfig `mapstructure:"tls"`
}

// AutoCreateConfig controls creation of the destination dataset, tables,
// views, search indexes, and companion table-valued functions.
type AutoCreateConfig struct {
	Dataset bool `mapstructure:"dataset"`
	Tables  bool `mapstructure:"tables"`
	// CompanionViews creates the companion views over the dedup views if absent
	// and reconciles an existing view to the current definition (the query
	// only, best effort): otel_spans_as_allspans, v_gen_ai_spans,
	// v_gen_ai_model_costs, v_gen_ai_sessions, v_gen_ai_tool_usage,
	// v_gen_ai_agent_trajectory, v_mcp_spans, v_mcp_tool_usage,
	// v_service_spans, v_http_requests, and v_error_summary with the
	// traces table, otel_logs_as_alllogs (over raw otel_logs) and v_gen_ai_logs
	// (once the traces dedup view exists) with the logs table, and
	// v_gen_ai_metrics and v_gen_ai_metric_exemplars with the metrics table
	// (the latter once the traces dedup view exists). Requires tables.
	CompanionViews bool `mapstructure:"companion_views"`
	// AllowUnprunableViews creates the companion views that join spans on a
	// row-dependent window (v_gen_ai_logs, v_gen_ai_metric_exemplars, and
	// v_gen_ai_agent_trajectory) even when the spans table requires a
	// partition filter. The cross-signal views join the span deduplication
	// view on a row-dependent timestamp window rather than a constant
	// start_time filter, and v_gen_ai_agent_trajectory joins each span to its
	// parent and child spans on such a window, so BigQuery rejects queries
	// over them when the spans table requires a partition filter. By default
	// they are therefore skipped with a warning at startup in that case; the
	// other companion views are created either way. Whether the spans table
	// requires a partition filter is read from its metadata at startup, and
	// traces.require_partition_filter is consulted only while the table does
	// not exist yet.
	AllowUnprunableViews bool `mapstructure:"allow_unprunable_views"`
	// SearchIndexes runs CREATE SEARCH INDEX IF NOT EXISTS on signal tables
	// at startup. Requires tables and bigquery.jobs.create.
	SearchIndexes bool `mapstructure:"search_indexes"`
	// CompanionTVFs creates and reconciles the bounded-window companion
	// Table-Valued Functions (tvf_gen_ai_logs, tvf_gen_ai_metric_exemplars,
	// and tvf_gen_ai_agent_trajectory) at startup via CREATE OR REPLACE TABLE
	// FUNCTION, providing partition-prunable alternatives to the three
	// unprunable companion views when require_partition_filter is enabled.
	// Each TVF is provisioned once its prerequisite views exist
	// (v_gen_ai_spans for tvf_gen_ai_agent_trajectory, otel_logs_dedup and
	// otel_spans_dedup for tvf_gen_ai_logs, and v_gen_ai_metrics and
	// otel_spans_dedup for tvf_gen_ai_metric_exemplars); a missing or
	// unreadable prerequisite view is skipped with a notice/warning so
	// multi-signal exporters can start in any order. Startup checks existing
	// routine metadata so matching routines skip DDL without issuing a job,
	// and retries transient 409 / serialization conflicts with a short bounded
	// backoff. Requires tables, bigquery.jobs.create, bigquery.routines.create,
	// and bigquery.routines.update (plus bigquery.routines.get to skip no-op
	// DDL when an existing routine already matches).
	CompanionTVFs bool `mapstructure:"companion_tvfs"`
}

// WriteConfig holds Storage Write API tuning knobs.
type WriteConfig struct {
	// MaxRequestBytes is our own request-size headroom threshold, enforced
	// after protobuf serialization and before AppendRows. It is deliberately
	// distinct from, and below, the API's own per-request limit.
	MaxRequestBytes int `mapstructure:"max_request_bytes"`
	// MaxRowBytes rejects individual serialized rows above this size.
	MaxRowBytes int `mapstructure:"max_row_bytes"`
	// MaxInflightRequests bounds asynchronous in-flight appends.
	MaxInflightRequests int `mapstructure:"max_inflight_requests"`
	// MaxInflightBytes bounds the memory held by in-flight appends.
	MaxInflightBytes int `mapstructure:"max_inflight_bytes"`
	// StreamPoolSize sets the number of default-stream ManagedStream
	// instances opened per destination table (1..16). When greater than 1,
	// each table's writer pool opens N dedicated per-stream AppendRows
	// connections and sizes its gRPC connection pool to at least N.
	StreamPoolSize int `mapstructure:"stream_pool_size"`
	// EnableMultiplexing enables BigQuery Storage Write API connection
	// sharing when write.stream_pool_size is 1.
	EnableMultiplexing bool `mapstructure:"enable_multiplexing"`
	// ConnectionPoolSize sets the gRPC connection pool size for the
	// Storage Write client. When write.stream_pool_size > 1, the client uses
	// max(connection_pool_size, stream_pool_size).
	ConnectionPoolSize int `mapstructure:"connection_pool_size"`
	// Compression selects the gRPC compressor for AppendRows calls ("" or "gzip").
	Compression string `mapstructure:"compression"`
	// Keepalive configures gRPC client keepalive parameters for Storage
	// Write streams.
	Keepalive KeepaliveConfig `mapstructure:"keepalive"`
	// Backpressure configures optional adaptive AIMD request sizing and
	// in-flight concurrency control under Storage Write API congestion.
	Backpressure BackpressureConfig `mapstructure:"backpressure"`
}

// BackpressureConfig configures optional adaptive AIMD batch sizing and
// concurrency control for Storage Write API appends.
type BackpressureConfig struct {
	// Enabled turns on adaptive AIMD adjustment of effective request bytes
	// and effective in-flight request count.
	Enabled bool `mapstructure:"enabled"`
	// MinRequestBytes is the AIMD floor for the effective per-request byte
	// split threshold. Must be positive and <= write.max_request_bytes.
	MinRequestBytes int `mapstructure:"min_request_bytes"`
	// MinInflightRequests is the AIMD floor for effective concurrent
	// AppendRows sub-requests. Must be >= 1 and <= write.max_inflight_requests.
	MinInflightRequests int `mapstructure:"min_inflight_requests"`
	// DecreaseFactor is the multiplicative decrease factor applied on
	// throttle or slow-ack signals. Must be in (0.0, 1.0).
	DecreaseFactor float64 `mapstructure:"decrease_factor"`
	// RecoveryInterval is the minimum elapsed time between additive recovery
	// steps on clean acknowledgements. Must be positive.
	RecoveryInterval time.Duration `mapstructure:"recovery_interval"`
	// LatencyThreshold triggers a multiplicative decrease when an AppendResult
	// acknowledgement exceeds this duration (0 disables latency-based decrease).
	LatencyThreshold time.Duration `mapstructure:"latency_threshold"`
}

// KeepaliveConfig configures gRPC client keepalive parameters.
type KeepaliveConfig struct {
	// Time is the idle duration after which the client pings the server.
	Time time.Duration `mapstructure:"time"`
	// Timeout is the duration the client waits for a keepalive ping ack.
	Timeout time.Duration `mapstructure:"timeout"`
	// PermitWithoutStream sends keepalive pings even with no active RPCs.
	PermitWithoutStream bool `mapstructure:"permit_without_stream"`
}

// LimitsConfig mirrors transform.Limits in configuration.
type LimitsConfig struct {
	MaxAttributeCount    int `mapstructure:"max_attribute_count"`
	MaxEventCount        int `mapstructure:"max_event_count"`
	MaxLinkCount         int `mapstructure:"max_link_count"`
	MaxNestingDepth      int `mapstructure:"max_nesting_depth"`
	MaxCollectionSize    int `mapstructure:"max_collection_size"`
	MaxAttributeKeyBytes int `mapstructure:"max_attribute_key_bytes"`
	MaxValueBytes        int `mapstructure:"max_value_bytes"`
	// OnOversize controls what happens when a string or bytes value exceeds
	// MaxValueBytes: "reject" (default, keeps the v1.0.0 table schema) drops
	// the record; "truncate" (opt-in, requires the v1.1.0 table schema with
	// is_truncated) truncates eligible values at UTF-8 rune boundaries after
	// any GCS offload and sets is_truncated=true.
	OnOversize string `mapstructure:"on_oversize"`
}

func (l LimitsConfig) toTransform() transform.Limits {
	return transform.Limits{
		MaxAttributeCount:    l.MaxAttributeCount,
		MaxEventCount:        l.MaxEventCount,
		MaxLinkCount:         l.MaxLinkCount,
		MaxNestingDepth:      l.MaxNestingDepth,
		MaxCollectionSize:    l.MaxCollectionSize,
		MaxAttributeKeyBytes: l.MaxAttributeKeyBytes,
		MaxValueBytes:        l.MaxValueBytes,
		OnOversize:           l.OnOversize,
	}
}

// QuarantineConfig controls the opt-in dead-letter table.
//
// When enabled, a record that is permanently rejected, whether by the record
// contract, a structural limit, serialization, the row size limit or the
// service's own row validation, is also written to Table with its error code
// and its original content, so it can be inspected and replayed. Quarantine
// writes are best effort: they are never retried, and they never change the
// outcome of the signal write that rejected the record.
type QuarantineConfig struct {
	Enabled bool `mapstructure:"enabled"`
	// Table is the quarantine table ID in the destination dataset.
	Table                   string            `mapstructure:"table"`
	PartitionExpirationDays int               `mapstructure:"partition_expiration_days"`
	RequirePartitionFilter  bool              `mapstructure:"require_partition_filter"`
	KMSKeyName              string            `mapstructure:"kms_key_name"`
	Labels                  map[string]string `mapstructure:"labels"`
	MaxStaleness            string            `mapstructure:"max_staleness"`
	// MetadataOnly omits raw_payload, raw_attributes, and payload_ref from
	// quarantine rows when enabled, writing only metadata columns.
	MetadataOnly bool `mapstructure:"metadata_only"`
	// MaxRawPayloadBytes bounds the UTF-8 byte length of raw_payload in
	// quarantine rows before any row-size cap is applied.
	MaxRawPayloadBytes int `mapstructure:"max_raw_payload_bytes"`
	// Timeout bounds each best-effort quarantine Append call on a context
	// detached from the caller's export cancellation.
	Timeout time.Duration `mapstructure:"timeout"`
}

// OffloadConfig configures optional large-payload offloading to Google Cloud
// Storage with BigQuery ObjectRef references in object_refs and quarantine
// payload_ref.
type OffloadConfig struct {
	Enabled bool `mapstructure:"enabled"`
	// Bucket is the destination GCS bucket name (without gs://).
	Bucket string `mapstructure:"bucket"`
	// Prefix is the object key prefix within Bucket.
	Prefix string `mapstructure:"prefix"`
	// Authorizer is the optional BigQuery connection resource name
	// recorded in ObjectRef.authorizer.
	Authorizer string `mapstructure:"authorizer"`
	// KMSKeyName is the optional Cloud KMS CryptoKey resource name
	// (projects/{p}/locations/{l}/keyRings/{r}/cryptoKeys/{k}) applied as
	// customer-managed encryption (CMEK) on uploaded GCS offload objects.
	KMSKeyName string `mapstructure:"kms_key_name"`
	// MinBytes is the minimum byte length for a value to be offloaded.
	MinBytes int `mapstructure:"min_bytes"`
	// MaxObjectBytes is the maximum byte length eligible for offloading.
	MaxObjectBytes int `mapstructure:"max_object_bytes"`
	// MaxConcurrency bounds concurrent GCS uploads within an offload batch.
	MaxConcurrency int `mapstructure:"max_concurrency"`
	// CacheSize bounds the in-memory LRU cache of content-addressed object
	// generations across batches (0 disables cross-batch caching).
	CacheSize int `mapstructure:"cache_size"`
	// Timeout bounds each object upload attempt.
	Timeout time.Duration `mapstructure:"timeout"`
}

// RedactionConfig configures client-side scrubbing of sensitive attribute
// keys and string values. Redaction runs as the first step of every
// transform, on a copy of the batch, so the Storage Write API, the GCS
// offloader, the record fingerprints, and the quarantine table only ever see
// the masked form.
//
// Startup warnings for redaction.blocked_keys or redaction.pseudonymize_keys
// matching built-in fallback log identity attributes are deduplicated per
// distinct warning (column, explicit attribute, matched keys, and
// pseudonymized keys) on Configs initialized by CreateDefaultConfig or
// Unmarshal; direct Config struct literals leave the deduplication state nil
// and warn on every logs exporter construction.
type RedactionConfig struct {
	Enabled bool `mapstructure:"enabled"`
	// BlockedKeys are attribute keys whose whole value is replaced by
	// MaskReplacement. Matching is case-insensitive; a key containing '*' is
	// a glob. Merged with the built-in list unless DisableDefaultKeys is set.
	BlockedKeys []string `mapstructure:"blocked_keys"`
	// DisableDefaultKeys drops the built-in key list (authorization, cookie,
	// api_key, *token, *secret*, *password*, ...) so only BlockedKeys apply.
	DisableDefaultKeys bool `mapstructure:"disable_default_keys"`
	// BlockedValuePatterns are RE2 regular expressions; every match inside a
	// string attribute value, span name, span status message, span event
	// name, log event name, log severity text, or (when RedactLogBody is
	// set) string log body is replaced by MaskReplacement.
	BlockedValuePatterns []string `mapstructure:"blocked_value_patterns"`
	// MaskReplacement is the replacement text. Defaults to "[REDACTED]".
	MaskReplacement string `mapstructure:"mask_replacement"`
	// RedactLogBody also scans string, map, and slice log bodies.
	RedactLogBody bool `mapstructure:"redact_log_body"`
	// HMACKey is the secret key PseudonymizeKeys digests values with: at
	// least 16 bytes when PseudonymizeKeys is set, and masked whenever the
	// configuration is printed or serialized. A new key gives every value a
	// new pseudonym, so groups and joins do not span a key change.
	HMACKey configopaque.String `mapstructure:"hmac_key"`
	// HMACKeyID, when set, labels every pseudonym with the key that made it,
	// "hmac-sha256:<hmac_key_id>:<hex>", so a key rotation is visible in the
	// data: 1 to 32 ASCII letters, digits, '_', or '-'.
	HMACKeyID string `mapstructure:"hmac_key_id"`
	// PseudonymizeKeys are attribute keys whose whole value is replaced by a
	// pseudonym instead of MaskReplacement: "hmac-sha256:" and the lowercase
	// hex HMAC-SHA256 of the value under HMACKey. Equal values get equal
	// pseudonyms, so they still group and join. Keys match like BlockedKeys
	// and must not overlap them (built-in or configured); a key that a
	// blocked glob and a pseudonymize glob both match is masked.
	PseudonymizeKeys []string `mapstructure:"pseudonymize_keys"`
	// ParseJSONStrings parses string values whose trimmed content starts with
	// '{' or '[' and ends with the matching '}' or ']' as bounded JSON and
	// applies BlockedKeys, PseudonymizeKeys, and BlockedValuePatterns inside
	// the decoded tree (including nested JSON strings within the remaining
	// depth budget). Oversized, over-depth, or malformed strings fall back to
	// BlockedValuePatterns regex scrubbing on the raw string.
	ParseJSONStrings bool `mapstructure:"parse_json_strings"`
	// MaxJSONParseBytes bounds the raw byte length of a string decoded when
	// ParseJSONStrings is enabled. Defaults to 65536 (64 KiB) with an upper
	// bound of 1048576 (1 MiB); 0 uses the default.
	MaxJSONParseBytes int `mapstructure:"max_json_parse_bytes"`
	// MaxJSONParseDepth bounds the container nesting depth decoded when
	// ParseJSONStrings is enabled. Defaults to 16 with an upper bound of 64;
	// 0 uses the default.
	MaxJSONParseDepth int `mapstructure:"max_json_parse_depth"`
}

// RoutingConfig configures optional bounded dynamic multi-destination routing
// from a resource attribute value to an explicit allowlist of BigQuery tables.
type RoutingConfig struct {
	// FromResourceAttribute names the string resource attribute used to select
	// a destination from AllowedDestinations. When empty, all telemetry writes
	// to the static project/dataset/signal table (zero routing overhead).
	FromResourceAttribute string `mapstructure:"from_resource_attribute"`
	// AllowedDestinations enumerates every destination table dynamic routing
	// may write to. Wildcards are forbidden; unmatched, missing, or non-string
	// attribute values are permanently rejected with reason="unmatched_route".
	AllowedDestinations []RoutingDestination `mapstructure:"allowed_destinations"`
	// MaxDestinations bounds the number of concurrent destination writers held
	// in the LRU stream pool (default 64, maximum 1024).
	MaxDestinations int `mapstructure:"max_destinations"`
	// IdleTTL evicts and closes destination writers that have been idle for at
	// least this duration (default 15m).
	IdleTTL time.Duration `mapstructure:"idle_ttl"`
}

// RoutingDestination names one allowlisted BigQuery destination dataset and
// optional per-signal table overrides.
type RoutingDestination struct {
	// Alias is an optional match key compared against FromResourceAttribute.
	// When empty, MatchKey defaults to "project.dataset".
	Alias        string `mapstructure:"alias"`
	Project      string `mapstructure:"project"`
	Dataset      string `mapstructure:"dataset"`
	TracesTable  string `mapstructure:"traces_table"`
	LogsTable    string `mapstructure:"logs_table"`
	MetricsTable string `mapstructure:"metrics_table"`
}

// MatchKey returns the exact resource attribute value that selects d.
func (d RoutingDestination) MatchKey() string {
	if d.Alias != "" {
		return d.Alias
	}
	return d.Project + "." + d.Dataset
}

// TableForSignal resolves the BigQuery table ID for signal under cfg, using
// d's per-signal override when non-empty and otherwise falling back to cfg's
// signal table setting (or the canonical default table name).
func (d RoutingDestination) TableForSignal(signal string, cfg *Config) string {
	switch signal {
	case schema.SignalSpans:
		if d.TracesTable != "" {
			return d.TracesTable
		}
		if cfg != nil && cfg.Traces.Table != "" {
			return cfg.Traces.Table
		}
		return "otel_spans"
	case schema.SignalLogs:
		if d.LogsTable != "" {
			return d.LogsTable
		}
		if cfg != nil && cfg.Logs.Table != "" {
			return cfg.Logs.Table
		}
		return "otel_logs"
	case schema.SignalMetrics:
		if d.MetricsTable != "" {
			return d.MetricsTable
		}
		if cfg != nil && cfg.Metrics.Table != "" {
			return cfg.Metrics.Table
		}
		return "otel_metrics"
	default:
		return ""
	}
}

// effectiveBlockedKeys is the key list a Redactor is built from: the
// built-in defaults unless disabled, followed by the configured keys.
func (r RedactionConfig) effectiveBlockedKeys() []string {
	var keys []string
	if !r.DisableDefaultKeys {
		keys = append(keys, redact.DefaultBlockedKeys()...)
	}
	return append(keys, r.BlockedKeys...)
}

// toRedact builds the redact.Config for this configuration. onRedact may be
// nil.
func (r RedactionConfig) toRedact(onRedact func(matchType string, n int)) redact.Config {
	mask := r.MaskReplacement
	if mask == "" {
		mask = redact.DefaultMaskReplacement
	}
	return redact.Config{
		BlockedKeys:          r.effectiveBlockedKeys(),
		BlockedValuePatterns: r.BlockedValuePatterns,
		MaskReplacement:      mask,
		RedactLogBody:        r.RedactLogBody,
		HMACKey:              string(r.HMACKey),
		HMACKeyID:            r.HMACKeyID,
		PseudonymizeKeys:     r.PseudonymizeKeys,
		ParseJSONStrings:     r.ParseJSONStrings,
		MaxJSONParseBytes:    r.MaxJSONParseBytes,
		MaxJSONParseDepth:    r.MaxJSONParseDepth,
		OnRedact:             onRedact,
	}
}

// tableContract selects the BigQuery table schema contract required by cfg.
// Enabling limits.on_oversize: truncate opts into ContractV1_1 (which adds the
// nullable is_truncated column); the default "reject" (or empty) stays on
// ContractV1 so existing v1.0.0 tables require no schema changes.
func (cfg *Config) tableContract() schema.Contract {
	if cfg != nil && cfg.Limits.OnOversize == transform.OnOversizeTruncate {
		return schema.ContractV1_1
	}
	return schema.ContractV1
}

// Validate checks the configuration against the active schema contract
// selected by cfg and fails fast at startup.
func (cfg *Config) Validate() error {
	return cfg.ValidateForContract(cfg.tableContract())
}

// ValidateForContract checks the configuration against contract c (for example
// accounting for reserved otel_schema_* labels when checking the 64-label
// BigQuery table limit) and fails fast at startup.
func (cfg *Config) ValidateForContract(c schema.Contract) error {
	var errs []error
	if cfg.TimeoutSettings.Timeout <= 0 {
		errs = append(errs, errors.New("timeout must be positive so startup and export attempts are bounded"))
	}

	if cfg.Project == "" {
		errs = append(errs, errors.New("project must be specified"))
	} else if !projectPattern.MatchString(cfg.Project) {
		errs = append(errs, fmt.Errorf("project %q is not a valid Google Cloud project ID", cfg.Project))
	}

	if cfg.Dataset == "" {
		errs = append(errs, errors.New("dataset must be specified"))
	} else if !idPattern.MatchString(cfg.Dataset) {
		errs = append(errs, fmt.Errorf("dataset %q must contain only letters, numbers and underscores", cfg.Dataset))
	}

	if cfg.Location != "" && (strings.TrimSpace(cfg.Location) == "" || strings.ContainsAny(cfg.Location, " \t\r\n")) {
		errs = append(errs, fmt.Errorf("location %q must not be blank or contain whitespace", cfg.Location))
	}
	if err := clientinfo.ValidateUserAgent(cfg.UserAgent); err != nil {
		errs = append(errs, fmt.Errorf("user_agent %q %w", cfg.UserAgent, err))
	}

	signalTables := []struct {
		name  string
		table string
	}{
		{"traces.table", cfg.Traces.Table},
		{"logs.table", cfg.Logs.Table},
		{"metrics.table", cfg.Metrics.Table},
	}
	for _, st := range signalTables {
		if st.table == "" {
			errs = append(errs, fmt.Errorf("%s must not be empty", st.name))
		} else if !idPattern.MatchString(st.table) {
			errs = append(errs, fmt.Errorf("%s %q must contain only letters, numbers and underscores", st.name, st.table))
		}
	}
	for i := 0; i < len(signalTables); i++ {
		for j := i + 1; j < len(signalTables); j++ {
			if tableNamesCollide(signalTables[i].table, signalTables[j].table) {
				errs = append(errs, fmt.Errorf(
					"%s (%q) and %s (%q) must differ case-insensitively",
					signalTables[i].name, signalTables[i].table,
					signalTables[j].name, signalTables[j].table,
				))
			}
		}
	}

	for name, days := range map[string]int{
		"traces.partition_expiration_days":     cfg.Traces.PartitionExpirationDays,
		"logs.partition_expiration_days":       cfg.Logs.PartitionExpirationDays,
		"metrics.partition_expiration_days":    cfg.Metrics.PartitionExpirationDays,
		"quarantine.partition_expiration_days": cfg.Quarantine.PartitionExpirationDays,
	} {
		if days < 0 {
			errs = append(errs, fmt.Errorf("%s (%d) must not be negative", name, days))
		} else if days > schema.MaxPartitionExpirationDays {
			errs = append(errs, fmt.Errorf("%s (%d) must not exceed %d", name, days, schema.MaxPartitionExpirationDays))
		}
	}

	errs = append(errs, cfg.validateSignalsForContract(c)...)
	errs = append(errs, cfg.validateGovernanceForContract(c)...)
	errs = append(errs, cfg.validateWrite()...)
	errs = append(errs, cfg.validateStreamPool()...)
	errs = append(errs, cfg.validateBackpressure()...)
	errs = append(errs, cfg.validateCredentials()...)
	errs = append(errs, cfg.validateEndpoint()...)
	errs = append(errs, cfg.validateQuarantine()...)
	errs = append(errs, cfg.validateOffload()...)
	errs = append(errs, cfg.validateRedaction()...)
	errs = append(errs, cfg.validateRouting()...)
	errs = append(errs, cfg.validateAutoCreateObjectCollisions()...)

	if err := cfg.Limits.toTransform().Validate(); err != nil {
		errs = append(errs, err)
	}

	if cfg.AutoCreate.Dataset && cfg.Location == "" {
		errs = append(errs, errors.New("location is required when auto_create.dataset is enabled"))
	}
	if cfg.AutoCreate.CompanionViews && !cfg.AutoCreate.Tables {
		errs = append(errs, errors.New("auto_create.companion_views requires auto_create.tables"))
	}
	if cfg.AutoCreate.SearchIndexes && !cfg.AutoCreate.Tables {
		errs = append(errs, errors.New("auto_create.search_indexes requires auto_create.tables"))
	}
	if cfg.AutoCreate.CompanionTVFs && !cfg.AutoCreate.Tables {
		errs = append(errs, errors.New("auto_create.companion_tvfs requires auto_create.tables"))
	}
	if cfg.Endpoint.WithoutAuthentication {
		if cfg.AutoCreate.Dataset {
			errs = append(errs, errors.New(
				"auto_create.dataset cannot be enabled with endpoint.without_authentication"))
		}
		if cfg.AutoCreate.Tables {
			errs = append(errs, errors.New(
				"auto_create.tables cannot be enabled with endpoint.without_authentication"))
		}
		if cfg.AutoCreate.SearchIndexes {
			errs = append(errs, errors.New(
				"auto_create.search_indexes cannot be enabled with endpoint.without_authentication"))
		}
		if cfg.AutoCreate.CompanionTVFs {
			errs = append(errs, errors.New(
				"auto_create.companion_tvfs cannot be enabled with endpoint.without_authentication"))
		}
	}

	if !cfg.BackOffConfig.Enabled {
		// Not an error, but worth stating: with retries off, a transient
		// BigQuery blip drops data that the no-loss contract otherwise covers.
		_ = cfg.BackOffConfig
	} else if cfg.BackOffConfig.MaxElapsedTime == 0 {
		// An unbounded retry horizon makes the at-most-N+1 duplicate bound
		// meaningless, because N is then unbounded.
		errs = append(errs, errors.New(
			"retry_on_failure.max_elapsed_time must be finite: an unbounded horizon "+
				"removes the bound on duplicate copies per logical record"))
	}

	return errors.Join(errs...)
}

func (cfg *Config) validateSignalsForContract(c schema.Contract) []error {
	var errs []error
	for _, sig := range []struct {
		prefix      string
		tableSchema *storagepb.TableSchema
		granularity string
		clustering  []string
		searchIndex SearchIndexConfig
	}{
		{"traces", schema.SpansTableSchemaForContract(c), cfg.Traces.PartitionGranularity, cfg.Traces.Clustering, cfg.Traces.SearchIndex},
		{"logs", schema.LogsTableSchemaForContract(c), cfg.Logs.PartitionGranularity, cfg.Logs.Clustering, cfg.Logs.SearchIndex},
		{"metrics", schema.MetricsTableSchemaForContract(c), cfg.Metrics.PartitionGranularity, cfg.Metrics.Clustering, cfg.Metrics.SearchIndex},
	} {
		if _, err := schema.ValidatePartitionGranularity(sig.granularity); err != nil {
			errs = append(errs, fmt.Errorf("%s.%w", sig.prefix, err))
		}
		if err := schema.ValidateSignalClustering(sig.tableSchema, sig.clustering); err != nil {
			errs = append(errs, fmt.Errorf("%s.%w", sig.prefix, err))
		}
		if err := schema.ValidateSearchIndexConfig(sig.tableSchema, sig.searchIndex.toSchema()); err != nil {
			errs = append(errs, fmt.Errorf("%s.%w", sig.prefix, err))
		}
	}
	return errs
}

func (cfg *Config) validateGovernanceForContract(c schema.Contract) []error {
	var errs []error
	for _, item := range []struct {
		field string
		value string
	}{
		{"kms_key_name", cfg.KMSKeyName},
		{"traces.kms_key_name", cfg.Traces.KMSKeyName},
		{"logs.kms_key_name", cfg.Logs.KMSKeyName},
		{"metrics.kms_key_name", cfg.Metrics.KMSKeyName},
		{"quarantine.kms_key_name", cfg.Quarantine.KMSKeyName},
	} {
		if err := validateKMSKeyName(item.field, item.value); err != nil {
			errs = append(errs, err)
		}
	}

	reservedCount := len(schema.ContractLabels(c))
	maxCustomerLabels := schema.MaxBigQueryLabels - reservedCount
	if maxCustomerLabels < 0 {
		maxCustomerLabels = 0
	}

	for _, item := range []struct {
		field  string
		labels map[string]string
	}{
		{"labels", cfg.Labels},
		{"traces.labels", cfg.Traces.Labels},
		{"logs.labels", cfg.Logs.Labels},
		{"metrics.labels", cfg.Metrics.Labels},
		{"quarantine.labels", cfg.Quarantine.Labels},
	} {
		if err := validateLabelsMapForContract(item.field, item.labels, maxCustomerLabels, reservedCount); err != nil {
			errs = append(errs, err)
		}
		if item.field != "labels" && len(cfg.Labels) > 0 && len(item.labels) > 0 {
			if merged := mergeLabels(cfg.Labels, item.labels); len(merged) > maxCustomerLabels {
				if reservedCount > 0 {
					errs = append(errs, fmt.Errorf(
						"merged labels and %s have %d entries; at most %d customer labels are allowed so BigQuery's %d-label limit accommodates %d reserved %s* schema labels",
						item.field, len(merged), maxCustomerLabels, schema.MaxBigQueryLabels, reservedCount, schema.LabelSchemaPrefix))
				} else {
					errs = append(errs, fmt.Errorf(
						"merged labels and %s have %d entries; BigQuery allows at most %d labels",
						item.field, len(merged), maxBigQueryLabels))
				}
			}
		}
	}

	for _, item := range []struct {
		field string
		value string
	}{
		{"traces.max_staleness", cfg.Traces.MaxStaleness},
		{"logs.max_staleness", cfg.Logs.MaxStaleness},
		{"metrics.max_staleness", cfg.Metrics.MaxStaleness},
		{"quarantine.max_staleness", cfg.Quarantine.MaxStaleness},
	} {
		if _, err := parseMaxStaleness(item.field, item.value); err != nil {
			errs = append(errs, err)
		}
	}
	return errs
}

func validateLabelsMapForContract(field string, m map[string]string, maxCustomerLabels, reservedCount int) error {
	if len(m) > maxCustomerLabels {
		if reservedCount > 0 {
			return fmt.Errorf(
				"%s has %d entries; at most %d customer labels are allowed so BigQuery's %d-label limit accommodates %d reserved %s* schema labels",
				field, len(m), maxCustomerLabels, schema.MaxBigQueryLabels, reservedCount, schema.LabelSchemaPrefix)
		}
		return fmt.Errorf("%s has %d entries; BigQuery allows at most %d labels", field, len(m), maxBigQueryLabels)
	}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		v := m[k]
		if schema.IsReservedSchemaLabelKey(k) {
			return fmt.Errorf(
				"%s key %q uses reserved prefix %q",
				field, k, schema.LabelSchemaPrefix)
		}
		if !labelKeyPattern.MatchString(k) {
			return fmt.Errorf(
				"%s key %q must start with a lowercase letter and contain at most 63 lowercase letters, digits, underscores, or hyphens",
				field, k)
		}
		if !labelValuePattern.MatchString(v) {
			return fmt.Errorf(
				"%s[%q] value %q must contain at most 63 lowercase letters, digits, underscores, or hyphens",
				field, k, v)
		}
	}
	return nil
}

func parseMaxStaleness(field, raw string) (time.Duration, error) {
	if raw == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("%s %q is not a valid duration: %w", field, raw, err)
	}
	if d < minTableStaleness || d > maxTableStaleness {
		return 0, fmt.Errorf("%s (%v) must be between %v and %v", field, d, minTableStaleness, maxTableStaleness)
	}
	return d, nil
}

func (cfg *Config) validateWrite() []error {
	var errs []error
	w := cfg.Write

	if w.MaxRequestBytes <= 0 {
		errs = append(errs, errors.New("write.max_request_bytes must be positive"))
	} else if w.MaxRequestBytes >= apiRequestLimitBytes {
		errs = append(errs, fmt.Errorf(
			"write.max_request_bytes (%d) must stay below the Storage Write API per-request limit of %d bytes",
			w.MaxRequestBytes, apiRequestLimitBytes))
	}

	if w.MaxRowBytes <= 0 {
		errs = append(errs, errors.New("write.max_row_bytes must be positive"))
	} else if w.MaxRowBytes > w.MaxRequestBytes {
		errs = append(errs, fmt.Errorf(
			"write.max_row_bytes (%d) must not exceed write.max_request_bytes (%d), otherwise a legal row can never be sent",
			w.MaxRowBytes, w.MaxRequestBytes))
	}

	if w.MaxInflightRequests <= 0 {
		errs = append(errs, errors.New("write.max_inflight_requests must be positive"))
	}
	if w.MaxInflightBytes <= 0 {
		errs = append(errs, errors.New("write.max_inflight_bytes must be positive"))
	}
	if w.MaxInflightBytes > 0 && w.MaxRequestBytes > 0 && w.MaxInflightBytes < w.MaxRequestBytes {
		errs = append(errs, fmt.Errorf(
			"write.max_inflight_bytes (%d) is below write.max_request_bytes (%d): a single full request could never be sent",
			w.MaxInflightBytes, w.MaxRequestBytes))
	}
	if w.ConnectionPoolSize < 0 {
		errs = append(errs, errors.New("write.connection_pool_size must not be negative"))
	} else if w.EnableMultiplexing && w.ConnectionPoolSize <= 0 {
		errs = append(errs, errors.New("write.connection_pool_size must be positive when write.enable_multiplexing is enabled"))
	}
	if w.Compression != "" && w.Compression != "gzip" {
		errs = append(errs, fmt.Errorf("write.compression %q must be empty or \"gzip\"", w.Compression))
	}
	if w.Keepalive.Time < 0 {
		errs = append(errs, errors.New("write.keepalive.time must not be negative"))
	}
	if w.Keepalive.Timeout < 0 {
		errs = append(errs, errors.New("write.keepalive.timeout must not be negative"))
	}
	return errs
}

func (cfg *Config) validateStreamPool() []error {
	var errs []error
	w := cfg.Write

	if w.StreamPoolSize < 1 || w.StreamPoolSize > maxStreamPoolSize {
		errs = append(errs, fmt.Errorf(
			"write.stream_pool_size (%d) must be between 1 and %d",
			w.StreamPoolSize, maxStreamPoolSize))
		return errs
	}
	// In static mode, when write.enable_multiplexing is false and
	// write.stream_pool_size > 1, requiring write.connection_pool_size >=
	// write.stream_pool_size prevents multiple simplex AppendRows streams from
	// sharing fewer gRPC channels than configured stream slots (including
	// connection_pool_size == 0). Dynamic routing opens one single-connection
	// client per stream slot and ignores write.connection_pool_size, so this
	// check applies only when routing.from_resource_attribute is unset.
	if strings.TrimSpace(cfg.Routing.FromResourceAttribute) == "" &&
		!w.EnableMultiplexing && w.StreamPoolSize > 1 &&
		w.ConnectionPoolSize < w.StreamPoolSize {
		errs = append(errs, fmt.Errorf(
			"write.connection_pool_size (%d) must be at least write.stream_pool_size (%d) when write.enable_multiplexing is false",
			w.ConnectionPoolSize, w.StreamPoolSize))
	}
	return errs
}

func (cfg *Config) validateBackpressure() []error {
	var errs []error
	w := cfg.Write
	b := w.Backpressure

	if b.MinRequestBytes < 0 {
		errs = append(errs, errors.New("write.backpressure.min_request_bytes must not be negative"))
	}
	if b.MinInflightRequests < 0 {
		errs = append(errs, errors.New("write.backpressure.min_inflight_requests must not be negative"))
	}
	if b.RecoveryInterval < 0 {
		errs = append(errs, errors.New("write.backpressure.recovery_interval must not be negative"))
	}
	if b.LatencyThreshold < 0 {
		errs = append(errs, errors.New("write.backpressure.latency_threshold must not be negative"))
	}
	if !b.Enabled {
		return errs
	}
	if b.MinRequestBytes <= 0 {
		errs = append(errs, errors.New("write.backpressure.min_request_bytes must be positive when write.backpressure.enabled is set"))
	} else if w.MaxRequestBytes > 0 && b.MinRequestBytes > w.MaxRequestBytes {
		errs = append(errs, fmt.Errorf(
			"write.backpressure.min_request_bytes (%d) must not exceed write.max_request_bytes (%d)",
			b.MinRequestBytes, w.MaxRequestBytes))
	}
	if b.MinInflightRequests < 1 {
		errs = append(errs, errors.New("write.backpressure.min_inflight_requests must be at least 1 when write.backpressure.enabled is set"))
	} else if w.MaxInflightRequests > 0 && b.MinInflightRequests > w.MaxInflightRequests {
		errs = append(errs, fmt.Errorf(
			"write.backpressure.min_inflight_requests (%d) must not exceed write.max_inflight_requests (%d)",
			b.MinInflightRequests, w.MaxInflightRequests))
	}
	if math.IsNaN(b.DecreaseFactor) || b.DecreaseFactor <= 0 || b.DecreaseFactor >= 1.0 {
		errs = append(errs, fmt.Errorf(
			"write.backpressure.decrease_factor (%v) must be strictly between 0 and 1",
			b.DecreaseFactor))
	}
	if b.RecoveryInterval <= 0 {
		errs = append(errs, errors.New("write.backpressure.recovery_interval must be positive when write.backpressure.enabled is set"))
	}
	return errs
}

func (cfg *Config) validateCredentials() []error {
	var errs []error
	c := cfg.Credentials
	if c.File != "" && c.JSON != "" {
		errs = append(errs, errors.New(
			"credentials.file and credentials.json are mutually exclusive"))
	}
	if c.File != "" && c.ImpersonateServiceAccount != "" {
		errs = append(errs, errors.New(
			"credentials.file and credentials.impersonate_service_account are mutually exclusive"))
	}
	if c.JSON != "" && c.ImpersonateServiceAccount != "" {
		errs = append(errs, errors.New(
			"credentials.json and credentials.impersonate_service_account are mutually exclusive"))
	}
	if len(c.ImpersonateDelegates) > 0 && c.ImpersonateServiceAccount == "" {
		errs = append(errs, errors.New(
			"credentials.impersonate_delegates requires credentials.impersonate_service_account"))
	}
	if _, err := validateUniverseDomain("credentials.universe_domain", c.UniverseDomain); err != nil {
		errs = append(errs, err)
	}
	if err := validateSTSAudience("credentials.sts_audience", c.STSAudience); err != nil {
		errs = append(errs, err)
	}
	canInspectFile := false
	if c.File != "" {
		if info, err := os.Stat(c.File); err == nil {
			switch {
			case !info.Mode().IsRegular():
				errs = append(errs, errors.New("credentials.file must point to a regular file"))
			case info.Size() > maxCredentialsFileBytes:
				errs = append(errs, fmt.Errorf("credentials.file exceeds maximum size of %d bytes", maxCredentialsFileBytes))
			default:
				canInspectFile = info.Size() > 0
			}
		}
	}
	if c.STSAudience == "" {
		var raw []byte
		switch {
		case c.JSON != "":
			raw = []byte(c.JSON)
		case canInspectFile:
			raw, _ = readBoundedRegularFile(c.File, maxCredentialsFileBytes)
		}
		if len(raw) > 0 {
			var header struct {
				Type string `json:"type"`
			}
			if json.Unmarshal(raw, &header) == nil && google.CredentialsType(header.Type) == google.GDCHServiceAccount {
				errs = append(errs, errors.New(
					"credentials.sts_audience must be set when using gdch_service_account credentials"))
			}
		}
	}
	return errs
}

func (cfg *Config) validateEndpoint() []error {
	var errs []error
	e := cfg.Endpoint

	// The metadata client sends credentials to endpoint.admin_url unless
	// endpoint.without_authentication is set, which only a loopback
	// endpoint.url accepts. Plain HTTP is therefore acceptable only to a
	// loopback admin_url, with or without authentication: anywhere else it
	// would put the bearer token, or the dataset metadata, on the wire in the
	// clear.
	if e.AdminURL != "" {
		u, err := url.Parse(e.AdminURL)
		switch {
		case err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http"):
			errs = append(errs, errors.New("endpoint.admin_url must be an absolute http(s):// URL"))
		case u.Scheme == "http" && !isLoopbackHost(u.Hostname()):
			errs = append(errs, errors.New("endpoint.admin_url must use https:// unless it is a loopback address"))
		}
	}

	if e.StorageURL != "" {
		u, err := url.Parse(e.StorageURL)
		switch {
		case err != nil || u.Host == "" || u.Hostname() == "" || strings.HasSuffix(u.Host, ":") || (u.Scheme != "https" && u.Scheme != "http"):
			errs = append(errs, errors.New("endpoint.storage_url must be an absolute http(s):// URL"))
		case u.Scheme == "http" && !isLoopbackHost(u.Hostname()):
			errs = append(errs, errors.New("endpoint.storage_url must use https:// unless it is a loopback address"))
		case u.User != nil || strings.ContainsAny(e.StorageURL, "?#"):
			// Offload appends its own object paths and query parameters to
			// this base and authenticates with the exporter credentials, so
			// the base may carry only a scheme, host, and path.
			errs = append(errs, errors.New("endpoint.storage_url must not contain user info, a query, or a fragment"))
		}
	}

	errs = append(errs, validateEndpointTLS(e, cfg.Offload.Enabled)...)

	if e.URL == "" {
		if e.Insecure {
			errs = append(errs, errors.New("endpoint.insecure requires endpoint.url"))
		}
		if e.WithoutAuthentication {
			errs = append(errs, errors.New("endpoint.without_authentication requires endpoint.url"))
		}
		return errs
	}

	if normalizeEndpointURL(e.URL) == "" {
		errs = append(errs, errors.New("endpoint.url must specify a non-empty target"))
		return errs
	}

	// Turning off TLS or authentication against a non-loopback address would
	// put real credentials, or real telemetry, on the wire in the clear. The
	// override exists for emulators, so require the endpoint to look like one.
	if e.Insecure && !isLoopback(e.URL) {
		errs = append(errs, errors.New("endpoint.insecure is only allowed for a loopback endpoint"))
	}
	if e.WithoutAuthentication && !isLoopback(e.URL) {
		errs = append(errs, errors.New("endpoint.without_authentication is only allowed for a loopback endpoint"))
	}
	return errs
}

// HasTLSConfig reports whether e.TLS configures any non-default TLS option
// (including Insecure or any explicit CA, client cert, version, cipher,
// server_name_override, insecure_skip_verify, reload, or TPM setting).
func (e EndpointConfig) HasTLSConfig() bool {
	return e.TLS.Insecure || hasExplicitTLSSettings(e.TLS)
}

// validateEndpointTLS enforces all endpoint.tls validation, loopback-only,
// and multi-plane scoping invariants. It is shared by Config.Validate() and
// runtime startup (endpointTLSConfig) so programmatic callers bypassing
// Validate() still fail closed.
func validateEndpointTLS(e EndpointConfig, offloadEnabled bool) []error {
	var errs []error
	if err := e.TLS.Validate(); err != nil {
		errs = append(errs, fmt.Errorf("endpoint.tls: %w", err))
	}
	if e.TLS.MaxVersion == "1.0" || e.TLS.MaxVersion == "1.1" {
		errs = append(errs, fmt.Errorf("endpoint.tls.max_version %q is below the minimum supported TLS version 1.2", e.TLS.MaxVersion))
	}
	if e.TLS.ReloadInterval < 0 {
		errs = append(errs, errors.New("endpoint.tls.reload_interval must not be negative"))
	}
	if e.Insecure && hasExplicitTLSSettings(e.TLS) {
		errs = append(errs, errors.New("endpoint.insecure cannot be combined with endpoint.tls settings"))
	}
	if e.TLS.Insecure && hasExplicitTLSSettings(e.TLS) {
		errs = append(errs, errors.New("endpoint.tls.insecure cannot be combined with other endpoint.tls settings"))
	}
	if e.TLS.Insecure {
		if e.URL == "" {
			errs = append(errs, errors.New("endpoint.tls.insecure requires endpoint.url"))
		} else if normalizeEndpointURL(e.URL) == "" || !isLoopback(e.URL) {
			errs = append(errs, errors.New("endpoint.tls.insecure is only allowed for a loopback endpoint"))
		}
		if e.AdminURL != "" {
			if u, err := url.Parse(e.AdminURL); err != nil || u.Hostname() == "" || !isLoopbackHost(u.Hostname()) {
				errs = append(errs, errors.New("endpoint.tls.insecure is only allowed when endpoint.admin_url is a loopback address"))
			}
		}
		if e.StorageURL != "" {
			if u, err := url.Parse(e.StorageURL); err != nil || u.Hostname() == "" || !isLoopbackHost(u.Hostname()) {
				errs = append(errs, errors.New("endpoint.tls.insecure is only allowed when endpoint.storage_url is a loopback address"))
			}
		}
	}
	if e.TLS.InsecureSkipVerify {
		if e.TLS.CAFile != "" || e.TLS.CAPem != "" {
			errs = append(errs, errors.New("endpoint.tls.insecure_skip_verify cannot be combined with endpoint.tls.ca_file or endpoint.tls.ca_pem"))
		}
		if e.URL == "" {
			errs = append(errs, errors.New("endpoint.tls.insecure_skip_verify requires endpoint.url"))
		} else if normalizeEndpointURL(e.URL) == "" || !isLoopback(e.URL) {
			errs = append(errs, errors.New("endpoint.tls.insecure_skip_verify is only allowed for a loopback endpoint"))
		}
		if e.AdminURL != "" {
			if u, err := url.Parse(e.AdminURL); err != nil || u.Hostname() == "" || !isLoopbackHost(u.Hostname()) {
				errs = append(errs, errors.New("endpoint.tls.insecure_skip_verify is only allowed when endpoint.admin_url is a loopback address"))
			}
		} else if !e.WithoutAuthentication {
			errs = append(errs, errors.New("endpoint.tls.insecure_skip_verify requires a loopback endpoint.admin_url or endpoint.without_authentication"))
		}
		if e.StorageURL != "" {
			if u, err := url.Parse(e.StorageURL); err != nil || u.Hostname() == "" || !isLoopbackHost(u.Hostname()) {
				errs = append(errs, errors.New("endpoint.tls.insecure_skip_verify is only allowed when endpoint.storage_url is a loopback address"))
			}
		} else if offloadEnabled {
			errs = append(errs, errors.New("endpoint.tls.insecure_skip_verify requires a loopback endpoint.storage_url when offload.enabled is set"))
		}
	}

	// endpoint.tls applies uniformly across Storage Write gRPC, BigQuery REST
	// metadata, and HTTPS GCS offload. Prevent silent handshake or lazy-offload
	// failures caused by mixing overridden private endpoints with default
	// public *.googleapis.com endpoints under a single server_name_override or
	// private-only CA bundle.
	if e.TLS.ServerName != "" {
		if normalizeEndpointURL(e.URL) == "" {
			errs = append(errs, errors.New("endpoint.tls.server_name_override requires endpoint.url"))
		}
		if e.AdminURL == "" && !e.WithoutAuthentication {
			errs = append(errs, errors.New("endpoint.tls.server_name_override requires endpoint.admin_url or endpoint.without_authentication"))
		}
		if e.StorageURL == "" && offloadEnabled {
			errs = append(errs, errors.New("endpoint.tls.server_name_override requires endpoint.storage_url when offload.enabled is set"))
		}
	}
	hasPrivateOnlyCA := (e.TLS.CAFile != "" || len(e.TLS.CAPem) > 0) && !e.TLS.IncludeSystemCACertsPool
	hasAnyEndpointOverride := e.URL != "" || e.AdminURL != "" || e.StorageURL != ""
	if hasPrivateOnlyCA && hasAnyEndpointOverride {
		if normalizeEndpointURL(e.URL) == "" {
			errs = append(errs, errors.New("endpoint.tls private CA with custom endpoint overrides requires endpoint.url (or set endpoint.tls.include_system_ca_certs_pool: true)"))
		}
		if e.AdminURL == "" && !e.WithoutAuthentication {
			errs = append(errs, errors.New("endpoint.tls private CA with custom endpoint overrides requires endpoint.admin_url or endpoint.without_authentication (or set endpoint.tls.include_system_ca_certs_pool: true)"))
		}
		if e.StorageURL == "" && offloadEnabled {
			errs = append(errs, errors.New("endpoint.tls private CA with custom endpoint overrides requires endpoint.storage_url when offload.enabled is set (or set endpoint.tls.include_system_ca_certs_pool: true)"))
		}
	}
	return errs
}

// hasExplicitTLSSettings reports whether t sets any TLS option other than
// Insecure. Keeping every exported field of configtls.ClientConfig enumerated
// here (and pinned by reflection tests) prevents contradictory insecure+TLS
// combinations and preserves default transport TLS behavior when endpoint.tls
// is unset.
func hasExplicitTLSSettings(t configtls.ClientConfig) bool {
	return t.InsecureSkipVerify ||
		t.ServerName != "" ||
		t.CAFile != "" ||
		t.CAPem != "" ||
		t.CertFile != "" ||
		t.CertPem != "" ||
		t.KeyFile != "" ||
		t.KeyPem != "" ||
		len(t.CipherSuites) > 0 ||
		t.IncludeInsecureCipherSuites ||
		len(t.CurvePreferences) > 0 ||
		t.IncludeSystemCACertsPool ||
		t.MinVersion != "" ||
		t.MaxVersion != "" ||
		t.ReloadInterval != 0 ||
		t.TPMConfig.Enabled ||
		t.TPMConfig.Path != "" ||
		t.TPMConfig.Auth != "" ||
		t.TPMConfig.OwnerAuth != ""
}

func (cfg *Config) validateQuarantine() []error {
	var errs []error
	q := cfg.Quarantine

	if q.Table != "" && !idPattern.MatchString(q.Table) {
		errs = append(errs, fmt.Errorf(
			"quarantine.table %q must contain only letters, numbers and underscores", q.Table))
	}
	if q.MaxRawPayloadBytes < 0 {
		errs = append(errs, errors.New("quarantine.max_raw_payload_bytes must not be negative"))
	}
	if q.Timeout < 0 {
		errs = append(errs, errors.New("quarantine.timeout must not be negative"))
	}
	if !q.Enabled {
		return errs
	}
	if q.Table == "" {
		errs = append(errs, errors.New("quarantine.table must not be empty when quarantine.enabled is set"))
	} else {
		for _, sig := range []struct {
			name  string
			table string
		}{
			{"traces.table", cfg.Traces.Table},
			{"logs.table", cfg.Logs.Table},
			{"metrics.table", cfg.Metrics.Table},
		} {
			if tableNamesCollide(q.Table, sig.table) {
				// The quarantine table has its own schema, and BigQuery table
				// names in a dataset can be case-insensitive, so sharing a
				// signal table would fail schema validation at startup.
				errs = append(errs, fmt.Errorf(
					"quarantine.table %q must differ from traces.table and logs.table (and metrics.table): collides case-insensitively with %s (%q)",
					q.Table, sig.name, sig.table))
			}
		}
	}
	if q.MaxRawPayloadBytes <= 0 {
		errs = append(errs, errors.New("quarantine.max_raw_payload_bytes must be positive when quarantine.enabled is set"))
	}
	if q.Timeout <= 0 {
		errs = append(errs, errors.New("quarantine.timeout must be positive when quarantine.enabled is set"))
	}
	return errs
}

// tableNamesCollide reports whether two configured table names would name
// the same table in a dataset whose table names are case-insensitive. Names
// are compared exactly as configured, without trimming, and only when both
// match idPattern: an empty or malformed name, including one that is only
// whitespace, is already rejected by its own check, so it never adds a
// collision error as well.
func tableNamesCollide(a, b string) bool {
	return idPattern.MatchString(a) && idPattern.MatchString(b) && strings.EqualFold(a, b)
}

// validateKMSKeyName validates an optional Cloud KMS CryptoKey resource path,
// rejecting empty segments, extra path components (such as cryptoKeyVersions),
// URL query/fragment delimiters, and whitespace or control characters.
func validateKMSKeyName(field, value string) error {
	if value == "" {
		return nil
	}
	if !kmsKeyPattern.MatchString(value) || strings.ContainsAny(value, "?#&") || hasSpaceOrControl(value) {
		return fmt.Errorf(
			"%s %q must match projects/{project}/locations/{location}/keyRings/{keyRing}/cryptoKeys/{cryptoKey}",
			field, value)
	}
	return nil
}

func hasSpaceOrControl(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func kmsKeyLocation(value string) string {
	parts := strings.Split(value, "/")
	if len(parts) != 8 {
		return ""
	}
	return parts[3]
}

func (cfg *Config) validateAutoCreateObjectCollisions() []error {
	return cfg.validateAutoCreateObjectCollisionsWith(ownedCompanionViewNames, ownedCompanionTVFNames)
}

func (cfg *Config) validateAutoCreateObjectCollisionsWith(companionViews, companionTVFs []string) []error {
	if !cfg.AutoCreate.Tables && !cfg.AutoCreate.CompanionViews && !cfg.AutoCreate.CompanionTVFs {
		return nil
	}
	signalTables := []struct {
		name  string
		table string
	}{
		{"traces.table", cfg.Traces.Table},
		{"logs.table", cfg.Logs.Table},
		{"metrics.table", cfg.Metrics.Table},
	}
	var errs []error
	if cfg.AutoCreate.Tables {
		for _, src := range signalTables {
			if !idPattern.MatchString(src.table) {
				continue
			}
			dedupView := src.table + "_dedup"
			for _, dst := range signalTables {
				if dst.name == src.name {
					continue
				}
				if tableNamesCollide(dedupView, dst.table) {
					errs = append(errs, fmt.Errorf(
						"%s (%q) auto-created dedup view %q collides case-insensitively with %s (%q)",
						src.name, src.table, dedupView, dst.name, dst.table))
				}
			}
			if cfg.Quarantine.Enabled && tableNamesCollide(dedupView, cfg.Quarantine.Table) {
				errs = append(errs, fmt.Errorf(
					"%s (%q) auto-created dedup view %q collides case-insensitively with quarantine.table (%q)",
					src.name, src.table, dedupView, cfg.Quarantine.Table))
			}
		}
	}
	checkOwnedObjects := func(kind string, names []string) {
		for _, objName := range names {
			for _, st := range signalTables {
				if tableNamesCollide(st.table, objName) {
					errs = append(errs, fmt.Errorf(
						"%s (%q) collides case-insensitively with auto-created %s %q",
						st.name, st.table, kind, objName))
				}
				if cfg.AutoCreate.Tables && idPattern.MatchString(st.table) && tableNamesCollide(st.table+"_dedup", objName) {
					errs = append(errs, fmt.Errorf(
						"%s (%q) auto-created dedup view %q collides case-insensitively with auto-created %s %q",
						st.name, st.table, st.table+"_dedup", kind, objName))
				}
			}
			if cfg.Quarantine.Enabled && tableNamesCollide(cfg.Quarantine.Table, objName) {
				errs = append(errs, fmt.Errorf(
					"quarantine.table (%q) collides case-insensitively with auto-created %s %q",
					cfg.Quarantine.Table, kind, objName))
			}
		}
	}
	if cfg.AutoCreate.CompanionViews {
		checkOwnedObjects("companion view", companionViews)
	}
	if cfg.AutoCreate.CompanionTVFs {
		checkOwnedObjects("companion TVF", companionTVFs)
	}
	return errs
}

func (cfg *Config) validateOffload() []error {
	var errs []error
	o := cfg.Offload

	if err := validateKMSKeyName("offload.kms_key_name", o.KMSKeyName); err != nil {
		errs = append(errs, err)
	} else if loc := kmsKeyLocation(o.KMSKeyName); strings.EqualFold(loc, "global") {
		errs = append(errs, fmt.Errorf(
			"offload.kms_key_name %q uses location %q, which Cloud Storage CMEK does not support; use a Cloud KMS key in the bucket's location",
			o.KMSKeyName, loc))
	}
	if o.MinBytes < 0 {
		errs = append(errs, errors.New("offload.min_bytes must not be negative"))
	}
	if o.MaxObjectBytes < 0 {
		errs = append(errs, errors.New("offload.max_object_bytes must not be negative"))
	}
	if o.CacheSize < 0 {
		errs = append(errs, errors.New("offload.cache_size must not be negative"))
	}
	if o.Timeout < 0 {
		errs = append(errs, errors.New("offload.timeout must not be negative"))
	}
	if !o.Enabled {
		return errs
	}
	bucket := strings.TrimSpace(o.Bucket)
	if bucket == "" {
		errs = append(errs, errors.New("offload.bucket must not be empty when offload.enabled is set"))
	} else if strings.HasPrefix(bucket, "gs://") || strings.Contains(bucket, "/") {
		errs = append(errs, fmt.Errorf("offload.bucket %q must be a bare bucket name without gs:// or slashes", o.Bucket))
	} else if err := offload.ValidateBucket(bucket); err != nil {
		errs = append(errs, fmt.Errorf("offload.bucket: %w", err))
	}
	if err := offload.ValidatePrefix(o.Prefix); err != nil {
		errs = append(errs, fmt.Errorf("offload.prefix: %w", err))
	}
	if err := offload.ValidateAuthorizer(o.Authorizer); err != nil {
		errs = append(errs, fmt.Errorf("offload.authorizer: %w", err))
	}
	if o.MinBytes <= 0 {
		errs = append(errs, errors.New("offload.min_bytes must be positive when offload.enabled is set"))
	}
	if o.MaxObjectBytes < o.MinBytes {
		errs = append(errs, fmt.Errorf(
			"offload.max_object_bytes (%d) must be at least offload.min_bytes (%d)",
			o.MaxObjectBytes, o.MinBytes))
	}
	if o.MaxConcurrency <= 0 {
		errs = append(errs, errors.New("offload.max_concurrency must be positive when offload.enabled is set"))
	}
	if o.Timeout <= 0 {
		errs = append(errs, errors.New("offload.timeout must be positive when offload.enabled is set"))
	}
	return errs
}

// validateRedaction checks the value patterns, the key lists, and the
// pseudonymization key and label whether or not redaction is enabled, so a
// typo surfaces before the operator flips the switch, and checks the enabled
// configuration can actually be built. No error ever includes hmac_key.
func (cfg *Config) validateRedaction() []error {
	var errs []error
	r := cfg.Redaction
	if _, err := redact.CompilePatterns(r.BlockedValuePatterns); err != nil {
		errs = append(errs, fmt.Errorf("redaction.%w", err))
	}
	for i, k := range r.BlockedKeys {
		if strings.TrimSpace(k) == "" {
			errs = append(errs, fmt.Errorf("redaction.blocked_keys[%d] is empty", i))
		}
	}
	for i, k := range r.PseudonymizeKeys {
		if strings.TrimSpace(k) == "" {
			errs = append(errs, fmt.Errorf("redaction.pseudonymize_keys[%d] is empty", i))
		}
	}
	if r.HMACKeyID != "" && !redact.ValidHMACKeyID(r.HMACKeyID) {
		errs = append(errs, errors.New("redaction.hmac_key_id must be 1 to 32 ASCII letters, digits, '_', or '-'"))
	}
	if r.HMACKey != "" && len(r.HMACKey) < redact.MinHMACKeyBytes {
		errs = append(errs, fmt.Errorf("redaction.hmac_key must be at least %d bytes", redact.MinHMACKeyBytes))
	}
	if redact.HMACKeyMalformed(string(r.HMACKey)) {
		errs = append(errs, errors.New("redaction.hmac_key must not contain NUL bytes or start or end with whitespace"))
	}
	if r.MaxJSONParseBytes < 0 || r.MaxJSONParseBytes > redact.MaxAllowedJSONParseBytes {
		errs = append(errs, fmt.Errorf("redaction.max_json_parse_bytes must be between 0 and %d (got %d)",
			redact.MaxAllowedJSONParseBytes, r.MaxJSONParseBytes))
	}
	if r.MaxJSONParseDepth < 0 || r.MaxJSONParseDepth > redact.MaxAllowedJSONParseDepth {
		errs = append(errs, fmt.Errorf("redaction.max_json_parse_depth must be between 0 and %d (got %d)",
			redact.MaxAllowedJSONParseDepth, r.MaxJSONParseDepth))
	}
	if !r.Enabled || len(errs) > 0 {
		return errs
	}
	if len(r.effectiveBlockedKeys()) == 0 && len(r.BlockedValuePatterns) == 0 && len(r.PseudonymizeKeys) == 0 {
		return append(errs, errors.New(
			"redaction.enabled is set but disable_default_keys leaves no blocked_keys and no blocked_value_patterns, and pseudonymize_keys is empty"))
	}
	if len(r.PseudonymizeKeys) > 0 && r.HMACKey == "" {
		return append(errs, fmt.Errorf(
			"redaction.hmac_key must be at least %d bytes when redaction.pseudonymize_keys is set", redact.MinHMACKeyBytes))
	}
	if i, blocked, ok := redact.KeyOverlap(r.effectiveBlockedKeys(), r.PseudonymizeKeys); ok {
		return append(errs, fmt.Errorf(
			"redaction.pseudonymize_keys[%d] %q overlaps blocked key %q (built-in or redaction.blocked_keys); a key is either masked or pseudonymized, not both",
			i, r.PseudonymizeKeys[i], blocked))
	}
	rd, err := redact.New(r.toRedact(nil))
	if err != nil {
		return append(errs, fmt.Errorf("redaction: %w", err))
	}
	// A log identity attribute that the key list masks would give every
	// record the same insert_id or log_name and collapse them in the dedup
	// view, and one it pseudonymizes would stop matching the upstream value
	// and change whenever hmac_key does, so refuse both up front.
	for _, item := range []struct{ field, key string }{
		{"logs.insert_id_attribute", cfg.Logs.InsertIDAttribute},
		{"logs.log_name_attribute", cfg.Logs.LogNameAttribute},
	} {
		switch {
		case item.key == "":
		case rd.KeyBlocked(item.key):
			errs = append(errs, fmt.Errorf(
				"%s %q matches a blocked redaction key (built-in or redaction.blocked_keys) and would be masked on every record", item.field, item.key))
		case rd.KeyPseudonymized(item.key):
			errs = append(errs, fmt.Errorf(
				"%s %q matches redaction.pseudonymize_keys and would be replaced by a pseudonym on every record", item.field, item.key))
		}
	}
	return errs
}

func (cfg *Config) validateRouting() []error {
	var errs []error
	r := cfg.Routing

	if r.MaxDestinations < 0 {
		errs = append(errs, errors.New("routing.max_destinations must not be negative"))
	} else if r.MaxDestinations > maxRoutingDestinations {
		errs = append(errs, fmt.Errorf("routing.max_destinations (%d) must not exceed %d", r.MaxDestinations, maxRoutingDestinations))
	}
	if r.IdleTTL < 0 {
		errs = append(errs, errors.New("routing.idle_ttl must not be negative"))
	}

	if r.FromResourceAttribute != "" {
		if strings.TrimSpace(r.FromResourceAttribute) == "" ||
			r.FromResourceAttribute != strings.TrimSpace(r.FromResourceAttribute) ||
			hasSpaceOrControl(r.FromResourceAttribute) {
			errs = append(errs, fmt.Errorf("routing.from_resource_attribute %q must not be blank or contain leading/trailing whitespace or control characters", r.FromResourceAttribute))
		}
		if len(r.AllowedDestinations) == 0 {
			errs = append(errs, errors.New("routing.allowed_destinations must not be empty when routing.from_resource_attribute is set"))
		}
		if r.MaxDestinations <= 0 {
			errs = append(errs, errors.New("routing.max_destinations must be positive when routing.from_resource_attribute is set"))
		}
		if r.IdleTTL <= 0 {
			errs = append(errs, errors.New("routing.idle_ttl must be positive when routing.from_resource_attribute is set"))
		}
		if cfg.AutoCreate.CompanionViews {
			errs = append(errs, errors.New("auto_create.companion_views is not supported when routing.from_resource_attribute is set"))
		}
		if cfg.AutoCreate.CompanionTVFs {
			errs = append(errs, errors.New("auto_create.companion_tvfs is not supported when routing.from_resource_attribute is set"))
		}
	} else if len(r.AllowedDestinations) > 0 {
		errs = append(errs, errors.New("routing.allowed_destinations requires routing.from_resource_attribute to be set"))
	}

	type physicalTableKey struct {
		project string
		dataset string
		table   string
	}
	type physicalTableOwner struct {
		signal  string
		index   int
		dataset string
		raw     string
	}
	defaultTables := map[string]string{
		schema.SignalSpans:   cfg.Traces.Table,
		schema.SignalLogs:    cfg.Logs.Table,
		schema.SignalMetrics: cfg.Metrics.Table,
	}
	seenKeys := make(map[string]int, len(r.AllowedDestinations))
	seenPhysical := make(map[physicalTableKey]physicalTableOwner, len(r.AllowedDestinations)*3)
	for i, d := range r.AllowedDestinations {
		prefix := fmt.Sprintf("routing.allowed_destinations[%d]", i)
		validEntry := true
		if d.Alias != "" {
			switch {
			case strings.Contains(d.Alias, "*"):
				errs = append(errs, fmt.Errorf("%s.alias %q: wildcards are not allowed in routing.allowed_destinations", prefix, d.Alias))
				validEntry = false
			case strings.TrimSpace(d.Alias) == "" || d.Alias != strings.TrimSpace(d.Alias) || hasSpaceOrControl(d.Alias):
				errs = append(errs, fmt.Errorf("%s.alias %q must not be blank or contain leading/trailing whitespace or control characters", prefix, d.Alias))
				validEntry = false
			}
		}
		switch {
		case d.Project == "":
			errs = append(errs, fmt.Errorf("%s.project must not be empty", prefix))
			validEntry = false
		case strings.Contains(d.Project, "*"):
			errs = append(errs, fmt.Errorf("%s.project %q: wildcards are not allowed in routing.allowed_destinations", prefix, d.Project))
			validEntry = false
		case !projectPattern.MatchString(d.Project):
			errs = append(errs, fmt.Errorf("%s.project %q is not a valid Google Cloud project ID", prefix, d.Project))
			validEntry = false
		}
		switch {
		case d.Dataset == "":
			errs = append(errs, fmt.Errorf("%s.dataset must not be empty", prefix))
			validEntry = false
		case strings.Contains(d.Dataset, "*"):
			errs = append(errs, fmt.Errorf("%s.dataset %q: wildcards are not allowed in routing.allowed_destinations", prefix, d.Dataset))
			validEntry = false
		case !idPattern.MatchString(d.Dataset):
			errs = append(errs, fmt.Errorf("%s.dataset %q must contain only letters, numbers and underscores", prefix, d.Dataset))
			validEntry = false
		}
		for _, ov := range []struct {
			field string
			val   string
		}{
			{"traces_table", d.TracesTable},
			{"logs_table", d.LogsTable},
			{"metrics_table", d.MetricsTable},
		} {
			if ov.val == "" {
				continue
			}
			switch {
			case strings.Contains(ov.val, "*"):
				errs = append(errs, fmt.Errorf("%s.%s %q: wildcards are not allowed in routing.allowed_destinations", prefix, ov.field, ov.val))
				validEntry = false
			case !idPattern.MatchString(ov.val):
				errs = append(errs, fmt.Errorf("%s.%s %q must contain only letters, numbers and underscores", prefix, ov.field, ov.val))
				validEntry = false
			}
		}
		if validEntry {
			key := d.MatchKey()
			if prev, exists := seenKeys[key]; exists {
				errs = append(errs, fmt.Errorf("%s has duplicate match key %q (already declared at routing.allowed_destinations[%d])", prefix, key, prev))
			} else {
				seenKeys[key] = i
			}

			resolved := []struct {
				signal string
				field  string
				table  string
			}{
				{schema.SignalSpans, "traces_table", d.TableForSignal(schema.SignalSpans, cfg)},
				{schema.SignalLogs, "logs_table", d.TableForSignal(schema.SignalLogs, cfg)},
				{schema.SignalMetrics, "metrics_table", d.TableForSignal(schema.SignalMetrics, cfg)},
			}
			// Reject any destination where two signals resolve to the same
			// (project, dataset, table) (case-insensitive within BigQuery).
			for a := 0; a < len(resolved); a++ {
				for b := a + 1; b < len(resolved); b++ {
					if tableNamesCollide(resolved[a].table, resolved[b].table) {
						errs = append(errs, fmt.Errorf(
							"%s resolves %s (%q) and %s (%q) to the same destination table in %s.%s",
							prefix, resolved[a].field, resolved[a].table, resolved[b].field, resolved[b].table, d.Project, d.Dataset))
					}
				}
			}
			for _, sig := range resolved {
				if idPattern.MatchString(sig.table) {
					pk := physicalTableKey{
						project: d.Project,
						dataset: strings.ToLower(d.Dataset),
						table:   strings.ToLower(sig.table),
					}
					if prev, exists := seenPhysical[pk]; exists {
						if prev.signal != sig.signal {
							errs = append(errs, fmt.Errorf(
								"%s.%s (%q) resolves to the same destination table in %s.%s as %s at routing.allowed_destinations[%d] (%q)",
								prefix, sig.field, sig.table, d.Project, d.Dataset, prev.signal, prev.index, prev.raw))
						} else if prev.dataset != d.Dataset || prev.raw != sig.table {
							errs = append(errs, fmt.Errorf(
								"%s.%s (%s.%s.%s) differs only by case from routing.allowed_destinations[%d] (%s.%s.%s) for %s; use identical casing if targeting the same table or choose distinct names",
								prefix, sig.field, d.Project, d.Dataset, sig.table,
								prev.index, d.Project, prev.dataset, prev.raw, sig.signal))
						}
					} else {
						seenPhysical[pk] = physicalTableOwner{
							signal:  sig.signal,
							index:   i,
							dataset: d.Dataset,
							raw:     sig.table,
						}
					}
				}
				if defaultTable := defaultTables[sig.signal]; defaultTable != "" &&
					d.Project == cfg.Project &&
					strings.EqualFold(d.Dataset, cfg.Dataset) &&
					tableNamesCollide(sig.table, defaultTable) &&
					(d.Dataset != cfg.Dataset || sig.table != defaultTable) {
					errs = append(errs, fmt.Errorf(
						"%s.%s (%s.%s.%s) differs only by case from default %s destination (%s.%s.%s); use identical casing if targeting the same table or choose distinct names",
						prefix, sig.field, d.Project, d.Dataset, sig.table,
						sig.signal, cfg.Project, cfg.Dataset, defaultTable))
				}
				if cfg.Quarantine.Enabled &&
					d.Project == cfg.Project &&
					strings.EqualFold(d.Dataset, cfg.Dataset) &&
					tableNamesCollide(sig.table, cfg.Quarantine.Table) {
					errs = append(errs, fmt.Errorf(
						"%s.%s %q collides case-insensitively with quarantine.table %q in %s.%s",
						prefix, sig.field, sig.table, cfg.Quarantine.Table, cfg.Project, cfg.Dataset))
				}
			}
		}
	}
	if cfg.AutoCreate.Tables {
		// When auto_create.tables is enabled, each signal creates a dedup view
		// named "<table>_dedup" in the destination dataset. Reject any routed
		// destination whose generated dedup view collides case-insensitively
		// with a routed table, default signal table, or quarantine.table in the
		// same (project, dataset).
		defaultSignalOrder := []struct {
			signal string
			table  string
		}{
			{schema.SignalSpans, cfg.Traces.Table},
			{schema.SignalLogs, cfg.Logs.Table},
			{schema.SignalMetrics, cfg.Metrics.Table},
		}
		for i, d := range r.AllowedDestinations {
			if d.Project == "" || d.Dataset == "" || !projectPattern.MatchString(d.Project) || !idPattern.MatchString(d.Dataset) {
				continue
			}
			prefix := fmt.Sprintf("routing.allowed_destinations[%d]", i)
			resolved := []struct {
				signal string
				field  string
				table  string
			}{
				{schema.SignalSpans, "traces_table", d.TableForSignal(schema.SignalSpans, cfg)},
				{schema.SignalLogs, "logs_table", d.TableForSignal(schema.SignalLogs, cfg)},
				{schema.SignalMetrics, "metrics_table", d.TableForSignal(schema.SignalMetrics, cfg)},
			}
			for _, sig := range resolved {
				if !idPattern.MatchString(sig.table) {
					continue
				}
				dedupView := sig.table + "_dedup"
				dedupPK := physicalTableKey{
					project: d.Project,
					dataset: strings.ToLower(d.Dataset),
					table:   strings.ToLower(dedupView),
				}
				if owner, exists := seenPhysical[dedupPK]; exists {
					errs = append(errs, fmt.Errorf(
						"%s.%s (%q) auto-created dedup view %q collides case-insensitively with %s table %q at routing.allowed_destinations[%d] in %s.%s",
						prefix, sig.field, sig.table, dedupView, owner.signal, owner.raw, owner.index, d.Project, d.Dataset))
				}
				if d.Project == cfg.Project && strings.EqualFold(d.Dataset, cfg.Dataset) {
					for _, def := range defaultSignalOrder {
						if tableNamesCollide(dedupView, def.table) {
							errs = append(errs, fmt.Errorf(
								"%s.%s (%q) auto-created dedup view %q collides case-insensitively with default %s table %q in %s.%s",
								prefix, sig.field, sig.table, dedupView, def.signal, def.table, cfg.Project, cfg.Dataset))
						}
						if idPattern.MatchString(def.table) && tableNamesCollide(sig.table, def.table+"_dedup") {
							errs = append(errs, fmt.Errorf(
								"%s.%s (%q) collides case-insensitively with default %s auto-created dedup view %q in %s.%s",
								prefix, sig.field, sig.table, def.signal, def.table+"_dedup", cfg.Project, cfg.Dataset))
						}
					}
					if cfg.Quarantine.Enabled && tableNamesCollide(dedupView, cfg.Quarantine.Table) {
						errs = append(errs, fmt.Errorf(
							"%s.%s (%q) auto-created dedup view %q collides case-insensitively with quarantine.table %q in %s.%s",
							prefix, sig.field, sig.table, dedupView, cfg.Quarantine.Table, cfg.Project, cfg.Dataset))
					}
				}
			}
		}
	}
	return errs
}

// isLoopback reports whether the endpoint addresses the local machine.
func isLoopback(endpoint string) bool {
	host := normalizeEndpointURL(endpoint)
	for _, prefix := range []string{"dns:///", "passthrough:///"} {
		if len(host) >= len(prefix) && strings.EqualFold(host[:len(prefix)], prefix) {
			host = host[len(prefix):]
			break
		}
	}
	if i := strings.IndexByte(host, '/'); i >= 0 {
		host = host[:i]
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else if i := strings.LastIndexByte(host, ':'); i >= 0 && !strings.Contains(host, "]") {
		host = host[:i]
	}
	return isLoopbackHost(host)
}

func isLoopbackHost(host string) bool {
	h := strings.Trim(host, "[]")
	switch h {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
