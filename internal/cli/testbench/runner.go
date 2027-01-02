// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math"
	"math/bits"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/credentials"
	"cloud.google.com/go/bigquery"
	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/testbench/diagredact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/googlehttp"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/offload"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/redact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/config/configoptional"
	"go.opentelemetry.io/collector/config/configtls"
	"go.opentelemetry.io/collector/exporter"
	"go.opentelemetry.io/collector/exporter/exporterhelper"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.uber.org/zap"
	"golang.org/x/oauth2/google"
	bigqueryapi "google.golang.org/api/bigquery/v2"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	"google.golang.org/api/option/internaloption"
)

const (
	// ModeBQFake selects the hermetic in-process gRPC Storage Write API fake.
	ModeBQFake = "bqfake"
	// ModeLive selects a live BigQuery dataset via Storage Write API.
	ModeLive = "live"
	// ModeCollector spawns an OpenTelemetry Collector subprocess and drives OTLP/gRPC load into it.
	ModeCollector = "collector"

	// MaxBenchmarkPayloadBytes bounds synthetic payload_bytes (16 MiB) so extreme
	// flag values fail closed during validation rather than panicking in make.
	MaxBenchmarkPayloadBytes = 16 * 1024 * 1024
	// MaxBenchmarkBatchSize bounds synthetic batch_size (100,000 records).
	MaxBenchmarkBatchSize = 100_000
	// MaxBenchmarkWorkers bounds concurrent benchmark workers (256 goroutines).
	MaxBenchmarkWorkers = 256
	// MaxBenchmarkInflightRequests bounds write.max_inflight_requests (65,536) so
	// extreme flag values fail closed during validation rather than allocating a
	// multi-gigabyte flow-control semaphore slice in managedwriter.
	MaxBenchmarkInflightRequests = 65536
	// MaxBatchPayloadBudgetBytes bounds single-batch and aggregate prebuilt
	// worker-slot payload memory (256 MiB) to prevent pre-allocation OOM panics.
	MaxBatchPayloadBudgetBytes = 256 * 1024 * 1024
	// MaxPrebuiltTotalRecords bounds aggregate pre-allocated OTLP records across
	// all prebuilt worker batch slots (2,000,000 records) when UniquePayloads is false.
	MaxPrebuiltTotalRecords = 2_000_000
	// MaxBenchmarkResourceAttrs bounds resource_attrs (256 attributes per
	// ResourceLogs entry) in the access-logs profile so extreme flag values fail
	// closed during validation rather than causing unbounded per-batch allocations.
	MaxBenchmarkResourceAttrs = 256

	minPrebuiltRecordOverheadBytes        = 256
	warmupTreeBaseOffset                  = 700_000_000
	warmupAccessLogSeqOffset              = 2_800_000_000
	warmupSeqOffset                uint64 = 2_800_000_000 // == warmupTreeBaseOffset * 4 == warmupAccessLogSeqOffset
	warmupTimeSubstepOffset               = 50 * time.Microsecond
	warmupTimeSubstepNano          int64  = int64(warmupTimeSubstepOffset)

	ephemeralOwnerLabelKey = "bq_otel_testbench_owner"
)

var blockedSecretPatterns = []string{
	`Bearer\s+sk-[A-Za-z0-9_-]{16,}`,
	`ya29\.[0-9A-Za-z_-]{20,}`,
	`AKIA[0-9A-Z]{16}`,
}

// RunnerConfig configures a single load benchmark execution.
type RunnerConfig struct {
	// Mode is "bqfake" (default), "live", or "collector".
	Mode string `json:"mode"`
	// CollectorBin is the path to the built OpenTelemetry Collector binary (required when Mode is "collector").
	CollectorBin string `json:"collector_bin,omitempty"`
	// CollectorConfig is the base Collector YAML config file rewritten for Mode "collector".
	CollectorConfig string `json:"collector_config,omitempty"`
	// CollectorAllowLive permits Mode "collector" to write to a live BigQuery dataset instead of loopback bqfake.
	CollectorAllowLive bool `json:"collector_allow_live,omitempty"`
	// Signals lists the OTLP signals to benchmark ("traces", "logs", "metrics").
	// Defaults to ["traces"] when empty.
	Signals []string `json:"signals"`
	// TargetRate is the target total records/sec across workers per signal.
	// When <= 0, workers push batches without rate-limiter sleeps (max throughput).
	TargetRate int `json:"target_rate"`
	// Duration is the benchmark measurement window per signal (default 2s).
	Duration time.Duration `json:"duration"`
	// BatchSize is the number of spans, log records, or metric data points per batch (default 500).
	BatchSize int `json:"batch_size"`
	// Workers is the number of concurrent producer goroutines per signal (default 4).
	Workers int `json:"workers"`
	// StreamPoolSize sets write.stream_pool_size (default 4, valid 1..16).
	StreamPoolSize int `json:"stream_pool_size"`
	// ConnectionPoolSize sets write.connection_pool_size (default 4, valid 1..16).
	ConnectionPoolSize int `json:"connection_pool_size"`
	// MaxInflightRequests sets write.max_inflight_requests (default 32).
	MaxInflightRequests int `json:"max_inflight_requests"`
	// MaxRequestBytes sets write.max_request_bytes (default 8 MiB).
	MaxRequestBytes int `json:"max_request_bytes"`
	// Compression sets write.compression ("" or "gzip").
	Compression string `json:"compression,omitempty"`
	// Redaction enables Step-0 sensitive-data redaction and plants synthetic secrets.
	Redaction bool `json:"redaction"`
	// PlantSecrets forces synthetic secret injection even when Redaction is false.
	PlantSecrets bool `json:"plant_secrets"`
	// Backpressure enables write.backpressure (AIMD concurrency & batch regulator).
	Backpressure bool `json:"backpressure"`
	// PayloadBytes sets the synthetic attribute payload size in bytes (default 1024).
	PayloadBytes int `json:"payload_bytes"`
	// UniquePayloads embeds a unique sequence prefix into every payload when true.
	UniquePayloads bool `json:"unique_payloads"`
	// OffloadDir enables local-directory content-addressed SHA-256 payload offload.
	OffloadDir string `json:"offload_dir,omitempty"`
	// OffloadGCSBucket enables native exporter GCS payload offloading (object_refs ObjectRef) in live mode.
	OffloadGCSBucket string `json:"offload_gcs_bucket,omitempty"`
	// OffloadThresholdBytes sets the byte threshold for payload offload (default 4096 when OffloadDir or OffloadGCSBucket is set).
	OffloadThresholdBytes int `json:"offload_threshold_bytes,omitempty"`
	// SimulateAckDelay injects FaultDelayedAck into bqfake on batch 1 and every 3rd batch when > 0.
	SimulateAckDelay time.Duration `json:"simulate_ack_delay,omitempty"`
	// SimulateThrottleEvery injects FaultResourceExhausted into bqfake every N batches when > 0.
	SimulateThrottleEvery int `json:"simulate_throttle_every,omitempty"`
	// CallTimeout overrides the per-batch Consume* timeout when > 0.
	CallTimeout time.Duration `json:"call_timeout,omitempty"`
	// AllowPartialFailures waives strict lossless-delivery gates on BatchesFailed > 0,
	// otlp_rejected, rejected_rows, quarantined_rows, send_failed, enqueue_failed,
	// incomplete_drain, and delivery shortfall/replay checks so fault-injection
	// benchmarks that intentionally trigger partial errors can still produce a
	// report. The zero-delivery hard floor (requiring > 0 latency samples,
	// succeeded batches, submitted records, acknowledged rows, and collector
	// delivered rows) is never waived.
	AllowPartialFailures bool `json:"allow_partial_failures,omitempty"`
	// ProjectID is the target GCP project ("bench-project" in bqfake mode).
	ProjectID string `json:"project_id"`
	// DatasetID is the target BigQuery dataset ("otel_bench" in bqfake mode).
	DatasetID string `json:"dataset_id"`
	// Location is the optional BigQuery dataset location override.
	// When empty, collector mode preserves the Collector YAML location, live
	// storage/reconciliation queries discover an existing dataset's location
	// from metadata, and ephemeral dataset creation defaults to "US".
	Location string `json:"location,omitempty"`
	// EphemeralDataset provisions a unique otel_bench_<timestamp>_<random_hex>
	// dataset and tables automatically in live mode and deletes the dataset with
	// all contents on teardown. Must not be combined with an explicit DatasetID.
	EphemeralDataset bool `json:"ephemeral_dataset"`
	// KeepEphemeralDataset suppresses automatic deletion when EphemeralDataset is
	// managed by an outer sweep loop.
	KeepEphemeralDataset bool `json:"-"`
	// ClientOptions injects optional Google API client options for BigQuery REST
	// dataset lifecycle calls in tests.
	ClientOptions []option.ClientOption `json:"-"`

	// WorkloadProfile selects the synthetic telemetry shape:
	// "genai-mixed" (default) or "access-logs".
	WorkloadProfile string `json:"workload_profile,omitempty"`
	// ResourceAttrs sets the number of resource attributes per ResourceLogs
	// entry in the access-logs profile (defaults to 12).
	ResourceAttrs int `json:"resource_attrs,omitempty"`
	// UpstreamInsertID attaches logging.googleapis.com/insertId to each
	// access-logs record when true.
	UpstreamInsertID bool `json:"upstream_insert_id,omitempty"`
	// MaxProcs caps runtime.GOMAXPROCS during the benchmark run when > 0.
	MaxProcs int `json:"max_procs,omitempty"`
	// Soak enables a >= 60s steady-state measurement window with warmup discard.
	Soak bool `json:"soak,omitempty"`
	// WarmupDuration overrides the warmup discard period before steady-state
	// measurement (auto-populated when Soak is true and WarmupDuration is 0).
	WarmupDuration time.Duration `json:"warmup_duration,omitempty"`
	// FaultSchedule configures an optional deterministic fault-injection schedule
	// (preset name such as "72h-ga", "smoke", or "collector-smoke", or a
	// comma-separated list of <kind>@<interval> rules). Strictly OFF by default.
	FaultSchedule string `json:"fault_schedule,omitempty"`
	// ReconcileBQ enables end-of-run BigQuery reconciliation verifying 100% of
	// admitted non-rejected records across otel_*_dedup views and otel_quarantine
	// (row counts + sampled payload checksums), steady-state RSS drift (<5%), and
	// unresolved_results == 0. Strictly OFF by default.
	ReconcileBQ bool `json:"reconcile_bq,omitempty"`

	ephemeralDatasetGenerated bool
	maxBatches                int
	warmupMaxBatches          int
	workerHook                func(workerID, seq int)
	collectorAdminURL         string
	collectorWithoutAuth      bool
	collectorEndpoint         bigqueryexporter.EndpointConfig
	collectorLocation         string
	ephemeralDatasetLocation  string
	collectorCredentials      bigqueryexporter.CredentialsConfig
	collectorDatasetKMSKey    string
	collectorDatasetLabels    map[string]string
	collectorEphemeralTables  []ephemeralTableSpec
	liveRunBaseTime           time.Time
}

func isLiveSinkConfig(c RunnerConfig) bool {
	return c.Mode == ModeLive || (c.Mode == ModeCollector && c.CollectorAllowLive)
}

func benchmarkGeneratorBaseTime(cfg RunnerConfig) time.Time {
	if isLiveSinkConfig(cfg) {
		if !cfg.liveRunBaseTime.IsZero() {
			return cfg.liveRunBaseTime.UTC()
		}
		return time.Now().UTC().Truncate(time.Second)
	}
	return DefaultBaseTime
}

func isDefaultCollectorLogsConfig(cfgPath string) bool {
	trimmed := strings.TrimSpace(cfgPath)
	if trimmed == "" {
		return false
	}
	cleaned := filepath.ToSlash(filepath.Clean(trimmed))
	if cleaned == "example/otel-collector-high-volume-logs.yaml" {
		return true
	}
	fiCfg, err := os.Stat(resolveCollectorConfigPath(trimmed))
	fiDefault, defErr := os.Stat(resolveCollectorConfigPath("example/otel-collector-high-volume-logs.yaml"))
	if err == nil && defErr == nil {
		return os.SameFile(fiCfg, fiDefault)
	}
	return false
}

func generateEphemeralDatasetID() (string, error) {
	var randBytes [8]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		return "", fmt.Errorf("generating cryptographic random suffix for ephemeral dataset: %w", err)
	}
	return fmt.Sprintf("otel_bench_%d_%s", time.Now().UTC().UnixMilli(), hex.EncodeToString(randBytes[:])), nil
}

// Normalize applies defaults and validates c.
func (c *RunnerConfig) Normalize() error {
	if c.Mode == "" {
		c.Mode = ModeBQFake
	}
	switch c.Mode {
	case ModeBQFake, ModeLive, ModeCollector:
	default:
		return fmt.Errorf("unsupported mode %q: must be %q, %q, or %q", c.Mode, ModeBQFake, ModeLive, ModeCollector)
	}
	if c.Mode == ModeCollector && strings.TrimSpace(c.CollectorConfig) == "" {
		c.CollectorConfig = "example/otel-collector-high-volume-logs.yaml"
	}
	if c.WorkloadProfile == "" {
		if c.Mode == ModeCollector && isDefaultCollectorLogsConfig(c.CollectorConfig) && len(c.Signals) == 0 {
			c.WorkloadProfile = WorkloadProfileAccessLogs
		} else {
			c.WorkloadProfile = WorkloadProfileGenAIMixed
		}
	}
	switch c.WorkloadProfile {
	case WorkloadProfileGenAIMixed, WorkloadProfileAccessLogs:
	default:
		return fmt.Errorf("unsupported workload_profile %q: must be %q or %q", c.WorkloadProfile, WorkloadProfileGenAIMixed, WorkloadProfileAccessLogs)
	}
	if c.ResourceAttrs < 0 || c.ResourceAttrs > MaxBenchmarkResourceAttrs {
		return fmt.Errorf("resource_attrs %d must be between 0 and %d", c.ResourceAttrs, MaxBenchmarkResourceAttrs)
	}
	if c.WorkloadProfile == WorkloadProfileAccessLogs && c.ResourceAttrs == 0 {
		c.ResourceAttrs = DefaultAccessLogsResourceAttrs
	}
	if c.MaxProcs < 0 {
		return fmt.Errorf("max_procs %d must be >= 0", c.MaxProcs)
	}
	if c.WarmupDuration < 0 {
		return fmt.Errorf("warmup_duration %s must be >= 0", c.WarmupDuration)
	}
	if len(c.Signals) == 0 {
		if c.WorkloadProfile == WorkloadProfileAccessLogs {
			c.Signals = []string{"logs"}
		} else {
			c.Signals = []string{"traces"}
		}
	}
	for _, sig := range c.Signals {
		switch sig {
		case "traces", "logs", "metrics":
		default:
			return fmt.Errorf("unsupported signal %q: must be traces, logs, or metrics", sig)
		}
		if c.WorkloadProfile == WorkloadProfileAccessLogs && sig != "logs" {
			return fmt.Errorf("workload_profile %q supports only signal \"logs\", got %q", c.WorkloadProfile, sig)
		}
	}
	if c.TargetRate < 0 {
		return fmt.Errorf("target_rate %d must be >= 0", c.TargetRate)
	}
	if c.Duration < 0 {
		return fmt.Errorf("duration %s must be > 0", c.Duration)
	}
	if c.Soak {
		if c.Duration == 0 {
			c.Duration = 60 * time.Second
		} else if c.Duration < 60*time.Second {
			return fmt.Errorf("duration %s must be >= 60s when soak is enabled", c.Duration)
		}
		if c.WarmupDuration == 0 {
			warmup := c.Duration / 10
			if warmup < 100*time.Millisecond {
				warmup = 100 * time.Millisecond
			}
			if warmup > 5*time.Second {
				warmup = 5 * time.Second
			}
			c.WarmupDuration = warmup
		}
	} else if c.Duration == 0 {
		c.Duration = 2 * time.Second
	}
	if c.BatchSize < 0 {
		return fmt.Errorf("batch_size %d must be > 0", c.BatchSize)
	}
	if c.BatchSize == 0 {
		c.BatchSize = 500
	}
	if c.BatchSize > MaxBenchmarkBatchSize {
		return fmt.Errorf("batch_size %d exceeds maximum %d", c.BatchSize, MaxBenchmarkBatchSize)
	}
	if c.Workers < 0 {
		return fmt.Errorf("workers %d must be > 0", c.Workers)
	}
	if c.Workers == 0 {
		c.Workers = 4
	}
	if c.Workers > MaxBenchmarkWorkers {
		return fmt.Errorf("workers %d exceeds maximum %d", c.Workers, MaxBenchmarkWorkers)
	}
	if c.StreamPoolSize < 0 || c.StreamPoolSize > 16 {
		return fmt.Errorf("stream_pool_size %d must be between 1 and 16", c.StreamPoolSize)
	}
	if c.StreamPoolSize == 0 && c.Mode != ModeCollector {
		c.StreamPoolSize = 4
	}
	if c.ConnectionPoolSize < 0 || c.ConnectionPoolSize > 16 {
		return fmt.Errorf("connection_pool_size %d must be between 1 and 16", c.ConnectionPoolSize)
	}
	if c.ConnectionPoolSize == 0 && c.Mode != ModeCollector {
		c.ConnectionPoolSize = 4
	}
	if c.MaxInflightRequests < 0 {
		return fmt.Errorf("max_inflight_requests %d must be > 0", c.MaxInflightRequests)
	}
	if c.MaxInflightRequests == 0 && c.Mode != ModeCollector {
		c.MaxInflightRequests = 32
	}
	if c.MaxInflightRequests > MaxBenchmarkInflightRequests {
		return fmt.Errorf("max_inflight_requests %d exceeds maximum %d", c.MaxInflightRequests, MaxBenchmarkInflightRequests)
	}
	if c.MaxRequestBytes < 0 {
		return fmt.Errorf("max_request_bytes %d must be > 0", c.MaxRequestBytes)
	}
	if c.MaxRequestBytes == 0 && c.Mode != ModeCollector {
		c.MaxRequestBytes = 8 * 1024 * 1024
	}
	if c.PayloadBytes < 0 {
		return fmt.Errorf("payload_bytes %d must be > 0", c.PayloadBytes)
	}
	if c.PayloadBytes == 0 {
		if c.WorkloadProfile == WorkloadProfileAccessLogs {
			c.PayloadBytes = 128
		} else {
			c.PayloadBytes = 1024
		}
	}
	if c.PayloadBytes > MaxBenchmarkPayloadBytes {
		return fmt.Errorf("payload_bytes %d exceeds maximum %d", c.PayloadBytes, MaxBenchmarkPayloadBytes)
	}
	if int64(c.BatchSize)*int64(c.PayloadBytes) > MaxBatchPayloadBudgetBytes {
		return fmt.Errorf("batch payload budget (%d * %d = %d bytes) exceeds maximum %d bytes",
			c.BatchSize, c.PayloadBytes, int64(c.BatchSize)*int64(c.PayloadBytes), MaxBatchPayloadBudgetBytes)
	}
	if c.OffloadThresholdBytes < 0 {
		return fmt.Errorf("offload_threshold_bytes %d must be > 0", c.OffloadThresholdBytes)
	}
	if c.SimulateAckDelay < 0 {
		return fmt.Errorf("simulate_ack_delay %s must be >= 0", c.SimulateAckDelay)
	}
	if c.SimulateThrottleEvery < 0 {
		return fmt.Errorf("simulate_throttle_every %d must be >= 0", c.SimulateThrottleEvery)
	}
	if c.CallTimeout < 0 {
		return fmt.Errorf("call_timeout %s must be >= 0", c.CallTimeout)
	}
	if c.maxBatches < 0 {
		return fmt.Errorf("max_batches %d must be >= 0", c.maxBatches)
	}
	if c.warmupMaxBatches < 0 {
		return fmt.Errorf("warmup_max_batches %d must be >= 0", c.warmupMaxBatches)
	}
	if strings.TrimSpace(c.FaultSchedule) != "" {
		sched, err := ParseFaultSchedule(c.FaultSchedule)
		if err != nil {
			return fmt.Errorf("fault_schedule: %w", err)
		}
		if sched.HasKind(FaultKindCollectorRestart) && c.Mode != ModeCollector {
			return errors.New("fault_schedule rule collector_restart is supported only when mode is \"collector\"")
		}
		if isLiveSinkConfig(*c) && sched.HasKind(FaultKindCollectorRestart) && !c.ReconcileBQ {
			return errors.New("fault_schedule rule collector_restart in live mode requires -reconcile-bq to verify end-to-end delivery across rolling restarts")
		}
		if sched.HasKind(FaultKindCredRefresh) && c.Mode != ModeBQFake {
			return errors.New("fault_schedule rule cred_refresh is supported only when mode is \"bqfake\" (live GCP ADC/WIF rotates OAuth2 tokens automatically; external Collector processes cannot have synthetic credentials injected in-process)")
		}
		if isLiveSinkConfig(*c) {
			for _, k := range []FaultEventKind{
				FaultKindWrite429, FaultKindWrite503, FaultKindStreamDrop,
				FaultKindGCS429, FaultKindGCS503,
			} {
				if sched.HasKind(k) {
					return fmt.Errorf("fault_schedule rule %q is simulated only against bqfake/local offload (not mode \"live\" or --collector-allow-live; use preset \"72h-ga-live\" or an external egress proxy for live Write API/GCS faults)", k)
				}
			}
		}
		if sched.HasGCSFaults() {
			if c.Mode == ModeCollector {
				return errors.New("fault_schedule rules gcs_429 and gcs_503 are not supported in-process in mode \"collector\" (use an external egress fault proxy for live Collector GCS faults)")
			}
			if c.Mode == ModeBQFake && strings.TrimSpace(c.OffloadDir) == "" {
				return errors.New("fault_schedule rules gcs_429 and gcs_503 require -offload-dir when mode is \"bqfake\"")
			}
		}
		c.FaultSchedule = sched.Raw
	}
	if c.ReconcileBQ && c.TargetRate > 0 && c.Duration > 0 && float64(c.TargetRate)*c.Duration.Seconds() >= float64(warmupSeqOffset) {
		return fmt.Errorf("reconcile_bq estimated steady-state volume (%.0f rows = rate %d/s * %s) reaches or exceeds the per-signal warmup sequence boundary (%d); lower -rate or shorten -duration per signal",
			float64(c.TargetRate)*c.Duration.Seconds(), c.TargetRate, c.Duration, warmupSeqOffset)
	}
	if c.CollectorAllowLive && c.Mode != ModeCollector {
		return errors.New("collector_allow_live is valid only when mode is \"collector\"")
	}
	if c.OffloadDir != "" && c.OffloadGCSBucket != "" {
		return errors.New("offload_dir and offload_gcs_bucket are mutually exclusive")
	}
	if c.Mode == ModeCollector && strings.TrimSpace(c.OffloadDir) != "" {
		return errors.New("offload_dir is not supported in mode \"collector\" (local directory offload only runs in in-process \"bqfake\" or \"live\" mode; use --offload-gcs-bucket with --collector-allow-live for collector GCS offload)")
	}
	if isLiveSinkConfig(*c) && (c.SimulateAckDelay > 0 || c.SimulateThrottleEvery > 0) {
		return errors.New("simulate_ack_delay and simulate_throttle_every are supported only against bqfake (not mode \"live\" or --collector-allow-live)")
	}
	if c.Mode == ModeBQFake && strings.TrimSpace(c.OffloadGCSBucket) != "" {
		return errors.New("offload_gcs_bucket requires mode \"live\" (or mode \"collector\" with --collector-allow-live)")
	}
	if (c.OffloadDir != "" || c.OffloadGCSBucket != "") && c.OffloadThresholdBytes <= 0 {
		c.OffloadThresholdBytes = 4096
	}
	if c.EphemeralDataset && !c.ephemeralDatasetGenerated && strings.TrimSpace(c.DatasetID) != "" {
		return errors.New("dataset_id must not be set when ephemeral_dataset is true; a unique otel_bench_<timestamp>_<random_hex> dataset is generated automatically")
	}
	switch c.Mode {
	case ModeBQFake:
		if c.ProjectID == "" {
			c.ProjectID = "bench-project"
		}
		if c.DatasetID == "" {
			c.DatasetID = "otel_bench"
		}
	case ModeCollector:
		if strings.TrimSpace(c.CollectorBin) == "" {
			return errors.New("collector_bin is required when mode is \"collector\"")
		}
		if strings.TrimSpace(c.CollectorConfig) == "" {
			c.CollectorConfig = "example/otel-collector-high-volume-logs.yaml"
		}
		if !c.CollectorAllowLive {
			if strings.TrimSpace(c.OffloadGCSBucket) != "" {
				return errors.New("offload_gcs_bucket in mode \"collector\" requires --collector-allow-live")
			}
			if c.EphemeralDataset {
				return errors.New("ephemeral_dataset in mode \"collector\" requires --collector-allow-live")
			}
			proj := strings.TrimSpace(c.ProjectID)
			ds := strings.TrimSpace(c.DatasetID)
			if (proj != "" && proj != "bench-project") || (ds != "" && ds != "otel_bench") {
				return errors.New("mode \"collector\" uses an in-process bqfake sink by default; pass --collector-allow-live to write to a live BigQuery project or dataset")
			}
			c.ProjectID = "bench-project"
			c.DatasetID = "otel_bench"
		} else {
			proj := strings.TrimSpace(c.ProjectID)
			if proj == "" || proj == "bench-project" {
				return errors.New("a live project_id is required when mode is \"collector\" and collector_allow_live is true")
			}
			if c.EphemeralDataset {
				if strings.TrimSpace(c.DatasetID) == "" {
					dsID, err := generateEphemeralDatasetID()
					if err != nil {
						return err
					}
					c.DatasetID = dsID
					c.ephemeralDatasetGenerated = true
				}
			} else if strings.TrimSpace(c.DatasetID) == "" {
				return errors.New("dataset_id is required when mode is \"collector\" and ephemeral_dataset is false")
			}
		}
	case ModeLive:
		if strings.TrimSpace(c.ProjectID) == "" {
			return errors.New("project_id is required when mode is \"live\"")
		}
		if c.EphemeralDataset {
			if strings.TrimSpace(c.DatasetID) == "" {
				dsID, err := generateEphemeralDatasetID()
				if err != nil {
					return err
				}
				c.DatasetID = dsID
				c.ephemeralDatasetGenerated = true
			}
		} else if strings.TrimSpace(c.DatasetID) == "" {
			return errors.New("dataset_id is required when mode is \"live\" and ephemeral_dataset is false")
		}
	}
	return validatePrebuiltBatchBudget(*c)
}

type workerSlotGeometry struct {
	stepsPerTree   int
	slotsPerGroup  int
	seedGroups     int
	workerGroups   int
	totalSlots     int
	seedBatchCount int
}

func gcdInt(a, b int) int {
	for b != 0 {
		a, b = b, a%b
	}
	if a < 0 {
		return -a
	}
	return a
}

func lcmInt(a, b int) int {
	if a <= 0 || b <= 0 {
		return 0
	}
	return (a / gcdInt(a, b)) * b
}

func collectorPacedBatchCap(c RunnerConfig) int {
	if c.BatchSize <= 0 {
		return 0
	}
	if c.TargetRate > 0 && (c.maxBatches == 0 || (c.WarmupDuration > 0 && c.warmupMaxBatches == 0)) {
		return min(c.BatchSize, max(1, c.TargetRate/max(4, c.Workers)))
	}
	return c.BatchSize
}

func collectorUsesDynamicPacing(c RunnerConfig) bool {
	return c.Mode == ModeCollector && c.TargetRate > 0 && collectorPacedBatchCap(c) < c.BatchSize
}

func safeMulInt64(a, b int64) int64 {
	if a <= 0 || b <= 0 {
		return 0
	}
	if a > math.MaxInt64/b {
		return math.MaxInt64
	}
	return a * b
}

func safeAddInt64(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

// estimatePrebuiltBatchBytes measures a representative OTLP protobuf batch
// size for (c, signal) so prebuilt pool sizing accounts for attribute,
// resource, and schema envelope bytes rather than only payload_bytes.
func estimatePrebuiltBatchBytes(c RunnerConfig, signal string) int64 {
	if c.BatchSize <= 0 {
		return 0
	}
	floorPerRecord := max(int64(c.PayloadBytes), int64(minPrebuiltRecordOverheadBytes))
	floorSlotBytes := safeMulInt64(int64(c.BatchSize), floorPerRecord)

	cycle := 4 * len(DefaultFrameworks())
	if signal == "logs" && c.WorkloadProfile == WorkloadProfileAccessLogs {
		cycle = accessLogCycleLen()
	}
	if cycle <= 0 {
		cycle = 1
	}

	probePayloadBytes := c.PayloadBytes
	if probePayloadBytes <= 0 {
		if signal == "logs" && c.WorkloadProfile == WorkloadProfileAccessLogs {
			probePayloadBytes = 128
		} else {
			probePayloadBytes = 1024
		}
	}
	probeFloorPerRecord := max(int64(probePayloadBytes), int64(minPrebuiltRecordOverheadBytes))
	sampleLimit := min(c.BatchSize, 2*cycle)
	probeBudget := int64(MaxBatchPayloadBudgetBytes / 4)
	if floorSlotBytes > MaxBatchPayloadBudgetBytes || safeMulInt64(int64(16), probeFloorPerRecord) > probeBudget {
		return floorSlotBytes
	}

	gen := NewGenerator(GeneratorConfig{
		PayloadBytes:     probePayloadBytes,
		PlantSecrets:     c.Redaction || c.PlantSecrets,
		UniquePayloads:   false,
		WorkloadProfile:  c.WorkloadProfile,
		ResourceAttrs:    c.ResourceAttrs,
		UpstreamInsertID: c.UpstreamInsertID,
	})
	traceMarshaler := &ptrace.ProtoMarshaler{}
	logMarshaler := &plog.ProtoMarshaler{}
	metricMarshaler := &pmetric.ProtoMarshaler{}

	measureBatch := func(n int) int64 {
		switch signal {
		case "logs":
			ld := gen.LogsBatch(n)
			if c.UpstreamInsertID && c.WorkloadProfile != WorkloadProfileAccessLogs {
				populateLogsUpstreamInsertIDPlaceholder(ld)
			}
			return int64(logMarshaler.LogsSize(ld))
		case "metrics":
			md := gen.MetricsBatch(n)
			return int64(metricMarshaler.MetricsSize(md))
		default:
			td := gen.TracesBatch(n)
			return int64(traceMarshaler.TracesSize(td))
		}
	}

	var measured int64
	switch {
	case safeMulInt64(int64(sampleLimit), probeFloorPerRecord) <= probeBudget:
		if c.BatchSize <= 2*cycle {
			measured = measureBatch(c.BatchSize)
		} else {
			s1 := measureBatch(cycle)
			s2 := measureBatch(2 * cycle)
			delta := max(int64(0), s2-s1)
			fixed := max(int64(0), s1-delta)
			q := int64(c.BatchSize) / int64(cycle)
			r := int64(c.BatchSize) % int64(cycle)
			scaled := safeAddInt64(safeMulInt64(q, delta), (r*delta+int64(cycle)-1)/int64(cycle))
			measured = safeAddInt64(fixed, scaled)
		}
	case probeFloorPerRecord <= probeBudget:
		oneRecordBytes := measureBatch(1)
		measured = safeMulInt64(int64(c.BatchSize), max(oneRecordBytes, probeFloorPerRecord))
	default:
		measured = floorSlotBytes
	}
	return max(measured, floorSlotBytes)
}

func minWorkerSlotGeometry(c RunnerConfig, signal string) (stepsPerTree, slotsPerGroup, seedGroups, totalSlots int) {
	if c.UniquePayloads || c.Workers <= 0 || c.BatchSize <= 0 || collectorUsesDynamicPacing(c) {
		return 0, 0, 0, 0
	}
	stepsPerTree = 4
	frameworkCount := len(DefaultFrameworks())
	if signal == "logs" && c.WorkloadProfile == WorkloadProfileAccessLogs {
		stepsPerTree = 1
		frameworkCount = accessLogCycleLen()
	}
	cycleRecords := stepsPerTree * frameworkCount
	groupRecords := lcmInt(c.BatchSize, stepsPerTree)
	slotsPerGroup = groupRecords / c.BatchSize

	seedGroups = 1
	if c.BatchSize < cycleRecords {
		fullCycleRecords := lcmInt(c.BatchSize, cycleRecords)
		seedGroups = fullCycleRecords / groupRecords
	}
	workerSlotsPerWorker := seedGroups * slotsPerGroup
	if c.Workers > 1 && c.BatchSize >= cycleRecords && slotsPerGroup == 1 {
		workerSlotsPerWorker = 1
	}
	totalSlots = max(1, c.Workers) * workerSlotsPerWorker
	return stepsPerTree, slotsPerGroup, seedGroups, totalSlots
}

func sharedTreeSignals(c RunnerConfig, signal string) []string {
	if signal == "logs" && c.WorkloadProfile == WorkloadProfileAccessLogs {
		return []string{signal}
	}
	if len(c.Signals) == 0 {
		return []string{signal}
	}
	out := make([]string, 0, len(c.Signals)+1)
	seen := make(map[string]struct{}, len(c.Signals)+1)
	for _, s := range c.Signals {
		if s == "" || (s == "logs" && c.WorkloadProfile == WorkloadProfileAccessLogs) {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	if _, ok := seen[signal]; !ok && signal != "" {
		out = append(out, signal)
	}
	if len(out) == 0 {
		return []string{signal}
	}
	return out
}

func computeWorkerSlotGeometry(c RunnerConfig, signal string) workerSlotGeometry {
	stepsPerTree, slotsPerGroup, seedGroups, minTotalSlots := minWorkerSlotGeometry(c, signal)
	if minTotalSlots <= 0 {
		return workerSlotGeometry{}
	}
	frameworkCount := len(DefaultFrameworks())
	if signal == "logs" && c.WorkloadProfile == WorkloadProfileAccessLogs {
		frameworkCount = accessLogCycleLen()
	}
	cycleRecords := stepsPerTree * frameworkCount
	if c.Workers == 1 && c.Mode != ModeCollector && c.BatchSize >= cycleRecords {
		floorSlotBytes := safeMulInt64(int64(c.BatchSize), max(int64(c.PayloadBytes), int64(minPrebuiltRecordOverheadBytes)))
		minGroupEst := max(int64(1), safeMulInt64(int64(slotsPerGroup), floorSlotBytes))
		if MaxBatchPayloadBudgetBytes/minGroupEst > 1 {
			budgetGroups := 8
			for _, sig := range sharedTreeSignals(c, signal) {
				slotBytes := estimatePrebuiltBatchBytes(c, sig)
				groupEst := max(int64(1), safeMulInt64(int64(slotsPerGroup), slotBytes))
				sigGroups := int(min(int64(8), max(int64(1), MaxBatchPayloadBudgetBytes/groupEst)))
				if sigGroups < budgetGroups {
					budgetGroups = sigGroups
				}
			}
			if budgetGroups > seedGroups {
				seedGroups = budgetGroups
			}
		}
	}
	workerSlotsPerWorker := seedGroups * slotsPerGroup
	if c.Workers > 1 && c.BatchSize >= cycleRecords && slotsPerGroup == 1 {
		workerSlotsPerWorker = 1
	}
	return workerSlotGeometry{
		stepsPerTree:   stepsPerTree,
		slotsPerGroup:  slotsPerGroup,
		seedGroups:     seedGroups,
		workerGroups:   max(seedGroups, c.Workers),
		totalSlots:     max(1, c.Workers) * workerSlotsPerWorker,
		seedBatchCount: seedGroups * slotsPerGroup,
	}
}

func prebuiltSlotCount(c RunnerConfig) int {
	if c.UniquePayloads || c.Workers <= 0 || c.BatchSize <= 0 || collectorUsesDynamicPacing(c) {
		return 0
	}
	sig := "traces"
	if len(c.Signals) > 0 && c.WorkloadProfile == WorkloadProfileAccessLogs {
		allAccessLogs := true
		for _, s := range c.Signals {
			if s != "logs" {
				allAccessLogs = false
				break
			}
		}
		if allAccessLogs {
			sig = "logs"
		}
	}
	return computeWorkerSlotGeometry(c, sig).totalSlots
}

func validatePrebuiltBatchBudget(c RunnerConfig) error {
	signals := c.Signals
	if len(signals) == 0 {
		signals = []string{"traces"}
	}
	floorPerRecord := max(int64(c.PayloadBytes), int64(minPrebuiltRecordOverheadBytes))
	floorSlotBytes := safeMulInt64(int64(c.BatchSize), floorPerRecord)
	for _, sig := range signals {
		_, _, _, minSlots := minWorkerSlotGeometry(c, sig)
		if minSlots <= 0 {
			continue
		}
		minTotalRecords := safeMulInt64(int64(minSlots), int64(c.BatchSize))
		if minTotalRecords > MaxPrebuiltTotalRecords {
			return fmt.Errorf(
				"prebuilt worker batch pool (%d slots * %d batch_size = %d records) exceeds maximum %d records; lower -workers or -batch-size, or enable -unique-payloads",
				minSlots, c.BatchSize, minTotalRecords, MaxPrebuiltTotalRecords,
			)
		}
		if floorSlotBytes > 0 && int64(minSlots) > MaxBatchPayloadBudgetBytes/floorSlotBytes {
			estFloorBytes := safeMulInt64(int64(minSlots), floorSlotBytes)
			return fmt.Errorf(
				"prebuilt worker batch pool budget for %s (%d slots * %d batch_size, >=%d bytes/slot = %d bytes) exceeds maximum %d bytes; lower -workers, -batch-size, or -payload-bytes, or enable -unique-payloads",
				sig, minSlots, c.BatchSize, floorSlotBytes, estFloorBytes, MaxBatchPayloadBudgetBytes,
			)
		}
		geom := computeWorkerSlotGeometry(c, sig)
		if geom.totalSlots <= 0 {
			continue
		}
		totalRecords := safeMulInt64(int64(geom.totalSlots), int64(c.BatchSize))
		if totalRecords > MaxPrebuiltTotalRecords {
			return fmt.Errorf(
				"prebuilt worker batch pool (%d slots * %d batch_size = %d records) exceeds maximum %d records; lower -workers or -batch-size, or enable -unique-payloads",
				geom.totalSlots, c.BatchSize, totalRecords, MaxPrebuiltTotalRecords,
			)
		}
		slotBytes := estimatePrebuiltBatchBytes(c, sig)
		if slotBytes > 0 && int64(geom.totalSlots) > MaxBatchPayloadBudgetBytes/slotBytes {
			estTotalBytes := safeMulInt64(int64(geom.totalSlots), slotBytes)
			return fmt.Errorf(
				"prebuilt worker batch pool budget for %s (%d slots * %d batch_size, ~%d bytes/slot = %d bytes) exceeds maximum %d bytes; lower -workers, -batch-size, or -payload-bytes, or enable -unique-payloads",
				sig, geom.totalSlots, c.BatchSize, slotBytes, estTotalBytes, MaxBatchPayloadBudgetBytes,
			)
		}
	}
	return nil
}

func hasUnroutedCustomCollectorEndpoint(ep bigqueryexporter.EndpointConfig) bool {
	return (ep.WithoutAuthentication || strings.TrimSpace(ep.URL) != "" || ep.Insecure || ep.TLS.Insecure || ep.TLS.InsecureSkipVerify) &&
		strings.TrimSpace(ep.AdminURL) == ""
}

func resolveReportEffectiveLocation(cfg RunnerConfig, results []SignalResult, rec *BQReconciliationSummary) string {
	if loc := strings.TrimSpace(cfg.Location); loc != "" {
		return loc
	}
	if !isLiveSinkConfig(cfg) {
		return ""
	}
	if loc := strings.TrimSpace(cfg.ephemeralDatasetLocation); loc != "" {
		return loc
	}
	if rec != nil {
		if loc := strings.TrimSpace(rec.discoveredLocation); loc != "" {
			return loc
		}
	}
	for _, res := range results {
		if res.BQReconciliation != nil {
			if loc := strings.TrimSpace(res.BQReconciliation.discoveredLocation); loc != "" {
				return loc
			}
		}
		if res.ByteLayers != nil {
			if loc := strings.TrimSpace(res.ByteLayers.discoveredLocation); loc != "" {
				return loc
			}
		}
	}
	return strings.TrimSpace(cfg.collectorLocation)
}

func effectiveLiveDatasetLocation(cfg RunnerConfig) string {
	if loc := strings.TrimSpace(cfg.Location); loc != "" {
		return loc
	}
	if loc := strings.TrimSpace(cfg.collectorLocation); loc != "" {
		return loc
	}
	return strings.TrimSpace(cfg.ephemeralDatasetLocation)
}

func effectiveEphemeralDatasetLocation(cfg RunnerConfig) string {
	if loc := effectiveLiveDatasetLocation(cfg); loc != "" {
		return loc
	}
	return "US"
}

func endpointTLSEqual(a, b configtls.ClientConfig) bool {
	return a.Insecure == b.Insecure &&
		a.InsecureSkipVerify == b.InsecureSkipVerify &&
		a.ServerName == b.ServerName &&
		a.CAFile == b.CAFile &&
		a.CAPem == b.CAPem &&
		a.CertFile == b.CertFile &&
		a.CertPem == b.CertPem &&
		a.KeyFile == b.KeyFile &&
		a.KeyPem == b.KeyPem &&
		a.MinVersion == b.MinVersion &&
		a.MaxVersion == b.MaxVersion &&
		a.IncludeInsecureCipherSuites == b.IncludeInsecureCipherSuites &&
		a.IncludeSystemCACertsPool == b.IncludeSystemCACertsPool &&
		a.ReloadInterval == b.ReloadInterval &&
		a.TPMConfig == b.TPMConfig &&
		slices.Equal(a.CipherSuites, b.CipherSuites) &&
		slices.Equal(a.CurvePreferences, b.CurvePreferences)
}

func buildExporterConfig(cfg RunnerConfig, signal, fakeAddr string) (*bigqueryexporter.Config, error) {
	factory := bigqueryexporter.NewFactory()
	expCfg, ok := factory.CreateDefaultConfig().(*bigqueryexporter.Config)
	if !ok {
		return nil, errors.New("unexpected exporter config type")
	}

	// Disable the asynchronous sending_queue wrapper so ConsumeTraces/Logs/Metrics
	// measures synchronous end-to-end pipeline + Storage Write API AppendRows
	// acknowledgement latency directly instead of buffering in memory.
	expCfg.QueueSettings = configoptional.None[exporterhelper.QueueBatchConfig]()
	expCfg.Project = cfg.ProjectID
	expCfg.Dataset = cfg.DatasetID
	expCfg.Location = cfg.Location
	expCfg.Write.StreamPoolSize = cfg.StreamPoolSize
	expCfg.Write.ConnectionPoolSize = cfg.ConnectionPoolSize
	expCfg.Write.MaxInflightRequests = cfg.MaxInflightRequests
	expCfg.Write.MaxRequestBytes = cfg.MaxRequestBytes
	expCfg.Write.Compression = cfg.Compression

	useLocalOffload := cfg.OffloadDir != "" && (signal == "traces" || signal == "logs")
	expCfg.Redaction.Enabled = cfg.Redaction && !useLocalOffload
	if expCfg.Redaction.Enabled {
		expCfg.Redaction.RedactLogBody = true
		expCfg.Redaction.BlockedValuePatterns = blockedSecretPatterns
	}
	if cfg.OffloadGCSBucket != "" {
		expCfg.Offload.Enabled = true
		expCfg.Offload.Bucket = cfg.OffloadGCSBucket
		if cfg.OffloadThresholdBytes > 0 {
			expCfg.Offload.MinBytes = cfg.OffloadThresholdBytes
		}
	}
	if cfg.Backpressure {
		expCfg.Write.Backpressure.Enabled = true
		if cfg.SimulateAckDelay > 0 {
			expCfg.Write.Backpressure.LatencyThreshold = cfg.SimulateAckDelay / 2
			if expCfg.Write.Backpressure.LatencyThreshold < time.Millisecond {
				expCfg.Write.Backpressure.LatencyThreshold = time.Millisecond
			}
		}
	}

	if cfg.Mode == ModeBQFake {
		expCfg.Endpoint.URL = fakeAddr
		expCfg.Endpoint.Insecure = true
		expCfg.Endpoint.WithoutAuthentication = true
		expCfg.TimeoutSettings.Timeout = 10 * time.Second
		if strings.TrimSpace(cfg.FaultSchedule) != "" {
			expCfg.BackOffConfig.Enabled = true
		}
		expCfg.BackOffConfig.InitialInterval = 10 * time.Millisecond
		expCfg.BackOffConfig.MaxInterval = 50 * time.Millisecond
	} else {
		expCfg.TimeoutSettings.Timeout = 30 * time.Second
		if cfg.EphemeralDataset {
			// Ephemeral datasets are explicitly created and ownership-verified
			// by createEphemeralDataset before the exporter starts, so the
			// exporter verifies dataset existence (AutoCreate.Dataset = false)
			// and auto-provisions tables + views inside the owned dataset.
			expCfg.AutoCreate.Dataset = false
			expCfg.AutoCreate.Tables = true
			expCfg.Quarantine.Enabled = true
		}
	}
	if cfg.CallTimeout > 0 {
		expCfg.TimeoutSettings.Timeout = cfg.CallTimeout
	}
	if err := expCfg.Validate(); err != nil {
		return nil, fmt.Errorf("validating exporter config: %w", err)
	}
	return expCfg, nil
}

func effectivePartitionGranularity(signal string, gran bigquery.TimePartitioningType) bigquery.TimePartitioningType {
	if gran != "" {
		return gran
	}
	if signal == "traces" {
		return bigquery.HourPartitioningType
	}
	return bigquery.DayPartitioningType
}

func effectiveClusteringColumns(signal string, cols []string) []string {
	if signal != "quarantine" && len(cols) > 0 {
		return cols
	}
	switch signal {
	case "traces":
		return []string{"service_name", "trace_id", "name"}
	case "logs":
		return []string{"service_name", "trace_id", "severity_number"}
	case "metrics":
		return []string{"service_name", "metric_name", "metric_type"}
	case "quarantine":
		return []string{"signal", "error_code", "service_name"}
	default:
		return nil
	}
}

func diffDestinationOptions(signal string, a, b schema.DestinationOptions) (string, bool) {
	if a.PartitionExpirationDays != b.PartitionExpirationDays {
		return "partition_expiration_days", true
	}
	if effectivePartitionGranularity(signal, a.PartitionGranularity) != effectivePartitionGranularity(signal, b.PartitionGranularity) {
		return "partition_granularity", true
	}
	if !slices.Equal(effectiveClusteringColumns(signal, a.Clustering), effectiveClusteringColumns(signal, b.Clustering)) {
		return "clustering", true
	}
	if a.RequirePartitionFilter != b.RequirePartitionFilter {
		return "require_partition_filter", true
	}
	if strings.TrimSpace(a.KMSKeyName) != strings.TrimSpace(b.KMSKeyName) {
		return "kms_key_name", true
	}
	if !maps.Equal(a.Labels, b.Labels) {
		return "labels", true
	}
	if a.MaxStaleness != b.MaxStaleness {
		return "max_staleness", true
	}
	return "", false
}

func validateRunConfig(ctx context.Context, cfg *RunnerConfig, poolSizes []int) error {
	if err := cfg.Normalize(); err != nil {
		return err
	}
	for _, ps := range poolSizes {
		if ps < 1 || ps > 16 {
			return fmt.Errorf("stream_pool_size %d must be between 1 and 16", ps)
		}
	}
	if cfg.OffloadDir != "" {
		if info, err := os.Stat(cfg.OffloadDir); err == nil && !info.IsDir() {
			return fmt.Errorf("offload_dir %q is not a directory", cfg.OffloadDir)
		}
		if err := os.MkdirAll(cfg.OffloadDir, 0o750); err != nil {
			return fmt.Errorf("validating offload_dir %q: %w", cfg.OffloadDir, err)
		}
	}
	cfg.collectorAdminURL = ""
	cfg.collectorWithoutAuth = false
	cfg.collectorEndpoint = bigqueryexporter.EndpointConfig{}
	cfg.collectorLocation = ""
	if !isLiveSinkConfig(*cfg) || !cfg.EphemeralDataset || !cfg.KeepEphemeralDataset {
		cfg.ephemeralDatasetLocation = ""
	}
	cfg.collectorCredentials = bigqueryexporter.CredentialsConfig{}
	cfg.collectorDatasetKMSKey = ""
	cfg.collectorDatasetLabels = nil
	cfg.collectorEphemeralTables = nil
	if isLiveSinkConfig(*cfg) {
		if cfg.liveRunBaseTime.IsZero() {
			cfg.liveRunBaseTime = time.Now().UTC().Truncate(time.Second)
		}
	} else {
		cfg.liveRunBaseTime = time.Time{}
	}
	type registeredCollectorResource struct {
		ownerSignal string
		spec        ephemeralTableSpec
		isDedupView bool
		baseTable   string
	}
	describeResourceOwner := func(entry registeredCollectorResource) string {
		role := fmt.Sprintf("signal %q", entry.spec.signal)
		if entry.spec.signal == "quarantine" {
			role = fmt.Sprintf("signal %q quarantine", entry.ownerSignal)
		}
		if entry.spec.exporterID != "" {
			return fmt.Sprintf("exporter %q (%s)", entry.spec.exporterID, role)
		}
		return role
	}
	var (
		sawCollectorLive     bool
		collectorAdmin       string
		collectorAdminSignal string
		collectorNoAuth      bool
		collectorEndpoint    bigqueryexporter.EndpointConfig
		collectorLocation    string
		collectorLocSignal   string
		collectorCreds       bigqueryexporter.CredentialsConfig
		collectorKMSKey      string
		collectorLabels      map[string]string
		collectorTables      []ephemeralTableSpec
		seenCollectorTables  = make(map[string]struct{})
		registeredResources  = make(map[string]registeredCollectorResource)
	)
	checkPools := poolSizes
	if len(checkPools) == 0 {
		checkPools = []int{cfg.StreamPoolSize}
	}
	for _, ps := range checkPools {
		stepCfg := *cfg
		stepCfg.StreamPoolSize = ps
		for _, sig := range stepCfg.Signals {
			if stepCfg.Mode == ModeCollector {
				meta, err := validateCollectorPreflightConfigWithMeta(stepCfg, sig)
				if err != nil {
					return err
				}
				if stepCfg.CollectorAllowLive {
					if hasUnroutedCustomCollectorEndpoint(meta.effectiveEndpoint) {
						switch {
						case stepCfg.EphemeralDataset && stepCfg.ReconcileBQ:
							return fmt.Errorf(
								"collector exporter %q sets endpoint.url, endpoint.without_authentication, or relaxed endpoint.tls without endpoint.admin_url; ephemeral_dataset and reconcile_bq require endpoint.admin_url so BigQuery REST requests target the same endpoint",
								meta.exporterDiagnosticID(),
							)
						case stepCfg.EphemeralDataset:
							return fmt.Errorf(
								"collector exporter %q sets endpoint.url, endpoint.without_authentication, or relaxed endpoint.tls without endpoint.admin_url; ephemeral_dataset requires endpoint.admin_url so dataset creation and cleanup target the same BigQuery endpoint",
								meta.exporterDiagnosticID(),
							)
						case stepCfg.ReconcileBQ:
							return fmt.Errorf(
								"collector exporter %q sets endpoint.url, endpoint.without_authentication, or relaxed endpoint.tls without endpoint.admin_url; reconcile_bq requires endpoint.admin_url so BigQuery reconciliation targets the same endpoint",
								meta.exporterDiagnosticID(),
							)
						}
					}
					sigAdmin := strings.TrimSpace(meta.effectiveEndpoint.AdminURL)
					sigNoAuth := meta.effectiveEndpoint.WithoutAuthentication
					sigLocation := strings.TrimSpace(meta.effectiveLocation)
					sigKMS := strings.TrimSpace(meta.effectiveKMSKeyName)
					sigLabels := meta.effectiveLabels
					if !sawCollectorLive {
						sawCollectorLive = true
						collectorAdmin = sigAdmin
						collectorAdminSignal = sig
						collectorNoAuth = sigNoAuth
						collectorEndpoint = meta.effectiveEndpoint
						collectorLocation = sigLocation
						collectorLocSignal = sig
						collectorCreds = meta.effectiveCredentials
						collectorKMSKey = sigKMS
						collectorLabels = maps.Clone(sigLabels)
					} else {
						if sigAdmin != collectorAdmin {
							return fmt.Errorf("conflicting collector endpoint.admin_url across signals (%q vs %q); all benchmarked signals must share the same admin endpoint", collectorAdminSignal, sig)
						}
						if sigNoAuth != collectorNoAuth {
							return fmt.Errorf("conflicting collector endpoint.without_authentication across signals (%t vs %t); all benchmarked signals must share identical endpoint authentication settings", collectorNoAuth, sigNoAuth)
						}
						if meta.effectiveEndpoint.Insecure != collectorEndpoint.Insecure || !endpointTLSEqual(meta.effectiveEndpoint.TLS, collectorEndpoint.TLS) {
							return fmt.Errorf("conflicting collector endpoint.tls across signals (%q vs %q); all benchmarked signals must share identical endpoint TLS settings", collectorAdminSignal, sig)
						}
						if sigLocation != "" {
							if collectorLocation == "" {
								collectorLocation = sigLocation
								collectorLocSignal = sig
							} else if !strings.EqualFold(sigLocation, collectorLocation) {
								return fmt.Errorf("conflicting collector location across signals (%q vs %q); all benchmarked signals must share the same dataset location", collectorLocSignal, sig)
							}
						}
						if !credentialsEqual(meta.effectiveCredentials, collectorCreds) {
							return fmt.Errorf("conflicting collector exporter credentials across signals (exporter %q for signal %q); all benchmarked signals must share identical credentials configuration", meta.exporterDiagnosticID(), sig)
						}
						if stepCfg.EphemeralDataset {
							if sigKMS != collectorKMSKey {
								return fmt.Errorf("conflicting collector kms_key_name across signals (%q vs %q); all benchmarked signals must share the same dataset kms_key_name", collectorAdminSignal, sig)
							}
							if !maps.Equal(sigLabels, collectorLabels) {
								return fmt.Errorf("conflicting collector labels across signals (%q vs %q); all benchmarked signals must share the same dataset labels", collectorAdminSignal, sig)
							}
						}
					}
				}
				for _, tblSpec := range meta.destinationTables {
					tableName := strings.TrimSpace(tblSpec.table)
					if tableName == "" {
						continue
					}
					curTable := registeredCollectorResource{ownerSignal: sig, spec: tblSpec}
					if prev, exists := registeredResources[tableName]; exists {
						if prev.isDedupView {
							return fmt.Errorf(
								"conflicting BigQuery resource %q: %s requires a physical table while %s reserves it for deduplication view %q",
								tblSpec.table,
								describeResourceOwner(curTable),
								describeResourceOwner(prev),
								prev.baseTable,
							)
						}
						if prev.spec.signal != tblSpec.signal {
							return fmt.Errorf(
								"conflicting BigQuery table %q shared with incompatible schemas by %s and %s",
								tblSpec.table,
								describeResourceOwner(prev),
								describeResourceOwner(curTable),
							)
						}
						if prev.spec.contract != tblSpec.contract {
							return fmt.Errorf(
								"conflicting schema contract (%s vs %s) on shared BigQuery table %q between %s and %s",
								prev.spec.contract,
								tblSpec.contract,
								tblSpec.table,
								describeResourceOwner(prev),
								describeResourceOwner(curTable),
							)
						}
						if diffOpt, conflict := diffDestinationOptions(tblSpec.signal, prev.spec.destOpts, tblSpec.destOpts); conflict {
							return fmt.Errorf(
								"conflicting %s on shared BigQuery table %q between %s and %s",
								diffOpt,
								tblSpec.table,
								describeResourceOwner(prev),
								describeResourceOwner(curTable),
							)
						}
					} else {
						registeredResources[tableName] = curTable
					}
					if tblSpec.provisionsDedupView && tblSpec.signal != "quarantine" {
						viewName := tableName + "_dedup"
						curView := registeredCollectorResource{
							ownerSignal: sig,
							spec:        tblSpec,
							isDedupView: true,
							baseTable:   tblSpec.table,
						}
						if prev, exists := registeredResources[viewName]; exists {
							if !prev.isDedupView {
								return fmt.Errorf(
									"conflicting BigQuery resource %q: %s reserves deduplication view for %q while %s requires a physical table",
									viewName,
									describeResourceOwner(curView),
									tblSpec.table,
									describeResourceOwner(prev),
								)
							}
							if prev.spec.signal != tblSpec.signal || prev.baseTable != tblSpec.table {
								return fmt.Errorf(
									"conflicting BigQuery deduplication view %q shared by %s and %s",
									viewName,
									describeResourceOwner(prev),
									describeResourceOwner(curView),
								)
							}
							if prev.spec.contract != tblSpec.contract {
								return fmt.Errorf(
									"conflicting schema contract (%s vs %s) on shared BigQuery deduplication view %q between %s and %s",
									prev.spec.contract,
									tblSpec.contract,
									viewName,
									describeResourceOwner(prev),
									describeResourceOwner(curView),
								)
							}
							if diffOpt, conflict := diffDestinationOptions(tblSpec.signal, prev.spec.destOpts, tblSpec.destOpts); conflict {
								return fmt.Errorf(
									"conflicting %s on shared BigQuery deduplication view %q between %s and %s",
									diffOpt,
									viewName,
									describeResourceOwner(prev),
									describeResourceOwner(curView),
								)
							}
						} else {
							registeredResources[viewName] = curView
						}
					}
				}
				if stepCfg.CollectorAllowLive {
					for _, tblSpec := range meta.ephemeralTables {
						if _, dup := seenCollectorTables[tblSpec.table]; !dup {
							seenCollectorTables[tblSpec.table] = struct{}{}
							collectorTables = append(collectorTables, tblSpec)
						}
					}
				}
				continue
			}
			if _, err := buildExporterConfig(stepCfg, sig, "127.0.0.1:1"); err != nil {
				return err
			}
		}
	}
	if sawCollectorLive {
		cfg.collectorAdminURL = collectorAdmin
		cfg.collectorWithoutAuth = collectorNoAuth
		cfg.collectorEndpoint = collectorEndpoint
		cfg.collectorLocation = collectorLocation
		cfg.collectorCredentials = collectorCreds
		if cfg.EphemeralDataset {
			cfg.collectorDatasetKMSKey = collectorKMSKey
			cfg.collectorDatasetLabels = maps.Clone(collectorLabels)
			if collectorNoAuth {
				cfg.collectorEphemeralTables = collectorTables
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

// LatencySummary reports batch append latency distribution in milliseconds.
type LatencySummary struct {
	Samples int     `json:"samples"`
	MinMs   float64 `json:"min_ms"`
	P50Ms   float64 `json:"p50_ms"`
	P95Ms   float64 `json:"p95_ms"`
	P99Ms   float64 `json:"p99_ms"`
	MaxMs   float64 `json:"max_ms"`
	MeanMs  float64 `json:"mean_ms"`
}

// MemorySummary reports runtime memory and CPU deltas captured across the run.
type MemorySummary struct {
	HeapAllocBytes       uint64   `json:"heap_alloc_bytes"`
	HeapAllocMB          float64  `json:"heap_alloc_mb"`
	TotalAllocDeltaBytes uint64   `json:"total_alloc_delta_bytes"`
	TotalAllocDeltaMB    float64  `json:"total_alloc_delta_mb"`
	MallocsDelta         uint64   `json:"mallocs_delta"`
	NumGCDelta           uint32   `json:"num_gc_delta"`
	SysMB                float64  `json:"sys_mb"`
	PeakRSSMB            float64  `json:"peak_rss_mb"`
	PeakRSSUnavailable   bool     `json:"peak_rss_unavailable,omitempty"`
	RSSStartMB           *float64 `json:"rss_start_mb,omitempty"`
	RSSEndMB             *float64 `json:"rss_end_mb,omitempty"`
	RSSSlopeMBPerHr      *float64 `json:"rss_slope_mb_per_hr,omitempty"`
	RSSDriftPct          *float64 `json:"rss_drift_pct,omitempty"`
	Goroutines           int      `json:"goroutines"`
	GoroutineDelta       *int     `json:"goroutine_delta,omitempty"`
	FDDelta              *int     `json:"fd_delta,omitempty"`
	CPUSeconds           float64  `json:"cpu_seconds"`
	CPUCoresUsed         float64  `json:"cpu_cores_used"`
	CPUCoresPer10kRowsS  float64  `json:"cpu_cores_per_10k_rows_s"`
	CPUUnavailable       bool     `json:"cpu_unavailable,omitempty"`
}

// TelemetrySnapshot holds the exporter's OpenTelemetry self-telemetry metrics
// collected at the end of a benchmark run.
type TelemetrySnapshot struct {
	AcknowledgedRows      int64            `json:"acknowledged_rows"`
	RejectedRows          int64            `json:"rejected_rows"`
	Retries               int64            `json:"retries"`
	ReplayedRows          int64            `json:"replayed_rows,omitempty"`
	QuarantinedRows       int64            `json:"quarantined_rows"`
	UnresolvedResults     *int64           `json:"unresolved_results,omitempty"`
	AppendWaitCount       uint64           `json:"append_result_wait_count"`
	AppendWaitSumSeconds  float64          `json:"append_result_wait_sum_s"`
	AppendWaitMeanMs      float64          `json:"append_result_wait_mean_ms"`
	AppendBytesTotal      int64            `json:"append_bytes_total"`
	RedactedValuesTotal   int64            `json:"redacted_values_total"`
	RedactedByMatchType   map[string]int64 `json:"redacted_by_match_type,omitempty"`
	BackpressureEvents    map[string]int64 `json:"backpressure_events,omitempty"`
	BackpressureLevel     float64          `json:"backpressure_level"`
	EffectiveRequestBytes int64            `json:"effective_request_bytes"`
	OffloadedPayloads     int64            `json:"offloaded_payloads"`
	OffloadedBytes        int64            `json:"offloaded_bytes"`
	OffloadDedupHits      int64            `json:"offload_dedup_hits"`

	appendWaitSumSecondsRaw float64
	hasRawAppendWaitSum     bool
}

func (t TelemetrySnapshot) rawAppendWaitSumSeconds() float64 {
	if t.hasRawAppendWaitSum {
		return t.appendWaitSumSecondsRaw
	}
	return t.AppendWaitSumSeconds
}

// SignalResult captures the benchmark measurements for one signal or combined run.
type SignalResult struct {
	Signal                        string                   `json:"signal"`
	Mode                          string                   `json:"mode"`
	WorkloadProfile               string                   `json:"workload_profile,omitempty"`
	StreamPoolSize                int                      `json:"stream_pool_size"`
	ConnectionPoolSize            int                      `json:"connection_pool_size"`
	Workers                       int                      `json:"workers"`
	BatchSize                     int                      `json:"batch_size"`
	PayloadBytes                  int                      `json:"payload_bytes"`
	Redaction                     bool                     `json:"redaction"`
	Backpressure                  bool                     `json:"backpressure"`
	ElapsedSeconds                float64                  `json:"elapsed_seconds"`
	BatchesAttempted              int64                    `json:"batches_attempted"`
	BatchesSucceeded              int64                    `json:"batches_succeeded"`
	BatchesFailed                 int64                    `json:"batches_failed"`
	RecordsAttempted              int64                    `json:"records_attempted"`
	RecordsSubmitted              int64                    `json:"records_submitted"`
	DeliveredRows                 int64                    `json:"delivered_rows,omitempty"`
	MatchedRows                   int64                    `json:"matched_rows,omitempty"`
	MissingRows                   int64                    `json:"missing_rows,omitempty"`
	UnexpectedRows                int64                    `json:"unexpected_rows,omitempty"`
	Reconciled                    bool                     `json:"reconciled,omitempty"`
	UniqueDeliveryVerified        bool                     `json:"unique_delivery_verified,omitempty"`
	ObservedUncertainCommitFaults int64                    `json:"observed_uncertain_commit_faults,omitempty"`
	ObservedUncertainCommitRows   int64                    `json:"observed_uncertain_commit_rows,omitempty"`
	ObservedDelayedAckFaults      int64                    `json:"observed_delayed_ack_faults,omitempty"`
	UnexplainedReplayRows         int64                    `json:"unexplained_replay_rows,omitempty"`
	RestartUnobservedAcks         int64                    `json:"restart_unobserved_acks,omitempty"`
	AchievedRowsPerSec            float64                  `json:"achieved_rows_per_sec"`
	WireMBPerSec                  float64                  `json:"wire_mb_per_sec"`
	BytesPerRow                   float64                  `json:"bytes_per_row"`
	BytesPerRowUnavailable        bool                     `json:"bytes_per_row_unavailable,omitempty"`
	AttemptedBytesPerAckedRow     float64                  `json:"attempted_bytes_per_acked_row,omitempty"`
	IncompleteDrain               bool                     `json:"incomplete_drain,omitempty"`
	DrainWarning                  string                   `json:"drain_warning,omitempty"`
	Latency                       LatencySummary           `json:"latency"`
	Memory                        MemorySummary            `json:"memory"`
	Telemetry                     TelemetrySnapshot        `json:"telemetry"`
	ByteLayers                    *ByteLayersSummary       `json:"byte_layers,omitempty"`
	FieldFamilyBytes              *FieldFamilyBreakdown    `json:"field_family_bytes,omitempty"`
	FaultScheduleSummary          *FaultScheduleSummary    `json:"fault_schedule_summary,omitempty"`
	BQReconciliation              *BQReconciliationSummary `json:"bq_reconciliation,omitempty"`
}

// MarshalJSON preserves omitempty on MatchedRows for unreconciled zero values
// while always emitting "matched_rows": 0 when Reconciled is true.
func (r SignalResult) MarshalJSON() ([]byte, error) {
	type signalResultAlias SignalResult
	type signalResultJSON struct {
		signalResultAlias
		MatchedRows *int64 `json:"matched_rows,omitempty"`
	}
	out := signalResultJSON{
		signalResultAlias: signalResultAlias(r),
	}
	if r.Reconciled || r.MatchedRows != 0 {
		matched := r.MatchedRows
		out.MatchedRows = &matched
	}
	return json.Marshal(out)
}

// BenchmarkReport aggregates one or more SignalResults from a run or sweep.
type BenchmarkReport struct {
	Timestamp               string                   `json:"timestamp"`
	GoVersion               string                   `json:"go_version"`
	GOOS                    string                   `json:"goos"`
	GOARCH                  string                   `json:"goarch"`
	NumCPU                  int                      `json:"num_cpu"`
	GOMAXPROCS              int                      `json:"gomaxprocs,omitempty"`
	Config                  RunnerConfig             `json:"config"`
	EffectiveLocation       string                   `json:"effective_location,omitempty"`
	EphemeralDatasetDeleted bool                     `json:"ephemeral_dataset_deleted,omitempty"`
	Results                 []SignalResult           `json:"results"`
	BQReconciliation        *BQReconciliationSummary `json:"bq_reconciliation,omitempty"`
}

// Run executes the benchmark specified by cfg and returns a structured report.
func Run(ctx context.Context, cfg RunnerConfig) (report *BenchmarkReport, retErr error) {
	if err := validateRunConfig(ctx, &cfg, nil); err != nil {
		return nil, err
	}
	if cfg.MaxProcs > 0 {
		prevProcs := runtime.GOMAXPROCS(cfg.MaxProcs)
		defer runtime.GOMAXPROCS(prevProcs)
	}

	report = &BenchmarkReport{
		Timestamp:  time.Now().UTC().Format(time.RFC3339),
		GoVersion:  runtime.Version(),
		GOOS:       runtime.GOOS,
		GOARCH:     runtime.GOARCH,
		NumCPU:     runtime.NumCPU(),
		GOMAXPROCS: runtime.GOMAXPROCS(0),
		Config:     cfg,
	}

	if isLiveSinkConfig(cfg) && cfg.EphemeralDataset && !cfg.KeepEphemeralDataset {
		ephemeralLoc := effectiveEphemeralDatasetLocation(cfg)
		if err := func() error {
			createOpts, closeCreateOpts, optErr := buildLiveRESTClientOptions(ctx, cfg, "", nil)
			if optErr != nil {
				return ensureSanitizedAdminError(optErr, "client configuration failed")
			}
			defer closeCreateOpts()
			return createEphemeralDatasetWithMetadata(ctx, cfg.ProjectID, cfg.DatasetID, ephemeralLoc, cfg.collectorDatasetKMSKey, cfg.collectorDatasetLabels, createOpts...)
		}(); err != nil {
			return nil, ensureSanitizedAdminError(err, "creating ephemeral dataset failed")
		}
		cfg.ephemeralDatasetLocation = ephemeralLoc
		owned := true
		if owned {
			defer func() {
				cleanupCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
				defer cancel()
				delOpts, closeDelOpts, delOptErr := buildLiveRESTClientOptions(cleanupCtx, cfg, "", nil)
				if delOptErr != nil {
					safeOptErr := ensureSanitizedAdminError(delOptErr, "cleanup client configuration failed")
					_, _ = fmt.Fprintf(os.Stderr, "bq-otel-testbench: failed to delete ephemeral dataset %s.%s: %v\n", cfg.ProjectID, cfg.DatasetID, safeOptErr)
					retErr = errors.Join(retErr, safeOptErr)
					return
				}
				defer closeDelOpts()
				if delErr := DeleteDatasetWithContents(cleanupCtx, cfg.ProjectID, cfg.DatasetID, delOpts...); delErr != nil {
					safeDelErr := ensureSanitizedAdminError(delErr, "dataset cleanup failed")
					_, _ = fmt.Fprintf(os.Stderr, "bq-otel-testbench: failed to delete ephemeral dataset %s.%s: %v\n", cfg.ProjectID, cfg.DatasetID, safeDelErr)
					retErr = errors.Join(retErr, safeDelErr)
				} else if report != nil {
					report.EphemeralDatasetDeleted = true
				}
			}()
		}
		if cfg.collectorWithoutAuth && len(cfg.collectorEphemeralTables) > 0 {
			if err := func() error {
				tblOpts, closeTblOpts, optErr := buildLiveRESTClientOptions(ctx, cfg, "", nil)
				if optErr != nil {
					return ensureSanitizedAdminError(optErr, "client configuration failed")
				}
				defer closeTblOpts()
				return ensureEphemeralDatasetTables(ctx, cfg.ProjectID, cfg.DatasetID, cfg.collectorEphemeralTables, tblOpts...)
			}(); err != nil {
				return nil, ensureSanitizedAdminError(err, "provisioning ephemeral tables failed")
			}
		}
	}

	var runErr error
	for _, sig := range cfg.Signals {
		sigCfg := cfg
		if isLiveSinkConfig(sigCfg) {
			sigCfg.liveRunBaseTime = time.Now().UTC().Truncate(time.Second)
		}
		var (
			res             SignalResult
			firstConsumeErr error
			err             error
		)
		if sigCfg.Mode == ModeCollector {
			res, firstConsumeErr, err = runCollectorSingleSignal(ctx, sigCfg, sig)
		} else {
			res, firstConsumeErr, err = runSingleSignal(ctx, sigCfg, sig)
		}
		if res.Signal != "" {
			report.Results = append(report.Results, res)
		}
		if err != nil {
			return report, fmt.Errorf("benchmark signal %s: %w", sig, err)
		}
		if ctx.Err() != nil {
			return report, fmt.Errorf("benchmark signal %s interrupted before completion: %w", sig, ctx.Err())
		}
		if sigErr := checkSignalResultLossless(sigCfg, sig, res, firstConsumeErr); sigErr != nil && runErr == nil {
			runErr = sigErr
		}
	}
	if cfg.ReconcileBQ {
		report.BQReconciliation = aggregateBQReconciliations(cfg, report.Results)
		// -allow-partial-failures treats BigQuery reconciliation failures as
		// non-fatal while preserving them in report.BQReconciliation.Failures.
		if report.BQReconciliation != nil && !report.BQReconciliation.Passed && !cfg.AllowPartialFailures && runErr == nil {
			runErr = fmt.Errorf("BigQuery reconciliation failed: %s", strings.Join(report.BQReconciliation.Failures, "; "))
		}
	}
	report.EffectiveLocation = resolveReportEffectiveLocation(cfg, report.Results, report.BQReconciliation)
	if runErr != nil {
		return report, runErr
	}
	return report, nil
}

func checkSignalResultLossless(cfg RunnerConfig, sig string, res SignalResult, firstConsumeErr error) error {
	if res.RestartUnobservedAcks < 0 {
		return fmt.Errorf("benchmark signal %s has invalid restart_unobserved_acks=%d", sig, res.RestartUnobservedAcks)
	}
	if res.Latency.Samples == 0 || res.BatchesSucceeded == 0 || res.RecordsSubmitted == 0 || (res.Telemetry.AcknowledgedRows+res.RestartUnobservedAcks) == 0 || ((res.Mode == ModeCollector || res.Mode == ModeBQFake) && res.DeliveredRows == 0) {
		sigErr := fmt.Errorf("benchmark signal %s acknowledged 0 rows or completed 0 batches (samples=%d, batches_attempted=%d, batches_succeeded=%d, batches_failed=%d, submitted=%d, rejected=%d, acked=%d, delivered=%d)",
			sig, res.Latency.Samples, res.BatchesAttempted, res.BatchesSucceeded, res.BatchesFailed, res.RecordsSubmitted, res.Telemetry.RejectedRows, res.Telemetry.AcknowledgedRows, res.DeliveredRows)
		if firstConsumeErr != nil {
			sigErr = errors.Join(sigErr, firstConsumeErr)
		}
		return sigErr
	}
	reconciledActive := res.Reconciled || (cfg.AllowPartialFailures && res.UniqueDeliveryVerified)
	if reconciledActive && res.MatchedRows == 0 {
		sigErr := fmt.Errorf("benchmark signal %s matched 0 submitted rows at sink despite reconciliation (submitted=%d, acked=%d, delivered=%d, matched=%d, missing=%d, unexpected=%d)",
			sig, res.RecordsSubmitted, res.Telemetry.AcknowledgedRows, res.DeliveredRows, res.MatchedRows, res.MissingRows, res.UnexpectedRows)
		if firstConsumeErr != nil {
			sigErr = errors.Join(sigErr, firstConsumeErr)
		}
		return sigErr
	}
	if !cfg.AllowPartialFailures {
		faultSimConfigured := cfg.SimulateThrottleEvery > 0 || cfg.SimulateAckDelay > 0 || strings.TrimSpace(cfg.FaultSchedule) != ""
		var (
			schedReplayEvents int64
			restartsCompleted int64
		)
		if res.FaultScheduleSummary != nil {
			restartsCompleted = res.FaultScheduleSummary.RestartsCompleted
			schedReplayEvents = restartsCompleted +
				res.FaultScheduleSummary.InjectedByKind[string(FaultKindStreamDrop)] +
				res.FaultScheduleSummary.InjectedByKind[string(FaultKindWrite429)] +
				res.FaultScheduleSummary.InjectedByKind[string(FaultKindWrite503)]
		}
		observedFaultOrRetry := res.Telemetry.Retries > 0 || res.ObservedUncertainCommitFaults > 0 || schedReplayEvents > 0
		liveBQRecVerified := false
		if isLiveSinkConfig(cfg) && cfg.ReconcileBQ && res.BQReconciliation != nil && res.BQReconciliation.Passed {
			for _, tbl := range res.BQReconciliation.Tables {
				if tbl.Signal == sig && strings.HasSuffix(tbl.Table, "_dedup") &&
					tbl.Passed &&
					tbl.SampledChecksums > 0 &&
					tbl.MatchedChecksums == tbl.SampledChecksums &&
					tbl.ExpectedRows == max(int64(0), res.RecordsSubmitted-res.Telemetry.QuarantinedRows) &&
					tbl.ObservedRows == tbl.ExpectedRows {
					liveBQRecVerified = true
					break
				}
			}
		}
		restartAckVerified := restartsCompleted > 0 &&
			res.RestartUnobservedAcks > 0 &&
			(res.UniqueDeliveryVerified || liveBQRecVerified) &&
			res.Telemetry.AcknowledgedRows+res.RestartUnobservedAcks == res.RecordsSubmitted
		replayAllowed := (faultSimConfigured && res.UniqueDeliveryVerified && observedFaultOrRetry) ||
			(liveBQRecVerified && observedFaultOrRetry)
		ackMismatch := res.Telemetry.AcknowledgedRows != res.RecordsSubmitted
		if res.RestartUnobservedAcks > 0 {
			ackMismatch = !restartAckVerified
		} else if replayAllowed {
			ackMismatch = res.Telemetry.AcknowledgedRows < res.RecordsSubmitted ||
				res.Telemetry.AcknowledgedRows > res.DeliveredRows+res.Telemetry.ReplayedRows
		}
		deliveryMismatch := ((res.UniqueDeliveryVerified || res.Mode == ModeCollector || res.Mode == ModeBQFake) &&
			(res.DeliveredRows != res.RecordsSubmitted || res.MissingRows > 0 || res.UnexpectedRows > 0)) ||
			ackMismatch
		maxAllowedReplays := res.ObservedUncertainCommitRows
		if (res.ObservedDelayedAckFaults > 0 || liveBQRecVerified) && res.Telemetry.Retries > 0 && res.BatchSize > 0 {
			maxAllowedReplays += res.Telemetry.Retries * int64(res.BatchSize)
		}
		if res.FaultScheduleSummary != nil && res.BatchSize > 0 {
			maxAllowedReplays += res.FaultScheduleSummary.RestartsCompleted * int64(max(1, res.Workers)) * int64(res.BatchSize)
			maxAllowedReplays += (res.FaultScheduleSummary.InjectedByKind[string(FaultKindStreamDrop)] +
				res.FaultScheduleSummary.InjectedByKind[string(FaultKindWrite429)] +
				res.FaultScheduleSummary.InjectedByKind[string(FaultKindWrite503)]) * int64(res.BatchSize)
		}
		unexpectedReplay := res.UnexplainedReplayRows > 0 ||
			(res.Telemetry.ReplayedRows != 0 && (!replayAllowed || res.Telemetry.ReplayedRows > maxAllowedReplays))
		if res.IncompleteDrain || res.BatchesFailed > 0 || res.Telemetry.RejectedRows > 0 || res.Telemetry.QuarantinedRows > 0 || deliveryMismatch || unexpectedReplay {
			reconcileDetail := ""
			if res.MissingRows > 0 || res.UnexpectedRows > 0 || res.UnexplainedReplayRows > 0 {
				reconcileDetail = fmt.Sprintf(", missing=%d, unexpected=%d, unexplained_replays=%d", res.MissingRows, res.UnexpectedRows, res.UnexplainedReplayRows)
			}
			sigErr := fmt.Errorf("benchmark signal %s failed lossless delivery check (batches_failed=%d/%d, submitted=%d, acked=%d, delivered=%d, replayed=%d, retries=%d, observed_uncertain_faults=%d, observed_uncertain_rows=%d, unique_delivery_verified=%t%s, rejected=%d, quarantined=%d)",
				sig, res.BatchesFailed, res.BatchesAttempted, res.RecordsSubmitted, res.Telemetry.AcknowledgedRows, res.DeliveredRows, res.Telemetry.ReplayedRows, res.Telemetry.Retries, res.ObservedUncertainCommitFaults, res.ObservedUncertainCommitRows, res.UniqueDeliveryVerified, reconcileDetail, res.Telemetry.RejectedRows, res.Telemetry.QuarantinedRows)
			if firstConsumeErr != nil {
				sigErr = errors.Join(sigErr, firstConsumeErr)
			}
			return sigErr
		}
		if cfg.ReconcileBQ && res.BQReconciliation != nil && !res.BQReconciliation.Passed {
			return fmt.Errorf("benchmark signal %s failed BigQuery reconciliation: %s", sig, strings.Join(res.BQReconciliation.Failures, "; "))
		}
	}
	return nil
}

// RunStreamPoolSweep executes cfg across each streamPoolSizes value (e.g. 1, 2, 4, 8, 16)
// and returns a combined BenchmarkReport. In live mode with EphemeralDataset, a single
// ephemeral dataset is created upfront, shared across the sweep, and deleted upon completion.
func RunStreamPoolSweep(ctx context.Context, cfg RunnerConfig, streamPoolSizes []int) (combined *BenchmarkReport, retErr error) {
	if len(streamPoolSizes) == 0 {
		streamPoolSizes = []int{1, 2, 4, 8, 16}
	}
	if err := validateRunConfig(ctx, &cfg, streamPoolSizes); err != nil {
		return nil, err
	}
	if cfg.MaxProcs > 0 {
		prevProcs := runtime.GOMAXPROCS(cfg.MaxProcs)
		defer runtime.GOMAXPROCS(prevProcs)
	}

	combined = &BenchmarkReport{
		Timestamp:  time.Now().UTC().Format(time.RFC3339),
		GoVersion:  runtime.Version(),
		GOOS:       runtime.GOOS,
		GOARCH:     runtime.GOARCH,
		NumCPU:     runtime.NumCPU(),
		GOMAXPROCS: runtime.GOMAXPROCS(0),
		Config:     cfg,
	}

	if isLiveSinkConfig(cfg) && cfg.EphemeralDataset && !cfg.KeepEphemeralDataset {
		ephemeralLoc := effectiveEphemeralDatasetLocation(cfg)
		if err := func() error {
			createOpts, closeCreateOpts, optErr := buildLiveRESTClientOptions(ctx, cfg, "", nil)
			if optErr != nil {
				return ensureSanitizedAdminError(optErr, "client configuration failed")
			}
			defer closeCreateOpts()
			return createEphemeralDatasetWithMetadata(ctx, cfg.ProjectID, cfg.DatasetID, ephemeralLoc, cfg.collectorDatasetKMSKey, cfg.collectorDatasetLabels, createOpts...)
		}(); err != nil {
			return nil, ensureSanitizedAdminError(err, "creating ephemeral dataset failed")
		}
		cfg.ephemeralDatasetLocation = ephemeralLoc
		owned := true
		if owned {
			defer func() {
				cleanupCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
				defer cancel()
				delOpts, closeDelOpts, delOptErr := buildLiveRESTClientOptions(cleanupCtx, cfg, "", nil)
				if delOptErr != nil {
					safeOptErr := ensureSanitizedAdminError(delOptErr, "cleanup client configuration failed")
					_, _ = fmt.Fprintf(os.Stderr, "bq-otel-testbench: failed to delete ephemeral dataset %s.%s: %v\n", cfg.ProjectID, cfg.DatasetID, safeOptErr)
					retErr = errors.Join(retErr, safeOptErr)
					return
				}
				defer closeDelOpts()
				if delErr := DeleteDatasetWithContents(cleanupCtx, cfg.ProjectID, cfg.DatasetID, delOpts...); delErr != nil {
					safeDelErr := ensureSanitizedAdminError(delErr, "dataset cleanup failed")
					_, _ = fmt.Fprintf(os.Stderr, "bq-otel-testbench: failed to delete ephemeral dataset %s.%s: %v\n", cfg.ProjectID, cfg.DatasetID, safeDelErr)
					retErr = errors.Join(retErr, safeDelErr)
				} else if combined != nil {
					combined.EphemeralDatasetDeleted = true
				}
			}()
		}
		if cfg.collectorWithoutAuth && len(cfg.collectorEphemeralTables) > 0 {
			if err := func() error {
				tblOpts, closeTblOpts, optErr := buildLiveRESTClientOptions(ctx, cfg, "", nil)
				if optErr != nil {
					return ensureSanitizedAdminError(optErr, "client configuration failed")
				}
				defer closeTblOpts()
				return ensureEphemeralDatasetTables(ctx, cfg.ProjectID, cfg.DatasetID, cfg.collectorEphemeralTables, tblOpts...)
			}(); err != nil {
				return nil, ensureSanitizedAdminError(err, "provisioning ephemeral tables failed")
			}
		}
	}

	for _, poolSize := range streamPoolSizes {
		stepCfg := cfg
		stepCfg.StreamPoolSize = poolSize
		stepCfg.KeepEphemeralDataset = true
		stepReport, err := Run(ctx, stepCfg)
		if stepReport != nil {
			combined.Results = append(combined.Results, stepReport.Results...)
		}
		if err != nil {
			return combined, err
		}
	}
	if cfg.ReconcileBQ {
		combined.BQReconciliation = aggregateBQReconciliations(cfg, combined.Results)
	}
	combined.EffectiveLocation = resolveReportEffectiveLocation(cfg, combined.Results, combined.BQReconciliation)
	return combined, nil
}

var liveRESTCredentialJSONTypes = []google.CredentialsType{
	google.ServiceAccount,
	google.AuthorizedUser,
	google.ExternalAccount,
	google.ExternalAccountAuthorizedUser,
	google.ImpersonatedServiceAccount,
	google.GDCHServiceAccount,
}

var liveRESTCredentialFileTypes = []google.CredentialsType{
	google.ServiceAccount,
	google.AuthorizedUser,
	google.ExternalAccount,
	google.ExternalAccountAuthorizedUser,
	google.ImpersonatedServiceAccount,
	google.GDCHServiceAccount,
}

func credentialsEqual(a, b bigqueryexporter.CredentialsConfig) bool {
	return a.File == b.File &&
		a.JSON == b.JSON &&
		a.ImpersonateServiceAccount == b.ImpersonateServiceAccount &&
		slices.Equal(a.ImpersonateDelegates, b.ImpersonateDelegates) &&
		a.QuotaProject == b.QuotaProject &&
		a.UniverseDomain == b.UniverseDomain &&
		a.STSAudience == b.STSAudience
}

func validateLiveRESTSTSAudience(raw string) error {
	if raw == "" {
		return nil
	}
	if raw != strings.TrimSpace(raw) {
		return errors.New("invalid credentials.sts_audience: must not contain leading or trailing whitespace")
	}
	for _, r := range raw {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return errors.New("invalid credentials.sts_audience: must not contain whitespace or control characters")
		}
	}
	return nil
}

func validateLiveRESTUniverseDomain(field, raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	if raw != strings.TrimSpace(raw) || strings.HasPrefix(raw, ".") || strings.HasSuffix(raw, ".") || strings.Contains(raw, "..") {
		return "", fmt.Errorf("invalid %s", field)
	}
	for _, r := range raw {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == '/' || r == '?' || r == '#' || r == ':' || r == '@' || r == '\\' {
			return "", fmt.Errorf("invalid %s", field)
		}
	}
	return raw, nil
}

func resolveLiveRESTUniverseDomain(cfgUniverse, jsonUniverse string) (effective, envU string, err error) {
	const defaultUniverse = "googleapis.com"
	cfgU, err := validateLiveRESTUniverseDomain("credentials.universe_domain", cfgUniverse)
	if err != nil {
		return "", "", err
	}
	jsonU, err := validateLiveRESTUniverseDomain("embedded universe_domain", jsonUniverse)
	if err != nil {
		return "", "", err
	}
	envU, err = validateLiveRESTUniverseDomain("GOOGLE_CLOUD_UNIVERSE_DOMAIN", os.Getenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN"))
	if err != nil {
		return "", "", err
	}
	if jsonU != "" {
		if cfgU != "" && !strings.EqualFold(cfgU, jsonU) {
			return "", "", errors.New("credentials.universe_domain conflicts with embedded universe_domain")
		}
		if envU != "" && !strings.EqualFold(envU, jsonU) {
			return "", "", errors.New("GOOGLE_CLOUD_UNIVERSE_DOMAIN conflicts with embedded universe_domain")
		}
		return jsonU, envU, nil
	}
	if cfgU != "" {
		if strings.EqualFold(cfgU, defaultUniverse) {
			return defaultUniverse, envU, nil
		}
		return cfgU, envU, nil
	}
	if envU != "" {
		if strings.EqualFold(envU, defaultUniverse) && envU != defaultUniverse {
			return defaultUniverse, envU, nil
		}
		return "", envU, nil
	}
	return "", "", nil
}

const maxLiveRESTCredentialFileBytes = 1 << 20 // 1 MiB upper bound for credentials JSON and CA bundle files

var (
	errLiveRESTNotRegularFile = diagredact.ErrNotRegularFile
	errLiveRESTFileTooLarge   = diagredact.ErrFileTooLarge
)

func readBoundedLiveRESTRegularFile(path string, maxBytes int64) ([]byte, error) {
	return diagredact.ReadBoundedRegularFile(path, maxBytes)
}

func validateLiveRESTGDCHPayload(rawJSON []byte) error {
	var payload struct {
		PrivateKey string `json:"private_key"`
		TokenURI   string `json:"token_uri"`
		CACertPath string `json:"ca_cert_path"`
	}
	if err := json.Unmarshal(rawJSON, &payload); err != nil {
		return errors.New("invalid gdch_service_account JSON")
	}
	if strings.TrimSpace(payload.PrivateKey) == "" {
		return errors.New("empty gdch_service_account private_key")
	}
	keyBytes := []byte(payload.PrivateKey)
	if block, _ := pem.Decode(keyBytes); block != nil {
		keyBytes = block.Bytes
	}
	var parsed any
	if k, err := x509.ParsePKCS8PrivateKey(keyBytes); err == nil {
		parsed = k
	} else if k, err := x509.ParseECPrivateKey(keyBytes); err == nil {
		parsed = k
	} else {
		return errors.New("invalid gdch_service_account private_key")
	}
	ecKey, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || ecKey.Curve != elliptic.P256() {
		return errors.New("gdch_service_account private_key must use ECDSA P-256")
	}
	if payload.TokenURI == "" || payload.TokenURI != strings.TrimSpace(payload.TokenURI) {
		return errors.New("invalid gdch_service_account token_uri")
	}
	for _, r := range payload.TokenURI {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return errors.New("invalid gdch_service_account token_uri")
		}
	}
	u, err := url.Parse(payload.TokenURI)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" || u.Hostname() == "" {
		return errors.New("invalid gdch_service_account token_uri")
	}
	if strings.TrimSpace(payload.CACertPath) == "" {
		return errors.New("empty gdch_service_account ca_cert_path")
	}
	pemBytes, err := readBoundedLiveRESTRegularFile(payload.CACertPath, maxLiveRESTCredentialFileBytes)
	if err != nil {
		return errors.New("unreadable gdch_service_account ca_cert_path")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return errors.New("invalid gdch_service_account ca_cert_path")
	}
	return nil
}

func loadLiveRESTGDCHCredentials(
	ctx context.Context,
	source string,
	rawJSON []byte,
	scopes []string,
	effectiveUniverse string,
	envUniverse string,
	stsAudience string,
	disableAmbientClientCert bool,
) (*auth.Credentials, func(), string, error) {
	if stsAudience == "" {
		return nil, nil, "", fmt.Errorf("loading %s: credentials.sts_audience must be set when using gdch_service_account credentials", source)
	}
	if err := validateLiveRESTGDCHPayload(rawJSON); err != nil {
		return nil, nil, "", fmt.Errorf("loading %s: invalid or rejected credentials", source)
	}
	detectOpts := credentials.DetectOptions{
		Scopes:           scopes,
		UseSelfSignedJWT: true,
		UniverseDomain:   effectiveUniverse,
		STSAudience:      stsAudience,
	}
	var (
		creds     *auth.Credentials
		closeAuth func()
		err       error
	)
	if disableAmbientClientCert {
		creds, closeAuth, err = googlehttp.CredentialsForUniverseWithoutAmbientClientCert(detectOpts, rawJSON, nil, "")
	} else {
		creds, closeAuth, err = googlehttp.Credentials(detectOpts, rawJSON)
	}
	if err != nil {
		return nil, nil, "", fmt.Errorf("loading %s: invalid or rejected credentials", source)
	}
	credUD, udErr := creds.UniverseDomain(ctx)
	if udErr != nil {
		closeAuth()
		return nil, nil, "", fmt.Errorf("loading %s: invalid or rejected credentials", source)
	}
	if liveRESTUniverseConflict(credUD, effectiveUniverse, envUniverse) {
		closeAuth()
		return nil, nil, "", fmt.Errorf("loading %s: universe_domain conflict", source)
	}
	if effectiveUniverse != "" || (envUniverse != "" && envUniverse != credUD) {
		effectiveUniverse = credUD
	}
	return creds, closeAuth, effectiveUniverse, nil
}

// liveRESTUniverseConflict reports whether a gdch_service_account universe
// domain differs from any non-empty target, compared independently so a
// matching YAML value cannot mask a conflicting GOOGLE_CLOUD_UNIVERSE_DOMAIN.
func liveRESTUniverseConflict(credUD, configured, env string) bool {
	return (configured != "" && !strings.EqualFold(credUD, configured)) ||
		(env != "" && !strings.EqualFold(credUD, env))
}

// liveRESTClientUniverse resolves a client's universe domain the way the auth
// transport does: the client option, then GOOGLE_CLOUD_UNIVERSE_DOMAIN, then
// googleapis.com.
func liveRESTClientUniverse(fromOption, env string) string {
	if fromOption != "" {
		return fromOption
	}
	if env != "" {
		return env
	}
	return "googleapis.com"
}

// liveRESTGDCHCredentialsPolicy applies the explicit-key gdch_service_account
// checks to keys read only when a client first loads credentials: ambient
// application default credentials, the source of
// credentials.impersonate_service_account, and sources nested in an
// impersonated_service_account credential. These keys cannot change client
// options that are already rendered, so their universe domain must also equal
// the client universe domain exactly, which the auth library otherwise checks
// only after the token exchange. Errors never echo key material, file paths, or
// token endpoints.
func liveRESTGDCHCredentialsPolicy(
	source, configuredUniverse, envUniverse, clientUniverse, stsAudience string,
) googlehttp.CredentialsPolicy {
	return func(credType credentials.CredType, data []byte) error {
		if credType != credentials.GDCHServiceAccount {
			return nil
		}
		if stsAudience == "" {
			return &sanitizedAdminError{msg: fmt.Sprintf(
				"loading %s: credentials.sts_audience must be set when using gdch_service_account credentials", source,
			)}
		}
		rejected := &sanitizedAdminError{msg: fmt.Sprintf("loading %s: invalid or rejected credentials", source)}
		if err := validateLiveRESTGDCHPayload(data); err != nil {
			return rejected
		}
		var header struct {
			UniverseDomain string `json:"universe_domain"`
		}
		if err := json.Unmarshal(data, &header); err != nil {
			return rejected
		}
		embedded, err := validateLiveRESTUniverseDomain("embedded universe_domain", header.UniverseDomain)
		if err != nil {
			return rejected
		}
		credUD := embedded
		if credUD == "" {
			credUD = "googleapis.com"
		}
		if liveRESTUniverseConflict(credUD, configuredUniverse, envUniverse) || credUD != clientUniverse {
			return &sanitizedAdminError{msg: fmt.Sprintf("loading %s: universe_domain conflict", source)}
		}
		return nil
	}
}

func sanitizePathErrorReason(err error) error {
	var pathErr *os.PathError
	if errors.As(err, &pathErr) && pathErr != nil && pathErr.Err != nil {
		var errno syscall.Errno
		if errors.As(pathErr.Err, &errno) {
			return errno
		}
		for _, sentinel := range []error{os.ErrNotExist, os.ErrPermission, os.ErrInvalid, os.ErrClosed} {
			if errors.Is(pathErr.Err, sentinel) {
				return sentinel
			}
		}
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno
	}
	return nil
}

var newTestbenchImpersonationClient = googlehttp.NewImpersonationClient

func buildLiveRESTClientOptions(
	ctx context.Context,
	cfg RunnerConfig,
	adminURLOverride string,
	credsOverride *bigqueryexporter.CredentialsConfig,
) ([]option.ClientOption, func(), error) {
	return buildLiveRESTClientOptionsWithAuth(ctx, cfg, adminURLOverride, nil, credsOverride)
}

func buildLiveRESTClientOptionsWithAuth(
	ctx context.Context,
	cfg RunnerConfig,
	adminURLOverride string,
	withoutAuthOverride *bool,
	credsOverride *bigqueryexporter.CredentialsConfig,
) ([]option.ClientOption, func(), error) {
	var epOverride *bigqueryexporter.EndpointConfig
	if strings.TrimSpace(adminURLOverride) != "" || withoutAuthOverride != nil {
		ep := cfg.collectorEndpoint
		if strings.TrimSpace(ep.AdminURL) == "" {
			ep.AdminURL = cfg.collectorAdminURL
		}
		if !ep.WithoutAuthentication && cfg.collectorWithoutAuth {
			ep.WithoutAuthentication = true
		}
		if strings.TrimSpace(adminURLOverride) != "" {
			ep.AdminURL = adminURLOverride
		}
		if withoutAuthOverride != nil {
			ep.WithoutAuthentication = *withoutAuthOverride
		}
		epOverride = &ep
	}
	return buildLiveRESTClientOptionsWithEndpoint(ctx, cfg, epOverride, credsOverride)
}

func buildLiveRESTClientOptionsWithEndpoint(
	ctx context.Context,
	cfg RunnerConfig,
	endpointOverride *bigqueryexporter.EndpointConfig,
	credsOverride *bigqueryexporter.CredentialsConfig,
) ([]option.ClientOption, func(), error) {
	ep := cfg.collectorEndpoint
	if strings.TrimSpace(ep.AdminURL) == "" {
		ep.AdminURL = cfg.collectorAdminURL
	}
	if !ep.WithoutAuthentication && cfg.collectorWithoutAuth {
		ep.WithoutAuthentication = true
	}
	if endpointOverride != nil {
		ep = *endpointOverride
		if strings.TrimSpace(ep.AdminURL) == "" {
			ep.AdminURL = cfg.collectorAdminURL
		}
	}
	adminURL := strings.TrimSpace(ep.AdminURL)
	withoutAuth := ep.WithoutAuthentication
	if hasUnroutedCustomCollectorEndpoint(ep) {
		return nil, func() {}, errors.New("collector endpoint sets custom endpoint.url, without_authentication, or relaxed endpoint.tls without endpoint.admin_url; refusing to target default BigQuery REST endpoint")
	}
	credsCfg := cfg.collectorCredentials
	if credsOverride != nil {
		credsCfg = *credsOverride
	}

	var (
		endpointTLS           *tls.Config
		hasExplicitClientCert bool
	)
	if !ep.Insecure && !ep.TLS.Insecure && ep.HasTLSConfig() {
		tlsCfg, tlsErr := ep.TLS.LoadTLSConfig(ctx)
		if tlsErr != nil {
			if safeReason := sanitizePathErrorReason(tlsErr); safeReason != nil {
				return nil, func() {}, fmt.Errorf("loading endpoint.tls config: %w", safeReason)
			}
			return nil, func() {}, errors.New("loading endpoint.tls config: invalid or unreadable TLS configuration")
		}
		if tlsCfg != nil {
			tlsCfg = googlehttp.CloneTLSConfigWithFloor(tlsCfg)
			endpointTLS = tlsCfg
			hasExplicitClientCert = googlehttp.ExplicitClientCertSourceFromTLS(tlsCfg) != nil
		}
		if ep.TLS.CertFile != "" || ep.TLS.CertPem != "" {
			hasExplicitClientCert = true
		}
	}

	credsWithPolicy := func(detect credentials.DetectOptions, data []byte, policy googlehttp.CredentialsPolicy) (*auth.Credentials, func(), error) {
		if hasExplicitClientCert {
			return googlehttp.CredentialsForUniverseWithoutAmbientClientCert(detect, data, policy, "")
		}
		return googlehttp.CredentialsWithPolicy(detect, data, policy)
	}

	scopes := []string{bigquery.Scope}
	var (
		opts     []option.ClientOption
		cleanups []func()
	)
	cleanupFn := sync.OnceFunc(func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
	})

	effectiveUniverse := credsCfg.UniverseDomain
	if withoutAuth {
		opts = append(opts, option.WithoutAuthentication())
	} else {
		if credsCfg.File != "" && credsCfg.JSON != "" {
			return nil, func() {}, errors.New("credentials.file and credentials.json are mutually exclusive")
		}
		if credsCfg.File != "" && credsCfg.ImpersonateServiceAccount != "" {
			return nil, func() {}, errors.New("credentials.file and credentials.impersonate_service_account are mutually exclusive")
		}
		if credsCfg.JSON != "" && credsCfg.ImpersonateServiceAccount != "" {
			return nil, func() {}, errors.New("credentials.json and credentials.impersonate_service_account are mutually exclusive")
		}
		if len(credsCfg.ImpersonateDelegates) > 0 && credsCfg.ImpersonateServiceAccount == "" {
			return nil, func() {}, errors.New("credentials.impersonate_delegates requires credentials.impersonate_service_account")
		}
		if err := validateLiveRESTSTSAudience(credsCfg.STSAudience); err != nil {
			return nil, func() {}, err
		}
		resolvedBaseUniverse, baseEnvUniverse, err := resolveLiveRESTUniverseDomain(credsCfg.UniverseDomain, "")
		if err != nil {
			return nil, func() {}, err
		}
		effectiveUniverse = resolvedBaseUniverse
		// Keys read lazily by the auth library get the explicit-key checks too.
		gdchPolicy := func(source, envUniverse string) googlehttp.CredentialsPolicy {
			return liveRESTGDCHCredentialsPolicy(
				source, credsCfg.UniverseDomain, envUniverse,
				liveRESTClientUniverse(effectiveUniverse, envUniverse), credsCfg.STSAudience,
			)
		}

		switch {
		case credsCfg.JSON != "":
			rawJSON := []byte(credsCfg.JSON)
			var header struct {
				Type           string `json:"type"`
				UniverseDomain string `json:"universe_domain"`
			}
			if err := json.Unmarshal(rawJSON, &header); err != nil {
				cleanupFn()
				return nil, func() {}, errors.New("loading credentials.json: invalid JSON")
			}
			credType := google.CredentialsType(header.Type)
			switch {
			case header.Type == "":
				cleanupFn()
				return nil, func() {}, errors.New("loading credentials.json: missing 'type' field")
			case !slices.Contains(liveRESTCredentialJSONTypes, credType):
				cleanupFn()
				return nil, func() {}, errors.New("loading credentials.json: unsupported credentials type")
			}
			var envUniverse string
			effectiveUniverse, envUniverse, err = resolveLiveRESTUniverseDomain(credsCfg.UniverseDomain, header.UniverseDomain)
			if err != nil {
				cleanupFn()
				return nil, func() {}, fmt.Errorf("loading credentials.json: %w", err)
			}
			if credType == google.GDCHServiceAccount {
				creds, closeAuth, gdchUniverse, gdchErr := loadLiveRESTGDCHCredentials(
					ctx, "credentials.json", rawJSON, scopes,
					effectiveUniverse, envUniverse, credsCfg.STSAudience,
					hasExplicitClientCert,
				)
				if gdchErr != nil {
					cleanupFn()
					return nil, func() {}, gdchErr
				}
				effectiveUniverse = gdchUniverse
				cleanups = append(cleanups, closeAuth)
				opts = append(opts, option.WithAuthCredentials(creds), option.WithScopes(scopes...))
				break
			}
			if _, err := google.CredentialsFromJSONWithTypeAndParams(ctx, rawJSON, credType, google.CredentialsParams{
				Scopes:         scopes,
				UniverseDomain: effectiveUniverse,
			}); err != nil {
				cleanupFn()
				return nil, func() {}, errors.New("loading credentials.json: invalid or rejected credentials")
			}
			creds, closeAuth, err := credsWithPolicy(credentials.DetectOptions{
				Scopes:           scopes,
				UseSelfSignedJWT: true,
				UniverseDomain:   effectiveUniverse,
				STSAudience:      credsCfg.STSAudience,
			}, rawJSON, gdchPolicy("credentials.json", envUniverse))
			if err != nil {
				cleanupFn()
				return nil, func() {}, errors.New("loading credentials.json: invalid or rejected credentials")
			}
			cleanups = append(cleanups, closeAuth)
			opts = append(opts, option.WithAuthCredentials(creds), option.WithScopes(scopes...))

		case credsCfg.File != "":
			data, err := readBoundedLiveRESTRegularFile(credsCfg.File, maxLiveRESTCredentialFileBytes)
			if err != nil {
				cleanupFn()
				if errors.Is(err, errLiveRESTNotRegularFile) || errors.Is(err, errLiveRESTFileTooLarge) {
					return nil, func() {}, fmt.Errorf("reading credentials.file: %w", err)
				}
				if safeReason := sanitizePathErrorReason(err); safeReason != nil {
					return nil, func() {}, fmt.Errorf("reading credentials.file: %w", safeReason)
				}
				return nil, func() {}, errors.New("reading credentials.file: failed to read file")
			}
			var declared struct {
				Type           string `json:"type"`
				UniverseDomain string `json:"universe_domain"`
			}
			if err := json.Unmarshal(data, &declared); err != nil {
				cleanupFn()
				return nil, func() {}, errors.New("parsing credentials.file: invalid JSON")
			}
			credType := google.CredentialsType(declared.Type)
			if !slices.Contains(liveRESTCredentialFileTypes, credType) {
				cleanupFn()
				return nil, func() {}, errors.New("loading credentials.file: unsupported credentials type")
			}
			var envUniverse string
			effectiveUniverse, envUniverse, err = resolveLiveRESTUniverseDomain(credsCfg.UniverseDomain, declared.UniverseDomain)
			if err != nil {
				cleanupFn()
				return nil, func() {}, fmt.Errorf("loading credentials.file: %w", err)
			}
			if credType == google.GDCHServiceAccount {
				creds, closeAuth, gdchUniverse, gdchErr := loadLiveRESTGDCHCredentials(
					ctx, "credentials.file", data, scopes,
					effectiveUniverse, envUniverse, credsCfg.STSAudience,
					hasExplicitClientCert,
				)
				if gdchErr != nil {
					cleanupFn()
					return nil, func() {}, gdchErr
				}
				effectiveUniverse = gdchUniverse
				cleanups = append(cleanups, closeAuth)
				opts = append(opts, option.WithAuthCredentials(creds), option.WithScopes(scopes...))
				break
			}
			if _, err := google.CredentialsFromJSONWithTypeAndParams(ctx, data, credType, google.CredentialsParams{
				Scopes:         scopes,
				UniverseDomain: effectiveUniverse,
			}); err != nil {
				cleanupFn()
				return nil, func() {}, errors.New("loading credentials.file: invalid or rejected credentials")
			}
			creds, closeAuth, err := credsWithPolicy(credentials.DetectOptions{
				Scopes:           scopes,
				UseSelfSignedJWT: true,
				UniverseDomain:   effectiveUniverse,
				STSAudience:      credsCfg.STSAudience,
			}, data, gdchPolicy("credentials.file", envUniverse))
			if err != nil {
				cleanupFn()
				return nil, func() {}, errors.New("loading credentials.file: invalid or rejected credentials")
			}
			cleanups = append(cleanups, closeAuth)
			opts = append(opts, option.WithAuthCredentials(creds), option.WithScopes(scopes...))

		case credsCfg.ImpersonateServiceAccount != "":
			srcScopes := []string{bigqueryapi.CloudPlatformScope}
			srcCreds, closeAuth, err := credsWithPolicy(credentials.DetectOptions{
				Scopes:           srcScopes,
				UseSelfSignedJWT: true,
				UniverseDomain:   effectiveUniverse,
				STSAudience:      credsCfg.STSAudience,
			}, nil, gdchPolicy("credentials.impersonate_service_account", baseEnvUniverse))
			if err != nil {
				cleanupFn()
				return nil, func() {}, errors.New("loading credentials.impersonate_service_account: failed to detect source credentials")
			}
			cleanups = append(cleanups, closeAuth)
			srcOpts := []option.ClientOption{option.WithAuthCredentials(srcCreds)}
			if effectiveUniverse != "" {
				srcOpts = append(srcOpts, option.WithUniverseDomain(effectiveUniverse))
			}
			if hasExplicitClientCert {
				srcOpts = append(srcOpts, googlehttp.WithoutAmbientClientCert())
			}
			srcClient, _, closeSrcClient, err := newTestbenchImpersonationClient(ctx, srcScopes, srcOpts...)
			if err != nil {
				cleanupFn()
				// Creating the client loads the source key; keep the sanitized
				// policy reason instead of the generic failure.
				var policyErr *sanitizedAdminError
				if errors.As(err, &policyErr) {
					return nil, func() {}, policyErr
				}
				return nil, func() {}, errors.New("loading credentials.impersonate_service_account: failed to create source HTTP client")
			}
			cleanups = append(cleanups, closeSrcClient)
			lifetime, cancelLifetime := context.WithCancel(ctx)
			cleanups = append(cleanups, cancelLifetime)
			impCreds := googlehttp.ImpersonatedCredentials(
				lifetime,
				srcCreds,
				srcClient,
				credsCfg.ImpersonateServiceAccount,
				credsCfg.ImpersonateDelegates,
				scopes,
			)
			opts = append(opts, option.WithAuthCredentials(impCreds), option.WithScopes(scopes...))

		default:
			if credsCfg.STSAudience != "" {
				creds, closeAuth, err := credsWithPolicy(credentials.DetectOptions{
					Scopes:           scopes,
					UseSelfSignedJWT: true,
					UniverseDomain:   effectiveUniverse,
					STSAudience:      credsCfg.STSAudience,
				}, nil, gdchPolicy("ambient credentials", baseEnvUniverse))
				if err != nil {
					cleanupFn()
					return nil, func() {}, errors.New("loading ambient credentials: invalid or rejected credentials")
				}
				cleanups = append(cleanups, closeAuth)
				opts = append(opts, option.WithAuthCredentials(creds), option.WithScopes(scopes...))
			}
		}
	}

	if credsCfg.QuotaProject != "" {
		opts = append(opts, option.WithQuotaProject(credsCfg.QuotaProject))
	}
	if effectiveUniverse != "" {
		opts = append(opts, option.WithUniverseDomain(effectiveUniverse))
	}
	if adminURL != "" {
		opts = append(opts, option.WithEndpoint(adminURL))
	}
	if endpointTLS != nil {
		opts = append(opts, googlehttp.WithTLSConfig(endpointTLS))
	}
	if hasExplicitClientCert {
		opts = append(opts, googlehttp.WithoutAmbientClientCert())
	}
	opts = append(opts, cfg.ClientOptions...)
	return opts, cleanupFn, nil
}

var newBigQueryClientHook func(projectID string) error

func extractUniverseDomain(ctx context.Context, opts []option.ClientOption) string {
	var explicit, fromCreds string
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		typ := reflect.TypeOf(opt)
		if typ == nil {
			continue
		}
		switch typ.Name() {
		case "withUniverseDomain":
			if u := strings.TrimSpace(reflect.ValueOf(opt).String()); u != "" {
				explicit = u
			}
		case "withAuthCredentials":
			apply := reflect.ValueOf(opt).MethodByName("Apply")
			if apply.IsValid() && apply.Type().NumIn() == 1 {
				settings := reflect.New(apply.Type().In(0).Elem())
				apply.Call([]reflect.Value{settings})
				if f := settings.Elem().FieldByName("AuthCredentials"); f.IsValid() && !f.IsNil() {
					if creds, ok := f.Interface().(*auth.Credentials); ok && creds != nil && len(creds.JSON()) > 0 {
						if u, err := creds.UniverseDomain(ctx); err == nil && strings.TrimSpace(u) != "" {
							fromCreds = strings.TrimSpace(u)
						}
					}
				}
			}
		}
	}
	if explicit != "" {
		return explicit
	}
	return fromCreds
}

type sanitizedAdminError struct {
	msg      string
	sentinel error
}

func (e *sanitizedAdminError) Error() string { return e.msg }

func (e *sanitizedAdminError) Unwrap() error { return e.sentinel }

var (
	urlErrType         = reflect.TypeFor[*url.Error]()
	opErrType          = reflect.TypeFor[*net.OpError]()
	dnsErrType         = reflect.TypeFor[*net.DNSError]()
	apiErrType         = reflect.TypeFor[*googleapi.Error]()
	netErrType         = reflect.TypeFor[net.Error]()
	errnoType          = reflect.TypeFor[syscall.Errno]()
	deadlineExceedType = reflect.TypeOf(context.DeadlineExceeded)
)

const maxAdminErrorInspectDepth = 64

func containsUnsanitizedAdminError(err error) bool {
	var (
		urlErr *url.Error
		opErr  *net.OpError
		dnsErr *net.DNSError
		apiErr *googleapi.Error
	)
	if errors.As(err, &urlErr) ||
		errors.As(err, &opErr) ||
		errors.As(err, &dnsErr) ||
		errors.As(err, &apiErr) {
		return true
	}
	return containsUnsanitizedAdminErrorDepth(err, 0)
}

func containsUnsanitizedAdminErrorDepth(err error, depth int) bool {
	for cur := err; cur != nil; {
		if depth >= maxAdminErrorInspectDepth {
			return true
		}
		if rt := reflect.TypeOf(cur); rt != nil {
			switch {
			case rt == urlErrType, rt == opErrType, rt == dnsErrType, rt == apiErrType:
				return true
			case rt.Implements(netErrType):
				if rt != deadlineExceedType && rt != errnoType {
					return true
				}
			}
		}
		if multi, ok := cur.(interface{ Unwrap() []error }); ok {
			for _, sub := range multi.Unwrap() {
				if containsUnsanitizedAdminErrorDepth(sub, depth+1) {
					return true
				}
			}
			return false
		}
		cur = errors.Unwrap(cur)
		depth++
	}
	return false
}

func classifyBigQueryAdminError(err error, fallback string) (string, error) {
	if err == nil {
		return "", nil
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "context deadline exceeded", context.DeadlineExceeded
	}
	if errors.Is(err, context.Canceled) {
		return "context canceled", context.Canceled
	}
	var apiErr *googleapi.Error
	if errors.As(err, &apiErr) && apiErr != nil {
		return fmt.Sprintf("HTTP %d", apiErr.Code), nil
	}
	if safeReason := sanitizePathErrorReason(err); safeReason != nil {
		return safeReason.Error(), safeReason
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr != nil {
		if dnsErr.Timeout() {
			return "DNS lookup timeout", nil
		}
		if dnsErr.IsNotFound {
			return "DNS host not found", nil
		}
		return "DNS lookup failed", nil
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr != nil {
		if opErr.Timeout() {
			return "network timeout", nil
		}
		if opErr.Op != "" {
			return fmt.Sprintf("network %s failed", opErr.Op), nil
		}
		return "network operation failed", nil
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr != nil && netErr.Timeout() {
		return "network timeout", nil
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr != nil {
		if urlErr.Timeout() {
			return "request timeout", nil
		}
		return "HTTP request failed", nil
	}
	if strings.TrimSpace(fallback) != "" {
		return fallback, nil
	}
	return "request failed", nil
}

func sanitizeBigQueryAdminError(err error, fallback string) error {
	if err == nil {
		return nil
	}
	var sErr *sanitizedAdminError
	if errors.As(err, &sErr) && !containsUnsanitizedAdminError(err) {
		return err
	}
	reason, sentinel := classifyBigQueryAdminError(err, fallback)
	return &sanitizedAdminError{
		msg:      reason,
		sentinel: sentinel,
	}
}

func ensureSanitizedAdminError(err error, fallback string) error {
	if err == nil {
		return nil
	}
	if !containsUnsanitizedAdminError(err) {
		return err
	}
	return sanitizeBigQueryAdminError(err, fallback)
}

func wrapBigQueryAdminError(prefix string, err error, fallback string) error {
	if err == nil {
		return nil
	}
	safeErr := sanitizeBigQueryAdminError(err, fallback)
	var sentinel error
	var sErr *sanitizedAdminError
	if errors.As(safeErr, &sErr) {
		sentinel = sErr.sentinel
	}
	return &sanitizedAdminError{
		msg:      fmt.Sprintf("%s: %s", prefix, safeErr.Error()),
		sentinel: sentinel,
	}
}

const (
	bigQueryDefaultEndpoint         = "https://bigquery.googleapis.com/bigquery/v2/"
	bigQueryDefaultEndpointTemplate = "https://bigquery.UNIVERSE_DOMAIN/bigquery/v2/"
	bigQueryDefaultMTLSEndpoint     = "https://bigquery.mtls.googleapis.com/bigquery/v2/"
)

func noOpBigQueryClientCertSource(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return &tls.Certificate{}, nil
}

func newBigQueryClient(ctx context.Context, projectID string, opts ...option.ClientOption) (*bigquery.Client, func(), error) {
	if newBigQueryClientHook != nil {
		if err := newBigQueryClientHook(projectID); err != nil {
			return nil, nil, err
		}
	}
	clientOpts := make([]option.ClientOption, 0, len(opts)+3)
	clientOpts = append(clientOpts,
		internaloption.WithDefaultEndpointTemplate(bigQueryDefaultEndpointTemplate),
		internaloption.WithDefaultMTLSEndpoint(bigQueryDefaultMTLSEndpoint),
	)
	if googlehttp.ConfiguredUniverseDomain(opts) == "" {
		if universe := extractUniverseDomain(ctx, opts); universe != "" {
			clientOpts = append(clientOpts, option.WithUniverseDomain(universe))
		}
	}
	clientOpts = append(clientOpts, opts...)
	httpClient, endpoint, cleanup, err := googlehttp.NewClient(ctx, []string{bigquery.Scope}, clientOpts...)
	if err != nil {
		return nil, nil, wrapBigQueryAdminError("creating bigquery HTTP client", err, "client initialization failed")
	}
	if endpoint == "" {
		universe := extractUniverseDomain(ctx, opts)
		if universe == "" {
			universe = googlehttp.ConfiguredUniverseDomain(opts)
		}
		if universe == "" {
			universe = "googleapis.com"
		}
		endpoint = "https://bigquery." + universe + "/bigquery/v2/"
		if universe == "googleapis.com" && googlehttp.IsMTLSAlwaysMode() {
			endpoint = bigQueryDefaultMTLSEndpoint
		}
	}
	// googlehttp.NewClient already built httpClient with all TLS/mTLS,
	// credential, and endpoint/universe behavior. Pass a no-op ClientCertSource
	// with SkipDialSettingsValidation so bigquery.NewClient -> htransport.NewClient
	// never invokes legacy cert.DefaultSource() before returning httpClient.
	bqOpts := []option.ClientOption{
		option.WithHTTPClient(httpClient),
		option.WithEndpoint(endpoint),
		option.WithClientCertSource(noOpBigQueryClientCertSource),
		internaloption.SkipDialSettingsValidation(),
	}
	client, err := bigquery.NewClient(ctx, projectID, bqOpts...)
	if err != nil {
		cleanup()
		return nil, nil, wrapBigQueryAdminError("creating bigquery client", err, "client initialization failed")
	}
	closeAll := func() {
		_ = client.Close()
		cleanup()
	}
	return client, closeAll, nil
}

func datasetExists(ctx context.Context, projectID, datasetID string, opts ...option.ClientOption) (bool, error) {
	client, closeAll, err := newBigQueryClient(ctx, projectID, opts...)
	if err != nil {
		return false, err
	}
	defer closeAll()
	_, err = client.Dataset(datasetID).Metadata(ctx)
	if err == nil {
		return true, nil
	}
	var apiErr *googleapi.Error
	if errors.As(err, &apiErr) && apiErr.Code == http.StatusNotFound {
		return false, nil
	}
	return false, wrapBigQueryAdminError(
		fmt.Sprintf("checking whether dataset %s.%s exists", projectID, datasetID),
		err,
		"dataset metadata request failed",
	)
}

func generateEphemeralOwnerToken() (string, error) {
	var randBytes [16]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		return "", fmt.Errorf("generating cryptographic ownership token for ephemeral dataset: %w", err)
	}
	return hex.EncodeToString(randBytes[:]), nil
}

func createEphemeralDataset(ctx context.Context, projectID, datasetID, location string, opts ...option.ClientOption) error {
	return createEphemeralDatasetWithMetadata(ctx, projectID, datasetID, location, "", nil, opts...)
}

func createEphemeralDatasetWithMetadata(
	ctx context.Context,
	projectID, datasetID, location string,
	kmsKeyName string,
	datasetLabels map[string]string,
	opts ...option.ClientOption,
) error {
	exists, err := datasetExists(ctx, projectID, datasetID, opts...)
	if err != nil {
		return err
	}
	if exists {
		return fmt.Errorf("refusing to use existing dataset %s.%s with ephemeral_dataset=true", projectID, datasetID)
	}
	ownerToken, err := generateEphemeralOwnerToken()
	if err != nil {
		return err
	}
	client, closeAll, err := newBigQueryClient(ctx, projectID, opts...)
	if err != nil {
		return wrapBigQueryAdminError("creating bigquery client for ephemeral dataset provisioning", err, "client initialization failed")
	}
	defer closeAll()

	labels := make(map[string]string, len(datasetLabels)+1)
	for k, v := range datasetLabels {
		labels[k] = v
	}
	labels[ephemeralOwnerLabelKey] = ownerToken
	if strings.TrimSpace(location) == "" {
		location = "US"
	}
	mdCreate := &bigquery.DatasetMetadata{
		Location:    location,
		Description: "bq-otel-testbench ephemeral dataset owner=" + ownerToken,
		Labels:      labels,
	}
	if trimmedKMS := strings.TrimSpace(kmsKeyName); trimmedKMS != "" {
		mdCreate.DefaultEncryptionConfig = &bigquery.EncryptionConfig{
			KMSKeyName: trimmedKMS,
		}
	}
	createErr := client.Dataset(datasetID).Create(ctx, mdCreate)
	if createErr == nil {
		return nil
	}
	safeCreateErr := sanitizeBigQueryAdminError(createErr, "dataset create request failed")

	var apiErr *googleapi.Error
	if errors.As(createErr, &apiErr) && apiErr.Code == http.StatusConflict {
		return wrapBigQueryAdminError(
			fmt.Sprintf("creating ephemeral dataset %s.%s", projectID, datasetID),
			safeCreateErr,
			"dataset create conflict",
		)
	}

	// A non-409 failure (e.g. HTTP 500, client timeout, or context cancellation)
	// may occur after the server already committed the dataset. Inspect the
	// dataset metadata on a bounded background context and delete it only if
	// the ownership label matches our unique per-call token.
	verifyCtx, cancelVerify := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelVerify()
	verifyClient, closeVerify, verifyClientErr := newBigQueryClient(verifyCtx, projectID, opts...)
	if verifyClientErr != nil {
		safeVerifyErr := sanitizeBigQueryAdminError(verifyClientErr, "client initialization failed")
		return fmt.Errorf("creating ephemeral dataset %s.%s (ambiguous create outcome; verify whether dataset %s.%s was left behind: %w): %w",
			projectID, datasetID, projectID, datasetID, safeVerifyErr, safeCreateErr)
	}
	defer closeVerify()

	md, metaErr := verifyClient.Dataset(datasetID).Metadata(verifyCtx)
	if metaErr != nil {
		var metaAPIErr *googleapi.Error
		if errors.As(metaErr, &metaAPIErr) && metaAPIErr.Code == http.StatusNotFound {
			return wrapBigQueryAdminError(
				fmt.Sprintf("creating ephemeral dataset %s.%s", projectID, datasetID),
				safeCreateErr,
				"dataset create request failed",
			)
		}
		safeMetaErr := sanitizeBigQueryAdminError(metaErr, "dataset metadata request failed")
		return fmt.Errorf("creating ephemeral dataset %s.%s (ambiguous create outcome; verify whether dataset %s.%s was left behind: %w): %w",
			projectID, datasetID, projectID, datasetID, safeMetaErr, safeCreateErr)
	}
	if md != nil && md.Labels[ephemeralOwnerLabelKey] == ownerToken {
		if delErr := verifyClient.Dataset(datasetID).DeleteWithContents(verifyCtx); delErr != nil {
			safeDelErr := sanitizeBigQueryAdminError(delErr, "dataset delete request failed")
			return errors.Join(
				wrapBigQueryAdminError(
					fmt.Sprintf("creating ephemeral dataset %s.%s (committed before error; cleanup failed for dataset %s.%s)", projectID, datasetID, projectID, datasetID),
					safeCreateErr,
					"dataset create request failed",
				),
				wrapBigQueryAdminError(
					fmt.Sprintf("deleting dataset %s.%s", projectID, datasetID),
					safeDelErr,
					"dataset delete request failed",
				),
			)
		}
		return wrapBigQueryAdminError(
			fmt.Sprintf("creating ephemeral dataset %s.%s (committed dataset %s.%s was cleaned up after create error)", projectID, datasetID, projectID, datasetID),
			safeCreateErr,
			"dataset create request failed",
		)
	}
	return wrapBigQueryAdminError(
		fmt.Sprintf("creating ephemeral dataset %s.%s (dataset %s.%s exists without matching ownership token; refusing to delete)", projectID, datasetID, projectID, datasetID),
		safeCreateErr,
		"dataset create request failed",
	)
}

func sanitizeBigQueryTableType(t bigquery.TableType) string {
	switch t {
	case bigquery.RegularTable:
		return string(bigquery.RegularTable)
	case bigquery.ViewTable:
		return string(bigquery.ViewTable)
	case bigquery.MaterializedView:
		return string(bigquery.MaterializedView)
	case bigquery.ExternalTable:
		return string(bigquery.ExternalTable)
	case bigquery.Snapshot:
		return string(bigquery.Snapshot)
	case "":
		return "unknown"
	default:
		return "unexpected"
	}
}

func ensureEphemeralDatasetTables(ctx context.Context, projectID, datasetID string, tables []ephemeralTableSpec, opts ...option.ClientOption) error {
	if len(tables) == 0 {
		return nil
	}
	client, closeAll, err := newBigQueryClient(ctx, projectID, opts...)
	if err != nil {
		return wrapBigQueryAdminError("creating bigquery client for ephemeral table provisioning", err, "client initialization failed")
	}
	defer closeAll()

	ds := client.Dataset(datasetID)
	for _, spec := range tables {
		var (
			md       *bigquery.TableMetadata
			dedupSQL string
			mdErr    error
		)
		if spec.signal == "quarantine" {
			md, mdErr = schema.QuarantineDestinationMetadataForContract(spec.contract, spec.destOpts)
		} else {
			md, dedupSQL, mdErr = schema.DestinationMetadataWithOptions(
				signalTableSchemaForContract(spec.signal, spec.contract), projectID, datasetID, spec.table, spec.destOpts,
			)
		}
		if mdErr != nil {
			return fmt.Errorf("deriving ephemeral metadata for table %s.%s.%s: %w", projectID, datasetID, spec.table, mdErr)
		}
		if createErr := ds.Table(spec.table).Create(ctx, md); createErr != nil {
			if !isBigQueryHTTPStatus(createErr, http.StatusConflict) {
				return wrapBigQueryAdminError(
					fmt.Sprintf("creating ephemeral table %s.%s.%s", projectID, datasetID, spec.table),
					createErr,
					"table create request failed",
				)
			}
			existing, readErr := ds.Table(spec.table).Metadata(ctx)
			if readErr != nil {
				return wrapBigQueryAdminError(
					fmt.Sprintf("reading existing ephemeral table %s.%s.%s", projectID, datasetID, spec.table),
					readErr,
					"table metadata request failed",
				)
			}
			if existing == nil || existing.Type != bigquery.RegularTable {
				var existingType bigquery.TableType
				if existing != nil {
					existingType = existing.Type
				}
				return fmt.Errorf(
					"creating ephemeral table %s.%s.%s (HTTP 409): target already exists with non-table type %s",
					projectID, datasetID, spec.table, sanitizeBigQueryTableType(existingType),
				)
			}
		}
		if spec.signal == "quarantine" || strings.TrimSpace(dedupSQL) == "" {
			continue
		}
		if viewErr := ensureEphemeralDedupView(ctx, ds, projectID, datasetID, spec, dedupSQL); viewErr != nil {
			return viewErr
		}
	}
	return nil
}

func ensureEphemeralDedupView(
	ctx context.Context,
	ds *bigquery.Dataset,
	projectID, datasetID string,
	spec ephemeralTableSpec,
	dedupSQL string,
) error {
	viewID := spec.table + "_dedup"
	md := &bigquery.TableMetadata{
		ViewQuery:    dedupSQL,
		UseLegacySQL: false,
	}
	if len(spec.destOpts.Labels) > 0 {
		md.Labels = maps.Clone(spec.destOpts.Labels)
	}
	createErr := ds.Table(viewID).Create(ctx, md)
	if createErr == nil {
		return nil
	}
	if !isBigQueryHTTPStatus(createErr, http.StatusConflict) {
		return wrapBigQueryAdminError(
			fmt.Sprintf("creating ephemeral deduplication view %s.%s.%s", projectID, datasetID, viewID),
			createErr,
			"view create request failed",
		)
	}
	for attempt := range 2 {
		existing, readErr := ds.Table(viewID).Metadata(ctx)
		if readErr != nil {
			return wrapBigQueryAdminError(
				fmt.Sprintf("reading existing ephemeral deduplication view %s.%s.%s", projectID, datasetID, viewID),
				readErr,
				"view metadata request failed",
			)
		}
		if existing == nil || existing.Type != bigquery.ViewTable {
			var existingType bigquery.TableType
			if existing != nil {
				existingType = existing.Type
			}
			return fmt.Errorf(
				"creating ephemeral deduplication view %s.%s.%s (HTTP 409): target already exists with non-view type %s",
				projectID, datasetID, viewID, sanitizeBigQueryTableType(existingType),
			)
		}
		if strings.TrimSpace(existing.ViewQuery) == "" {
			return fmt.Errorf(
				"creating ephemeral deduplication view %s.%s.%s (HTTP 409): existing view has no usable query",
				projectID, datasetID, viewID,
			)
		}
		if !existing.UseLegacySQL && sameTestbenchViewQuery(existing.ViewQuery, dedupSQL) {
			return nil
		}
		if strings.TrimSpace(existing.ETag) == "" {
			return fmt.Errorf(
				"updating existing ephemeral deduplication view %s.%s.%s: existing view metadata is missing an ETag; refusing unconditional update",
				projectID, datasetID, viewID,
			)
		}
		_, updateErr := ds.Table(viewID).Update(ctx, bigquery.TableMetadataToUpdate{
			ViewQuery:    dedupSQL,
			UseLegacySQL: false,
		}, existing.ETag)
		switch {
		case updateErr == nil:
			return nil
		case isBigQueryContextError(ctx, updateErr):
			return wrapBigQueryAdminError(
				fmt.Sprintf("updating existing ephemeral deduplication view %s.%s.%s", projectID, datasetID, viewID),
				updateErr,
				"view update request failed",
			)
		case attempt == 0 && isBigQueryHTTPStatus(updateErr, http.StatusPreconditionFailed):
			continue
		default:
			return wrapBigQueryAdminError(
				fmt.Sprintf("updating existing ephemeral deduplication view %s.%s.%s", projectID, datasetID, viewID),
				updateErr,
				"view update request failed",
			)
		}
	}
	return fmt.Errorf("updating existing ephemeral deduplication view %s.%s.%s: retry limit exceeded", projectID, datasetID, viewID)
}

func isBigQueryHTTPStatus(err error, code int) bool {
	var apiErr *googleapi.Error
	return errors.As(err, &apiErr) && apiErr.Code == code
}

func isBigQueryContextError(ctx context.Context, err error) bool {
	return ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func sameTestbenchViewQuery(a, b string) bool {
	return strings.Join(strings.Fields(a), " ") == strings.Join(strings.Fields(b), " ")
}

// DeleteDatasetWithContents removes a BigQuery dataset and all tables inside it.
func DeleteDatasetWithContents(ctx context.Context, projectID, datasetID string, opts ...option.ClientOption) error {
	client, closeAll, err := newBigQueryClient(ctx, projectID, opts...)
	if err != nil {
		return wrapBigQueryAdminError("creating bigquery client for cleanup", err, "client initialization failed")
	}
	defer closeAll()
	if err := client.Dataset(datasetID).DeleteWithContents(ctx); err != nil {
		return wrapBigQueryAdminError(
			fmt.Sprintf("deleting dataset %s.%s", projectID, datasetID),
			err,
			"dataset delete request failed",
		)
	}
	return nil
}

type workerPreparedBatch struct {
	traces      ptrace.Traces
	logs        plog.Logs
	metrics     pmetric.Metrics
	sourceBytes int64
	otlpBytes   int64
	recordCount int64
	seedIdx     int
}

func cloneWorkerPreparedBatch(signal string, src workerPreparedBatch) workerPreparedBatch {
	out := workerPreparedBatch{
		sourceBytes: src.sourceBytes,
		otlpBytes:   src.otlpBytes,
		recordCount: src.recordCount,
		seedIdx:     src.seedIdx,
	}
	switch signal {
	case "traces":
		dst := ptrace.NewTraces()
		src.traces.CopyTo(dst)
		out.traces = dst
	case "logs":
		dst := plog.NewLogs()
		src.logs.CopyTo(dst)
		out.logs = dst
	case "metrics":
		dst := pmetric.NewMetrics()
		src.metrics.CopyTo(dst)
		out.metrics = dst
	}
	return out
}

func accessLogCycleLen() int {
	return max(1, lcmInt(len(accessLogPods), len(accessLogStatuses)))
}

func computePrebuiltTreeStride(seedCount, batchSize int) uint64 {
	const numFrameworks = 7
	totalRecords := uint64(max(1, seedCount)) * uint64(max(1, batchSize))
	minTrees := totalRecords/4 + 1
	return ((minTrees + numFrameworks - 1) / numFrameworks) * numFrameworks
}

func computePrebuiltAccessLogSeqStride(seedCount, batchSize int) uint64 {
	cycle := uint64(accessLogCycleLen())
	totalRecords := uint64(max(1, seedCount)) * uint64(max(1, batchSize))
	return ((totalRecords + cycle - 1) / cycle) * cycle
}

func populateLogsUpstreamInsertIDPlaceholder(ld plog.Logs) {
	var fallbackSeq uint64
	rls := ld.ResourceLogs()
	for i := 0; i < rls.Len(); i++ {
		sls := rls.At(i).ScopeLogs()
		for j := 0; j < sls.Len(); j++ {
			lrs := sls.At(j).LogRecords()
			for k := 0; k < lrs.Len(); k++ {
				lr := lrs.At(k)
				fallbackSeq++
				seq := fallbackSeq
				if treeID, step, ok := parseGeneratedTreeAndStep(lr.TraceID(), lr.SpanID()); ok {
					seq = treeID*4 + step
				}
				lr.Attributes().PutStr("logging.googleapis.com/insertId", fmt.Sprintf("edge-%016x", seq))
			}
		}
	}
}

func buildWorkerBatchSlots(cfg RunnerConfig, signal string, gen *Generator) [][]workerPreparedBatch {
	workerSlots, _ := buildWorkerBatchSlotsWithSeedCount(cfg, signal, gen)
	return workerSlots
}

func buildWorkerBatchSlotsWithSeedCount(cfg RunnerConfig, signal string, gen *Generator) ([][]workerPreparedBatch, int) {
	if cfg.UniquePayloads || cfg.Workers <= 0 || cfg.BatchSize <= 0 {
		return nil, 0
	}
	if validatePrebuiltBatchBudget(cfg) != nil {
		return nil, 0
	}
	geom := computeWorkerSlotGeometry(cfg, signal)
	if geom.seedBatchCount <= 0 || geom.slotsPerGroup <= 0 || geom.seedGroups <= 0 {
		return nil, 0
	}
	seedSlots := make([]workerPreparedBatch, geom.seedBatchCount)

	traceMarshaler := &ptrace.ProtoMarshaler{}
	logMarshaler := &plog.ProtoMarshaler{}
	metricMarshaler := &pmetric.ProtoMarshaler{}
	for i := range geom.seedBatchCount {
		switch signal {
		case "traces":
			td := gen.TracesBatch(cfg.BatchSize)
			seedSlots[i] = workerPreparedBatch{
				traces:      td,
				sourceBytes: tracesSourceContentBytes(td),
				otlpBytes:   int64(traceMarshaler.TracesSize(td)),
				recordCount: int64(td.SpanCount()),
				seedIdx:     i,
			}
		case "logs":
			ld := gen.LogsBatch(cfg.BatchSize)
			if cfg.UpstreamInsertID && cfg.WorkloadProfile != WorkloadProfileAccessLogs {
				populateLogsUpstreamInsertIDPlaceholder(ld)
			}
			seedSlots[i] = workerPreparedBatch{
				logs:        ld,
				sourceBytes: logsSourceContentBytes(ld),
				otlpBytes:   int64(logMarshaler.LogsSize(ld)),
				recordCount: int64(ld.LogRecordCount()),
				seedIdx:     i,
			}
		case "metrics":
			md := gen.MetricsBatch(cfg.BatchSize)
			seedSlots[i] = workerPreparedBatch{
				metrics:     md,
				sourceBytes: metricsSourceContentBytes(md),
				otlpBytes:   int64(metricMarshaler.MetricsSize(md)),
				recordCount: int64(md.DataPointCount()),
				seedIdx:     i,
			}
		}
	}

	workerSlots := make([][]workerPreparedBatch, cfg.Workers)
	for w := range cfg.Workers {
		workerSlots[w] = make([]workerPreparedBatch, geom.seedBatchCount)
		for i := range geom.seedBatchCount {
			if w == 0 {
				workerSlots[w][i] = seedSlots[i]
			} else {
				workerSlots[w][i] = cloneWorkerPreparedBatch(signal, seedSlots[i])
			}
		}
	}
	return workerSlots, geom.seedBatchCount
}

func runSingleSignal(ctx context.Context, cfg RunnerConfig, signal string) (SignalResult, error, error) {
	return runSingleSignalWithFake(ctx, cfg, signal, nil)
}

func runSingleSignalWithFake(ctx context.Context, cfg RunnerConfig, signal string, injectedFake *bqfake.Server) (SignalResult, error, error) {
	var fakeSrv *bqfake.Server
	var fakeAddr string
	if cfg.Mode == ModeBQFake {
		if injectedFake != nil {
			fakeSrv = injectedFake
		} else {
			var err error
			fakeSrv, err = bqfake.New()
			if err != nil {
				return SignalResult{}, nil, fmt.Errorf("starting bqfake server: %w", err)
			}
			fakeSrv.SetDiscardRows(true)
			defer func() { _ = fakeSrv.Close() }()
		}
		fakeAddr = fakeSrv.Addr()
	}

	var (
		faultSched *FaultSchedule
		err        error
	)
	if strings.TrimSpace(cfg.FaultSchedule) != "" {
		faultSched, err = ParseFaultSchedule(cfg.FaultSchedule)
		if err != nil {
			return SignalResult{}, nil, fmt.Errorf("parsing fault_schedule: %w", err)
		}
	}

	var credSource *rotatingOAuthTokenSource
	if fakeSrv != nil && faultSched != nil && faultSched.HasKind(FaultKindCredRefresh) {
		credSource = newRotatingOAuthTokenSource(nil)
		authProxy, proxyErr := startBQFakeAuthProxy(fakeAddr, credSource)
		if proxyErr != nil {
			return SignalResult{}, nil, proxyErr
		}
		defer authProxy.Close()
		fakeAddr = authProxy.Addr()
	}

	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	defer func() { _ = mp.Shutdown(context.Background()) }()

	expCfg, err := buildExporterConfig(cfg, signal, fakeAddr)
	if err != nil {
		return SignalResult{}, nil, err
	}

	// Optional local-directory content-addressed payload offloader and generator
	// are constructed BEFORE starting the exporter so any initialization error or
	// allocation panic cannot leak started exporter background goroutines.
	var (
		localOffloader      *offload.Offloader
		faultBlobStore      *faultingBlobStore
		localRedactor       *redact.Redactor
		offloadPayloads     atomic.Int64
		offloadBytes        atomic.Int64
		offloadDedup        atomic.Int64
		localRedactedKeys   atomic.Int64
		localRedactedValues atomic.Int64
	)
	if cfg.OffloadDir != "" {
		var store offload.BlobStore = &localDirBlobStore{rootDir: cfg.OffloadDir}
		if faultSched != nil {
			faultBlobStore = newFaultingBlobStore(store)
			store = faultBlobStore
		}
		localOffloader, err = offload.New(store, offload.Options{
			Bucket:         "local-offload-bench",
			Prefix:         "otel-offload",
			MinBytes:       cfg.OffloadThresholdBytes,
			MaxObjectBytes: 64 * 1024 * 1024,
			MaxConcurrency: 8,
			CacheSize:      10000,
			Timeout:        5 * time.Second,
			OnOffload: func(payloads int, b int64, errClass string) {
				if errClass == "" {
					offloadPayloads.Add(int64(payloads))
					offloadBytes.Add(b)
				}
			},
			OnDedupHit: func() {
				offloadDedup.Add(1)
			},
		})
		if err != nil {
			return SignalResult{}, nil, fmt.Errorf("creating local offloader: %w", err)
		}
		if cfg.Redaction {
			localRedactor, err = redact.New(redact.Config{
				BlockedKeys:          redact.DefaultBlockedKeys(),
				BlockedValuePatterns: blockedSecretPatterns,
				MaskReplacement:      redact.DefaultMaskReplacement,
				RedactLogBody:        true,
			})
			if err != nil {
				return SignalResult{}, nil, fmt.Errorf("creating local redactor: %w", err)
			}
		}
	}

	genBaseTime := benchmarkGeneratorBaseTime(cfg)
	var genSeed uint64
	if cfg.WarmupDuration > 0 && cfg.UniquePayloads {
		genSeed = uint64(warmupTreeBaseOffset)
	}
	gen := NewGenerator(GeneratorConfig{
		Seed:             genSeed,
		BaseTime:         genBaseTime,
		PayloadBytes:     cfg.PayloadBytes,
		PlantSecrets:     cfg.Redaction || cfg.PlantSecrets,
		UniquePayloads:   cfg.UniquePayloads,
		WorkloadProfile:  cfg.WorkloadProfile,
		ResourceAttrs:    cfg.ResourceAttrs,
		UpstreamInsertID: cfg.UpstreamInsertID,
	})

	if err := validatePrebuiltBatchBudget(cfg); err != nil {
		return SignalResult{}, nil, err
	}

	// Pre-allocate disjoint per-worker batch slots up front (before ReadMemStats)
	// when UniquePayloads is false so steady-state memory measurements exclude
	// batch-template setup and high worker counts allocate O(workers) single-slot
	// templates rather than workers * prebuiltCount copies. When UniquePayloads is
	// true, workers generate fresh batches per dispatch.
	workerSlots, seedCount := buildWorkerBatchSlotsWithSeedCount(cfg, signal, gen)
	if seedCount < 1 {
		seedCount = 1
	}
	var (
		treeStride        uint64
		warmupEpochOffset uint64
	)
	if signal == "logs" && cfg.WorkloadProfile == WorkloadProfileAccessLogs {
		treeStride = computePrebuiltAccessLogSeqStride(seedCount, cfg.BatchSize)
		warmupEpochOffset = max(uint64(1), (uint64(warmupAccessLogSeqOffset)+treeStride-1)/treeStride)
	} else {
		treeStride = computePrebuiltTreeStride(seedCount, cfg.BatchSize)
		warmupEpochOffset = max(uint64(1), (uint64(warmupTreeBaseOffset)+treeStride-1)/treeStride)
	}
	traceMarshaler := &ptrace.ProtoMarshaler{}
	logMarshaler := &plog.ProtoMarshaler{}
	metricMarshaler := &pmetric.ProtoMarshaler{}

	factory := bigqueryexporter.NewFactory()
	telSet := componenttest.NewNopTelemetrySettings()
	telSet.Logger = zap.NewNop()
	telSet.MeterProvider = mp
	set := exporter.Settings{
		ID:                component.NewID(component.MustNewType("bigquery")),
		TelemetrySettings: telSet,
	}

	var (
		tracesExp  exporter.Traces
		logsExp    exporter.Logs
		metricsExp exporter.Metrics
	)
	switch signal {
	case "traces":
		tracesExp, err = factory.CreateTraces(ctx, set, expCfg)
	case "logs":
		logsExp, err = factory.CreateLogs(ctx, set, expCfg)
	case "metrics":
		metricsExp, err = factory.CreateMetrics(ctx, set, expCfg)
	}
	if err != nil {
		return SignalResult{}, nil, fmt.Errorf("creating %s exporter: %w", signal, err)
	}

	host := componenttest.NewNopHost()
	startExp := func(c component.Component) error {
		return c.Start(ctx, host)
	}
	stopExp := func(c component.Component) error {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return c.Shutdown(shutdownCtx)
	}

	var activeComp component.Component
	switch signal {
	case "traces":
		activeComp = tracesExp
	case "logs":
		activeComp = logsExp
	case "metrics":
		activeComp = metricsExp
	}
	if err := startExp(activeComp); err != nil {
		return SignalResult{}, nil, fmt.Errorf("starting %s exporter: %w", signal, err)
	}

	var (
		stopOnce sync.Once
		stopErr  error
	)
	shutdownExporter := func() error {
		stopOnce.Do(func() {
			stopErr = stopExp(activeComp)
		})
		return stopErr
	}
	defer func() {
		_ = shutdownExporter()
	}()

	targetTable := "otel_" + signal
	if signal == "traces" {
		targetTable = "otel_spans"
	}
	targetTableKey := bqfake.CanonicalTableKey(cfg.ProjectID, cfg.DatasetID, targetTable)

	signalCtx, cancelSignal := context.WithCancel(ctx)
	defer cancelSignal()

	var phaseAbort atomic.Bool
	if fakeSrv != nil {
		fakeSrv.SetTrackUniqueAcked(true)
		fakeSrv.SetOnUniqueAckedSaturated(func(tbl string) {
			if tbl == "" || tbl == targetTableKey {
				phaseAbort.Store(true)
			}
		})
		defer fakeSrv.SetOnUniqueAckedSaturated(nil)
	}

	var perWorkerInterval time.Duration
	if cfg.TargetRate > 0 {
		batchesPerSec := float64(cfg.TargetRate) / float64(cfg.BatchSize)
		perWorkerBatchesPerSec := batchesPerSec / float64(cfg.Workers)
		if perWorkerBatchesPerSec > 0 {
			perWorkerInterval = time.Duration(float64(time.Second) / perWorkerBatchesPerSec)
		}
	}

	var (
		batchesAttempted      atomic.Int64
		batchesSucceeded      atomic.Int64
		batchesFailed         atomic.Int64
		consumeBatchesFailed  atomic.Int64
		recordsAttempted      atomic.Int64
		recordsSubmitted      atomic.Int64
		dispatchedSourceBytes atomic.Int64
		dispatchedOTLPBytes   atomic.Int64
		dispatchedRecords     atomic.Int64
		batchSeq              atomic.Int64
		dispatchSeq           atomic.Uint64
		steadyLatencyHist     latencyHistogram
		errMu                 sync.Mutex
		firstConsumeErr       error
		panicErr              error
	)

	var (
		keyRedactor  *redact.Redactor
		keyPredictOK = true
	)
	if expCfg.Redaction.Enabled {
		keyRedactor, keyPredictOK = buildBenchRedactor(expCfg.Redaction, expCfg.Limits.MaxNestingDepth)
	}
	effectiveLimits := transformLimitsFromExporterConfig(expCfg.Limits)
	digestOffloader := newDigestOnlyPayloadOffloader(expCfg.Offload)
	traceKeyOpts := traceKeyRecordOptions{
		redactor:         keyRedactor,
		limits:           effectiveLimits,
		payloadOffloader: digestOffloader,
	}
	logKeyOpts := logKeyRecordOptions{
		logNameAttr:        expCfg.Logs.LogNameAttribute,
		insertIDAttr:       expCfg.Logs.InsertIDAttribute,
		synthesizeInsertID: expCfg.Logs.SynthesizeInsertID,
		predictDerivedTag:  keyPredictOK,
		redactor:           keyRedactor,
		limits:             effectiveLimits,
		payloadOffloader:   digestOffloader,
	}
	metricKeyOpts := metricKeyRecordOptions{
		predictDerivedTag: keyPredictOK,
		redactor:          keyRedactor,
		limits:            effectiveLimits,
	}

	runWorkers := func(windowDuration time.Duration, maxWindowBatches int, epochOffset uint64, phaseSubmitted *bqfake.SubmittedKeySet, phaseSamples *reconcileSampleTracker) {
		runCtx, cancelRun := context.WithTimeout(ctx, windowDuration)
		defer cancelRun()

		var windowSeq atomic.Int64
		perWorkerLatencies := make([]latencyHistogram, cfg.Workers)
		startWindow := time.Now()
		var wg sync.WaitGroup
		for w := 0; w < cfg.Workers; w++ {
			wg.Add(1)
			go func(workerID int) {
				defer wg.Done()
				var workerSubmitted *bqfake.SubmittedKeySet
				if phaseSubmitted != nil {
					workerSubmitted = bqfake.NewSubmittedKeySet()
					defer func() {
						phaseSubmitted.Merge(workerSubmitted)
					}()
				}
				var (
					workerSourceBytes int64
					workerOTLPBytes   int64
					workerRecords     int64
				)
				defer func() {
					if workerRecords > 0 {
						dispatchedSourceBytes.Add(workerSourceBytes)
						dispatchedOTLPBytes.Add(workerOTLPBytes)
						dispatchedRecords.Add(workerRecords)
					}
					if r := recover(); r != nil {
						errMu.Lock()
						if panicErr == nil {
							panicErr = fmt.Errorf("worker %d panicked: %v", workerID, r)
						}
						errMu.Unlock()
						cancelRun()
						cancelSignal()
					}
				}()

				var mySlots []workerPreparedBatch
				if !cfg.UniquePayloads {
					mySlots = workerSlots[workerID]
				}

				var (
					nextTick  time.Time
					paceTimer *time.Timer
				)
				if perWorkerInterval > 0 {
					nextTick = time.Now()
					defer func() {
						if paceTimer != nil {
							paceTimer.Stop()
						}
					}()
				}
				for {
					if phaseAbort.Load() || runCtx.Err() != nil || time.Since(startWindow) >= windowDuration {
						return
					}
					if perWorkerInterval > 0 {
						now := time.Now()
						if now.Before(nextTick) {
							wait := nextTick.Sub(now)
							if paceTimer == nil {
								paceTimer = time.NewTimer(wait)
							} else {
								paceTimer.Reset(wait)
							}
							select {
							case <-runCtx.Done():
								return
							case <-paceTimer.C:
							}
						}
						nextTick = nextTick.Add(perWorkerInterval)
					}
					if phaseAbort.Load() {
						return
					}

					wSeq := int(windowSeq.Add(1))
					if maxWindowBatches > 0 && wSeq > maxWindowBatches {
						return
					}
					seq := int(batchSeq.Add(1))
					if cfg.workerHook != nil {
						cfg.workerHook(workerID, seq)
					}
					callCtx, cancelCall := context.WithTimeout(ctx, expCfg.TimeoutSettings.Timeout)
					faultCtx := callCtx
					if cfg.Workers > 1 {
						// Multi-worker runs share fakeSrv.faults in FIFO order, so another
						// worker can consume this fault or finish first and cancel its own
						// callCtx while an unconsumed fault is still queued. Also, batches
						// started inside the Duration window finish on callCtx after runCtx
						// expires. Scope multi-worker faults to signalCtx (derived from ctx)
						// so neither cross-worker cancelCall() nor Duration cutoff expires them.
						faultCtx = signalCtx
					}
					if fakeSrv != nil {
						if cfg.SimulateThrottleEvery > 0 && seq%cfg.SimulateThrottleEvery == 0 {
							fakeSrv.EnqueueFault(bqfake.Fault{
								Mode:  bqfake.FaultResourceExhausted,
								Table: targetTableKey,
								Ctx:   faultCtx,
							})
						} else if cfg.SimulateAckDelay > 0 && (seq == 1 || seq%3 == 0) {
							fakeSrv.EnqueueFault(bqfake.Fault{
								Mode:  bqfake.FaultDelayedAck,
								Delay: cfg.SimulateAckDelay,
								Table: targetTableKey,
								Ctx:   faultCtx,
							})
						}
					}

					t0 := time.Now()
					var (
						consumeErr        error
						consumeDispatched bool
						batchSourceBytes  int64
						batchOTLPBytes    int64
						batchRecords      int64
						dispatchedTraces  ptrace.Traces
						dispatchedLogs    plog.Logs
						dispatchedMetrics pmetric.Metrics
						pendingSamples    []pendingSampleSlot
					)
					d := uint64(wSeq - 1)
					switch signal {
					case "traces":
						var td ptrace.Traces
						var slot workerPreparedBatch
						if cfg.UniquePayloads {
							td = gen.TracesBatch(cfg.BatchSize)
							batchSourceBytes = tracesSourceContentBytes(td)
							batchOTLPBytes = int64(traceMarshaler.TracesSize(td))
							batchRecords = int64(td.SpanCount())
						} else {
							slot = mySlots[int(d%uint64(len(mySlots)))]
							td = slot.traces
							batchSourceBytes = slot.sourceBytes
							batchOTLPBytes = slot.otlpBytes
							batchRecords = slot.recordCount
						}
						if localOffloader != nil {
							cloned := td
							if !cfg.UniquePayloads {
								cloned = ptrace.NewTraces()
								slot.traces.CopyTo(cloned)
								if batchRecords > 0 {
									epoch := d / uint64(len(mySlots))
									treeDelta := (epochOffset + epoch) * treeStride
									stampTracesTreeEpoch(cloned, genBaseTime, treeStride, treeDelta, &dispatchSeq)
								}
							}
							// Step-0 redaction runs before content-addressed offload so
							// cleartext secrets are never hashed or written to disk.
							if localRedactor != nil {
								keys, vals := localRedactor.RedactTraces(cloned)
								localRedactedKeys.Add(int64(keys))
								localRedactedValues.Add(int64(vals))
							}
							if faultBlobStore != nil {
								consumeErr = offloadTraceBatchWithFaultRetry(callCtx, localOffloader, cloned)
							} else {
								consumeErr = offloadTraceBatch(callCtx, localOffloader, cloned)
							}
							td = cloned
						} else if !cfg.UniquePayloads && batchRecords > 0 {
							epoch := d / uint64(len(mySlots))
							treeDelta := (epochOffset + epoch) * treeStride
							stampTracesTreeEpoch(td, genBaseTime, treeStride, treeDelta, &dispatchSeq)
						}
						if consumeErr == nil {
							if phaseSamples != nil {
								pendingSamples = prepareReconcileTraceSamples(phaseSamples, td, traceKeyOpts)
							}
							consumeDispatched = true
							dispatchedTraces = td
							consumeErr = tracesExp.ConsumeTraces(callCtx, td)
						}
					case "logs":
						var ld plog.Logs
						var slot workerPreparedBatch
						if cfg.UniquePayloads {
							ld = gen.LogsBatch(cfg.BatchSize)
							if cfg.UpstreamInsertID && cfg.WorkloadProfile != WorkloadProfileAccessLogs {
								populateLogsUpstreamInsertIDPlaceholder(ld)
							}
							batchSourceBytes = logsSourceContentBytes(ld)
							batchOTLPBytes = int64(logMarshaler.LogsSize(ld))
							batchRecords = int64(ld.LogRecordCount())
						} else {
							slot = mySlots[int(d%uint64(len(mySlots)))]
							ld = slot.logs
							batchSourceBytes = slot.sourceBytes
							batchOTLPBytes = slot.otlpBytes
							batchRecords = slot.recordCount
						}
						if localOffloader != nil {
							cloned := ld
							if !cfg.UniquePayloads {
								cloned = plog.NewLogs()
								slot.logs.CopyTo(cloned)
								if batchRecords > 0 {
									epoch := d / uint64(len(mySlots))
									treeDelta := (epochOffset + epoch) * treeStride
									stampLogsTreeEpoch(cloned, genBaseTime, treeStride, treeDelta, &dispatchSeq, cfg.UpstreamInsertID)
								}
							}
							if localRedactor != nil {
								keys, vals := localRedactor.RedactLogs(cloned)
								localRedactedKeys.Add(int64(keys))
								localRedactedValues.Add(int64(vals))
							}
							if faultBlobStore != nil {
								consumeErr = offloadLogBatchWithFaultRetry(callCtx, localOffloader, cloned)
							} else {
								consumeErr = offloadLogBatch(callCtx, localOffloader, cloned)
							}
							ld = cloned
						} else if !cfg.UniquePayloads && batchRecords > 0 {
							epoch := d / uint64(len(mySlots))
							treeDelta := (epochOffset + epoch) * treeStride
							stampLogsTreeEpoch(ld, genBaseTime, treeStride, treeDelta, &dispatchSeq, cfg.UpstreamInsertID)
						}
						if consumeErr == nil {
							if phaseSamples != nil {
								pendingSamples = prepareReconcileLogSamples(phaseSamples, ld, logKeyOpts)
							}
							consumeDispatched = true
							dispatchedLogs = ld
							consumeErr = logsExp.ConsumeLogs(callCtx, ld)
						}
					case "metrics":
						var md pmetric.Metrics
						if cfg.UniquePayloads {
							md = gen.MetricsBatch(cfg.BatchSize)
							batchSourceBytes = metricsSourceContentBytes(md)
							batchOTLPBytes = int64(metricMarshaler.MetricsSize(md))
							batchRecords = int64(md.DataPointCount())
						} else {
							slot := mySlots[int(d%uint64(len(mySlots)))]
							md = slot.metrics
							batchSourceBytes = slot.sourceBytes
							batchOTLPBytes = slot.otlpBytes
							batchRecords = slot.recordCount
							if batchRecords > 0 {
								epoch := d / uint64(len(mySlots))
								treeDelta := (epochOffset + epoch) * treeStride
								stampMetricsTreeEpoch(md, genBaseTime, treeStride, treeDelta, &dispatchSeq)
							}
						}
						if phaseSamples != nil {
							pendingSamples = prepareReconcileMetricSamples(phaseSamples, md, metricKeyOpts)
						}
						consumeDispatched = true
						dispatchedMetrics = md
						consumeErr = metricsExp.ConsumeMetrics(callCtx, md)
					}
					cancelCall()
					elapsedMs := float64(time.Since(t0).Microseconds()) / 1000.0

					if consumeErr != nil {
						phaseSamples.DiscardPending(pendingSamples)
						if ctx.Err() != nil && (errors.Is(consumeErr, context.DeadlineExceeded) || errors.Is(consumeErr, context.Canceled)) {
							return
						}
						batchesAttempted.Add(1)
						recordsAttempted.Add(int64(cfg.BatchSize))
						batchesFailed.Add(1)
						if consumeDispatched {
							consumeBatchesFailed.Add(1)
						}
						errMu.Lock()
						if firstConsumeErr == nil {
							firstConsumeErr = consumeErr
						}
						errMu.Unlock()
						continue
					}

					if workerSubmitted != nil {
						switch signal {
						case "traces":
							recordDispatchedTracesKeys(workerSubmitted, dispatchedTraces, traceKeyOpts)
						case "logs":
							recordDispatchedLogsKeys(workerSubmitted, dispatchedLogs, logKeyOpts)
						case "metrics":
							recordDispatchedMetricsKeys(workerSubmitted, dispatchedMetrics, metricKeyOpts)
						}
					}
					if phaseSamples != nil {
						phaseSamples.CommitPending(pendingSamples)
						switch signal {
						case "traces":
							recordTracesEventBounds(phaseSamples, dispatchedTraces)
						case "logs":
							recordLogsEventBounds(phaseSamples, dispatchedLogs)
						case "metrics":
							recordMetricsEventBounds(phaseSamples, dispatchedMetrics)
						}
					}

					batchesAttempted.Add(1)
					recordsAttempted.Add(int64(cfg.BatchSize))
					batchesSucceeded.Add(1)
					recordsSubmitted.Add(int64(cfg.BatchSize))
					workerSourceBytes += batchSourceBytes
					workerOTLPBytes += batchOTLPBytes
					workerRecords += batchRecords
					perWorkerLatencies[workerID].Record(elapsedMs)
				}
			}(w)
		}
		wg.Wait()
		for i := range perWorkerLatencies {
			steadyLatencyHist.Merge(&perWorkerLatencies[i])
		}
	}

	var (
		hasWarmupBaseline         bool
		telemBefore               TelemetrySnapshot
		offloadPayloadsBefore     int64
		offloadBytesBefore        int64
		offloadDedupBefore        int64
		localRedactedKeysBefore   int64
		localRedactedValuesBefore int64
	)
	if cfg.WarmupDuration > 0 {
		var (
			warmupSubmitted  *bqfake.SubmittedKeySet
			warmupBeforeSnap bqfake.TableStatsSnapshot
		)
		if fakeSrv != nil {
			fakeSrv.BeginUniqueAckedPhase(targetTableKey)
			warmupBeforeSnap = fakeSrv.TableStatsSnapshotForTable(targetTableKey)
			warmupSubmitted = bqfake.NewSubmittedKeySet()
		}
		dispatchSeq.Store(warmupAccessLogSeqOffset)
		runWorkers(cfg.WarmupDuration, cfg.warmupMaxBatches, warmupEpochOffset, warmupSubmitted, nil)
		if panicErr != nil {
			_ = shutdownExporter()
			return SignalResult{}, firstConsumeErr, panicErr
		}
		var (
			warmupAfterSnap       bqfake.TableStatsSnapshot
			warmupRec             bqfake.ReconciliationResult
			warmupCommitted       int64
			warmupUnique          int64
			warmupReplayed        int64
			warmupUnexpected      int64
			warmupUncertainFaults int64
			warmupUncertainRows   int64
			warmupDelayedAcks     int64
			warmupReplayAllowed   bool
		)
		warmupFaultSimConfigured := cfg.SimulateThrottleEvery > 0 || cfg.SimulateAckDelay > 0
		if fakeSrv != nil {
			warmupAfterSnap, warmupRec = fakeSrv.ReconcileAndSnapshotForTable(targetTableKey, warmupSubmitted)
			if warmupAfterSnap.UniqueSaturated || warmupRec.Saturated {
				_ = shutdownExporter()
				usesTaggedTracker := signal == "metrics" || (signal == "logs" && !cfg.UpstreamInsertID)
				satLimit, satUnit := effectiveUniqueSaturatedLimit(fakeSrv, targetTableKey, signal, usesTaggedTracker, warmupAfterSnap, warmupRec)
				satErr := fmt.Errorf(
					"bqfake warmup unique-acked row tracking saturated at %d %s on destination table %q; warmup distinct-row delivery cannot be verified (lower -rate or shorten warmup_duration)",
					satLimit, satUnit, targetTable,
				)
				return SignalResult{}, errors.Join(firstConsumeErr, satErr), satErr
			}
		}
		if ctx.Err() != nil {
			_ = shutdownExporter()
			return SignalResult{}, firstConsumeErr, ctx.Err()
		}
		var rmBefore metricdata.ResourceMetrics
		_ = reader.Collect(context.Background(), &rmBefore)
		telemBefore = extractTelemetrySnapshot(rmBefore)
		hasWarmupBaseline = true
		if fakeSrv != nil {
			warmupUncertainFaults = max(int64(0), warmupAfterSnap.TriggeredUncertainCommitFaults-warmupBeforeSnap.TriggeredUncertainCommitFaults)
			warmupUncertainRows = max(int64(0), warmupAfterSnap.TriggeredUncertainCommitRows-warmupBeforeSnap.TriggeredUncertainCommitRows)
			warmupDelayedAcks = max(int64(0), warmupAfterSnap.TriggeredDelayedAckFaults-warmupBeforeSnap.TriggeredDelayedAckFaults)
			warmupReplayAllowed = warmupFaultSimConfigured && (telemBefore.Retries > 0 || warmupUncertainFaults > 0)
			warmupCommitted = max(int64(0), warmupAfterSnap.AckedRows-warmupBeforeSnap.AckedRows)
			warmupRawUnique := max(int64(0), warmupAfterSnap.UniqueAckedRows-warmupBeforeSnap.UniqueAckedRows)
			warmupRawBytes := max(int64(0), warmupAfterSnap.UniqueAckedBytes-warmupBeforeSnap.UniqueAckedBytes)
			warmupNullRepeatRows := max(int64(0), warmupAfterSnap.NullIDRepeatRows-warmupBeforeSnap.NullIDRepeatRows)
			warmupNullRepeatBytes := max(int64(0), warmupAfterSnap.NullIDRepeatBytes-warmupBeforeSnap.NullIDRepeatBytes)
			warmupUnique, _, warmupReplayed, warmupUnexpected = computeFakePhaseDeliveryStats(
				warmupCommitted, warmupRawUnique, warmupRawBytes,
				warmupNullRepeatRows, warmupNullRepeatBytes,
				warmupRec, true, warmupReplayAllowed,
			)
		}
		if !cfg.AllowPartialFailures {
			warmupSubmittedCount := recordsSubmitted.Load()
			warmupBatchesFailed := batchesFailed.Load()
			warmupAcked := telemBefore.AcknowledgedRows
			ackBad := warmupAcked != warmupSubmittedCount
			if warmupReplayAllowed && fakeSrv != nil {
				ackBad = warmupAcked < warmupSubmittedCount || warmupAcked > warmupCommitted
			}
			maxWarmupReplays := warmupUncertainRows
			if warmupDelayedAcks > 0 && telemBefore.Retries > 0 && cfg.BatchSize > 0 {
				maxWarmupReplays += telemBefore.Retries * int64(cfg.BatchSize)
			}
			warmupReplayExceedsObserved := warmupRec.UnexplainedReplayRows > 0 || warmupReplayed > maxWarmupReplays
			fakeBad := fakeSrv != nil && (warmupRec.MissingRows > 0 ||
				warmupUnexpected > 0 ||
				warmupUnique != warmupSubmittedCount ||
				(!warmupReplayAllowed && (warmupCommitted != warmupSubmittedCount || warmupReplayed != 0 || warmupRec.UnexplainedReplayRows > 0)) ||
				(warmupReplayAllowed && warmupReplayExceedsObserved))
			if warmupBatchesFailed > 0 || telemBefore.RejectedRows > 0 || telemBefore.QuarantinedRows > 0 || ackBad || fakeBad {
				_ = shutdownExporter()
				recErr := fmt.Errorf(
					"bqfake warmup failed gate on %q (batches_failed=%d, submitted=%d, acked=%d, committed=%d, unique=%d, replayed=%d, unexplained_replays=%d, retries=%d, uncertain_faults=%d, matched=%d, missing=%d, unexpected=%d, rejected=%d, quarantined=%d)",
					targetTable, warmupBatchesFailed, warmupSubmittedCount, warmupAcked, warmupCommitted, warmupUnique, warmupReplayed,
					warmupRec.UnexplainedReplayRows, telemBefore.Retries, warmupUncertainFaults,
					warmupRec.MatchedRows, warmupRec.MissingRows, warmupUnexpected,
					telemBefore.RejectedRows, telemBefore.QuarantinedRows,
				)
				return SignalResult{}, errors.Join(firstConsumeErr, recErr), recErr
			}
		}
		offloadPayloadsBefore = offloadPayloads.Load()
		offloadBytesBefore = offloadBytes.Load()
		offloadDedupBefore = offloadDedup.Load()
		localRedactedKeysBefore = localRedactedKeys.Load()
		localRedactedValuesBefore = localRedactedValues.Load()

		batchesAttempted.Store(0)
		batchesSucceeded.Store(0)
		batchesFailed.Store(0)
		consumeBatchesFailed.Store(0)
		recordsAttempted.Store(0)
		recordsSubmitted.Store(0)
		dispatchedSourceBytes.Store(0)
		dispatchedOTLPBytes.Store(0)
		dispatchedRecords.Store(0)
		batchSeq.Store(0)
		dispatchSeq.Store(0)
		if cfg.UniquePayloads {
			gen = NewGenerator(GeneratorConfig{
				BaseTime:         genBaseTime,
				PayloadBytes:     cfg.PayloadBytes,
				PlantSecrets:     cfg.Redaction || cfg.PlantSecrets,
				UniquePayloads:   cfg.UniquePayloads,
				WorkloadProfile:  cfg.WorkloadProfile,
				ResourceAttrs:    cfg.ResourceAttrs,
				UpstreamInsertID: cfg.UpstreamInsertID,
			})
		}
		phaseAbort.Store(false)
		steadyLatencyHist.Reset()
		errMu.Lock()
		firstConsumeErr = nil
		errMu.Unlock()
	}

	var (
		beforeSnap           bqfake.TableStatsSnapshot
		quarantineBeforeSnap bqfake.TableStatsSnapshot
		steadySubmitted      *bqfake.SubmittedKeySet
		sampleTracker        *reconcileSampleTracker
		quarantineTable      = strings.TrimSpace(expCfg.Quarantine.Table)
		quarantineTableKey   string
	)
	if quarantineTable == "" {
		quarantineTable = "otel_quarantine"
	}
	quarantineTableKey = bqfake.CanonicalTableKey(cfg.ProjectID, cfg.DatasetID, quarantineTable)
	if fakeSrv != nil {
		fakeSrv.BeginUniqueAckedPhase(targetTableKey)
		beforeSnap = fakeSrv.TableStatsSnapshotForTable(targetTableKey)
		quarantineBeforeSnap = fakeSrv.TableStatsSnapshotForTable(quarantineTableKey)
		steadySubmitted = bqfake.NewSubmittedKeySet()
	}
	if cfg.ReconcileBQ {
		sampleTracker = newReconcileSampleTrackerForSignal(signal, targetTableKey, defaultReconcileMaxSamples)
		if fakeSrv != nil {
			fakeSrv.SetOnRowCommitted(sampleTracker.ObserveCommittedRow)
			defer fakeSrv.SetOnRowCommitted(nil)
		}
	}

	var (
		faultRunner      *faultScheduleRunner
		stopFaults       = func() {}
		faultPhaseCtx    context.Context
		cancelFaultPhase context.CancelFunc
	)
	if faultSched != nil {
		if cfg.Duration > 0 {
			faultPhaseCtx, cancelFaultPhase = context.WithTimeout(signalCtx, cfg.Duration)
		} else {
			faultPhaseCtx, cancelFaultPhase = context.WithCancel(signalCtx)
		}
		defer cancelFaultPhase()
		cb := faultScheduleCallbacks{}
		if credSource != nil {
			cb.onCredRefresh = credSource.Rotate
		}
		if fakeSrv != nil {
			cb.onWrite429 = func(context.Context) (bool, error) {
				if fakeSrv.PendingFaultsForTable(targetTableKey) != 0 {
					return false, nil
				}
				fakeSrv.EnqueueFault(bqfake.Fault{
					Mode:  bqfake.FaultResourceExhausted,
					Table: targetTableKey,
					Ctx:   faultPhaseCtx,
				})
				return true, nil
			}
			cb.onWrite503 = func(context.Context) (bool, error) {
				if fakeSrv.PendingFaultsForTable(targetTableKey) != 0 {
					return false, nil
				}
				fakeSrv.EnqueueFault(bqfake.Fault{
					Mode:  bqfake.FaultUnavailable,
					Table: targetTableKey,
					Ctx:   faultPhaseCtx,
				})
				return true, nil
			}
			cb.onStreamDrop = func(context.Context) (bool, error) {
				if fakeSrv.PendingFaultsForTable(targetTableKey) != 0 {
					return false, nil
				}
				fakeSrv.EnqueueFault(bqfake.Fault{
					Mode:  bqfake.FaultStreamClosed,
					Table: targetTableKey,
					Ctx:   faultPhaseCtx,
				})
				return true, nil
			}
		}
		if faultBlobStore != nil {
			// GCS faults are recorded only when actually consumed by WriteObject
			// (synced via faultRunner.SetObservedInjected after runWorkers), not
			// when merely queued.
			cb.onGCS429 = func(context.Context) (bool, error) {
				faultBlobStore.EnqueueHTTPFault(http.StatusTooManyRequests)
				return false, nil
			}
			cb.onGCS503 = func(context.Context) (bool, error) {
				faultBlobStore.EnqueueHTTPFault(http.StatusServiceUnavailable)
				return false, nil
			}
		}
		faultRunner = newFaultScheduleRunner(faultSched, cb)
	}

	runtime.GC()
	var memBefore runtime.MemStats
	runtime.ReadMemStats(&memBefore)
	cpuBefore, _ := readProcessCPUAndRSS()

	startWall := time.Now()
	if faultRunner != nil {
		stopFaults = faultRunner.Start(faultPhaseCtx)
		defer stopFaults()
	}
	runWorkers(cfg.Duration, cfg.maxBatches, 0, steadySubmitted, sampleTracker)
	stopFaults()
	if cancelFaultPhase != nil {
		cancelFaultPhase()
	}
	if faultBlobStore != nil {
		faultBlobStore.ClearPending()
		if faultRunner != nil && faultSched != nil {
			c429, c503 := faultBlobStore.ConsumedCounts()
			if faultSched.HasKind(FaultKindGCS429) {
				faultRunner.SetObservedInjected(FaultKindGCS429, c429)
			}
			if faultSched.HasKind(FaultKindGCS503) {
				faultRunner.SetObservedInjected(FaultKindGCS503, c503)
			}
		}
	}
	if panicErr != nil {
		_ = shutdownExporter()
		return SignalResult{}, firstConsumeErr, panicErr
	}
	elapsed := time.Since(startWall)
	if elapsed <= 0 {
		elapsed = time.Millisecond
	}

	goroutinesDuring := runtime.NumGoroutine()
	var memAfter runtime.MemStats
	runtime.ReadMemStats(&memAfter)
	cpuAfter, peakRSSMB := readProcessCPUAndRSS()

	if err := shutdownExporter(); err != nil {
		return SignalResult{}, firstConsumeErr, fmt.Errorf("shutting down %s exporter: %w", signal, err)
	}
	var (
		satErr      error
		throttleErr error
		afterSnap   bqfake.TableStatsSnapshot
		reconcile   bqfake.ReconciliationResult
	)
	if fakeSrv != nil {
		afterSnap, reconcile = fakeSrv.ReconcileAndSnapshotForTable(targetTableKey, steadySubmitted)
		if afterSnap.UniqueSaturated || reconcile.Saturated {
			usesTaggedTracker := signal == "metrics" || (signal == "logs" && !cfg.UpstreamInsertID)
			satLimit, satUnit := effectiveUniqueSaturatedLimit(fakeSrv, targetTableKey, signal, usesTaggedTracker, afterSnap, reconcile)
			satErr = fmt.Errorf(
				"bqfake unique-acked row tracking saturated at %d %s on destination table %q; unique_delivery_verified cannot be asserted (lower -rate or -duration)",
				satLimit, satUnit, targetTable,
			)
		}
		if cfg.SimulateThrottleEvery > 0 && recordsSubmitted.Load() > 0 &&
			(afterSnap.ThrottlesInjected-beforeSnap.ThrottlesInjected) == 0 {
			throttleErr = fmt.Errorf("-simulate-throttle-every=%d never fired on destination table %q", cfg.SimulateThrottleEvery, targetTable)
		}
	}

	var rm metricdata.ResourceMetrics
	_ = reader.Collect(context.Background(), &rm)
	telem := extractTelemetrySnapshot(rm)
	if hasWarmupBaseline {
		telem = subtractTelemetrySnapshot(telem, telemBefore)
	}
	if localOffloader != nil {
		telem.OffloadedPayloads += offloadPayloads.Load() - offloadPayloadsBefore
		telem.OffloadedBytes += offloadBytes.Load() - offloadBytesBefore
		telem.OffloadDedupHits += offloadDedup.Load() - offloadDedupBefore
		rk := localRedactedKeys.Load() - localRedactedKeysBefore
		rv := localRedactedValues.Load() - localRedactedValuesBefore
		if rk > 0 || rv > 0 {
			if telem.RedactedByMatchType == nil {
				telem.RedactedByMatchType = make(map[string]int64)
			}
			if rk > 0 {
				telem.RedactedValuesTotal += rk
				telem.RedactedByMatchType[redact.MatchKey] += rk
			}
			if rv > 0 {
				telem.RedactedValuesTotal += rv
				telem.RedactedByMatchType[redact.MatchValue] += rv
			}
		}
	}

	elapsedSec := elapsed.Seconds()
	ackedRows := telem.AcknowledgedRows
	submitted := recordsSubmitted.Load()
	var (
		deliveredRows                 int64
		matchedRows                   int64
		replayedRows                  int64
		missingRows                   int64
		unexpectedRows                int64
		reconciled                    bool
		uniqueDeliveryVerified        bool
		observedUncertainCommitFaults int64
		observedUncertainCommitRows   int64
		observedDelayedAckFaults      int64
		unexplainedReplayRows         int64
		rowsPerSec                    float64
		bytesPerRow                   float64
		attemptedBytesPerAckedRow     float64
		wireMBPerSec                  float64
	)
	if ackedRows > 0 {
		attemptedBytesPerAckedRow = float64(telem.AppendBytesTotal) / float64(ackedRows)
	}
	var faultSummary *FaultScheduleSummary
	if faultRunner != nil {
		faultSummary = faultRunner.Summary()
	}
	if fakeSrv != nil {
		faultSimConfigured := cfg.SimulateThrottleEvery > 0 || cfg.SimulateAckDelay > 0 || faultSched != nil
		observedUncertainCommitFaults = max(int64(0), afterSnap.TriggeredUncertainCommitFaults-beforeSnap.TriggeredUncertainCommitFaults)
		observedUncertainCommitRows = max(int64(0), afterSnap.TriggeredUncertainCommitRows-beforeSnap.TriggeredUncertainCommitRows)
		observedDelayedAckFaults = max(int64(0), afterSnap.TriggeredDelayedAckFaults-beforeSnap.TriggeredDelayedAckFaults)
		replayTolerance := faultSimConfigured && (telem.Retries > 0 || observedUncertainCommitFaults > 0 || (faultSummary != nil && faultSummary.TotalInjected > 0))
		committedRows := max(int64(0), afterSnap.AckedRows-beforeSnap.AckedRows)
		rawUniqueRows := max(int64(0), afterSnap.UniqueAckedRows-beforeSnap.UniqueAckedRows)
		rawUniqueBytes := max(int64(0), afterSnap.UniqueAckedBytes-beforeSnap.UniqueAckedBytes)
		nullIDRepeatRows := max(int64(0), afterSnap.NullIDRepeatRows-beforeSnap.NullIDRepeatRows)
		nullIDRepeatBytes := max(int64(0), afterSnap.NullIDRepeatBytes-beforeSnap.NullIDRepeatBytes)
		var deliveredBytes int64
		deliveredRows, deliveredBytes, replayedRows, unexpectedRows = computeFakePhaseDeliveryStats(
			committedRows, rawUniqueRows, rawUniqueBytes,
			nullIDRepeatRows, nullIDRepeatBytes,
			reconcile, true, replayTolerance,
		)
		reconciled = true
		matchedRows = reconcile.MatchedRows
		missingRows = reconcile.MissingRows
		unexplainedReplayRows = reconcile.UnexplainedReplayRows
		uniqueDeliveryVerified = satErr == nil
		telem.ReplayedRows = replayedRows
		if deliveredRows > 0 {
			bytesPerRow = float64(deliveredBytes) / float64(deliveredRows)
		} else {
			bytesPerRow = 0
		}
		rowsPerSec = float64(deliveredRows) / elapsedSec
		if bytesPerRow > 0 && deliveredRows > 0 {
			wireMBPerSec = (bytesPerRow * float64(deliveredRows)) / (1024.0 * 1024.0) / elapsedSec
		}
	} else {
		deliveredRows = min(ackedRows, submitted)
		replayedRows = max(int64(0), ackedRows-submitted)
		telem.ReplayedRows = replayedRows
		if ackedRows > 0 {
			bytesPerRow = attemptedBytesPerAckedRow
			if telem.Retries > 0 || consumeBatchesFailed.Load() > 0 {
				if singleBPR, err := measureSingleAttemptBytesPerRow(cfg, signal); err == nil && singleBPR > 0 {
					bytesPerRow = singleBPR
				}
			}
		}
		rowsPerSec = float64(deliveredRows) / elapsedSec
		if bytesPerRow > 0 && deliveredRows > 0 {
			wireMBPerSec = (bytesPerRow * float64(deliveredRows)) / (1024.0 * 1024.0) / elapsedSec
		}
	}

	dispatched := &dispatchedByteTotals{
		sourceBytes: dispatchedSourceBytes.Load(),
		otlpBytes:   dispatchedOTLPBytes.Load(),
		records:     dispatchedRecords.Load(),
	}
	byteLayers, fieldBreakdown, byteErr := measureByteProfileWithDispatched(cfg, signal, bytesPerRow, dispatched)
	if byteErr == nil && byteLayers != nil && cfg.Mode == ModeLive {
		populateLiveTableStorage(ctx, cfg, targetTable, byteLayers)
	}

	cpuDeltaSec := cpuAfter - cpuBefore
	if cpuDeltaSec < 0 {
		cpuDeltaSec = 0
	}
	cpuCoresUsed := cpuDeltaSec / elapsedSec
	var cpuCoresPer10k float64
	if rowsPerSec > 0 {
		cpuCoresPer10k = cpuCoresUsed / (rowsPerSec / 10000.0)
	}

	var totalAllocDelta uint64
	if memAfter.TotalAlloc >= memBefore.TotalAlloc {
		totalAllocDelta = memAfter.TotalAlloc - memBefore.TotalAlloc
	}
	var mallocsDelta uint64
	if memAfter.Mallocs >= memBefore.Mallocs {
		mallocsDelta = memAfter.Mallocs - memBefore.Mallocs
	}
	var numGCDelta uint32
	if memAfter.NumGC >= memBefore.NumGC {
		numGCDelta = memAfter.NumGC - memBefore.NumGC
	}

	var bqRec *BQReconciliationSummary
	if cfg.ReconcileBQ {
		if fakeSrv != nil {
			quarantineAfterSnap := fakeSrv.TableStatsSnapshotForTable(quarantineTableKey)
			observedQuarantined := max(int64(0), quarantineAfterSnap.AckedRows-quarantineBeforeSnap.AckedRows)
			samples, matchedSamples := sampleTracker.VerifyObservedChecksums()
			bqRec = buildBQFakeReconciliationSummary(
				cfg, signal, targetTable, expCfg.Quarantine.Table,
				submitted, deliveredRows, missingRows, unexpectedRows,
				telem.QuarantinedRows, observedQuarantined,
				samples, matchedSamples,
				nil, false,
				telem.UnresolvedResults,
			)
		} else {
			winStart := startWall.UTC().Add(-5 * time.Minute)
			winEnd := time.Now().UTC().Add(5 * time.Minute)
			if minTS, maxTS, ok := sampleTracker.EventTimeBounds(); ok {
				winStart = minTS.Add(-time.Second)
				winEnd = maxTS.Add(time.Second)
			}
			recSum, recErr := reconcileBigQueryREST(ctx, cfg, []bqReconcileSignalInput{
				{
					Signal:                  signal,
					Table:                   targetTable,
					QuarantineTable:         expCfg.Quarantine.Table,
					QuarantineEnabled:       expCfg.Quarantine.Enabled,
					ExpectedAdmittedRows:    submitted,
					ExpectedQuarantinedRows: telem.QuarantinedRows,
					Samples:                 sampleTracker.Samples(),
					WindowStart:             winStart,
					WindowEnd:               winEnd,
					UnresolvedResults:       telem.UnresolvedResults,
				},
			}, startWall.UTC(), time.Now().UTC().Add(5*time.Minute))
			if recErr != nil {
				bqRec = &BQReconciliationSummary{
					Enabled:   true,
					Passed:    false,
					Source:    "bigquery",
					ProjectID: cfg.ProjectID,
					DatasetID: cfg.DatasetID,
					Failures:  []string{ensureSanitizedAdminError(recErr, "BigQuery reconciliation query failed").Error()},
				}
			} else {
				bqRec = recSum
			}
		}
		if bqRec != nil && sampleTracker.HasWarmupCollision() {
			bqRec.Passed = false
			bqRec.Failures = append(bqRec.Failures, fmt.Sprintf("%s steady-state event timestamps collided with warmup substep boundary (seq >= %d)", signal, warmupSeqOffset))
		}
	}

	res := SignalResult{
		Signal:                        signal,
		Mode:                          cfg.Mode,
		WorkloadProfile:               cfg.WorkloadProfile,
		StreamPoolSize:                cfg.StreamPoolSize,
		ConnectionPoolSize:            cfg.ConnectionPoolSize,
		Workers:                       cfg.Workers,
		BatchSize:                     cfg.BatchSize,
		PayloadBytes:                  cfg.PayloadBytes,
		Redaction:                     cfg.Redaction,
		Backpressure:                  cfg.Backpressure,
		ElapsedSeconds:                round2(elapsedSec),
		BatchesAttempted:              batchesAttempted.Load(),
		BatchesSucceeded:              batchesSucceeded.Load(),
		BatchesFailed:                 batchesFailed.Load(),
		RecordsAttempted:              recordsAttempted.Load(),
		RecordsSubmitted:              submitted,
		DeliveredRows:                 deliveredRows,
		MatchedRows:                   matchedRows,
		MissingRows:                   missingRows,
		UnexpectedRows:                unexpectedRows,
		Reconciled:                    reconciled,
		UniqueDeliveryVerified:        uniqueDeliveryVerified,
		ObservedUncertainCommitFaults: observedUncertainCommitFaults,
		ObservedUncertainCommitRows:   observedUncertainCommitRows,
		ObservedDelayedAckFaults:      observedDelayedAckFaults,
		UnexplainedReplayRows:         unexplainedReplayRows,
		AchievedRowsPerSec:            round2(rowsPerSec),
		WireMBPerSec:                  round2(wireMBPerSec),
		BytesPerRow:                   round2(bytesPerRow),
		AttemptedBytesPerAckedRow:     round2(attemptedBytesPerAckedRow),
		Latency:                       steadyLatencyHist.Summary(),
		Memory: MemorySummary{
			HeapAllocBytes:       memAfter.HeapAlloc,
			HeapAllocMB:          round2(float64(memAfter.HeapAlloc) / (1024.0 * 1024.0)),
			TotalAllocDeltaBytes: totalAllocDelta,
			TotalAllocDeltaMB:    round2(float64(totalAllocDelta) / (1024.0 * 1024.0)),
			MallocsDelta:         mallocsDelta,
			NumGCDelta:           numGCDelta,
			SysMB:                round2(float64(memAfter.Sys) / (1024.0 * 1024.0)),
			PeakRSSMB:            round2(peakRSSMB),
			PeakRSSUnavailable:   peakRSSMB <= 0,
			Goroutines:           goroutinesDuring,
			CPUSeconds:           round2(cpuDeltaSec),
			CPUCoresUsed:         round2(cpuCoresUsed),
			CPUCoresPer10kRowsS:  round2(cpuCoresPer10k),
		},
		Telemetry:            telem,
		ByteLayers:           byteLayers,
		FieldFamilyBytes:     fieldBreakdown,
		FaultScheduleSummary: faultSummary,
		BQReconciliation:     bqRec,
	}
	if faultRunner != nil && faultRunner.FirstError() != nil && !cfg.AllowPartialFailures {
		fErr := faultRunner.FirstError()
		return res, errors.Join(firstConsumeErr, fErr), fErr
	}
	if satErr != nil {
		return res, errors.Join(firstConsumeErr, satErr), satErr
	}
	if throttleErr != nil {
		return res, errors.Join(firstConsumeErr, throttleErr), throttleErr
	}
	return res, firstConsumeErr, nil
}

func effectiveUniqueSaturatedLimit(
	fakeSrv *bqfake.Server,
	table string,
	signal string,
	usesTaggedTracker bool,
	snap bqfake.TableStatsSnapshot,
	rec bqfake.ReconciliationResult,
) (int, string) {
	normalizeUnit := func(u string) string {
		if u != "" {
			return u
		}
		return bqfake.SaturationUnitRows
	}
	snapValid := snap.UniqueSaturated && snap.UniqueSaturatedLimit > 0
	recValid := rec.Saturated && rec.SaturatedLimit > 0
	if snapValid && recValid {
		snapUnit := normalizeUnit(snap.UniqueSaturatedUnit)
		recUnit := normalizeUnit(rec.SaturatedUnit)
		if snapUnit == recUnit {
			if rec.SaturatedLimit < snap.UniqueSaturatedLimit {
				return rec.SaturatedLimit, recUnit
			}
			return snap.UniqueSaturatedLimit, snapUnit
		}
		// Never mix limits with different units (e.g. "tag bytes" vs "unique rows").
		return snap.UniqueSaturatedLimit, snapUnit
	}
	if snapValid {
		return snap.UniqueSaturatedLimit, normalizeUnit(snap.UniqueSaturatedUnit)
	}
	if recValid {
		return rec.SaturatedLimit, normalizeUnit(rec.SaturatedUnit)
	}
	if snap.UniqueSaturatedLimit > 0 {
		return snap.UniqueSaturatedLimit, normalizeUnit(snap.UniqueSaturatedUnit)
	}
	if rec.SaturatedLimit > 0 {
		return rec.SaturatedLimit, normalizeUnit(rec.SaturatedUnit)
	}
	if fakeSrv == nil {
		return 0, bqfake.SaturationUnitRows
	}
	if _, tier2Hashes := fakeSrv.UniqueAckedTierCountsForTable(table); tier2Hashes > 0 {
		return fakeSrv.MaxUniqueAckedRows(), bqfake.SaturationUnitRows
	}
	return fakeSrv.MaxTrackedGeneratedRowsForSignal(signal, usesTaggedTracker), bqfake.SaturationUnitRows
}

func computeFakePhaseDeliveryStats(
	committedRows, rawUniqueRows, rawUniqueBytes int64,
	nullIDRepeatRows, nullIDRepeatBytes int64,
	reconcile bqfake.ReconciliationResult,
	reconciled bool,
	faultSimEnabled bool,
) (deliveredRows, deliveredBytes, replayedRows, unexpectedRows int64) {
	var (
		replayedNullRows      int64
		repeatBytesToSubtract int64
	)
	if reconciled {
		replayedNull := max(int64(0), reconcile.ReplayedNullIDRows)
		unexpectedRows = reconcile.UnexpectedRows
		if faultSimEnabled {
			unsubmittedNullRepeats := min(max(int64(0), reconcile.UnexpectedRows), max(int64(0), nullIDRepeatRows-replayedNull))
			replayedNullRows = replayedNull + unsubmittedNullRepeats
			if replayedNullRows > 0 && nullIDRepeatBytes > 0 && nullIDRepeatRows > 0 {
				if replayedNullRows >= nullIDRepeatRows {
					repeatBytesToSubtract = nullIDRepeatBytes
				} else {
					repeatBytesToSubtract = int64(math.Round(float64(nullIDRepeatBytes) * (float64(replayedNullRows) / float64(nullIDRepeatRows))))
				}
			}
		} else {
			// Without fault simulation, extra NULL-insert_id occurrences represent
			// unexpected physical destination rows rather than expected transport retries.
			unexpectedRows += replayedNull
		}
	} else {
		unexpectedRows = reconcile.UnexpectedRows
		if faultSimEnabled {
			replayedNullRows = nullIDRepeatRows
			repeatBytesToSubtract = nullIDRepeatBytes
		}
	}
	deliveredRows = max(int64(0), rawUniqueRows-replayedNullRows)
	deliveredBytes = max(int64(0), rawUniqueBytes-repeatBytesToSubtract)
	replayedRows = max(int64(0), committedRows-deliveredRows)
	return deliveredRows, deliveredBytes, replayedRows, unexpectedRows
}

type collectorAttrOp struct {
	scope   string // "resource" or "record"
	kind    string // "delete_key", "delete_pattern", "insert_literal", "update_literal", "upsert_literal"
	key     string
	pattern *regexp.Regexp
	value   any
}

type traceKeyRecordOptions struct {
	redactor         *redact.Redactor
	attrOps          []collectorAttrOp
	limits           *transform.Limits
	payloadOffloader transform.PayloadOffloader
}

type logKeyRecordOptions struct {
	logNameAttr        string
	insertIDAttr       string
	synthesizeInsertID bool
	predictDerivedTag  bool
	redactor           *redact.Redactor
	attrOps            []collectorAttrOp
	limits             *transform.Limits
	payloadOffloader   transform.PayloadOffloader
}

type metricKeyRecordOptions struct {
	predictDerivedTag bool
	redactor          *redact.Redactor
	attrOps           []collectorAttrOp
	limits            *transform.Limits
}

func putCollectorAttrScalar(attrs pcommon.Map, key string, val any) {
	switch v := val.(type) {
	case string:
		attrs.PutStr(key, v)
	case bool:
		attrs.PutBool(key, v)
	case int:
		attrs.PutInt(key, int64(v))
	case int64:
		attrs.PutInt(key, v)
	case uint64:
		attrs.PutInt(key, int64(v))
	case float64:
		attrs.PutDouble(key, v)
	}
}

func applyCollectorAttrOpToMap(attrs pcommon.Map, op collectorAttrOp) {
	switch op.kind {
	case "delete_key":
		attrs.Remove(op.key)
	case "delete_pattern":
		if op.pattern != nil {
			attrs.RemoveIf(func(k string, _ pcommon.Value) bool {
				return op.pattern.MatchString(k)
			})
		}
	case "insert_literal":
		if _, exists := attrs.Get(op.key); !exists {
			putCollectorAttrScalar(attrs, op.key, op.value)
		}
	case "update_literal":
		if _, exists := attrs.Get(op.key); exists {
			putCollectorAttrScalar(attrs, op.key, op.value)
		}
	case "upsert_literal":
		putCollectorAttrScalar(attrs, op.key, op.value)
	}
}

func applyCollectorAttrOpsToTraces(td ptrace.Traces, ops []collectorAttrOp) ptrace.Traces {
	if len(ops) == 0 {
		return td
	}
	cloned := ptrace.NewTraces()
	td.CopyTo(cloned)
	for _, op := range ops {
		for _, rs := range cloned.ResourceSpans().All() {
			if op.scope == "resource" {
				applyCollectorAttrOpToMap(rs.Resource().Attributes(), op)
				continue
			}
			for _, ss := range rs.ScopeSpans().All() {
				for _, sp := range ss.Spans().All() {
					applyCollectorAttrOpToMap(sp.Attributes(), op)
				}
			}
		}
	}
	return cloned
}

func applyCollectorAttrOpsToLogs(ld plog.Logs, ops []collectorAttrOp) plog.Logs {
	if len(ops) == 0 {
		return ld
	}
	cloned := plog.NewLogs()
	ld.CopyTo(cloned)
	for _, op := range ops {
		for _, rs := range cloned.ResourceLogs().All() {
			if op.scope == "resource" {
				applyCollectorAttrOpToMap(rs.Resource().Attributes(), op)
				continue
			}
			for _, ss := range rs.ScopeLogs().All() {
				for _, lr := range ss.LogRecords().All() {
					applyCollectorAttrOpToMap(lr.Attributes(), op)
				}
			}
		}
	}
	return cloned
}

func applyCollectorAttrOpsToMetrics(md pmetric.Metrics, ops []collectorAttrOp) pmetric.Metrics {
	if len(ops) == 0 {
		return md
	}
	cloned := pmetric.NewMetrics()
	md.CopyTo(cloned)
	for _, op := range ops {
		for _, rm := range cloned.ResourceMetrics().All() {
			if op.scope == "resource" {
				applyCollectorAttrOpToMap(rm.Resource().Attributes(), op)
				continue
			}
			for _, sm := range rm.ScopeMetrics().All() {
				for _, m := range sm.Metrics().All() {
					switch m.Type() {
					case pmetric.MetricTypeGauge:
						for _, dp := range m.Gauge().DataPoints().All() {
							applyCollectorAttrOpToMap(dp.Attributes(), op)
						}
					case pmetric.MetricTypeSum:
						for _, dp := range m.Sum().DataPoints().All() {
							applyCollectorAttrOpToMap(dp.Attributes(), op)
						}
					case pmetric.MetricTypeHistogram:
						for _, dp := range m.Histogram().DataPoints().All() {
							applyCollectorAttrOpToMap(dp.Attributes(), op)
						}
					case pmetric.MetricTypeExponentialHistogram:
						for _, dp := range m.ExponentialHistogram().DataPoints().All() {
							applyCollectorAttrOpToMap(dp.Attributes(), op)
						}
					case pmetric.MetricTypeSummary:
						for _, dp := range m.Summary().DataPoints().All() {
							applyCollectorAttrOpToMap(dp.Attributes(), op)
						}
					}
				}
			}
		}
	}
	return cloned
}

// buildBenchRedactorHook is a test-only observer invoked whenever
// buildBenchRedactor builds a redactor for an enabled redaction config.
var buildBenchRedactorHook atomic.Pointer[func(bigqueryexporter.RedactionConfig, int, *redact.Redactor, bool)]

func buildBenchRedactor(rCfg bigqueryexporter.RedactionConfig, maxNestingDepth int) (*redact.Redactor, bool) {
	if !rCfg.Enabled {
		return nil, true
	}
	var keys []string
	if !rCfg.DisableDefaultKeys {
		keys = append(keys, redact.DefaultBlockedKeys()...)
	}
	keys = append(keys, rCfg.BlockedKeys...)
	mask := rCfg.MaskReplacement
	if mask == "" {
		mask = redact.DefaultMaskReplacement
	}
	rd, err := redact.New(redact.Config{
		BlockedKeys:          keys,
		BlockedValuePatterns: rCfg.BlockedValuePatterns,
		MaskReplacement:      mask,
		RedactLogBody:        rCfg.RedactLogBody,
		HMACKey:              string(rCfg.HMACKey),
		HMACKeyID:            rCfg.HMACKeyID,
		PseudonymizeKeys:     rCfg.PseudonymizeKeys,
		ParseJSONStrings:     rCfg.ParseJSONStrings,
		MaxJSONParseBytes:    rCfg.MaxJSONParseBytes,
		MaxJSONParseDepth:    rCfg.MaxJSONParseDepth,
		MaxNestingDepth:      maxNestingDepth,
	})
	ok := err == nil
	if !ok {
		rd = nil
	}
	if hook := buildBenchRedactorHook.Load(); hook != nil {
		(*hook)(rCfg, maxNestingDepth, rd, ok)
	}
	return rd, ok
}

// Mirror internal/transform attribute lookup precedence so SubmittedKeySet
// matches the exporter's derived log_name and insert_id columns.
var (
	benchLogNameAttrs  = []string{"gcp.log_name", "logging.googleapis.com/logName", "log.iostream"}
	benchInsertIDAttrs = []string{"logging.googleapis.com/insertId", "gcp.insert.id", "gcp.insert_id", "log.record.uid"}
)

func sanitizeOTELStr(s string) string {
	return strings.ToValidUTF8(s, "\uFFFD")
}

func stringMapAttr(attrs pcommon.Map, key string) string {
	if key == "" {
		return ""
	}
	v, ok := attrs.Get(key)
	if !ok || v.Type() != pcommon.ValueTypeStr {
		return ""
	}
	return v.Str()
}

func firstNonEmptyStringAttr(attrs pcommon.Map, primary string, fallbacks []string) string {
	if primary != "" {
		if s := stringMapAttr(attrs, primary); s != "" {
			return sanitizeOTELStr(s)
		}
	}
	for _, k := range fallbacks {
		if s := stringMapAttr(attrs, k); s != "" {
			return sanitizeOTELStr(s)
		}
	}
	return ""
}

func traceIDToHex(id pcommon.TraceID) string {
	if id.IsEmpty() {
		return ""
	}
	return hex.EncodeToString(id[:])
}

func spanIDToHex(id pcommon.SpanID) string {
	if id.IsEmpty() {
		return ""
	}
	return hex.EncodeToString(id[:])
}

func truncateKeyStr(s string, lim *transform.Limits) string {
	if lim != nil {
		return lim.TruncateString(s)
	}
	return sanitizeOTELStr(s)
}

func recordDispatchedTracesKeys(k *bqfake.SubmittedKeySet, td ptrace.Traces, opts traceKeyRecordOptions) {
	if k == nil {
		return
	}
	if len(opts.attrOps) > 0 {
		td = applyCollectorAttrOpsToTraces(td, opts.attrOps)
	}
	if opts.redactor != nil {
		td = opts.redactor.Traces(td)
	}
	for _, rs := range td.ResourceSpans().All() {
		svc := truncateKeyStr(stringMapAttr(rs.Resource().Attributes(), "service.name"), opts.limits)
		for _, ss := range rs.ScopeSpans().All() {
			for _, sp := range ss.Spans().All() {
				k.RecordSpan(
					int64(sp.StartTimestamp()),
					svc,
					traceIDToHex(sp.TraceID()),
					spanIDToHex(sp.SpanID()),
					truncateKeyStr(sp.Name(), opts.limits),
				)
			}
		}
	}
}

func recordDispatchedLogsKeys(k *bqfake.SubmittedKeySet, ld plog.Logs, opts logKeyRecordOptions) {
	if k == nil {
		return
	}
	if len(opts.attrOps) > 0 {
		ld = applyCollectorAttrOpsToLogs(ld, opts.attrOps)
	}
	if opts.redactor != nil {
		ld = opts.redactor.Logs(ld)
	}
	var lim transform.Limits
	if opts.limits != nil {
		lim = *opts.limits
	}
	var resolvedIDs []string
	if opts.synthesizeInsertID && opts.predictDerivedTag {
		resolvedIDs = transform.ResolveLogInsertIDs(ld, transform.Options{
			InsertIDAttribute:  opts.insertIDAttr,
			SynthesizeInsertID: true,
			Limits:             lim,
		})
	}
	idx := 0
	for _, rs := range ld.ResourceLogs().All() {
		rawSvc := sanitizeOTELStr(stringMapAttr(rs.Resource().Attributes(), "service.name"))
		svc := truncateKeyStr(rawSvc, opts.limits)
		for _, ss := range rs.ScopeLogs().All() {
			for _, lr := range ss.LogRecords().All() {
				tsNano := int64(lr.Timestamp())
				if tsNano == 0 {
					tsNano = int64(lr.ObservedTimestamp())
				}
				attrs := lr.Attributes()
				rawLogName := firstNonEmptyStringAttr(attrs, opts.logNameAttr, benchLogNameAttrs)
				if rawLogName == "" {
					rawLogName = rawSvc
				}
				if rawLogName == "" {
					rawLogName = "default"
				}
				logName := truncateKeyStr(rawLogName, opts.limits)
				if logName == "" {
					logName = "default"
				}
				var insertID string
				if idx < len(resolvedIDs) {
					insertID = resolvedIDs[idx]
				} else {
					insertID = truncateKeyStr(firstNonEmptyStringAttr(attrs, opts.insertIDAttr, benchInsertIDAttrs), opts.limits)
				}
				idx++
				k.RecordLog(
					tsNano,
					svc,
					logName,
					traceIDToHex(lr.TraceID()),
					spanIDToHex(lr.SpanID()),
					int64(lr.SeverityNumber()),
					insertID,
					opts.synthesizeInsertID,
				)
			}
		}
	}
}

func recordDispatchedMetricsKeys(k *bqfake.SubmittedKeySet, md pmetric.Metrics, opts metricKeyRecordOptions) {
	if k == nil {
		return
	}
	if len(opts.attrOps) > 0 {
		md = applyCollectorAttrOpsToMetrics(md, opts.attrOps)
	}
	if opts.redactor != nil {
		md = opts.redactor.Metrics(md)
	}
	var lim transform.Limits
	if opts.limits != nil {
		lim = *opts.limits
	}
	var fps []string
	if opts.predictDerivedTag {
		fps = transform.ResolveMetricPointFingerprints(md, transform.Options{Limits: lim})
	}
	idx := 0
	nextFP := func() string {
		if idx < len(fps) {
			fp := fps[idx]
			idx++
			return fp
		}
		idx++
		return ""
	}
	for _, rm := range md.ResourceMetrics().All() {
		svc := truncateKeyStr(stringMapAttr(rm.Resource().Attributes(), "service.name"), opts.limits)
		for _, sm := range rm.ScopeMetrics().All() {
			for _, m := range sm.Metrics().All() {
				mName := truncateKeyStr(m.Name(), opts.limits)
				switch m.Type() {
				case pmetric.MetricTypeGauge:
					for _, dp := range m.Gauge().DataPoints().All() {
						k.RecordMetricWithFingerprint(int64(dp.Timestamp()), svc, mName, transform.MetricTypeGauge, nextFP())
					}
				case pmetric.MetricTypeSum:
					for _, dp := range m.Sum().DataPoints().All() {
						k.RecordMetricWithFingerprint(int64(dp.Timestamp()), svc, mName, transform.MetricTypeSum, nextFP())
					}
				case pmetric.MetricTypeHistogram:
					for _, dp := range m.Histogram().DataPoints().All() {
						k.RecordMetricWithFingerprint(int64(dp.Timestamp()), svc, mName, transform.MetricTypeHistogram, nextFP())
					}
				case pmetric.MetricTypeExponentialHistogram:
					for _, dp := range m.ExponentialHistogram().DataPoints().All() {
						k.RecordMetricWithFingerprint(int64(dp.Timestamp()), svc, mName, transform.MetricTypeExponentialHistogram, nextFP())
					}
				case pmetric.MetricTypeSummary:
					for _, dp := range m.Summary().DataPoints().All() {
						k.RecordMetricWithFingerprint(int64(dp.Timestamp()), svc, mName, transform.MetricTypeSummary, nextFP())
					}
				}
			}
		}
	}
}

func subtractTelemetrySnapshot(after, before TelemetrySnapshot) TelemetrySnapshot {
	out := after
	out.AcknowledgedRows = max(int64(0), after.AcknowledgedRows-before.AcknowledgedRows)
	out.RejectedRows = max(int64(0), after.RejectedRows-before.RejectedRows)
	out.Retries = max(int64(0), after.Retries-before.Retries)
	out.QuarantinedRows = max(int64(0), after.QuarantinedRows-before.QuarantinedRows)
	if after.UnresolvedResults != nil {
		out.UnresolvedResults = int64Ptr(*after.UnresolvedResults)
	}
	if after.AppendWaitCount >= before.AppendWaitCount {
		out.AppendWaitCount = after.AppendWaitCount - before.AppendWaitCount
	} else {
		out.AppendWaitCount = 0
	}
	waitSum := max(0.0, after.rawAppendWaitSumSeconds()-before.rawAppendWaitSumSeconds())
	out.appendWaitSumSecondsRaw = waitSum
	out.hasRawAppendWaitSum = true
	if out.AppendWaitCount > 0 {
		out.AppendWaitMeanMs = round2((waitSum * 1000.0) / float64(out.AppendWaitCount))
	} else {
		out.AppendWaitMeanMs = 0
	}
	out.AppendWaitSumSeconds = round2(waitSum)
	out.AppendBytesTotal = max(int64(0), after.AppendBytesTotal-before.AppendBytesTotal)
	out.RedactedValuesTotal = max(int64(0), after.RedactedValuesTotal-before.RedactedValuesTotal)
	out.RedactedByMatchType = subtractCountMap(after.RedactedByMatchType, before.RedactedByMatchType)
	out.BackpressureEvents = subtractCountMap(after.BackpressureEvents, before.BackpressureEvents)
	out.OffloadedPayloads = max(int64(0), after.OffloadedPayloads-before.OffloadedPayloads)
	out.OffloadedBytes = max(int64(0), after.OffloadedBytes-before.OffloadedBytes)
	out.OffloadDedupHits = max(int64(0), after.OffloadDedupHits-before.OffloadDedupHits)
	return out
}

func subtractCountMap(after, before map[string]int64) map[string]int64 {
	if len(after) == 0 {
		return nil
	}
	out := make(map[string]int64, len(after))
	for k, v := range after {
		diff := v - before[k]
		if diff > 0 {
			out[k] = diff
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func measureSingleAttemptBytesPerRow(cfg RunnerConfig, signal string) (float64, error) {
	_, breakdown, err := measureByteProfile(cfg, signal, 0)
	if err != nil || breakdown == nil {
		return 0, err
	}
	return breakdown.TotalBytesPerRow, nil
}

type noopBlobStore struct {
	seq atomic.Int64
}

func (s *noopBlobStore) WriteObject(ctx context.Context, _, _, _ string, _ []byte) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return fmt.Sprintf("%d", s.seq.Add(1)), nil
}

func newMemReferenceOffloader(thresholdBytes int, _ bool) (*offload.Offloader, error) {
	if thresholdBytes <= 0 {
		thresholdBytes = 4096
	}
	return offload.New(&noopBlobStore{}, offload.Options{
		Bucket:         "local-offload-bench",
		Prefix:         "otel-offload",
		MinBytes:       thresholdBytes,
		MaxObjectBytes: 64 * 1024 * 1024,
		MaxConcurrency: 8,
		CacheSize:      10000,
		Timeout:        5 * time.Second,
	})
}

type localDirBlobStore struct {
	rootDir string
	seq     atomic.Int64
}

func (s *localDirBlobStore) WriteObject(ctx context.Context, bucket, object, _ string, data []byte) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	target := filepath.Join(s.rootDir, bucket, filepath.FromSlash(object))
	if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
		return "", err
	}
	if err := os.WriteFile(target, data, 0o600); err != nil {
		return "", err
	}
	ver := fmt.Sprintf("%d", s.seq.Add(1))
	return ver, nil
}

func offloadTraceBatch(ctx context.Context, o *offload.Offloader, td ptrace.Traces) error {
	return offloadTraceBatchWithOptions(ctx, o, td, false)
}

func offloadTraceBatchWithFaultRetry(ctx context.Context, o *offload.Offloader, td ptrace.Traces) error {
	return offloadTraceBatchWithOptions(ctx, o, td, true)
}

func offloadTraceBatchWithOptions(ctx context.Context, o *offload.Offloader, td ptrace.Traces, retryFaults bool) error {
	ctx, releaseCache := transform.WithScopedBatchUploadCache(ctx)
	defer releaseCache()
	rss := td.ResourceSpans()
	for i := 0; i < rss.Len(); i++ {
		res := rss.At(i).Resource()
		sss := rss.At(i).ScopeSpans()
		for j := 0; j < sss.Len(); j++ {
			scope := sss.At(j).Scope()
			spans := sss.At(j).Spans()
			for k := 0; k < spans.Len(); k++ {
				sp := spans.At(k)
				var err error
				if retryFaults {
					err = offloadWithFaultRetry(ctx, func() error {
						_, offErr := o.OffloadSpan(ctx, sp, res, scope)
						return offErr
					})
				} else {
					_, err = o.OffloadSpan(ctx, sp, res, scope)
				}
				if err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func offloadLogBatch(ctx context.Context, o *offload.Offloader, ld plog.Logs) error {
	return offloadLogBatchWithOptions(ctx, o, ld, false)
}

func offloadLogBatchWithFaultRetry(ctx context.Context, o *offload.Offloader, ld plog.Logs) error {
	return offloadLogBatchWithOptions(ctx, o, ld, true)
}

func offloadLogBatchWithOptions(ctx context.Context, o *offload.Offloader, ld plog.Logs, retryFaults bool) error {
	ctx, releaseCache := transform.WithScopedBatchUploadCache(ctx)
	defer releaseCache()
	rls := ld.ResourceLogs()
	for i := 0; i < rls.Len(); i++ {
		res := rls.At(i).Resource()
		sls := rls.At(i).ScopeLogs()
		for j := 0; j < sls.Len(); j++ {
			scope := sls.At(j).Scope()
			lrs := sls.At(j).LogRecords()
			for k := 0; k < lrs.Len(); k++ {
				lr := lrs.At(k)
				var err error
				if retryFaults {
					err = offloadWithFaultRetry(ctx, func() error {
						_, offErr := o.OffloadLog(ctx, lr, res, scope)
						return offErr
					})
				} else {
					_, err = o.OffloadLog(ctx, lr, res, scope)
				}
				if err != nil {
					return err
				}
			}
		}
	}
	return nil
}

const (
	latencyHistSubShift   = 6
	latencyHistSubCount   = 1 << latencyHistSubShift // 64 sub-buckets per power-of-two octave
	latencyHistOctaves    = 23
	latencyHistOverflowUs = uint64(1) << (latencyHistOctaves + latencyHistSubShift - 1)
)

// latencyHistogram records batch append latencies in fixed O(1) memory (~12 KiB)
// with zero heap allocations on Record. Samples are bucketed in whole
// microseconds across a log-linear grid (1 us step up to 127 us, <= 1.56% step
// width up to ~268 s, plus an overflow bin above), while MinMs, MaxMs, and
// MeanMs track exact float64 aggregates.
type latencyHistogram struct {
	count    int64
	sumMs    float64
	minMs    float64
	maxMs    float64
	overflow uint64
	buckets  [latencyHistOctaves][latencyHistSubCount]uint64
}

func (h *latencyHistogram) Reset() {
	*h = latencyHistogram{}
}

func (h *latencyHistogram) Record(ms float64) {
	if math.IsNaN(ms) {
		return
	}
	if ms < 0 {
		ms = 0
	}
	if h.count == 0 {
		h.minMs = ms
		h.maxMs = ms
	} else {
		if ms < h.minMs {
			h.minMs = ms
		}
		if ms > h.maxMs {
			h.maxMs = ms
		}
	}
	h.count++
	h.sumMs += ms

	usFloat := ms * 1000.0
	if usFloat >= float64(latencyHistOverflowUs) {
		h.overflow++
		return
	}
	us := uint64(math.Round(usFloat))
	if us >= latencyHistOverflowUs {
		h.overflow++
		return
	}
	if us < latencyHistSubCount {
		h.buckets[0][us]++
		return
	}
	hb := bits.Len64(us) - 1
	octave := hb - (latencyHistSubShift - 1)
	shift := octave - 1
	sub := int((us >> shift) & (latencyHistSubCount - 1))
	h.buckets[octave][sub]++
}

func (h *latencyHistogram) Merge(other *latencyHistogram) {
	if h == nil || other == nil || other.count == 0 {
		return
	}
	if h.count == 0 {
		*h = *other
		return
	}
	if other.minMs < h.minMs {
		h.minMs = other.minMs
	}
	if other.maxMs > h.maxMs {
		h.maxMs = other.maxMs
	}
	h.count += other.count
	h.sumMs += other.sumMs
	h.overflow += other.overflow
	for oct := range latencyHistOctaves {
		for sub := range latencyHistSubCount {
			h.buckets[oct][sub] += other.buckets[oct][sub]
		}
	}
}

func (h *latencyHistogram) quantileMs(q float64) float64 {
	if h == nil || h.count == 0 {
		return 0
	}
	if q <= 0 {
		return h.minMs
	}
	if q >= 1 {
		return h.maxMs
	}
	target := max(int64(1), int64(math.Ceil(q*float64(h.count))))
	var cum int64
	for oct := range latencyHistOctaves {
		for sub := range latencyHistSubCount {
			cnt := h.buckets[oct][sub]
			if cnt == 0 {
				continue
			}
			cum += int64(cnt)
			if cum < target {
				continue
			}
			var valUs float64
			if oct == 0 {
				valUs = float64(sub)
			} else {
				hb := oct + (latencyHistSubShift - 1)
				shift := oct - 1
				step := uint64(1) << shift
				lo := (uint64(1) << hb) | (uint64(sub) << shift)
				valUs = float64(lo) + float64(step-1)*0.5
			}
			valMs := valUs / 1000.0
			if valMs < h.minMs {
				return h.minMs
			}
			if valMs > h.maxMs {
				return h.maxMs
			}
			return valMs
		}
	}
	return h.maxMs
}

func (h *latencyHistogram) Summary() LatencySummary {
	if h == nil || h.count == 0 {
		return LatencySummary{}
	}
	p50 := h.quantileMs(0.50)
	p95 := max(p50, h.quantileMs(0.95))
	p99 := max(p95, h.quantileMs(0.99))
	return LatencySummary{
		Samples: int(h.count),
		MinMs:   round2(h.minMs),
		P50Ms:   round2(p50),
		P95Ms:   round2(p95),
		P99Ms:   round2(p99),
		MaxMs:   round2(h.maxMs),
		MeanMs:  round2(h.sumMs / float64(h.count)),
	}
}

func computeLatencySummary(samples []float64) LatencySummary {
	if len(samples) == 0 {
		return LatencySummary{}
	}
	sorted := slices.Clone(samples)
	slices.Sort(sorted)
	var sum float64
	for _, v := range sorted {
		sum += v
	}
	return LatencySummary{
		Samples: len(sorted),
		MinMs:   round2(sorted[0]),
		P50Ms:   round2(percentile(sorted, 0.50)),
		P95Ms:   round2(percentile(sorted, 0.95)),
		P99Ms:   round2(percentile(sorted, 0.99)),
		MaxMs:   round2(sorted[len(sorted)-1]),
		MeanMs:  round2(sum / float64(len(sorted))),
	}
}

func percentile(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if q <= 0 {
		return sorted[0]
	}
	if q >= 1 {
		return sorted[len(sorted)-1]
	}
	pos := q * float64(len(sorted)-1)
	lower := int(math.Floor(pos))
	upper := int(math.Ceil(pos))
	if lower == upper {
		return sorted[lower]
	}
	weight := pos - float64(lower)
	return sorted[lower]*(1-weight) + sorted[upper]*weight
}

func extractTelemetrySnapshot(rm metricdata.ResourceMetrics) TelemetrySnapshot {
	snap := TelemetrySnapshot{
		RedactedByMatchType: make(map[string]int64),
		BackpressureEvents:  make(map[string]int64),
	}
	var (
		rawWaitSum        float64
		hasExporterSeries bool
		unresolved        int64
	)
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if strings.HasPrefix(m.Name, "otelcol_exporter_bigquery_") {
				hasExporterSeries = true
			}
			switch m.Name {
			case "otelcol_exporter_bigquery_acknowledged_rows":
				if sum, ok := m.Data.(metricdata.Sum[int64]); ok {
					for _, dp := range sum.DataPoints {
						snap.AcknowledgedRows += dp.Value
					}
				}
			case "otelcol_exporter_bigquery_unresolved_results":
				if sum, ok := m.Data.(metricdata.Sum[int64]); ok {
					for _, dp := range sum.DataPoints {
						unresolved += dp.Value
					}
				}
			case "otelcol_exporter_bigquery_rejected_rows":
				if sum, ok := m.Data.(metricdata.Sum[int64]); ok {
					for _, dp := range sum.DataPoints {
						snap.RejectedRows += dp.Value
					}
				}
			case "otelcol_exporter_bigquery_retries":
				if sum, ok := m.Data.(metricdata.Sum[int64]); ok {
					for _, dp := range sum.DataPoints {
						snap.Retries += dp.Value
					}
				}
			case "otelcol_exporter_bigquery_quarantined_rows":
				if sum, ok := m.Data.(metricdata.Sum[int64]); ok {
					for _, dp := range sum.DataPoints {
						snap.QuarantinedRows += dp.Value
					}
				}
			case "otelcol_exporter_bigquery_append_result_wait":
				if hist, ok := m.Data.(metricdata.Histogram[float64]); ok {
					for _, dp := range hist.DataPoints {
						snap.AppendWaitCount += dp.Count
						rawWaitSum += dp.Sum
					}
				}
			case "otelcol_exporter_bigquery_append_bytes":
				switch d := m.Data.(type) {
				case metricdata.Sum[int64]:
					for _, dp := range d.DataPoints {
						snap.AppendBytesTotal += dp.Value
					}
				case metricdata.Histogram[int64]:
					for _, dp := range d.DataPoints {
						snap.AppendBytesTotal += dp.Sum
					}
				}
			case "otelcol_exporter_bigquery_redacted_values":
				if sum, ok := m.Data.(metricdata.Sum[int64]); ok {
					for _, dp := range sum.DataPoints {
						snap.RedactedValuesTotal += dp.Value
						if mt, ok := attrString(dp.Attributes, "match_type"); ok {
							snap.RedactedByMatchType[mt] += dp.Value
						}
					}
				}
			case "otelcol_exporter_bigquery_backpressure_events":
				if sum, ok := m.Data.(metricdata.Sum[int64]); ok {
					for _, dp := range sum.DataPoints {
						trig, _ := attrString(dp.Attributes, "trigger")
						if trig == "" {
							trig = "unknown"
						}
						snap.BackpressureEvents[trig] += dp.Value
					}
				}
			case "otelcol_exporter_bigquery_backpressure_level":
				switch g := m.Data.(type) {
				case metricdata.Gauge[float64]:
					for _, dp := range g.DataPoints {
						snap.BackpressureLevel = round2(dp.Value)
					}
				case metricdata.Gauge[int64]:
					for _, dp := range g.DataPoints {
						snap.BackpressureLevel = float64(dp.Value)
					}
				}
			case "otelcol_exporter_bigquery_effective_request_bytes":
				if gauge, ok := m.Data.(metricdata.Gauge[int64]); ok {
					for _, dp := range gauge.DataPoints {
						snap.EffectiveRequestBytes = dp.Value
					}
				}
			case "otelcol_exporter_bigquery_offloaded_payloads":
				if sum, ok := m.Data.(metricdata.Sum[int64]); ok {
					for _, dp := range sum.DataPoints {
						snap.OffloadedPayloads += dp.Value
					}
				}
			case "otelcol_exporter_bigquery_offloaded_bytes":
				if sum, ok := m.Data.(metricdata.Sum[int64]); ok {
					for _, dp := range sum.DataPoints {
						snap.OffloadedBytes += dp.Value
					}
				}
			case "otelcol_exporter_bigquery_offload_dedup_hits":
				if sum, ok := m.Data.(metricdata.Sum[int64]); ok {
					for _, dp := range sum.DataPoints {
						snap.OffloadDedupHits += dp.Value
					}
				}
			}
		}
	}
	if hasExporterSeries {
		snap.UnresolvedResults = int64Ptr(unresolved)
	}
	snap.appendWaitSumSecondsRaw = rawWaitSum
	snap.hasRawAppendWaitSum = true
	if snap.AppendWaitCount > 0 {
		snap.AppendWaitMeanMs = round2((rawWaitSum * 1000.0) / float64(snap.AppendWaitCount))
	}
	snap.AppendWaitSumSeconds = round2(rawWaitSum)
	if len(snap.RedactedByMatchType) == 0 {
		snap.RedactedByMatchType = nil
	}
	if len(snap.BackpressureEvents) == 0 {
		snap.BackpressureEvents = nil
	}
	return snap
}

func attrString(set attribute.Set, key string) (string, bool) {
	val, ok := set.Value(attribute.Key(key))
	if !ok {
		return "", false
	}
	return val.AsString(), true
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

// FormatJSON renders report as indented JSON.
func FormatJSON(report *BenchmarkReport) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// FormatMarkdown renders report as a Markdown summary table with self-telemetry
// and resource utilization columns.
func FormatMarkdown(report *BenchmarkReport) string {
	var sb strings.Builder
	profile := report.Config.WorkloadProfile
	if profile == "" {
		profile = WorkloadProfileGenAIMixed
	}
	procs := report.GOMAXPROCS
	if procs <= 0 {
		procs = report.NumCPU
	}
	fmt.Fprintf(&sb, "### Benchmark Summary (`mode=%s`, `profile=%s`, Go `%s`, `%s/%s`, `%d` vCPU, `GOMAXPROCS=%d`)\n\n",
		report.Config.Mode, profile, report.GoVersion, report.GOOS, report.GOARCH, report.NumCPU, procs)
	sb.WriteString("| Signal | Stream Pool | Redaction | Backpressure | Samples | Achieved Rows/s | Encoded-Row MiB/s | Bytes/Row | p50 (ms) | p95 (ms) | p99 (ms) | CPU Cores / 10k rows/s | Heap Alloc Snapshot (MiB) | Process Peak RSS (MiB) | Acked Rows | Rejected Rows | Batches Failed | Redacted Values |\n")
	sb.WriteString("|---|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
	for _, r := range report.Results {
		wireMBCell := fmt.Sprintf("%.2f", r.WireMBPerSec)
		bytesPerRowCell := fmt.Sprintf("%.0f", r.BytesPerRow)
		if r.BytesPerRowUnavailable {
			wireMBCell = "unavailable"
			bytesPerRowCell = "unavailable"
		}
		cpuCell := fmt.Sprintf("%.2f", r.Memory.CPUCoresPer10kRowsS)
		if r.Memory.CPUUnavailable {
			cpuCell = "unavailable"
		}
		peakRSSCell := fmt.Sprintf("%.1f", r.Memory.PeakRSSMB)
		if r.Memory.PeakRSSUnavailable {
			peakRSSCell = "unavailable"
		}
		fmt.Fprintf(&sb, "| `%s` | %d | `%t` | `%t` | %d | %.1f | %s | %s | %.2f | %.2f | %.2f | %s | %.2f | %s | %d | %d | %d | %d |\n",
			r.Signal,
			r.StreamPoolSize,
			r.Redaction,
			r.Backpressure,
			r.Latency.Samples,
			r.AchievedRowsPerSec,
			wireMBCell,
			bytesPerRowCell,
			r.Latency.P50Ms,
			r.Latency.P95Ms,
			r.Latency.P99Ms,
			cpuCell,
			r.Memory.HeapAllocMB,
			peakRSSCell,
			r.Telemetry.AcknowledgedRows,
			r.Telemetry.RejectedRows,
			r.BatchesFailed,
			r.Telemetry.RedactedValuesTotal,
		)
	}
	if report.Config.Mode == ModeCollector {
		sb.WriteString("\n> **Collector Latency Note**: `p50`/`p95`/`p99` measure client-to-Collector OTLP gRPC export round-trip latency; Storage Write API append-ack latency is reported in `telemetry.append_result_wait_mean_ms`.\n")
	}
	for _, r := range report.Results {
		if r.IncompleteDrain {
			warnMsg := strings.TrimSpace(r.DrainWarning)
			if warnMsg == "" {
				warnMsg = "collector pipeline drain did not complete cleanly"
			}
			fmt.Fprintf(&sb, "\n> **Incomplete Drain Warning (`%s`)**: %s\n", r.Signal, warnMsg)
		}
	}

	hasLayers := false
	hasFamilies := false
	for _, r := range report.Results {
		if r.ByteLayers != nil {
			hasLayers = true
		}
		if r.FieldFamilyBytes != nil {
			hasFamilies = true
		}
	}
	if hasLayers {
		sb.WriteString("\n#### 5-Layer Byte Accounting\n\n")
		sb.WriteString("| Signal | Source B/row | OTLP B/row | ProtoRows B/row | OTLP->ProtoRows | Source->ProtoRows | BQ Logical B/row | BQ Physical B/row | BQ Compression |\n")
		sb.WriteString("|---|---:|---:|---:|---:|---:|---:|---:|---:|\n")
		for _, r := range report.Results {
			if r.ByteLayers == nil {
				continue
			}
			bl := r.ByteLayers
			protoRowsCell := fmt.Sprintf("%.1f", bl.ProtoRowsBytesPerRow)
			otlpToProtoCell := fmt.Sprintf("%.2fx", bl.OTLPToProtoRowsRatio)
			sourceToProtoCell := fmt.Sprintf("%.2fx", bl.SourceToProtoRowsRatio)
			if r.BytesPerRowUnavailable || bl.ProtoRowsBytesPerRow <= 0 {
				protoRowsCell = "unavailable"
				otlpToProtoCell = "-"
				sourceToProtoCell = "-"
			}
			bqLogical := "-"
			bqPhysical := "-"
			bqRatio := "-"
			if bl.BQTotalRows > 0 {
				bqLogical = fmt.Sprintf("%.1f", bl.BQLogicalBytesPerRow)
				bqPhysical = fmt.Sprintf("%.1f", bl.BQPhysicalBytesPerRow)
				if bl.BQCompressionRatio > 0 {
					bqRatio = fmt.Sprintf("%.2fx", bl.BQCompressionRatio)
				}
			}
			fmt.Fprintf(&sb, "| `%s` | %.1f | %.1f | %s | %s | %s | %s | %s | %s |\n",
				r.Signal,
				bl.SourceContentBytesPerRow,
				bl.OTLPBytesPerRow,
				protoRowsCell,
				otlpToProtoCell,
				sourceToProtoCell,
				bqLogical,
				bqPhysical,
				bqRatio,
			)
		}
		for _, r := range report.Results {
			if r.ByteLayers != nil && r.ByteLayers.BQStorageQueryNote != "" {
				fmt.Fprintf(&sb, "\n> **BigQuery Storage Note (`%s`)**: %s\n", r.Signal, r.ByteLayers.BQStorageQueryNote)
			}
		}
	}
	if hasFamilies {
		sb.WriteString("\n#### Field-Family Wire Byte Breakdown (`ProtoRows`)\n\n")
		sb.WriteString("| Signal | Resource | Scope | Body | Attributes | `*_schema` Sidecars | Identity (`insert_id`/`fp`) | `*_unix_nano` | Other | Total |\n")
		sb.WriteString("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n")
		for _, r := range report.Results {
			if r.FieldFamilyBytes == nil {
				continue
			}
			ff := r.FieldFamilyBytes
			fmt.Fprintf(&sb, "| `%s` | %.1f B (%.1f%%) | %.1f B (%.1f%%) | %.1f B (%.1f%%) | %.1f B (%.1f%%) | %.1f B (%.1f%%) | %.1f B (%.1f%%) | %.1f B (%.1f%%) | %.1f B (%.1f%%) | %.1f B |\n",
				r.Signal,
				ff.ResourceBytes, ff.ResourcePct,
				ff.ScopeBytes, ff.ScopePct,
				ff.BodyBytes, ff.BodyPct,
				ff.AttributesBytes, ff.AttributesPct,
				ff.SchemaSidecarBytes, ff.SchemaSidecarPct,
				ff.IdentityBytes, ff.IdentityPct,
				ff.UnixNanoBytes, ff.UnixNanoPct,
				ff.OtherBytes, ff.OtherPct,
				ff.TotalBytesPerRow,
			)
		}
	}
	var hasFaultSched bool
	for _, r := range report.Results {
		if r.FaultScheduleSummary != nil {
			hasFaultSched = true
			break
		}
	}
	if hasFaultSched {
		sb.WriteString("\n#### Fault-Injection Schedule Summary\n\n")
		sb.WriteString("| Signal | Schedule | Total Injected | Restarts | Credential Refreshes |\n")
		sb.WriteString("|---|---|---:|---:|---:|\n")
		for _, r := range report.Results {
			if r.FaultScheduleSummary == nil {
				continue
			}
			fs := r.FaultScheduleSummary
			fmt.Fprintf(&sb, "| `%s` | `%s` | %d | %d | %d |\n",
				r.Signal, fs.Schedule, fs.TotalInjected, fs.RestartsCompleted, fs.CredentialRefreshes)
		}
	}
	if report.BQReconciliation != nil {
		rec := report.BQReconciliation
		statusLabel := "PASS"
		if !rec.Passed {
			statusLabel = "FAIL"
		}
		unresLabel := "unchecked"
		if rec.UnresolvedResults != nil {
			unresLabel = fmt.Sprintf("%d", *rec.UnresolvedResults)
		}
		sb.WriteString("\n#### BigQuery End-of-Run Reconciliation\n\n")
		fmt.Fprintf(&sb, "- **Status:** %s (source=`%s`, dataset=`%s.%s`, unresolved_results=%s, checksums=%d/%d)\n\n",
			statusLabel, rec.Source, rec.ProjectID, rec.DatasetID, unresLabel, rec.MatchedChecksumCount, rec.SampledChecksumCount)
		sb.WriteString("| Signal | Table / View | Expected Rows | Observed Rows | Checksums | Status |\n")
		sb.WriteString("|---|---|---:|---:|---:|---|\n")
		for _, tbl := range rec.Tables {
			tStatus := "PASS"
			if !tbl.Passed {
				tStatus = "FAIL"
			}
			fmt.Fprintf(&sb, "| `%s` | `%s` | %d | %d | %d/%d | %s |\n",
				tbl.Signal, tbl.Table, tbl.ExpectedRows, tbl.ObservedRows, tbl.MatchedChecksums, tbl.SampledChecksums, tStatus)
		}
	}
	return sb.String()
}

func generatedEventTime(baseTime time.Time, seq uint64) time.Time {
	if seq >= warmupSeqOffset {
		return baseTime.Add(time.Duration(seq-warmupSeqOffset)*100*time.Microsecond + warmupTimeSubstepOffset)
	}
	return baseTime.Add(time.Duration(seq) * 100 * time.Microsecond)
}

func isWarmupEventTime(baseTime time.Time, tsNano int64) bool {
	diff := tsNano - baseTime.UnixNano()
	return diff >= warmupTimeSubstepNano && diff%100_000 == warmupTimeSubstepNano
}

func stampFreshLogsIdentity(ld plog.Logs, baseTime time.Time, startSeq uint64, upstreamInsertID bool) {
	var idx uint64
	rls := ld.ResourceLogs()
	for i := 0; i < rls.Len(); i++ {
		sls := rls.At(i).ScopeLogs()
		for j := 0; j < sls.Len(); j++ {
			lrs := sls.At(j).LogRecords()
			for k := 0; k < lrs.Len(); k++ {
				lr := lrs.At(k)
				seq := startSeq + idx
				idx++
				ts := generatedEventTime(baseTime, seq)
				lr.SetTimestamp(pcommon.NewTimestampFromTime(ts))
				lr.SetObservedTimestamp(pcommon.NewTimestampFromTime(ts.Add(time.Millisecond)))
				if upstreamInsertID {
					lr.Attributes().PutStr("logging.googleapis.com/insertId", fmt.Sprintf("edge-%016x", seq))
				}
			}
		}
	}
}

const defaultSpanDuration = 42 * time.Millisecond

func shiftSpanTimestamps(sp ptrace.Span, newStart time.Time) {
	newStartTS := pcommon.NewTimestampFromTime(newStart)
	oldStart := sp.StartTimestamp()
	oldEnd := sp.EndTimestamp()

	sp.SetStartTimestamp(newStartTS)
	if oldStart != 0 && oldEnd >= oldStart {
		sp.SetEndTimestamp(newStartTS + (oldEnd - oldStart))
	} else {
		sp.SetEndTimestamp(pcommon.NewTimestampFromTime(newStart.Add(defaultSpanDuration)))
	}

	evs := sp.Events()
	for eIdx := 0; eIdx < evs.Len(); eIdx++ {
		ev := evs.At(eIdx)
		oldEvTS := ev.Timestamp()
		if oldStart != 0 && oldEvTS != 0 {
			if oldEvTS >= oldStart {
				ev.SetTimestamp(newStartTS + (oldEvTS - oldStart))
			} else {
				offset := oldStart - oldEvTS
				if newStartTS > offset {
					ev.SetTimestamp(newStartTS - offset)
				} else {
					ev.SetTimestamp(0)
				}
			}
		} else {
			ev.SetTimestamp(pcommon.NewTimestampFromTime(newStart.Add(time.Duration(20+eIdx) * time.Millisecond)))
		}
	}
}

func stampFreshTracesIdentity(td ptrace.Traces, baseTime time.Time, startSeq uint64) {
	totalSpans := td.SpanCount()
	if totalSpans == 0 {
		return
	}
	if startSeq == 0 {
		startSeq = 1
	}
	remap := make(map[pcommon.SpanID]pcommon.SpanID, totalSpans)
	var idx uint64
	rss := td.ResourceSpans()
	for i := 0; i < rss.Len(); i++ {
		sss := rss.At(i).ScopeSpans()
		for j := 0; j < sss.Len(); j++ {
			spans := sss.At(j).Spans()
			for k := 0; k < spans.Len(); k++ {
				sp := spans.At(k)
				seq := startSeq + idx
				idx++
				var sid [8]byte
				binary.BigEndian.PutUint64(sid[:], seq)
				newID := pcommon.SpanID(sid)
				oldID := sp.SpanID()
				if !oldID.IsEmpty() {
					remap[oldID] = newID
				}
				sp.SetSpanID(newID)
				ts := generatedEventTime(baseTime, seq)
				shiftSpanTimestamps(sp, ts)
			}
		}
	}
	if len(remap) > 0 {
		for i := 0; i < rss.Len(); i++ {
			sss := rss.At(i).ScopeSpans()
			for j := 0; j < sss.Len(); j++ {
				spans := sss.At(j).Spans()
				for k := 0; k < spans.Len(); k++ {
					sp := spans.At(k)
					if !sp.ParentSpanID().IsEmpty() {
						if mapped, ok := remap[sp.ParentSpanID()]; ok {
							sp.SetParentSpanID(mapped)
						}
					}
				}
			}
		}
	}
}

func stampExemplarSliceTimestamp(exs pmetric.ExemplarSlice, ts time.Time) {
	for e := 0; e < exs.Len(); e++ {
		exs.At(e).SetTimestamp(pcommon.NewTimestampFromTime(ts))
	}
}

func stampFreshMetricsIdentity(md pmetric.Metrics, baseTime time.Time, startSeq uint64) {
	var idx uint64
	rms := md.ResourceMetrics()
	for i := 0; i < rms.Len(); i++ {
		sms := rms.At(i).ScopeMetrics()
		for j := 0; j < sms.Len(); j++ {
			ms := sms.At(j).Metrics()
			for k := 0; k < ms.Len(); k++ {
				m := ms.At(k)
				switch m.Type() {
				case pmetric.MetricTypeGauge:
					dps := m.Gauge().DataPoints()
					for p := 0; p < dps.Len(); p++ {
						dp := dps.At(p)
						seq := startSeq + idx
						idx++
						ts := generatedEventTime(baseTime, seq)
						dp.SetStartTimestamp(pcommon.NewTimestampFromTime(ts.Add(-10 * time.Second)))
						dp.SetTimestamp(pcommon.NewTimestampFromTime(ts))
						stampExemplarSliceTimestamp(dp.Exemplars(), ts)
					}
				case pmetric.MetricTypeSum:
					dps := m.Sum().DataPoints()
					for p := 0; p < dps.Len(); p++ {
						dp := dps.At(p)
						seq := startSeq + idx
						idx++
						ts := generatedEventTime(baseTime, seq)
						dp.SetStartTimestamp(pcommon.NewTimestampFromTime(ts.Add(-10 * time.Second)))
						dp.SetTimestamp(pcommon.NewTimestampFromTime(ts))
						stampExemplarSliceTimestamp(dp.Exemplars(), ts)
					}
				case pmetric.MetricTypeHistogram:
					dps := m.Histogram().DataPoints()
					for p := 0; p < dps.Len(); p++ {
						dp := dps.At(p)
						seq := startSeq + idx
						idx++
						ts := generatedEventTime(baseTime, seq)
						dp.SetStartTimestamp(pcommon.NewTimestampFromTime(ts.Add(-10 * time.Second)))
						dp.SetTimestamp(pcommon.NewTimestampFromTime(ts))
						stampExemplarSliceTimestamp(dp.Exemplars(), ts)
					}
				case pmetric.MetricTypeExponentialHistogram:
					dps := m.ExponentialHistogram().DataPoints()
					for p := 0; p < dps.Len(); p++ {
						dp := dps.At(p)
						seq := startSeq + idx
						idx++
						ts := generatedEventTime(baseTime, seq)
						dp.SetStartTimestamp(pcommon.NewTimestampFromTime(ts.Add(-10 * time.Second)))
						dp.SetTimestamp(pcommon.NewTimestampFromTime(ts))
						stampExemplarSliceTimestamp(dp.Exemplars(), ts)
					}
				case pmetric.MetricTypeSummary:
					dps := m.Summary().DataPoints()
					for p := 0; p < dps.Len(); p++ {
						dp := dps.At(p)
						seq := startSeq + idx
						idx++
						ts := generatedEventTime(baseTime, seq)
						dp.SetStartTimestamp(pcommon.NewTimestampFromTime(ts.Add(-10 * time.Second)))
						dp.SetTimestamp(pcommon.NewTimestampFromTime(ts))
					}
				case pmetric.MetricTypeEmpty:
				}
			}
		}
	}
}

func stampTracesTreeEpoch(td ptrace.Traces, baseTime time.Time, treeStride, treeDelta uint64, fallbackSeq *atomic.Uint64) {
	totalSpans := td.SpanCount()
	if totalSpans == 0 {
		return
	}
	if treeStride == 0 {
		treeStride = 7
	}
	rss := td.ResourceSpans()
	for i := 0; i < rss.Len(); i++ {
		sss := rss.At(i).ScopeSpans()
		for j := 0; j < sss.Len(); j++ {
			spans := sss.At(j).Spans()
			for k := 0; k < spans.Len(); k++ {
				sp := spans.At(k)
				if origTreeID, step, ok := parseGeneratedTreeAndStep(sp.TraceID(), sp.SpanID()); ok {
					newTreeID := (origTreeID % treeStride) + treeDelta
					newSeq := newTreeID*4 + step
					sp.SetTraceID(traceIDFromTree(newTreeID))
					sp.SetSpanID(spanIDFromPair(newTreeID, step))
					if !sp.ParentSpanID().IsEmpty() {
						if origParentTree, parentStep, pOK := parseGeneratedSpanID(sp.ParentSpanID()); pOK {
							sp.SetParentSpanID(spanIDFromPair((origParentTree%treeStride)+treeDelta, parentStep))
						}
					}
					ts := generatedEventTime(baseTime, newSeq)
					shiftSpanTimestamps(sp, ts)
					continue
				}
				var seq uint64 = 1
				if fallbackSeq != nil {
					seq = fallbackSeq.Add(1)
				}
				var sid [8]byte
				binary.BigEndian.PutUint64(sid[:], seq)
				sp.SetSpanID(pcommon.SpanID(sid))
				ts := generatedEventTime(baseTime, seq)
				shiftSpanTimestamps(sp, ts)
			}
		}
	}
}

func extractGeneratedAccessLogSeq(lr plog.LogRecord, baseNano int64) (uint64, bool) {
	rawTS := lr.Timestamp()
	if rawTS == 0 {
		return 0, false
	}
	tsNano := rawTS.AsTime().UnixNano()
	if tsNano < baseNano {
		return 0, false
	}
	diff := tsNano - baseNano
	switch diff % 100_000 {
	case 0:
		return uint64(diff / 100_000), true
	case warmupTimeSubstepNano:
		return warmupSeqOffset + uint64((diff-warmupTimeSubstepNano)/100_000), true
	default:
		return 0, false
	}
}

func stampLogsTreeEpoch(ld plog.Logs, baseTime time.Time, treeStride, treeDelta uint64, fallbackSeq *atomic.Uint64, upstreamInsertID bool) {
	totalLogs := ld.LogRecordCount()
	if totalLogs == 0 {
		return
	}
	treeStepStride := treeStride
	if treeStepStride == 0 {
		treeStepStride = 7
	}
	accessStride := treeStride
	if accessStride == 0 {
		accessStride = uint64(accessLogCycleLen())
	}
	baseNano := baseTime.UnixNano()

	// Check whether this batch contains unrecognized trace-less records so we can
	// reserve one contiguous fallback sequence block from fallbackSeq per batch.
	// Canonical access logs generated at baseTime + seq*100us preserve seq mod 12
	// via (origSeq % accessStride) + treeDelta so service_name and severity stay
	// aligned with sequence numbers across reused prebuilt templates.
	var unmatchedTraceless uint64
	rls := ld.ResourceLogs()
	for i := 0; i < rls.Len(); i++ {
		sls := rls.At(i).ScopeLogs()
		for j := 0; j < sls.Len(); j++ {
			lrs := sls.At(j).LogRecords()
			for k := 0; k < lrs.Len(); k++ {
				lr := lrs.At(k)
				if lr.TraceID().IsEmpty() {
					if _, ok := extractGeneratedAccessLogSeq(lr, baseNano); !ok {
						unmatchedTraceless++
					}
				}
			}
		}
	}
	var nextFallback uint64 = 1
	if unmatchedTraceless > 0 && fallbackSeq != nil {
		nextFallback = fallbackSeq.Add(unmatchedTraceless) - unmatchedTraceless + 1
	}

	for i := 0; i < rls.Len(); i++ {
		sls := rls.At(i).ScopeLogs()
		for j := 0; j < sls.Len(); j++ {
			lrs := sls.At(j).LogRecords()
			for k := 0; k < lrs.Len(); k++ {
				lr := lrs.At(k)
				if !lr.TraceID().IsEmpty() {
					if origTreeID, step, ok := parseGeneratedTreeAndStep(lr.TraceID(), lr.SpanID()); ok {
						newTreeID := (origTreeID % treeStepStride) + treeDelta
						newSeq := newTreeID*4 + step
						lr.SetTraceID(traceIDFromTree(newTreeID))
						lr.SetSpanID(spanIDFromPair(newTreeID, step))
						ts := generatedEventTime(baseTime, newSeq)
						lr.SetTimestamp(pcommon.NewTimestampFromTime(ts))
						lr.SetObservedTimestamp(pcommon.NewTimestampFromTime(ts.Add(time.Millisecond)))
						if upstreamInsertID {
							lr.Attributes().PutStr("logging.googleapis.com/insertId", fmt.Sprintf("edge-%016x", newSeq))
						}
						continue
					}
				}
				var seq uint64
				switch {
				case lr.TraceID().IsEmpty():
					origSeq, ok := extractGeneratedAccessLogSeq(lr, baseNano)
					switch {
					case ok:
						seq = (origSeq % accessStride) + treeDelta
					case unmatchedTraceless > 0:
						seq = nextFallback
						nextFallback++
					case fallbackSeq != nil:
						seq = fallbackSeq.Add(1)
					default:
						seq = 1
					}
				case fallbackSeq != nil:
					seq = fallbackSeq.Add(1)
				default:
					seq = 1
				}
				ts := generatedEventTime(baseTime, seq)
				lr.SetTimestamp(pcommon.NewTimestampFromTime(ts))
				lr.SetObservedTimestamp(pcommon.NewTimestampFromTime(ts.Add(time.Millisecond)))
				if upstreamInsertID {
					lr.Attributes().PutStr("logging.googleapis.com/insertId", fmt.Sprintf("edge-%016x", seq))
				}
			}
		}
	}
}

func stampExemplarsTreeEpoch(exs pmetric.ExemplarSlice, baseTime time.Time, treeStride, treeDelta uint64) (newSeq uint64, matched bool) {
	for e := 0; e < exs.Len(); e++ {
		ex := exs.At(e)
		if origTreeID, step, ok := parseGeneratedTreeAndStep(ex.TraceID(), ex.SpanID()); ok {
			nt := (origTreeID % treeStride) + treeDelta
			seq := nt*4 + step
			ts := generatedEventTime(baseTime, seq)
			ex.SetTraceID(traceIDFromTree(nt))
			ex.SetSpanID(spanIDFromPair(nt, step))
			ex.SetTimestamp(pcommon.NewTimestampFromTime(ts))
			if !matched {
				newSeq = seq
				matched = true
			}
		}
	}
	return newSeq, matched
}

func stampMetricsTreeEpoch(md pmetric.Metrics, baseTime time.Time, treeStride, treeDelta uint64, fallbackSeq *atomic.Uint64) {
	if md.DataPointCount() == 0 {
		return
	}
	if treeStride == 0 {
		treeStride = 7
	}
	nextSeq := func() uint64 {
		if fallbackSeq != nil {
			return fallbackSeq.Add(1)
		}
		return 1
	}
	rms := md.ResourceMetrics()
	for i := 0; i < rms.Len(); i++ {
		sms := rms.At(i).ScopeMetrics()
		for j := 0; j < sms.Len(); j++ {
			ms := sms.At(j).Metrics()
			for k := 0; k < ms.Len(); k++ {
				m := ms.At(k)
				switch m.Type() {
				case pmetric.MetricTypeGauge:
					dps := m.Gauge().DataPoints()
					for p := 0; p < dps.Len(); p++ {
						dp := dps.At(p)
						seq, ok := stampExemplarsTreeEpoch(dp.Exemplars(), baseTime, treeStride, treeDelta)
						ts := generatedEventTime(baseTime, seq)
						if !ok {
							seq = nextSeq()
							ts = generatedEventTime(baseTime, seq)
							stampExemplarSliceTimestamp(dp.Exemplars(), ts)
						}
						dp.SetStartTimestamp(pcommon.NewTimestampFromTime(ts.Add(-10 * time.Second)))
						dp.SetTimestamp(pcommon.NewTimestampFromTime(ts))
					}
				case pmetric.MetricTypeSum:
					dps := m.Sum().DataPoints()
					for p := 0; p < dps.Len(); p++ {
						dp := dps.At(p)
						seq, ok := stampExemplarsTreeEpoch(dp.Exemplars(), baseTime, treeStride, treeDelta)
						ts := generatedEventTime(baseTime, seq)
						if !ok {
							seq = nextSeq()
							ts = generatedEventTime(baseTime, seq)
							stampExemplarSliceTimestamp(dp.Exemplars(), ts)
						}
						dp.SetStartTimestamp(pcommon.NewTimestampFromTime(ts.Add(-10 * time.Second)))
						dp.SetTimestamp(pcommon.NewTimestampFromTime(ts))
					}
				case pmetric.MetricTypeHistogram:
					dps := m.Histogram().DataPoints()
					for p := 0; p < dps.Len(); p++ {
						dp := dps.At(p)
						seq, ok := stampExemplarsTreeEpoch(dp.Exemplars(), baseTime, treeStride, treeDelta)
						ts := generatedEventTime(baseTime, seq)
						if !ok {
							seq = nextSeq()
							ts = generatedEventTime(baseTime, seq)
							stampExemplarSliceTimestamp(dp.Exemplars(), ts)
						}
						dp.SetStartTimestamp(pcommon.NewTimestampFromTime(ts.Add(-10 * time.Second)))
						dp.SetTimestamp(pcommon.NewTimestampFromTime(ts))
					}
				case pmetric.MetricTypeExponentialHistogram:
					dps := m.ExponentialHistogram().DataPoints()
					for p := 0; p < dps.Len(); p++ {
						dp := dps.At(p)
						seq, ok := stampExemplarsTreeEpoch(dp.Exemplars(), baseTime, treeStride, treeDelta)
						ts := generatedEventTime(baseTime, seq)
						if !ok {
							seq = nextSeq()
							ts = generatedEventTime(baseTime, seq)
							stampExemplarSliceTimestamp(dp.Exemplars(), ts)
						}
						dp.SetStartTimestamp(pcommon.NewTimestampFromTime(ts.Add(-10 * time.Second)))
						dp.SetTimestamp(pcommon.NewTimestampFromTime(ts))
					}
				case pmetric.MetricTypeSummary:
					dps := m.Summary().DataPoints()
					for p := 0; p < dps.Len(); p++ {
						dp := dps.At(p)
						seq := nextSeq()
						ts := generatedEventTime(baseTime, seq)
						dp.SetStartTimestamp(pcommon.NewTimestampFromTime(ts.Add(-10 * time.Second)))
						dp.SetTimestamp(pcommon.NewTimestampFromTime(ts))
					}
				case pmetric.MetricTypeEmpty:
				}
			}
		}
	}
}
