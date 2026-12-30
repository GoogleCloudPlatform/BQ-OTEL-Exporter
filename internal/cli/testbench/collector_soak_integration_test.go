// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/collector/config/configopaque"
	"go.opentelemetry.io/collector/confmap"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/plog/plogotlp"
	bigqueryapi "google.golang.org/api/bigquery/v2"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"gopkg.in/yaml.v3"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/testbench/diagredact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

func TestCollectorIntegrationFakeModeIsolatesCollectorDiagnostics(t *testing.T) {
	t.Parallel()
	collectorBin := findCollectorDistBinary(t)

	var (
		mu           sync.Mutex
		externalHits int
		hitPaths     []string
	)
	telemetrySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		externalHits++
		hitPaths = append(hitPaths, r.URL.Path)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer telemetrySrv.Close()

	tmpDir := t.TempDir()
	logOutPath := filepath.Join(tmpDir, "operator_internal.log")
	errOutPath := filepath.Join(tmpDir, "operator_internal_err.log")
	cfgPath := filepath.Join(tmpDir, "collector-telemetry-isolation.yaml")
	rawYAML := fmt.Sprintf(`
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  batch:
    send_batch_size: 4
    timeout: 20ms
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  extensions: [health_check]
  telemetry:
    logs:
      level: info
      output_paths: [%[2]q]
      error_output_paths: [%[3]q]
      processors:
        - simple:
            exporter:
              otlp:
                protocol: http/protobuf
                endpoint: %[1]s/v1/logs
    traces:
      level: normal
      processors:
        - simple:
            exporter:
              otlp:
                protocol: http/protobuf
                endpoint: %[1]s/v1/traces
    metrics:
      level: detailed
      readers:
        - periodic:
            interval: 50
            exporter:
              otlp:
                protocol: http/protobuf
                endpoint: %[1]s/v1/metrics
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
`, telemetrySrv.URL, logOutPath, errOutPath)
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	fakeSrv := bqfake.NewServer(t)
	fakeSrv.SetDiscardRows(false)

	cfg := RunnerConfig{
		Mode:               ModeCollector,
		CollectorAllowLive: false,
		CollectorBin:       collectorBin,
		CollectorConfig:    cfgPath,
		Signals:            []string{"logs"},
		WorkloadProfile:    WorkloadProfileAccessLogs,
		Workers:            1,
		BatchSize:          4,
		maxBatches:         1,
		Duration:           5 * time.Second,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
	if hardErr != nil || softErr != nil {
		t.Fatalf("runCollectorSingleSignalWithFake hard=%v soft=%v", hardErr, softErr)
	}
	if res.DeliveredRows != 4 || res.RecordsSubmitted != 4 || res.Telemetry.AcknowledgedRows != 4 {
		t.Fatalf("unexpected delivery/telemetry: delivered=%d submitted=%d acked=%d, want 4/4/4",
			res.DeliveredRows, res.RecordsSubmitted, res.Telemetry.AcknowledgedRows)
	}
	if lossErr := checkSignalResultLossless(cfg, "logs", res, softErr); lossErr != nil {
		t.Fatalf("checkSignalResultLossless unexpected error: %v", lossErr)
	}
	mu.Lock()
	gotHits := externalHits
	gotPaths := slices.Clone(hitPaths)
	mu.Unlock()
	if gotHits != 0 {
		t.Fatalf("fake mode leaked %d internal collector telemetry requests to external server (paths=%v)", gotHits, gotPaths)
	}
	for _, p := range []string{logOutPath, errOutPath} {
		if _, statErr := os.Stat(p); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("expected operator telemetry log file %q not to be written in fake mode, stat err=%v", p, statErr)
		}
	}
}

func TestCollectorIntegrationMissingLogReplayObservedTimeAndSubstitutionFailsLossless(t *testing.T) {
	collectorBin := findCollectorDistBinary(t)

	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(LogsTableSchema): %v", err)
	}
	obsFieldNum := findProtoFieldNumber(t, logEnc.Descriptor(), "observed_time_unix_nano")

	cfgPath := filepath.Join(t.TempDir(), "collector-reconcile.yaml")
	rawYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  batch:
    send_batch_size: 4
    timeout: 50ms
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      table: otel_logs
      synthesize_insert_id: true
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	t.Run("ObservedTimeReplay", func(t *testing.T) {
		prevMin := collectorMinDrainTimeout
		collectorMinDrainTimeout = 300 * time.Millisecond
		t.Cleanup(func() { collectorMinDrainTimeout = prevMin })

		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(true)
		var (
			hookMu    sync.Mutex
			seenFirst []byte
			seenCount int
			replaced  bool
		)
		fakeSrv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
			if table != "otel_logs" || len(serialized) == 0 {
				return serialized
			}
			hookMu.Lock()
			defer hookMu.Unlock()
			if seenFirst == nil {
				seenFirst = slices.Clone(serialized[0])
			}
			nextCount := seenCount + len(serialized)
			if !replaced && nextCount >= 4 {
				idx := 4 - seenCount - 1
				mut := slices.Clone(serialized)
				mut[idx] = bumpProtoVarintField(t, seenFirst, obsFieldNum, 1_000_000)
				replaced = true
				seenCount = nextCount
				return mut
			}
			seenCount = nextCount
			return serialized
		})

		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    collectorBin,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			WorkloadProfile: WorkloadProfileAccessLogs,
			Workers:         1,
			BatchSize:       4,
			maxBatches:      1,
			Duration:        5 * time.Second,
			CallTimeout:     300 * time.Millisecond,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr == nil {
			t.Fatal("runCollectorSingleSignalWithFake(ObservedTimeReplay) hardErr = nil, want drain/lossless failure")
		}
		if res.RecordsSubmitted != 4 || res.Telemetry.AcknowledgedRows != 4 {
			t.Fatalf("submitted=%d acked=%d, want 4/4", res.RecordsSubmitted, res.Telemetry.AcknowledgedRows)
		}
		if !res.UniqueDeliveryVerified || res.DeliveredRows != 3 || res.Telemetry.ReplayedRows != 1 {
			t.Fatalf("verified=%v delivered=%d replayed=%d, want true/3/1",
				res.UniqueDeliveryVerified, res.DeliveredRows, res.Telemetry.ReplayedRows)
		}
		if res.MissingRows != 1 || res.UnexpectedRows != 0 {
			t.Fatalf("missing=%d unexpected=%d, want 1/0", res.MissingRows, res.UnexpectedRows)
		}
		lossErr := checkSignalResultLossless(cfg, "logs", res, softErr)
		if lossErr == nil || !strings.Contains(lossErr.Error(), "delivered=3") || !strings.Contains(lossErr.Error(), "replayed=1") || !strings.Contains(lossErr.Error(), "missing=1") {
			t.Fatalf("checkSignalResultLossless = %v, want delivered=3, replayed=1, missing=1", lossErr)
		}
	})

	t.Run("RowSubstitution", func(t *testing.T) {
		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(true)
		rogueRow := encodeRogueSubstitutionLogRow(t, logEnc, "id1:0000000000000000")
		var (
			hookMu    sync.Mutex
			seenCount int
			replaced  bool
		)
		fakeSrv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
			if table != "otel_logs" || len(serialized) == 0 {
				return serialized
			}
			hookMu.Lock()
			defer hookMu.Unlock()
			nextCount := seenCount + len(serialized)
			if !replaced && nextCount >= 4 {
				idx := 4 - seenCount - 1
				mut := slices.Clone(serialized)
				mut[idx] = rogueRow
				replaced = true
				seenCount = nextCount
				return mut
			}
			seenCount = nextCount
			return serialized
		})

		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    collectorBin,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			WorkloadProfile: WorkloadProfileAccessLogs,
			Workers:         1,
			BatchSize:       4,
			maxBatches:      1,
			Duration:        5 * time.Second,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil {
			t.Fatalf("runCollectorSingleSignalWithFake hardErr = %v, want nil", hardErr)
		}
		if res.RecordsSubmitted != 4 || res.Telemetry.AcknowledgedRows != 4 || res.DeliveredRows != 4 || res.Telemetry.ReplayedRows != 0 {
			t.Fatalf("submitted=%d acked=%d delivered=%d replayed=%d, want 4/4/4/0",
				res.RecordsSubmitted, res.Telemetry.AcknowledgedRows, res.DeliveredRows, res.Telemetry.ReplayedRows)
		}
		if res.MissingRows != 1 || res.UnexpectedRows != 1 {
			t.Fatalf("missing=%d unexpected=%d, want 1/1", res.MissingRows, res.UnexpectedRows)
		}
		lossErr := checkSignalResultLossless(cfg, "logs", res, softErr)
		if lossErr == nil || !strings.Contains(lossErr.Error(), "missing=1") || !strings.Contains(lossErr.Error(), "unexpected=1") {
			t.Fatalf("checkSignalResultLossless = %v, want missing=1, unexpected=1", lossErr)
		}
	})
}

func TestCollectorIntegrationNonIdentityAttributeUpsertKeepsReconciliationActive(t *testing.T) {
	collectorBin := findCollectorDistBinary(t)

	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(LogsTableSchema): %v", err)
	}

	cfgPath := filepath.Join(t.TempDir(), "collector-non-identity-upsert.yaml")
	rawYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  attributes/bench_label:
    actions:
      - key: benchmark.label
        value: bench-tag
        action: upsert
  batch:
    send_batch_size: 4
    timeout: 50ms
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      table: otel_logs
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [attributes/bench_label, batch]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	t.Run("CleanDelivery", func(t *testing.T) {
		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(false)

		cfg := RunnerConfig{
			Mode:             ModeCollector,
			CollectorBin:     collectorBin,
			CollectorConfig:  cfgPath,
			Signals:          []string{"logs"},
			WorkloadProfile:  WorkloadProfileAccessLogs,
			Workers:          1,
			BatchSize:        4,
			maxBatches:       1,
			Duration:         5 * time.Second,
			UpstreamInsertID: true,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil || softErr != nil {
			t.Fatalf("runCollectorSingleSignalWithFake hard=%v soft=%v", hardErr, softErr)
		}
		if !res.UniqueDeliveryVerified || res.DeliveredRows != 4 || res.RecordsSubmitted != 4 {
			t.Fatalf("verified=%v delivered=%d submitted=%d, want true/4/4",
				res.UniqueDeliveryVerified, res.DeliveredRows, res.RecordsSubmitted)
		}
		if res.MissingRows != 0 || res.UnexpectedRows != 0 {
			t.Fatalf("missing=%d unexpected=%d, want 0/0", res.MissingRows, res.UnexpectedRows)
		}
		if lossErr := checkSignalResultLossless(cfg, "logs", res, softErr); lossErr != nil {
			t.Fatalf("checkSignalResultLossless unexpected error: %v", lossErr)
		}
	})

	t.Run("DropPlusRogueSubstitutionFailsLossless", func(t *testing.T) {
		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(true)
		rogueRow := encodeRogueSubstitutionLogRow(t, logEnc, "rogue-subst-99")
		var (
			hookMu    sync.Mutex
			seenCount int
			replaced  bool
		)
		fakeSrv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
			if table != "otel_logs" || len(serialized) == 0 {
				return serialized
			}
			hookMu.Lock()
			defer hookMu.Unlock()
			nextCount := seenCount + len(serialized)
			if !replaced && nextCount >= 4 {
				idx := 4 - seenCount - 1
				mut := slices.Clone(serialized)
				mut[idx] = rogueRow
				replaced = true
				seenCount = nextCount
				return mut
			}
			seenCount = nextCount
			return serialized
		})

		cfg := RunnerConfig{
			Mode:             ModeCollector,
			CollectorBin:     collectorBin,
			CollectorConfig:  cfgPath,
			Signals:          []string{"logs"},
			WorkloadProfile:  WorkloadProfileAccessLogs,
			Workers:          1,
			BatchSize:        4,
			maxBatches:       1,
			Duration:         5 * time.Second,
			UpstreamInsertID: true,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil {
			t.Fatalf("runCollectorSingleSignalWithFake hardErr = %v, want nil", hardErr)
		}
		if !res.UniqueDeliveryVerified || res.DeliveredRows != 4 || res.RecordsSubmitted != 4 {
			t.Fatalf("verified=%v delivered=%d submitted=%d, want true/4/4",
				res.UniqueDeliveryVerified, res.DeliveredRows, res.RecordsSubmitted)
		}
		if res.MissingRows != 1 || res.UnexpectedRows != 1 {
			t.Fatalf("missing=%d unexpected=%d, want 1/1", res.MissingRows, res.UnexpectedRows)
		}
		lossErr := checkSignalResultLossless(cfg, "logs", res, softErr)
		if lossErr == nil || !strings.Contains(lossErr.Error(), "missing=1") || !strings.Contains(lossErr.Error(), "unexpected=1") {
			t.Fatalf("checkSignalResultLossless = %v, want missing=1, unexpected=1", lossErr)
		}
	})
}

func TestCollectorPipelineIdentityEffectAndSanitizeDiagnostics(t *testing.T) {
	t.Parallel()
	t.Run("PipelineIdentityEffectClassification", func(t *testing.T) {
		for _, tc := range []struct {
			name         string
			signal       string
			yamlBody     string
			logNameAttr  string
			insertIDAttr string
			wantAlters   bool
			wantModifies bool
		}{
			{
				name: "non_identity_upsert_insert_update_delete_hash_convert_with_include_exclude",
				yamlBody: `
processors:
  resource/tag:
    include:
      match_type: strict
      attributes:
        - key: deployment.environment
          value: prod
    attributes:
      - key: service.namespace
        value: checkout
        action: upsert
      - key: legacy.tag
        action: delete
  attributes/bench:
    exclude:
      match_type: regexp
      services: ["ignored.*"]
    actions:
      - key: benchmark.label
        value: bench-tag
        action: upsert
      - key: http.route
        action: insert
        value: /v1/health
      - key: request.id
        action: update
        from_attribute: corr.id
      - key: user.email
        action: hash
      - pattern: ^custom\.num\..*
        action: convert
        converted_type: string
  transform/non_id:
    log_statements:
      - context: log
        statements:
          - set(attributes["bench.tag"], "enabled")
          - delete_key(attributes, "tmp.scratch")
          - delete_matching_keys(attributes, "^debug\\.")
  batch: {}
service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [resource/tag, attributes/bench, transform/non_id, batch]
      exporters: [bigquery]
`,
				wantAlters:   false,
				wantModifies: true,
			},
			{
				name: "extract_action_fails_closed",
				yamlBody: `
processors:
  attributes/extract:
    actions:
      - key: body.raw
        pattern: ^(?P<extracted_field>.+)$
        action: extract
  batch: {}
service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [attributes/extract, batch]
      exporters: [bigquery]
`,
				wantAlters:   true,
				wantModifies: true,
			},
			{
				name: "missing_key_and_pattern_fails_closed",
				yamlBody: `
processors:
  attributes/no_target:
    actions:
      - action: delete
        value: stray
  batch: {}
service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [attributes/no_target, batch]
      exporters: [bigquery]
`,
				wantAlters:   true,
				wantModifies: true,
			},
			{
				name:         "custom_log_name_attribute_mutation_detected",
				logNameAttr:  "custom.log_name",
				insertIDAttr: "custom.insert_id",
				yamlBody: `
processors:
  attributes/custom_log:
    actions:
      - key: custom.log_name
        value: override
        action: upsert
  batch: {}
service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [attributes/custom_log, batch]
      exporters: [bigquery]
`,
				wantAlters:   true,
				wantModifies: true,
			},
			{
				name: "transform_touching_service_name_fails_closed",
				yamlBody: `
processors:
  transform/res:
    log_statements:
      - context: resource
        statements:
          - set(attributes["service.name"], "spoofed")
  batch: {}
service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [transform/res, batch]
      exporters: [bigquery]
`,
				wantAlters:   true,
				wantModifies: true,
			},
			{
				name: "transform_nested_set_fails_closed",
				yamlBody: `
processors:
  transform/nested:
    log_statements:
      - context: log
        statements:
          - set(attributes["safe"], set(attributes["log.iostream"], "stderr"))
`,
				wantAlters:   true,
				wantModifies: true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var doc map[string]any
				if err := yaml.Unmarshal([]byte(tc.yamlBody), &doc); err != nil {
					t.Fatalf("yaml.Unmarshal: %v", err)
				}
				procMap, _ := doc["processors"].(map[string]any)
				var procIDs []string
				for id := range procMap {
					procIDs = append(procIDs, id)
				}
				sig := tc.signal
				if sig == "" {
					sig = "logs"
				}
				got := collectorPipelineIdentityEffect(sig, procIDs, procMap, tc.logNameAttr, tc.insertIDAttr)
				if got.altersIdentityKeys != tc.wantAlters || got.modifiesNonIdentityAttrs != tc.wantModifies {
					t.Fatalf("collectorPipelineIdentityEffect = %+v, want alters=%v modifies=%v",
						got, tc.wantAlters, tc.wantModifies)
				}
			})
		}
	})

	t.Run("PipelineIdentityEffectSimulation", func(t *testing.T) {
		hvYAML, err := os.ReadFile(resolveCollectorConfigPath(filepath.Join("example", "otel-collector-high-volume-logs.yaml")))
		if err != nil {
			t.Fatalf("read high-volume logs example: %v", err)
		}
		var hvDoc map[string]any
		if err := yaml.Unmarshal(hvYAML, &hvDoc); err != nil {
			t.Fatalf("yaml.Unmarshal(hv): %v", err)
		}
		hvProcMap, _ := hvDoc["processors"].(map[string]any)
		hvPipe := hvDoc["service"].(map[string]any)["pipelines"].(map[string]any)["logs"].(map[string]any)
		hvProcIDs, err := extractYAMLStringSlice(hvPipe["processors"])
		if err != nil {
			t.Fatalf("extractYAMLStringSlice(hv): %v", err)
		}
		hvImpact := collectorPipelineIdentityEffect("logs", hvProcIDs, hvProcMap, "", "")
		if hvImpact.altersIdentityKeys || !hvImpact.modifiesNonIdentityAttrs || !hvImpact.canSimulate || len(hvImpact.ops) != 9 {
			t.Fatalf("high-volume logs impact = %+v (len(ops)=%d), want alters=false modifies=true canSimulate=true ops=9",
				hvImpact, len(hvImpact.ops))
		}

		for _, tc := range []struct {
			name        string
			yamlBody    string
			wantSim     bool
			wantOpCount int
		}{
			{
				name: "deterministic_scalar_ops_simulatable",
				yamlBody: `
processors:
  resource/add:
    attributes:
      - key: deploy.env
        value: staging
        action: insert
  attributes/tag:
    actions:
      - key: bench.label
        value: smoke
        action: upsert
      - key: bench.existing
        value: updated
        action: update
  transform/set:
    log_statements:
      - context: log
        statements:
          - set(attributes["ottl.tag"], "v1")
  batch: {}
service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [resource/add, attributes/tag, transform/set, batch]
      exporters: [bigquery]
`,
				wantSim:     true,
				wantOpCount: 4,
			},
			{
				name: "hash_action_unsimulatable",
				yamlBody: `
processors:
  attributes/hash:
    actions:
      - key: user.email
        action: hash
service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [attributes/hash]
      exporters: [bigquery]
`,
				wantSim:     false,
				wantOpCount: 0,
			},
			{
				name: "include_filter_unsimulatable",
				yamlBody: `
processors:
  attributes/filtered:
    include:
      match_type: strict
      attributes:
        - key: deployment.environment
          value: prod
    actions:
      - key: bench.label
        value: prod
        action: upsert
service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [attributes/filtered]
      exporters: [bigquery]
`,
				wantSim:     false,
				wantOpCount: 0,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var doc map[string]any
				if err := yaml.Unmarshal([]byte(tc.yamlBody), &doc); err != nil {
					t.Fatalf("yaml.Unmarshal: %v", err)
				}
				procMap, _ := doc["processors"].(map[string]any)
				pipe := doc["service"].(map[string]any)["pipelines"].(map[string]any)["logs"].(map[string]any)
				procIDs, _ := extractYAMLStringSlice(pipe["processors"])
				got := collectorPipelineIdentityEffect("logs", procIDs, procMap, "", "")
				if got.altersIdentityKeys || !got.modifiesNonIdentityAttrs || got.canSimulate != tc.wantSim || len(got.ops) != tc.wantOpCount {
					t.Fatalf("impact = %+v (len(ops)=%d), want alters=false modifies=true canSimulate=%v ops=%d",
						got, len(got.ops), tc.wantSim, tc.wantOpCount)
				}
			})
		}

		envMap := map[string]string{
			"BENCH_REVIEW_REGION": "west",
			"BENCH_SHARDS":        "42",
			"BENCH_ID_KEY":        "service.name",
			"BENCH_EMPTY":         "",
		}
		lookupEnv := func(k string) (string, bool) {
			v, ok := envMap[k]
			return v, ok
		}

		t.Run("env_expanded_values_and_escaped_dollar_simulate_accurately", func(t *testing.T) {
			const yamlBody = `
processors:
  attributes/env:
    actions:
      - key: benchmark.region
        value: ${env:BENCH_REVIEW_REGION}
        action: upsert
      - key: benchmark.shards
        value: ${env:BENCH_SHARDS}
        action: upsert
      - key: benchmark.fallback
        value: ${env:BENCH_UNSET:-east}
        action: insert
      - key: benchmark.cost
        value: $$10
        action: upsert
      - key: benchmark.bare_region
        value: ${BENCH_REVIEW_REGION}
        action: upsert
      - key: benchmark.nested_fallback
        value: ${env:BENCH_UNSET:-${env:BENCH_REVIEW_REGION}}
        action: upsert
      - key: benchmark.nested_shards
        value: ${env:BENCH_UNSET:-${BENCH_SHARDS}}
        action: upsert
  transform/env:
    log_statements:
      - context: log
        statements:
          - set(attributes["ottl.region"], "${env:BENCH_REVIEW_REGION}")
          - set(attributes["ottl.bare_region"], "${BENCH_REVIEW_REGION}")
service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [attributes/env, transform/env]
      exporters: [bigquery]
`
			var doc map[string]any
			if err := yaml.Unmarshal([]byte(yamlBody), &doc); err != nil {
				t.Fatalf("yaml.Unmarshal: %v", err)
			}
			procMap, _ := doc["processors"].(map[string]any)
			pipe := doc["service"].(map[string]any)["pipelines"].(map[string]any)["logs"].(map[string]any)
			procIDs, _ := extractYAMLStringSlice(pipe["processors"])
			got := collectorPipelineIdentityEffectWithLookup("logs", procIDs, procMap, "", "", lookupEnv)
			if got.altersIdentityKeys || !got.modifiesNonIdentityAttrs || !got.canSimulate || len(got.ops) != 9 {
				t.Fatalf("impact = %+v (len(ops)=%d), want alters=false modifies=true canSimulate=true ops=9",
					got, len(got.ops))
			}
			if got.ops[0].value != "west" || got.ops[1].value != int(42) || got.ops[2].value != "east" ||
				got.ops[3].value != "$10" || got.ops[4].value != "west" || got.ops[5].value != "west" ||
				got.ops[6].value != int(42) || got.ops[7].value != "west" || got.ops[8].value != "west" {
				t.Fatalf("unexpected resolved op values: %#v", got.ops)
			}
		})

		for _, tc := range []struct {
			name         string
			yamlBody     string
			wantAltersID bool
		}{
			{
				name: "env_expanded_key_resolving_to_service_name_alters_identity",
				yamlBody: `
processors:
  resource/env_id:
    attributes:
      - key: ${env:BENCH_ID_KEY}
        value: spoofed
        action: upsert
service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [resource/env_id]
      exporters: [bigquery]
`,
				wantAltersID: true,
			},
			{
				name: "file_scheme_fails_closed",
				yamlBody: `
processors:
  attributes/file:
    actions:
      - key: benchmark.region
        value: ${file:/tmp/region.txt}
        action: upsert
service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [attributes/file]
      exporters: [bigquery]
`,
			},
			{
				name: "bare_var_default_without_env_scheme_fails_closed",
				yamlBody: `
processors:
  attributes/bare_default:
    actions:
      - key: benchmark.region
        value: ${BENCH_UNSET:-fallback}
        action: upsert
service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [attributes/bare_default]
      exporters: [bigquery]
`,
			},
			{
				name: "empty_standalone_env_var_fails_closed",
				yamlBody: `
processors:
  attributes/empty:
    actions:
      - key: benchmark.region
        value: ${env:BENCH_EMPTY}
        action: upsert
service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [attributes/empty]
      exporters: [bigquery]
`,
			},
			{
				name: "ottl_file_scheme_fails_closed",
				yamlBody: `
processors:
  transform/file:
    log_statements:
      - context: log
        statements:
          - set(attributes["ottl.region"], "${file:/tmp/region.txt}")
service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [transform/file]
      exporters: [bigquery]
`,
				wantAltersID: true,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var doc map[string]any
				if err := yaml.Unmarshal([]byte(tc.yamlBody), &doc); err != nil {
					t.Fatalf("yaml.Unmarshal: %v", err)
				}
				procMap, _ := doc["processors"].(map[string]any)
				pipe := doc["service"].(map[string]any)["pipelines"].(map[string]any)["logs"].(map[string]any)
				procIDs, _ := extractYAMLStringSlice(pipe["processors"])
				got := collectorPipelineIdentityEffectWithLookup("logs", procIDs, procMap, "", "", lookupEnv)
				if got.altersIdentityKeys != tc.wantAltersID || !got.modifiesNonIdentityAttrs || got.canSimulate || len(got.ops) != 0 {
					t.Fatalf("impact = %+v (len(ops)=%d), want alters=%v modifies=true canSimulate=false ops=0",
						got, len(got.ops), tc.wantAltersID)
				}
			})
		}

		for _, badVal := range []any{"${env:UNCLOSED", "${env:${BENCH_REVIEW_REGION}}", "${yaml:x}", "${env:BENCH_EMPTY}", "${BENCH_UNSET:-fallback}", "${env:UNSET:-${env:UNCLOSED}"} {
			if gotVal, ok := resolveCollectorConfmapActionValue(badVal, lookupEnv); ok {
				t.Fatalf("resolveCollectorConfmapActionValue(%#v) = (%#v, true), want ok=false", badVal, gotVal)
			}
		}
	})

	t.Run("SanitizeCollectorDiagnosticsUnitAndErrorPaths", func(t *testing.T) {
		pastedCreds := `{"type":"service_account","private_key":"-----BEGIN PRIVATE KEY-----\nSECRET_PEM_BODY\n-----END PRIVATE KEY-----\n","client_email":"sa-secret@proj.iam.gserviceaccount.com"}`
		unsupportedJSON := `{"type":"SECRET_CUSTOM_CRED_TYPE","client_secret":"SECRET_CLIENT_VAL","refresh_token":"SECRET_REFRESH_VAL"}`
		creds := bigqueryexporter.CredentialsConfig{
			File:                      pastedCreds,
			JSON:                      configopaque.String(unsupportedJSON),
			ImpersonateServiceAccount: "impersonated-secret@proj.iam.gserviceaccount.com",
		}

		var diag diagredact.BoundedDiagBuffer
		diag.SetCredentialRedactions(creds, "/var/run/secrets/extra-adc-creds.json")
		rawLog := strings.Join([]string{
			`{"level":"error","msg":"start failed","error":"reading credentials file: open ` + strings.ReplaceAll(strings.ReplaceAll(pastedCreds, `"`, `\"`), "\n", `\\n`) + `: no such file or directory"}`,
			`Error: loading credentials file "/tmp/secret-sa-file.json": credentials file "/tmp/secret-sa-file.json" has unsupported type "SECRET_FALLBACK_TYPE"`,
			`CreateFile ` + pastedCreds + `: The filename, directory name, or volume label syntax is incorrect.`,
			`Authorization: Bearer tok_test_bearer_marker_123456`,
			`impersonate=impersonated-secret@proj.iam.gserviceaccount.com client_secret=SECRET_CLIENT_VAL`,
			`benign: listen tcp 127.0.0.1:4317: bind: address already in use (otel_logs)`,
		}, "\n")
		_, _ = diag.Write([]byte(rawLog))

		clean := diag.String()
		for _, forbidden := range []string{
			"SECRET_PEM_BODY",
			"PRIVATE KEY",
			"sa-secret@proj.iam.gserviceaccount.com",
			"SECRET_CUSTOM_CRED_TYPE",
			"SECRET_CLIENT_VAL",
			"SECRET_REFRESH_VAL",
			"impersonated-secret@proj.iam.gserviceaccount.com",
			"SECRET_FALLBACK_TYPE",
			"/tmp/secret-sa-file.json",
			"tok_test_bearer_marker_123456",
		} {
			if strings.Contains(clean, forbidden) {
				t.Fatalf("sanitized diag leaked %q:\n%s", forbidden, clean)
			}
		}
		for _, wantKept := range []string{
			"[REDACTED]",
			"no such file or directory",
			"The filename, directory name, or volume label syntax is incorrect.",
			"listen tcp 127.0.0.1:4317: bind: address already in use (otel_logs)",
		} {
			if !strings.Contains(clean, wantKept) {
				t.Fatalf("sanitized diag dropped expected diagnostic substring %q:\n%s", wantKept, clean)
			}
		}

		// Verify all error wrappers (startup, readiness exit, drain, shutdown) propagate sanitized diag only.
		exitErr := formatCollectorExitErr("collector exited before becoming ready", errors.New("exit status 1"), &diag)
		drainErr := formatCollectorExitErr("collector exited during pipeline drain", errors.New("exit status 1"), &diag)
		doneCh := make(chan struct{})
		close(doneCh)
		fakeWaitErr := errors.New("exit status 2")
		readyExitErr := waitCollectorReady(t.Context(), doneCh, &fakeWaitErr, &diag, "127.0.0.1:1", "/ready", "", "127.0.0.1:1", false)
		_, shutdownErr := finalizeCollectorShutdown(nil, doneCh, &fakeWaitErr, nil, &diag)
		for name, gotErr := range map[string]error{
			"formatCollectorExitErr_ready": exitErr,
			"formatCollectorExitErr_drain": drainErr,
			"waitCollectorReady":           readyExitErr,
			"finalizeCollectorShutdown":    shutdownErr,
		} {
			if gotErr == nil {
				t.Fatalf("%s returned nil error", name)
			}
			msg := gotErr.Error()
			for _, forbidden := range []string{"SECRET_PEM_BODY", "SECRET_CUSTOM_CRED_TYPE", "tok_test_bearer_marker_123456"} {
				if strings.Contains(msg, forbidden) {
					t.Fatalf("%s leaked %q in error:\n%s", name, forbidden, msg)
				}
			}
		}
	})

	t.Run("EndpointURLAndAdminURLRedaction", func(t *testing.T) {
		ep := bigqueryexporter.EndpointConfig{
			URL:      "https://epuser:secret_ep_pass@write-private.example.test:443/v2?k=ab&token=secret_ep_tok",
			AdminURL: "https://aduser:secret_admin_pass@admin-private.example.test:8443/bigquery/v2?x=12&sig=secret_admin_sig",
		}
		extracted := diagredact.CollectEndpointURLSecrets(ep)
		for _, want := range []string{
			ep.URL,
			ep.AdminURL,
			"epuser",
			"secret_ep_pass",
			"secret_ep_tok",
			"aduser",
			"secret_admin_pass",
			"secret_admin_sig",
		} {
			if !slices.Contains(extracted, want) {
				t.Fatalf("diagredact.CollectEndpointURLSecrets missing %q in %v", want, extracted)
			}
		}
		for _, trivial := range []string{"ab", "12"} {
			if slices.Contains(extracted, trivial) {
				t.Fatalf("diagredact.CollectEndpointURLSecrets should skip <4-char query value %q: %v", trivial, extracted)
			}
		}

		var diag diagredact.BoundedDiagBuffer
		diag.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{}, extracted...)
		rawLines := strings.Join([]string{
			fmt.Sprintf(`{"level":"error","msg":"metadata request failed","admin_url":%q}`, ep.AdminURL),
			fmt.Sprintf(`dial tcp failed url=%s pass=secret_admin_pass sig=secret_admin_sig ep_pass=secret_ep_pass ep_tok=secret_ep_tok`, ep.URL),
			`benign line keeps ab and 12 intact`,
		}, "\n")
		_, _ = diag.Write([]byte(rawLines))
		clean := diag.String()
		for _, forbidden := range []string{
			ep.AdminURL,
			ep.URL,
			"admin-private.example.test",
			"write-private.example.test",
			"aduser",
			"secret_admin_pass",
			"secret_admin_sig",
			"epuser",
			"secret_ep_pass",
			"secret_ep_tok",
		} {
			if strings.Contains(clean, forbidden) {
				t.Fatalf("sanitized diag leaked %q:\n%s", forbidden, clean)
			}
		}
		if !strings.Contains(clean, "benign line keeps ab and 12 intact") {
			t.Fatalf("sanitized diag corrupted short benign text:\n%s", clean)
		}
	})

	t.Run("BoundedDiagBufferBoundaryTruncationAndOverlongLines", func(t *testing.T) {
		const secret25 = "MYSECRET_VAL_BOUNDARY_25"
		// Verify zero substrings (>=8 chars) of secret25 leak at 64 KiB boundaries.
		assertNoSecretFragments := func(t *testing.T, label, text, secret string) {
			t.Helper()
			if strings.Contains(text, secret[:8]) || strings.Contains(text, secret[len(secret)-8:]) || strings.Contains(text, secret) {
				t.Fatalf("%s leaked secret fragment from %q:\n%s", label, secret, text)
			}
		}

		// 1 & 2. Straddle the 64 KiB diagredact.MaxDiagBytes boundary right through the middle of secret25,
		// both single-write and chunked writes.
		fillLine := strings.Repeat("b", 127) + "\n" // 128 bytes/line
		// 511*128 + 83 = 65,491 bytes; prefix `{"level":"error","client_secret":"` (34B) reaches 65,525,
		// so secret25 (24B) spans bytes 65,525..65,549 and sanitized line overflows 65,536 cleanly.
		fillBlock := strings.Repeat(fillLine, 511) + strings.Repeat("c", 82) + "\n"
		secretLine := fmt.Sprintf(`{"level":"error","client_secret":"%s","msg":"fail"}`+"\n", secret25)

		for _, chunkSize := range []int{0, 13, 1} {
			var buf diagredact.BoundedDiagBuffer
			payload := fillBlock + secretLine
			if chunkSize <= 0 {
				_, _ = buf.Write([]byte(payload))
			} else {
				for off := 0; off < len(payload); off += chunkSize {
					end := min(len(payload), off+chunkSize)
					_, _ = buf.Write([]byte(payload[off:end]))
				}
			}
			got := buf.String()
			assertNoSecretFragments(t, fmt.Sprintf("chunkSize=%d", chunkSize), got, secret25)
			if !strings.Contains(got, "[diagnostics truncated]") {
				t.Fatalf("chunkSize=%d expected [diagnostics truncated], tail=%q", chunkSize, got[max(0, len(got)-80):])
			}
			exitMsg := formatCollectorExitErr("collector exited", errors.New("exit status 1"), &buf).Error()
			assertNoSecretFragments(t, fmt.Sprintf("formatExit chunkSize=%d", chunkSize), exitMsg, secret25)
		}

		// 3. Overlong line (>256 KiB) with secret near 64 KiB boundary drops cleanly and preserves following short lines.
		var overBuf diagredact.BoundedDiagBuffer
		overlongPrefix := strings.Repeat("x", 65500)
		overlongSecret := "OVERLONG_LINE_SECRET_64K_MARKER"
		overlongRest := strings.Repeat("y", diagredact.MaxPendingDiagLineBytes) + "\n"
		afterLine := fmt.Sprintf(`{"level":"info","client_secret":"%s","msg":"after_overlong"}`+"\n", "AFTER_OVERLONG_SECRET_999")
		_, _ = overBuf.Write([]byte(overlongPrefix + `"client_secret":"` + overlongSecret + `"` + overlongRest + afterLine))
		overClean := overBuf.String()
		assertNoSecretFragments(t, "overlong_line", overClean, overlongSecret)
		if strings.Contains(overClean, "AFTER_OVERLONG_SECRET_999") {
			t.Fatalf("subsequent line leaked AFTER_OVERLONG_SECRET_999:\n%s", overClean)
		}
		if !strings.Contains(overClean, "[overlong diagnostic line omitted]") || !strings.Contains(overClean, "after_overlong") {
			t.Fatalf("expected omitted marker and retained subsequent sanitized line, got:\n%s", overClean)
		}

		// 4. Unfinished JSON secret line without closing quote at EOF is still redacted.
		var unclosedBuf diagredact.BoundedDiagBuffer
		unclosedSecret := "UNCLOSED_SECRET_EOF_25"
		_, _ = unclosedBuf.Write([]byte(`{"level":"error","client_secret":"` + unclosedSecret))
		unclosedClean := unclosedBuf.String()
		assertNoSecretFragments(t, "unclosed_eof", unclosedClean, unclosedSecret)
		if !strings.Contains(unclosedClean, "[REDACTED]") {
			t.Fatalf("expected [REDACTED] on unclosed EOF secret line, got %q", unclosedClean)
		}
	})

	t.Run("BoundedDiagBufferMultilinePEMPrivateKeyRedaction", func(t *testing.T) {
		const pemSentinel = "SENTINEL_PEM_KEY_BODY_987654321"
		makePEMBlock := func(label, sep string) string {
			return strings.Join([]string{
				"-----BEGIN " + label + "-----",
				"MIIEowIBAAKCAQEA000000000000000000000000000000",
				pemSentinel + "_LINE2",
				"zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
				"-----END " + label + "-----",
			}, sep)
		}

		for _, tc := range []struct {
			name        string
			payload     string
			chunkSize   int
			wantPresent []string
		}{
			{
				name:        "single_write_lf_private_key",
				payload:     "error: failed loading key:\n" + makePEMBlock("PRIVATE KEY", "\n") + "\npost_end_diagnostic_ok\n",
				wantPresent: []string{"error: failed loading key:", "[REDACTED_PRIVATE_KEY]", "post_end_diagnostic_ok"},
			},
			{
				name:        "single_write_crlf_rsa_private_key",
				payload:     "startup err:\r\n" + makePEMBlock("RSA PRIVATE KEY", "\r\n") + "\r\npost_end_crlf_ok\r\n",
				wantPresent: []string{"startup err:", "[REDACTED_PRIVATE_KEY]", "post_end_crlf_ok"},
			},
			{
				name:        "chunk_1byte_ec_private_key",
				payload:     "before_ec\n" + makePEMBlock("EC PRIVATE KEY", "\n") + " trailing_same_line_ok\nafter_ec_ok\n",
				chunkSize:   1,
				wantPresent: []string{"before_ec", "[REDACTED_PRIVATE_KEY]", "trailing_same_line_ok", "after_ec_ok"},
			},
			{
				name:        "chunk_7byte_multiple_keys",
				payload:     "k1\n" + makePEMBlock("PRIVATE KEY", "\n") + "\nmid_ok\n" + makePEMBlock("RSA PRIVATE KEY", "\n") + "\ntail_ok\n",
				chunkSize:   7,
				wantPresent: []string{"k1", "[REDACTED_PRIVATE_KEY]", "mid_ok", "tail_ok"},
			},
			{
				name:        "truncated_eof_no_end_delimiter",
				payload:     "eof_err\n-----BEGIN PRIVATE KEY-----\nMIIE_HEADER\n" + pemSentinel + "_UNCLOSED\nno_end_on_final_line",
				chunkSize:   5,
				wantPresent: []string{"eof_err", "[REDACTED_PRIVATE_KEY]"},
			},
			{
				name: "straddling_64kib_cap",
				payload: strings.Repeat(strings.Repeat("p", 127)+"\n", 511) +
					strings.Repeat("q", 90) + "\n" +
					makePEMBlock("PRIVATE KEY", "\n") + "\npost_trunc_should_drop\n",
				chunkSize:   13,
				wantPresent: []string{"[diagnostics truncated]"},
			},
			{
				name: "overlong_line_256kib_with_pem_block",
				payload: "before_overlong\n" +
					"-----BEGIN RSA PRIVATE KEY-----" +
					strings.Repeat("a", 65500) + pemSentinel + strings.Repeat("z", diagredact.MaxPendingDiagLineBytes) +
					"-----END RSA PRIVATE KEY-----\n" +
					"after_overlong_pem_ok\n",
				chunkSize:   4096,
				wantPresent: []string{"before_overlong", "[REDACTED_PRIVATE_KEY]", "[overlong diagnostic line omitted]", "after_overlong_pem_ok"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var buf diagredact.BoundedDiagBuffer
				if tc.chunkSize <= 0 {
					_, _ = buf.Write([]byte(tc.payload))
				} else {
					for off := 0; off < len(tc.payload); off += tc.chunkSize {
						end := min(len(tc.payload), off+tc.chunkSize)
						_, _ = buf.Write([]byte(tc.payload[off:end]))
					}
				}
				got1 := buf.String()
				got2 := buf.String()
				if got1 != got2 {
					t.Fatalf("String() is not idempotent:\ngot1=%q\ngot2=%q", got1, got2)
				}
				for _, forbidden := range []string{pemSentinel, "MIIEowIBAAKCAQEA", "MIIE_HEADER", "no_end_on_final_line", "PRIVATE KEY", "zzzzzzzz"} {
					if strings.Contains(got1, forbidden) {
						t.Fatalf("diagnostic output leaked %q:\n%s", forbidden, got1)
					}
				}
				for _, want := range tc.wantPresent {
					if !strings.Contains(got1, want) {
						t.Fatalf("diagnostic output missing %q:\n%s", want, got1)
					}
				}
				exitErr := formatCollectorExitErr("collector exited", errors.New("exit status 1"), &buf).Error()
				if strings.Contains(exitErr, pemSentinel) || strings.Contains(exitErr, "PRIVATE KEY") {
					t.Fatalf("formatCollectorExitErr leaked sentinel or header:\n%s", exitErr)
				}
			})
		}

		t.Run("SetCredentialRedactionsCachesFileAndTruncatedWriteShortCircuits", func(t *testing.T) {
			credPath := filepath.Join(t.TempDir(), "cached-sa.json")
			const (
				cachedKeyID = "cached-key-id-4411"
				cachedEmail = "cached-sa@proj.iam.gserviceaccount.com"
				cachedPEM   = "-----BEGIN PRIVATE KEY-----\nCACHED_SA_KEY_BODY_7788\n-----END PRIVATE KEY-----\n"
			)
			credPayload, err := json.Marshal(map[string]string{
				"type":           "service_account",
				"project_id":     "proj",
				"private_key_id": cachedKeyID,
				"private_key":    cachedPEM,
				"client_email":   cachedEmail,
			})
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			if err := os.WriteFile(credPath, credPayload, 0o600); err != nil {
				t.Fatalf("write creds: %v", err)
			}

			var cachedBuf diagredact.BoundedDiagBuffer
			cachedBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{File: credPath})
			// Remove the credentials file before any diagnostic line is written;
			// per-child cached secrets must still redact every field.
			if err := os.Remove(credPath); err != nil {
				t.Fatalf("remove creds: %v", err)
			}

			_, _ = cachedBuf.Write([]byte("auth failed for " + cachedEmail + " key_id=" + cachedKeyID + "\n"))
			gotCached := cachedBuf.String()
			for _, forbidden := range []string{credPath, cachedEmail, cachedKeyID, "CACHED_SA_KEY_BODY_7788"} {
				if strings.Contains(gotCached, forbidden) {
					t.Fatalf("cached sanitizer leaked %q after file removal:\n%s", forbidden, gotCached)
				}
			}

			// Truncated buffer short-circuits subsequent writes cleanly without parsing/updating state.
			var truncBuf diagredact.BoundedDiagBuffer
			truncBuf.SetCredentialRedactions(bigqueryexporter.CredentialsConfig{
				ImpersonateServiceAccount: "post-trunc@proj.iam.gserviceaccount.com",
			})
			fill := strings.Repeat(strings.Repeat("x", 127)+"\n", 513) // 65,664 B > diagredact.MaxDiagBytes
			if n, wErr := truncBuf.Write([]byte(fill)); wErr != nil || n != len(fill) {
				t.Fatalf("fill Write = (%d, %v), want (%d, nil)", n, wErr, len(fill))
			}

			postTruncPayload := []byte("-----BEGIN PRIVATE KEY-----\nPOST_TRUNC_SECRET_PEM\npost-trunc@proj.iam.gserviceaccount.com")
			if n, wErr := truncBuf.Write(postTruncPayload); wErr != nil || n != len(postTruncPayload) {
				t.Fatalf("post-trunc Write = (%d, %v), want (%d, nil)", n, wErr, len(postTruncPayload))
			}
			gotTrunc := truncBuf.String()
			if !strings.HasSuffix(gotTrunc, "[diagnostics truncated]") || strings.Contains(gotTrunc, "POST_TRUNC_SECRET_PEM") || strings.Contains(gotTrunc, "post-trunc@proj.iam.gserviceaccount.com") {
				t.Fatalf("unexpected truncated diag output: %q", gotTrunc[max(0, len(gotTrunc)-120):])
			}
		})
	})

	t.Run("RealCollectorStartupFailuresNeverLeakCredentialInputs", func(t *testing.T) {
		collectorBin := findCollectorDistBinary(t)

		t.Run("PastedJSONInCredentialsFile", func(t *testing.T) {
			pastedJSON := `{"type":"service_account","private_key":"SECRET_LIVE_KEY_MARKER"}`
			cfgPath := filepath.Join(t.TempDir(), "collector-pasted-creds-file.yaml")
			rawYAML := fmt.Sprintf(`
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: live-sanitize-test-proj
    dataset: otel_bench
    location: US
    endpoint:
      url: 127.0.0.1:19999
      admin_url: http://127.0.0.1:19999/bigquery/v2/
      insecure: true
    credentials:
      file: %q
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`, pastedJSON)
			if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			cfg := RunnerConfig{
				Mode:               ModeCollector,
				CollectorAllowLive: true,
				CollectorBin:       collectorBin,
				CollectorConfig:    cfgPath,
				ProjectID:          "live-sanitize-test-proj",
				DatasetID:          "otel_bench",
				Location:           "US",
				Signals:            []string{"logs"},
				Workers:            1,
				BatchSize:          2,
				Duration:           2 * time.Second,
			}
			if err := cfg.Normalize(); err != nil {
				t.Fatalf("Normalize: %v", err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			_, _, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", nil)
			if hardErr == nil {
				t.Fatal("expected collector startup failure for pasted JSON in credentials.file, got nil")
			}
			msg := hardErr.Error()
			for _, forbidden := range []string{"SECRET_LIVE_KEY_MARKER", "private_key", pastedJSON} {
				if strings.Contains(msg, forbidden) {
					t.Fatalf("collector startup error leaked %q:\n%s", forbidden, msg)
				}
			}
		})

		t.Run("UnsupportedCredentialsJSONType", func(t *testing.T) {
			badCredJSON := `{"type":"SECRET_UNSUPPORTED_TYPE_MARKER","client_secret":"SECRET_CLIENT_MARKER"}`
			cfgPath := filepath.Join(t.TempDir(), "collector-unsupported-creds-json.yaml")
			rawYAML := fmt.Sprintf(`
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: live-sanitize-test-proj
    dataset: otel_bench
    location: US
    endpoint:
      url: 127.0.0.1:19999
      admin_url: http://127.0.0.1:19999/bigquery/v2/
      insecure: true
    credentials:
      json: %q
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`, badCredJSON)
			if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			cfg := RunnerConfig{
				Mode:               ModeCollector,
				CollectorAllowLive: true,
				CollectorBin:       collectorBin,
				CollectorConfig:    cfgPath,
				ProjectID:          "live-sanitize-test-proj",
				DatasetID:          "otel_bench",
				Location:           "US",
				Signals:            []string{"logs"},
				Workers:            1,
				BatchSize:          2,
				Duration:           2 * time.Second,
			}
			if err := cfg.Normalize(); err != nil {
				t.Fatalf("Normalize: %v", err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			_, _, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", nil)
			if hardErr == nil {
				t.Fatal("expected collector startup failure for unsupported credentials.json type, got nil")
			}
			msg := hardErr.Error()
			for _, forbidden := range []string{"SECRET_UNSUPPORTED_TYPE_MARKER", "SECRET_CLIENT_MARKER", badCredJSON} {
				if strings.Contains(msg, forbidden) {
					t.Fatalf("collector startup error leaked %q:\n%s", forbidden, msg)
				}
			}
		})
	})
}

func TestCollectorIntegrationNullInsertIDOccurrenceCounting(t *testing.T) {
	collectorBin := findCollectorDistBinary(t)

	cfgPath := filepath.Join(t.TempDir(), "collector-null-insert-id.yaml")
	rawYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  batch:
    send_batch_size: 4
    timeout: 50ms
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      table: otel_logs
      synthesize_insert_id: false
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	t.Run("CleanDelivery", func(t *testing.T) {
		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(false)

		cfg := RunnerConfig{
			Mode:             ModeCollector,
			CollectorBin:     collectorBin,
			CollectorConfig:  cfgPath,
			Signals:          []string{"logs"},
			WorkloadProfile:  WorkloadProfileAccessLogs,
			Workers:          1,
			BatchSize:        4,
			maxBatches:       1,
			Duration:         5 * time.Second,
			UpstreamInsertID: false,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil || softErr != nil {
			t.Fatalf("runCollectorSingleSignalWithFake hard=%v soft=%v", hardErr, softErr)
		}
		if !res.UniqueDeliveryVerified || res.DeliveredRows != 4 || res.Telemetry.ReplayedRows != 0 {
			t.Fatalf("verified=%v delivered=%d replayed=%d, want true/4/0",
				res.UniqueDeliveryVerified, res.DeliveredRows, res.Telemetry.ReplayedRows)
		}
		if res.MissingRows != 0 || res.UnexpectedRows != 0 {
			t.Fatalf("missing=%d unexpected=%d, want 0/0", res.MissingRows, res.UnexpectedRows)
		}
		if lossErr := checkSignalResultLossless(cfg, "logs", res, softErr); lossErr != nil {
			t.Fatalf("checkSignalResultLossless unexpected error: %v", lossErr)
		}
	})

	t.Run("ExtraReplayNotCollapsed", func(t *testing.T) {
		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(true)
		var (
			hookMu    sync.Mutex
			seenFirst []byte
			seenCount int
			appended  bool
		)
		fakeSrv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
			if table != "otel_logs" || len(serialized) == 0 {
				return serialized
			}
			hookMu.Lock()
			defer hookMu.Unlock()
			if seenFirst == nil {
				seenFirst = slices.Clone(serialized[0])
			}
			nextCount := seenCount + len(serialized)
			if !appended && nextCount >= 4 {
				appended = true
				seenCount = nextCount
				return append(slices.Clone(serialized), slices.Clone(seenFirst))
			}
			seenCount = nextCount
			return serialized
		})

		cfg := RunnerConfig{
			Mode:             ModeCollector,
			CollectorBin:     collectorBin,
			CollectorConfig:  cfgPath,
			Signals:          []string{"logs"},
			WorkloadProfile:  WorkloadProfileAccessLogs,
			Workers:          1,
			BatchSize:        4,
			maxBatches:       1,
			Duration:         5 * time.Second,
			UpstreamInsertID: false,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil {
			t.Fatalf("runCollectorSingleSignalWithFake hardErr = %v, want nil", hardErr)
		}
		if res.DeliveredRows != 5 || res.Telemetry.ReplayedRows != 0 {
			t.Fatalf("delivered=%d replayed=%d, want 5/0", res.DeliveredRows, res.Telemetry.ReplayedRows)
		}
		if res.MissingRows != 0 || res.UnexpectedRows != 1 {
			t.Fatalf("missing=%d unexpected=%d, want 0/1", res.MissingRows, res.UnexpectedRows)
		}
		lossErr := checkSignalResultLossless(cfg, "logs", res, softErr)
		if lossErr == nil || !strings.Contains(lossErr.Error(), "delivered=5") || !strings.Contains(lossErr.Error(), "unexpected=1") {
			t.Fatalf("checkSignalResultLossless = %v, want delivered=5 and unexpected=1", lossErr)
		}
	})

	t.Run("ReplacedByReplayFailsLossless", func(t *testing.T) {
		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(true)
		var (
			hookMu    sync.Mutex
			seenFirst []byte
			seenCount int
			replaced  bool
		)
		fakeSrv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
			if table != "otel_logs" || len(serialized) == 0 {
				return serialized
			}
			hookMu.Lock()
			defer hookMu.Unlock()
			if seenFirst == nil {
				seenFirst = slices.Clone(serialized[0])
			}
			nextCount := seenCount + len(serialized)
			if !replaced && nextCount >= 4 {
				idx := 4 - seenCount - 1
				mut := slices.Clone(serialized)
				mut[idx] = slices.Clone(seenFirst)
				replaced = true
				seenCount = nextCount
				return mut
			}
			seenCount = nextCount
			return serialized
		})

		cfg := RunnerConfig{
			Mode:             ModeCollector,
			CollectorBin:     collectorBin,
			CollectorConfig:  cfgPath,
			Signals:          []string{"logs"},
			WorkloadProfile:  WorkloadProfileAccessLogs,
			Workers:          1,
			BatchSize:        4,
			maxBatches:       1,
			Duration:         5 * time.Second,
			UpstreamInsertID: false,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil {
			t.Fatalf("runCollectorSingleSignalWithFake hardErr = %v, want nil", hardErr)
		}
		if res.DeliveredRows != 4 || res.Telemetry.ReplayedRows != 0 {
			t.Fatalf("delivered=%d replayed=%d, want 4/0", res.DeliveredRows, res.Telemetry.ReplayedRows)
		}
		if res.MissingRows != 1 || res.UnexpectedRows != 1 {
			t.Fatalf("missing=%d unexpected=%d, want 1/1", res.MissingRows, res.UnexpectedRows)
		}
		lossErr := checkSignalResultLossless(cfg, "logs", res, softErr)
		if lossErr == nil || !strings.Contains(lossErr.Error(), "missing=1") || !strings.Contains(lossErr.Error(), "unexpected=1") {
			t.Fatalf("checkSignalResultLossless = %v, want missing=1, unexpected=1", lossErr)
		}
	})
}

func TestCollectorIntegrationMutatedInsertIDOrFingerprintFailsLossless(t *testing.T) {
	collectorBin := findCollectorDistBinary(t)

	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(LogsTableSchema): %v", err)
	}
	insertIDFieldNum := findProtoFieldNumber(t, logEnc.Descriptor(), "insert_id")

	metricEnc, err := protoenc.New(schema.MetricsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(MetricsTableSchema): %v", err)
	}
	fpFieldNum := findProtoFieldNumber(t, metricEnc.Descriptor(), "point_fingerprint")

	cfgPath := filepath.Join(t.TempDir(), "collector-mutated-tags.yaml")
	rawYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  batch:
    send_batch_size: 4
    timeout: 50ms
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      table: otel_logs
      synthesize_insert_id: true
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
    metrics:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	for _, redaction := range []bool{false, true} {
		t.Run(fmt.Sprintf("MutatedSynthesizedInsertID_redaction=%t", redaction), func(t *testing.T) {
			fakeSrv := bqfake.NewServer(t)
			fakeSrv.SetDiscardRows(true)
			var (
				hookMu    sync.Mutex
				seenCount int
				mutated   bool
			)
			fakeSrv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
				if table != "otel_logs" || len(serialized) == 0 {
					return serialized
				}
				hookMu.Lock()
				defer hookMu.Unlock()
				nextCount := seenCount + len(serialized)
				if !mutated && nextCount >= 4 {
					idx := 4 - seenCount - 1
					mut := slices.Clone(serialized)
					mut[idx] = mutateProtoStringField(t, serialized[idx], insertIDFieldNum, flipLastTagChar)
					mutated = true
					seenCount = nextCount
					return mut
				}
				seenCount = nextCount
				return serialized
			})

			cfg := RunnerConfig{
				Mode:             ModeCollector,
				CollectorBin:     collectorBin,
				CollectorConfig:  cfgPath,
				Signals:          []string{"logs"},
				WorkloadProfile:  WorkloadProfileAccessLogs,
				Workers:          1,
				BatchSize:        4,
				maxBatches:       1,
				Duration:         5 * time.Second,
				Redaction:        redaction,
				UpstreamInsertID: false,
			}
			if err := cfg.Normalize(); err != nil {
				t.Fatalf("Normalize: %v", err)
			}

			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
			if hardErr != nil {
				t.Fatalf("runCollectorSingleSignalWithFake hardErr = %v, want nil", hardErr)
			}
			if !res.UniqueDeliveryVerified || res.DeliveredRows != 4 {
				t.Fatalf("verified=%v delivered=%d, want true/4", res.UniqueDeliveryVerified, res.DeliveredRows)
			}
			if res.MissingRows != 1 || res.UnexpectedRows != 1 {
				t.Fatalf("missing=%d unexpected=%d, want 1/1", res.MissingRows, res.UnexpectedRows)
			}
			lossErr := checkSignalResultLossless(cfg, "logs", res, softErr)
			if lossErr == nil || !strings.Contains(lossErr.Error(), "missing=1") || !strings.Contains(lossErr.Error(), "unexpected=1") {
				t.Fatalf("checkSignalResultLossless = %v, want missing=1, unexpected=1", lossErr)
			}
		})

		t.Run(fmt.Sprintf("MutatedMetricPointFingerprint_redaction=%t", redaction), func(t *testing.T) {
			fakeSrv := bqfake.NewServer(t)
			fakeSrv.SetDiscardRows(true)
			var (
				hookMu    sync.Mutex
				seenCount int
				mutated   bool
			)
			fakeSrv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
				if table != "otel_metrics" || len(serialized) == 0 {
					return serialized
				}
				hookMu.Lock()
				defer hookMu.Unlock()
				nextCount := seenCount + len(serialized)
				if !mutated && nextCount >= 4 {
					idx := 4 - seenCount - 1
					mut := slices.Clone(serialized)
					mut[idx] = mutateProtoStringField(t, serialized[idx], fpFieldNum, flipLastTagChar)
					mutated = true
					seenCount = nextCount
					return mut
				}
				seenCount = nextCount
				return serialized
			})

			cfg := RunnerConfig{
				Mode:            ModeCollector,
				CollectorBin:    collectorBin,
				CollectorConfig: cfgPath,
				Signals:         []string{"metrics"},
				Workers:         1,
				BatchSize:       4,
				maxBatches:      1,
				Duration:        5 * time.Second,
				Redaction:       redaction,
			}
			if err := cfg.Normalize(); err != nil {
				t.Fatalf("Normalize: %v", err)
			}

			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "metrics", fakeSrv)
			if hardErr != nil {
				t.Fatalf("runCollectorSingleSignalWithFake hardErr = %v, want nil", hardErr)
			}
			if !res.UniqueDeliveryVerified || res.DeliveredRows != 4 {
				t.Fatalf("verified=%v delivered=%d, want true/4", res.UniqueDeliveryVerified, res.DeliveredRows)
			}
			if res.MissingRows != 1 || res.UnexpectedRows != 1 {
				t.Fatalf("missing=%d unexpected=%d, want 1/1", res.MissingRows, res.UnexpectedRows)
			}
			lossErr := checkSignalResultLossless(cfg, "metrics", res, softErr)
			if lossErr == nil || !strings.Contains(lossErr.Error(), "missing=1") || !strings.Contains(lossErr.Error(), "unexpected=1") {
				t.Fatalf("checkSignalResultLossless = %v, want missing=1, unexpected=1", lossErr)
			}
		})
	}
}

func TestCollectorIntegrationCustomLogNameAttributeSucceedsWithoutSaturation(t *testing.T) {
	collectorBin := findCollectorDistBinary(t)

	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(LogsTableSchema): %v", err)
	}
	logNameFieldNum := findProtoFieldNumber(t, logEnc.Descriptor(), "log_name")

	cfgPath := filepath.Join(t.TempDir(), "collector-custom-log-name.yaml")
	rawYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  batch:
    send_batch_size: 4
    timeout: 50ms
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      table: otel_logs
      log_name_attribute: event.name
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	t.Run("CleanDelivery", func(t *testing.T) {
		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(false)

		cfg := RunnerConfig{
			Mode:             ModeCollector,
			CollectorBin:     collectorBin,
			CollectorConfig:  cfgPath,
			Signals:          []string{"logs"},
			WorkloadProfile:  WorkloadProfileGenAIMixed,
			Workers:          1,
			BatchSize:        4,
			maxBatches:       1,
			Duration:         5 * time.Second,
			UpstreamInsertID: false,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil || softErr != nil {
			t.Fatalf("runCollectorSingleSignalWithFake hard=%v soft=%v", hardErr, softErr)
		}
		if !res.UniqueDeliveryVerified || res.DeliveredRows != 4 {
			t.Fatalf("verified=%v delivered=%d, want true/4", res.UniqueDeliveryVerified, res.DeliveredRows)
		}
		if res.MissingRows != 0 || res.UnexpectedRows != 0 {
			t.Fatalf("missing=%d unexpected=%d, want 0/0", res.MissingRows, res.UnexpectedRows)
		}
		if lossErr := checkSignalResultLossless(cfg, "logs", res, softErr); lossErr != nil {
			t.Fatalf("checkSignalResultLossless unexpected error: %v", lossErr)
		}
	})

	t.Run("MutatedLogNameFailsLossless", func(t *testing.T) {
		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(true)
		var (
			hookMu    sync.Mutex
			seenCount int
			mutated   bool
		)
		fakeSrv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
			if table != "otel_logs" || len(serialized) == 0 {
				return serialized
			}
			hookMu.Lock()
			defer hookMu.Unlock()
			nextCount := seenCount + len(serialized)
			if !mutated && nextCount >= 4 {
				idx := 4 - seenCount - 1
				mut := slices.Clone(serialized)
				mut[idx] = mutateProtoStringField(t, serialized[idx], logNameFieldNum, func(s string) string {
					return s + "-mutated"
				})
				mutated = true
				seenCount = nextCount
				return mut
			}
			seenCount = nextCount
			return serialized
		})

		cfg := RunnerConfig{
			Mode:             ModeCollector,
			CollectorBin:     collectorBin,
			CollectorConfig:  cfgPath,
			Signals:          []string{"logs"},
			WorkloadProfile:  WorkloadProfileGenAIMixed,
			Workers:          1,
			BatchSize:        4,
			maxBatches:       1,
			Duration:         5 * time.Second,
			UpstreamInsertID: false,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil {
			t.Fatalf("runCollectorSingleSignalWithFake hardErr = %v, want nil", hardErr)
		}
		if res.MissingRows != 1 || res.UnexpectedRows != 1 {
			t.Fatalf("missing=%d unexpected=%d, want 1/1", res.MissingRows, res.UnexpectedRows)
		}
		lossErr := checkSignalResultLossless(cfg, "logs", res, softErr)
		if lossErr == nil || !strings.Contains(lossErr.Error(), "missing=1") || !strings.Contains(lossErr.Error(), "unexpected=1") {
			t.Fatalf("checkSignalResultLossless = %v, want missing=1, unexpected=1", lossErr)
		}
	})
}

func TestCollectorIntegrationTrimmingPipelineVerifiesSynthesizedInsertIDs(t *testing.T) {
	collectorBin := findCollectorDistBinary(t)
	hvCfgPath := resolveCollectorConfigPath(filepath.Join("example", "otel-collector-high-volume-logs.yaml"))

	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(LogsTableSchema): %v", err)
	}
	insertIDFieldNum := findProtoFieldNumber(t, logEnc.Descriptor(), "insert_id")

	t.Run("CleanDelivery", func(t *testing.T) {
		t.Setenv("BQ_PROJECT", "orig-proj")
		t.Setenv("BQ_DATASET", "orig_ds")
		t.Setenv("BQ_LOCATION", "US")

		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(false)

		cfg := RunnerConfig{
			Mode:             ModeCollector,
			CollectorBin:     collectorBin,
			CollectorConfig:  hvCfgPath,
			Signals:          []string{"logs"},
			WorkloadProfile:  WorkloadProfileAccessLogs,
			Workers:          1,
			BatchSize:        4,
			maxBatches:       1,
			Duration:         10 * time.Second,
			UpstreamInsertID: false,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil || softErr != nil {
			t.Fatalf("runCollectorSingleSignalWithFake hard=%v soft=%v", hardErr, softErr)
		}
		if !res.UniqueDeliveryVerified || res.DeliveredRows != 4 || res.MissingRows != 0 || res.UnexpectedRows != 0 {
			t.Fatalf("verified=%v delivered=%d missing=%d unexpected=%d, want true/4/0/0",
				res.UniqueDeliveryVerified, res.DeliveredRows, res.MissingRows, res.UnexpectedRows)
		}
		if lossErr := checkSignalResultLossless(cfg, "logs", res, softErr); lossErr != nil {
			t.Fatalf("checkSignalResultLossless unexpected error: %v", lossErr)
		}
	})

	t.Run("SubstitutedSameWellFormedInsertIDFailsLossless", func(t *testing.T) {
		t.Setenv("BQ_PROJECT", "orig-proj")
		t.Setenv("BQ_DATASET", "orig_ds")
		t.Setenv("BQ_LOCATION", "US")

		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(true)
		fakeSrv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
			if table != "otel_logs" || len(serialized) == 0 {
				return serialized
			}
			mut := make([][]byte, len(serialized))
			for i, raw := range serialized {
				mut[i] = mutateProtoStringField(t, raw, insertIDFieldNum, func(string) string {
					return "id1:0000000000000000"
				})
			}
			return mut
		})

		cfg := RunnerConfig{
			Mode:             ModeCollector,
			CollectorBin:     collectorBin,
			CollectorConfig:  hvCfgPath,
			Signals:          []string{"logs"},
			WorkloadProfile:  WorkloadProfileAccessLogs,
			Workers:          1,
			BatchSize:        4,
			maxBatches:       1,
			Duration:         10 * time.Second,
			UpstreamInsertID: false,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil {
			t.Fatalf("runCollectorSingleSignalWithFake hardErr = %v, want nil", hardErr)
		}
		if res.MissingRows != 4 || res.UnexpectedRows != 4 {
			t.Fatalf("missing=%d unexpected=%d, want 4/4", res.MissingRows, res.UnexpectedRows)
		}
		lossErr := checkSignalResultLossless(cfg, "logs", res, softErr)
		if lossErr == nil || !strings.Contains(lossErr.Error(), "missing=4") || !strings.Contains(lossErr.Error(), "unexpected=4") {
			t.Fatalf("checkSignalResultLossless = %v, want missing=4 and unexpected=4", lossErr)
		}
	})

	t.Run("UnsimulatableProcessorReportsVerificationUnavailable", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "collector-hash-unsimulatable.yaml")
		rawYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  attributes/hash_non_id:
    actions:
      - key: benchmark.label
        action: hash
  batch:
    send_batch_size: 4
    timeout: 50ms
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      table: otel_logs
      synthesize_insert_id: true
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [attributes/hash_non_id, batch]
      exporters: [bigquery]
`
		if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}

		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(false)

		cfg := RunnerConfig{
			Mode:             ModeCollector,
			CollectorBin:     collectorBin,
			CollectorConfig:  cfgPath,
			Signals:          []string{"logs"},
			WorkloadProfile:  WorkloadProfileAccessLogs,
			Workers:          1,
			BatchSize:        4,
			maxBatches:       1,
			Duration:         5 * time.Second,
			UpstreamInsertID: false,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil || softErr != nil {
			t.Fatalf("runCollectorSingleSignalWithFake hard=%v soft=%v", hardErr, softErr)
		}
		if res.DeliveredRows != 4 || res.UniqueDeliveryVerified {
			t.Fatalf("delivered=%d uniqueDeliveryVerified=%v, want 4/false when derived insert_id cannot be predicted",
				res.DeliveredRows, res.UniqueDeliveryVerified)
		}
	})
}

func TestCollectorIntegrationRedactingServiceNamePreservesSpanReconciliation(t *testing.T) {
	t.Parallel()
	collectorBin := findCollectorDistBinary(t)

	cfgPath := filepath.Join(t.TempDir(), "collector-redact-service-name-traces.yaml")
	rawYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  batch:
    send_batch_size: 4
    timeout: 50ms
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    redaction:
      enabled: true
      blocked_keys: ["service.name"]
service:
  extensions: [health_check]
  pipelines:
    traces:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	fakeSrv := bqfake.NewServer(t)
	fakeSrv.SetDiscardRows(false)

	cfg := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    collectorBin,
		CollectorConfig: cfgPath,
		Signals:         []string{"traces"},
		Workers:         1,
		BatchSize:       4,
		maxBatches:      1,
		Duration:        5 * time.Second,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "traces", fakeSrv)
	if hardErr != nil || softErr != nil {
		t.Fatalf("runCollectorSingleSignalWithFake hard=%v soft=%v", hardErr, softErr)
	}
	if !res.UniqueDeliveryVerified || res.DeliveredRows != 4 || res.MissingRows != 0 || res.UnexpectedRows != 0 {
		t.Fatalf("verified=%v delivered=%d missing=%d unexpected=%d, want true/4/0/0",
			res.UniqueDeliveryVerified, res.DeliveredRows, res.MissingRows, res.UnexpectedRows)
	}
	if lossErr := checkSignalResultLossless(cfg, "traces", res, softErr); lossErr != nil {
		t.Fatalf("checkSignalResultLossless unexpected error: %v", lossErr)
	}
	rows := fakeSrv.Rows("otel_spans")
	if len(rows) != 4 {
		t.Fatalf("len(otel_spans rows) = %d, want 4", len(rows))
	}
	for i, r := range rows {
		if svc, _ := r["service_name"].(string); svc != "[REDACTED]" {
			t.Fatalf("span row[%d] service_name = %q, want [REDACTED]", i, svc)
		}
	}
}

func TestCollectorIntegrationEnvExpandedProcessorValueReconciles(t *testing.T) {
	collectorBin := findCollectorDistBinary(t)

	t.Run("EnvExpandedAttributeUpsertPassesLossless", func(t *testing.T) {
		t.Setenv("BENCH_REVIEW_REGION", "west")
		t.Setenv("BENCH_REVIEW_COUNT", "7")

		cfgPath := filepath.Join(t.TempDir(), "collector-env-upsert.yaml")
		rawYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  attributes/env_tag:
    actions:
      - key: benchmark.region
        value: ${env:BENCH_REVIEW_REGION}
        action: upsert
      - key: benchmark.count
        value: ${env:BENCH_REVIEW_COUNT}
        action: upsert
  batch:
    send_batch_size: 4
    timeout: 50ms
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      table: otel_logs
      synthesize_insert_id: true
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [attributes/env_tag, batch]
      exporters: [bigquery]
`
		if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}

		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(false)

		cfg := RunnerConfig{
			Mode:             ModeCollector,
			CollectorBin:     collectorBin,
			CollectorConfig:  cfgPath,
			Signals:          []string{"logs"},
			WorkloadProfile:  WorkloadProfileAccessLogs,
			Workers:          1,
			BatchSize:        4,
			maxBatches:       1,
			Duration:         5 * time.Second,
			UpstreamInsertID: false,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil || softErr != nil {
			t.Fatalf("runCollectorSingleSignalWithFake hard=%v soft=%v", hardErr, softErr)
		}
		if !res.UniqueDeliveryVerified || res.DeliveredRows != 4 || res.MissingRows != 0 || res.UnexpectedRows != 0 {
			t.Fatalf("verified=%v delivered=%d missing=%d unexpected=%d, want true/4/0/0",
				res.UniqueDeliveryVerified, res.DeliveredRows, res.MissingRows, res.UnexpectedRows)
		}
		if lossErr := checkSignalResultLossless(cfg, "logs", res, softErr); lossErr != nil {
			t.Fatalf("checkSignalResultLossless unexpected error: %v", lossErr)
		}
		rows := fakeSrv.Rows("otel_logs")
		if len(rows) != 4 {
			t.Fatalf("len(otel_logs rows) = %d, want 4", len(rows))
		}
		for i, r := range rows {
			attrsJSON, _ := r["attributes"].(string)
			var attrs map[string]any
			if err := json.Unmarshal([]byte(attrsJSON), &attrs); err != nil {
				t.Fatalf("row[%d] invalid attributes JSON %q: %v", i, attrsJSON, err)
			}
			if attrs["benchmark.region"] != "west" || attrs["benchmark.count"] != "7" {
				t.Fatalf("row[%d] attributes = %v (%T), want benchmark.region=west benchmark.count=\"7\"", i, attrs, attrs["benchmark.count"])
			}
		}
	})

	t.Run("UnmodelableConfmapValueReportsVerificationUnavailable", func(t *testing.T) {
		tmpDir := t.TempDir()
		regionFile := filepath.Join(tmpDir, "region.txt")
		if err := os.WriteFile(regionFile, []byte("west"), 0o600); err != nil {
			t.Fatalf("write region file: %v", err)
		}

		cfgPath := filepath.Join(tmpDir, "collector-file-upsert.yaml")
		rawYAML := fmt.Sprintf(`
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  attributes/file_tag:
    actions:
      - key: benchmark.region
        value: %q
        action: upsert
  batch:
    send_batch_size: 4
    timeout: 50ms
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      table: otel_logs
      synthesize_insert_id: true
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [attributes/file_tag, batch]
      exporters: [bigquery]
`, "${file:"+filepath.ToSlash(regionFile)+"}")
		if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}

		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(false)

		cfg := RunnerConfig{
			Mode:             ModeCollector,
			CollectorBin:     collectorBin,
			CollectorConfig:  cfgPath,
			Signals:          []string{"logs"},
			WorkloadProfile:  WorkloadProfileAccessLogs,
			Workers:          1,
			BatchSize:        4,
			maxBatches:       1,
			Duration:         5 * time.Second,
			UpstreamInsertID: false,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil || softErr != nil {
			t.Fatalf("runCollectorSingleSignalWithFake hard=%v soft=%v", hardErr, softErr)
		}
		if res.DeliveredRows != 4 || res.UniqueDeliveryVerified {
			t.Fatalf("delivered=%d uniqueDeliveryVerified=%v, want 4/false for unmodeled file provider",
				res.DeliveredRows, res.UniqueDeliveryVerified)
		}
	})

	t.Run("BareEnvVarAttributeUpsertVerifiesInsertIDs", func(t *testing.T) {
		t.Setenv("BENCH_REVIEW_BARE_REGION", "east-bare")
		t.Setenv("BENCH_REVIEW_BARE_COUNT", "11")

		cfgPath := filepath.Join(t.TempDir(), "collector-bare-env-upsert.yaml")
		rawYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  attributes/bare_tag:
    actions:
      - key: benchmark.region
        value: ${BENCH_REVIEW_BARE_REGION}
        action: upsert
      - key: benchmark.count
        value: ${BENCH_REVIEW_BARE_COUNT}
        action: upsert
  batch:
    send_batch_size: 4
    timeout: 50ms
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      table: otel_logs
      synthesize_insert_id: true
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [attributes/bare_tag, batch]
      exporters: [bigquery]
`
		if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}

		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(false)

		// Corrupt one committed insert_id at bqfake on the positive pass vs clean pass:
		// First run cleanly and assert UniqueDeliveryVerified=true + strict pass.
		cfg := RunnerConfig{
			Mode:             ModeCollector,
			CollectorBin:     collectorBin,
			CollectorConfig:  cfgPath,
			Signals:          []string{"logs"},
			WorkloadProfile:  WorkloadProfileAccessLogs,
			Workers:          1,
			BatchSize:        4,
			maxBatches:       1,
			Duration:         5 * time.Second,
			UpstreamInsertID: false,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil || softErr != nil {
			t.Fatalf("runCollectorSingleSignalWithFake hard=%v soft=%v", hardErr, softErr)
		}
		if !res.UniqueDeliveryVerified || res.DeliveredRows != 4 || res.MissingRows != 0 || res.UnexpectedRows != 0 {
			t.Fatalf("verified=%v delivered=%d missing=%d unexpected=%d, want true/4/0/0",
				res.UniqueDeliveryVerified, res.DeliveredRows, res.MissingRows, res.UnexpectedRows)
		}
		if lossErr := checkSignalResultLossless(cfg, "logs", res, softErr); lossErr != nil {
			t.Fatalf("checkSignalResultLossless unexpected error: %v", lossErr)
		}

		// Mutate one insert_id in-flight at bqfake to prove bare ${VAR} reconciles
		// and detects mismatched insert_id strictly rather than skipping verification.
		logEnc, encErr := protoenc.New(schema.LogsTableSchema())
		if encErr != nil {
			t.Fatalf("protoenc.New: %v", encErr)
		}
		rogueRow := encodeRogueSubstitutionLogRow(t, logEnc, "corrupted-bare-id")
		tamperSrv := bqfake.NewServer(t)
		tamperSrv.SetDiscardRows(true)
		var tampered atomic.Bool
		tamperSrv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
			if table != "otel_logs" || len(serialized) == 0 || !tampered.CompareAndSwap(false, true) {
				return serialized
			}
			out := slices.Clone(serialized)
			out[0] = rogueRow
			return out
		})
		resTamper, softTamper, hardTamper := runCollectorSingleSignalWithFake(ctx, cfg, "logs", tamperSrv)
		if hardTamper != nil || softTamper != nil {
			t.Fatalf("tamper run unexpected error hard=%v soft=%v", hardTamper, softTamper)
		}
		if !resTamper.UniqueDeliveryVerified || resTamper.MissingRows != 1 || resTamper.UnexpectedRows != 1 {
			t.Fatalf("tamper verified=%v missing=%d unexpected=%d, want true/1/1",
				resTamper.UniqueDeliveryVerified, resTamper.MissingRows, resTamper.UnexpectedRows)
		}
		if lossErr := checkSignalResultLossless(cfg, "logs", resTamper, softTamper); lossErr == nil || !strings.Contains(lossErr.Error(), "missing=1") {
			t.Fatalf("expected lossless gate failure on tampered insert_id with bare ${VAR}, got %v", lossErr)
		}
	})

	t.Run("NestedEnvFallbackLogsTablePassesPreflightAndCollector", func(t *testing.T) {
		t.Setenv("BENCH_NESTED_FALLBACK_TBL", "nested_fallback_logs")

		cfgPath := filepath.Join(t.TempDir(), "collector-nested-env-table.yaml")
		rawYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  batch:
    send_batch_size: 4
    timeout: 50ms
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      table: "${env:BENCH_NESTED_UNSET_TBL:-${env:BENCH_NESTED_FALLBACK_TBL}}"
      synthesize_insert_id: true
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
`
		if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}

		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(false)

		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    collectorBin,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			WorkloadProfile: WorkloadProfileAccessLogs,
			Workers:         1,
			BatchSize:       4,
			maxBatches:      1,
			Duration:        5 * time.Second,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		meta, pfErr := validateCollectorPreflightConfigWithMeta(cfg, "logs")
		if pfErr != nil {
			t.Fatalf("validateCollectorPreflightConfigWithMeta: %v", pfErr)
		}
		if meta.effectiveTable != "nested_fallback_logs" {
			t.Fatalf("meta.effectiveTable = %q, want nested_fallback_logs", meta.effectiveTable)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil || softErr != nil {
			t.Fatalf("runCollectorSingleSignalWithFake hard=%v soft=%v", hardErr, softErr)
		}
		if !res.UniqueDeliveryVerified || res.DeliveredRows != 4 || res.MissingRows != 0 || res.UnexpectedRows != 0 {
			t.Fatalf("verified=%v delivered=%d missing=%d unexpected=%d, want true/4/0/0",
				res.UniqueDeliveryVerified, res.DeliveredRows, res.MissingRows, res.UnexpectedRows)
		}
		if lossErr := checkSignalResultLossless(cfg, "logs", res, softErr); lossErr != nil {
			t.Fatalf("checkSignalResultLossless unexpected error: %v", lossErr)
		}
		if got := fakeSrv.UniqueAckedRowsForTable("nested_fallback_logs"); got != 4 {
			t.Fatalf("UniqueAckedRowsForTable(nested_fallback_logs) = %d, want 4", got)
		}
	})
}

func TestCollectorIntegrationLoopbackIgnoresCredentialsBlock(t *testing.T) {
	collectorBin := findCollectorDistBinary(t)
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filepath.Join(t.TempDir(), "nonexistent-adc.json"))

	cfgPath := filepath.Join(t.TempDir(), "collector-loopback-credentials.yaml")
	rawYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  batch:
    send_batch_size: 4
    timeout: 50ms
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    credentials:
      json: "${file:/nonexistent/missing-creds.json}"
    logs:
      table: otel_logs
      synthesize_insert_id: true
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	fakeSrv := bqfake.NewServer(t)
	fakeSrv.SetDiscardRows(false)

	cfg := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    collectorBin,
		CollectorConfig: cfgPath,
		Signals:         []string{"logs"},
		WorkloadProfile: WorkloadProfileAccessLogs,
		Workers:         1,
		BatchSize:       4,
		maxBatches:      1,
		Duration:        5 * time.Second,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
	if hardErr != nil || softErr != nil {
		t.Fatalf("runCollectorSingleSignalWithFake hard=%v soft=%v", hardErr, softErr)
	}
	if !res.UniqueDeliveryVerified || res.DeliveredRows != 4 || res.MissingRows != 0 || res.UnexpectedRows != 0 {
		t.Fatalf("verified=%v delivered=%d missing=%d unexpected=%d, want true/4/0/0",
			res.UniqueDeliveryVerified, res.DeliveredRows, res.MissingRows, res.UnexpectedRows)
	}
	if lossErr := checkSignalResultLossless(cfg, "logs", res, softErr); lossErr != nil {
		t.Fatalf("checkSignalResultLossless unexpected error: %v", lossErr)
	}
}

func TestCollectorIntegrationPrunesUnusedProcessorsFromUnselectedPipelines(t *testing.T) {
	t.Parallel()
	collectorBin := findCollectorDistBinary(t)

	cfgPath := filepath.Join(t.TempDir(), "collector-unused-trace-proc.yaml")
	rawYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  attributes/unused_trace:
    actions:
      - key: unused.attr
        value: "${file:/nonexistent/unused-proc.yaml}"
        action: upsert
  batch:
    send_batch_size: 4
    timeout: 50ms
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      table: otel_logs
      synthesize_insert_id: true
    traces:
      table: otel_spans
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
    traces:
      receivers: [otlp]
      processors: [attributes/unused_trace, batch]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	fakeSrv := bqfake.NewServer(t)
	fakeSrv.SetDiscardRows(false)

	cfg := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    collectorBin,
		CollectorConfig: cfgPath,
		Signals:         []string{"logs"},
		WorkloadProfile: WorkloadProfileAccessLogs,
		Workers:         1,
		BatchSize:       4,
		maxBatches:      1,
		Duration:        5 * time.Second,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
	if hardErr != nil || softErr != nil {
		t.Fatalf("runCollectorSingleSignalWithFake hard=%v soft=%v", hardErr, softErr)
	}
	if !res.UniqueDeliveryVerified || res.DeliveredRows != 4 || res.MissingRows != 0 || res.UnexpectedRows != 0 {
		t.Fatalf("verified=%v delivered=%d missing=%d unexpected=%d, want true/4/0/0",
			res.UniqueDeliveryVerified, res.DeliveredRows, res.MissingRows, res.UnexpectedRows)
	}
	if lossErr := checkSignalResultLossless(cfg, "logs", res, softErr); lossErr != nil {
		t.Fatalf("checkSignalResultLossless unexpected error: %v", lossErr)
	}
}

func TestCollectorIntegrationQuotedWhitespaceLogNameAttributeReconciles(t *testing.T) {
	t.Parallel()
	collectorBin := findCollectorDistBinary(t)

	rawYAML := []byte(`
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  batch:
    send_batch_size: 4
    timeout: 50ms
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      table: otel_logs
      log_name_attribute: " event.name "
      synthesize_insert_id: true
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
`)

	fakeSrv := bqfake.NewServer(t)
	fakeSrv.SetDiscardRows(false)

	cfg := RunnerConfig{
		Mode:         ModeCollector,
		CollectorBin: collectorBin,
		ProjectID:    "bench-project",
		DatasetID:    "otel_bench",
		Location:     "US",
		Signals:      []string{"logs"},
		Workers:      1,
		BatchSize:    4,
		Duration:     5 * time.Second,
		CallTimeout:  5 * time.Second,
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	started, err := startCollectorWithLoopbackRetry(ctx, collectorLaunchSpec{
		collectorBin:    collectorBin,
		collectorBinArg: collectorBin,
		rawYAML:         rawYAML,
		cfg:             cfg,
		signal:          "logs",
		useBQFake:       true,
		fakeSrv:         fakeSrv,
		beforeStart: func(meta collectorRewriteMeta) error {
			if meta.effectiveLogsLogNameAttr != " event.name " {
				return fmt.Errorf("meta.effectiveLogsLogNameAttr = %q, want %q", meta.effectiveLogsLogNameAttr, " event.name ")
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("startCollectorWithLoopbackRetry: %v", err)
	}
	defer started.cleanup()

	meta := started.meta
	otlpAddr := started.otlpAddr
	metricsAddr := started.metricsAddr
	doneCh := started.doneCh
	cmdWaitErr := started.cmdWaitErr
	diag := started.diag

	fakeSrv.SetTrackUniqueAcked(true)
	fakeSrv.BeginUniqueAckedPhase(meta.effectiveTable)
	submitted := bqfake.NewSubmittedKeySet()

	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "spaced-attr-svc")
	sl := rl.ScopeLogs().AppendEmpty()
	baseNano := DefaultBaseTime.UnixNano()
	for i := range 4 {
		lr := sl.LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(baseNano + int64(i)*1000))
		lr.SetSeverityNumber(plog.SeverityNumberInfo)
		lr.Body().SetStr(fmt.Sprintf("spaced-log-body-%d", i))
		// Both "event.name" and " event.name " present: only exact-match preserves "spaced-log".
		lr.Attributes().PutStr("event.name", "unspaced-fallback")
		lr.Attributes().PutStr(" event.name ", "spaced-log")
	}

	recordDispatchedLogsKeys(submitted, ld, logKeyRecordOptions{
		logNameAttr:        meta.effectiveLogsLogNameAttr,
		insertIDAttr:       meta.effectiveLogsInsertIDAttr,
		synthesizeInsertID: meta.effectiveLogsSynthesizeInsertID,
		predictDerivedTag:  true,
	})

	conn, err := grpc.NewClient(otlpAddr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial collector OTLP: %v", err)
	}
	defer func() { _ = conn.Close() }()

	if _, err := plogotlp.NewGRPCClient(conn).Export(ctx, plogotlp.NewExportRequestFromLogs(ld)); err != nil {
		t.Fatalf("OTLP ExportLogs: %v", err)
	}

	metricsClientHTTP := &http.Client{Timeout: 2 * time.Second}
	baseM := collectorMetricsSample{}
	snapFn := func() int64 { return fakeSrv.TableStatsSnapshotForTable(meta.effectiveTable).UniqueAckedRows }
	if _, _, dErr := drainCollectorPipelineWithBatchWait(ctx, metricsClientHTTP, metricsAddr, "logs", meta.activeExporterID, baseM, 4, 5*time.Second, doneCh, cmdWaitErr, diag, 0, snapFn, collectorBatchWaitConfig{}); dErr != nil {
		t.Fatalf("drainCollectorPipelineWithBatchWait: %v", dErr)
	}

	snap, rec := fakeSrv.ReconcileAndSnapshotForTable(meta.effectiveTable, submitted)
	if rec.MissingRows != 0 || rec.UnexpectedRows != 0 || rec.MatchedRows != 4 || snap.UniqueAckedRows != 4 {
		t.Fatalf("reconcile matched=%d missing=%d unexpected=%d unique=%d, want 4/0/0/4",
			rec.MatchedRows, rec.MissingRows, rec.UnexpectedRows, snap.UniqueAckedRows)
	}
	rows := fakeSrv.Rows("otel_logs")
	if len(rows) != 4 {
		t.Fatalf("len(otel_logs rows) = %d, want 4", len(rows))
	}
	for i, r := range rows {
		if ln, _ := r["log_name"].(string); ln != "spaced-log" {
			t.Fatalf("row[%d] log_name = %q, want %q", i, ln, "spaced-log")
		}
	}
}

func TestCollectorIntegrationNumericEnvTablePreservedAsString(t *testing.T) {
	collectorBin := findCollectorDistBinary(t)
	t.Setenv("BENCH_NUMERIC_TABLE", "20261120")

	cfgPath := filepath.Join(t.TempDir(), "collector-numeric-env-table.yaml")
	rawYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  batch:
    send_batch_size: 4
    timeout: 50ms
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      table: ${env:BENCH_NUMERIC_TABLE}
      synthesize_insert_id: true
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	fakeSrv := bqfake.NewServer(t)
	fakeSrv.SetDiscardRows(false)

	cfg := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    collectorBin,
		CollectorConfig: cfgPath,
		Signals:         []string{"logs"},
		WorkloadProfile: WorkloadProfileAccessLogs,
		Workers:         1,
		BatchSize:       4,
		maxBatches:      1,
		Duration:        5 * time.Second,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	meta, pfErr := validateCollectorPreflightConfigWithMeta(cfg, "logs")
	if pfErr != nil {
		t.Fatalf("validateCollectorPreflightConfigWithMeta: %v", pfErr)
	}
	if meta.effectiveTable != "20261120" {
		t.Fatalf("meta.effectiveTable = %q, want 20261120", meta.effectiveTable)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
	if hardErr != nil || softErr != nil {
		t.Fatalf("runCollectorSingleSignalWithFake hard=%v soft=%v", hardErr, softErr)
	}
	if !res.UniqueDeliveryVerified || res.DeliveredRows != 4 || res.MissingRows != 0 || res.UnexpectedRows != 0 {
		t.Fatalf("verified=%v delivered=%d missing=%d unexpected=%d, want true/4/0/0",
			res.UniqueDeliveryVerified, res.DeliveredRows, res.MissingRows, res.UnexpectedRows)
	}
	if lossErr := checkSignalResultLossless(cfg, "logs", res, softErr); lossErr != nil {
		t.Fatalf("checkSignalResultLossless unexpected error: %v", lossErr)
	}
	if got := fakeSrv.UniqueAckedRowsForTable("20261120"); got != 4 {
		t.Fatalf("UniqueAckedRowsForTable(20261120) = %d, want 4", got)
	}
}

func TestCollectorIntegrationNullInsertIDFaultRetryPassesStrictGate(t *testing.T) {
	t.Parallel()
	collectorBin := findCollectorDistBinary(t)

	writeNullIDCfg := func(t *testing.T) string {
		t.Helper()
		cfgPath := filepath.Join(t.TempDir(), "collector-null-id-fault.yaml")
		rawYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  batch:
    send_batch_size: 4
    timeout: 50ms
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    retry_on_failure:
      enabled: true
      initial_interval: 20ms
      max_interval: 100ms
      max_elapsed_time: 10s
    logs:
      table: otel_logs
      synthesize_insert_id: false
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
`
		if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		return cfgPath
	}

	t.Run("SteadyStateFaultRetryPassesStrictGateWithExactBytesPerRow", func(t *testing.T) {
		cfgPath := writeNullIDCfg(t)
		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(true)
		fakeSrv.EnqueueFault(bqfake.Fault{
			Mode:  bqfake.FaultCommitThenStreamClosed,
			Table: "otel_logs",
		})

		cfg := RunnerConfig{
			Mode:             ModeCollector,
			CollectorBin:     collectorBin,
			CollectorConfig:  cfgPath,
			Signals:          []string{"logs"},
			WorkloadProfile:  WorkloadProfileAccessLogs,
			Workers:          1,
			BatchSize:        4,
			maxBatches:       1,
			Duration:         5 * time.Second,
			SimulateAckDelay: time.Millisecond,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil || softErr != nil {
			t.Fatalf("runCollectorSingleSignalWithFake hard=%v soft=%v", hardErr, softErr)
		}
		if !res.UniqueDeliveryVerified || res.RecordsSubmitted != 4 || res.DeliveredRows != 4 ||
			res.MissingRows != 0 || res.UnexpectedRows != 0 || res.Telemetry.ReplayedRows != 4 {
			t.Fatalf("result verified=%v submitted=%d delivered=%d missing=%d unexpected=%d replayed=%d, want true/4/4/0/0/4",
				res.UniqueDeliveryVerified, res.RecordsSubmitted, res.DeliveredRows,
				res.MissingRows, res.UnexpectedRows, res.Telemetry.ReplayedRows)
		}
		if lossErr := checkSignalResultLossless(cfg, "logs", res, softErr); lossErr != nil {
			t.Fatalf("checkSignalResultLossless unexpected error: %v", lossErr)
		}

		snap := fakeSrv.TableStatsSnapshotForTable("otel_logs")
		if snap.AckedRows != 8 || snap.UniqueAckedRows != 8 || snap.NullIDRepeatRows != 4 || snap.NullIDRepeatBytes <= 0 {
			t.Fatalf("snap = %+v, want AckedRows=8 UniqueAckedRows=8 NullIDRepeatRows=4 NullIDRepeatBytes>0", snap)
		}
		wantSingleAttemptBPR := float64(snap.UniqueAckedBytes-snap.NullIDRepeatBytes) / 4.0
		if math.Abs(res.BytesPerRow-wantSingleAttemptBPR) > 1e-6 {
			t.Fatalf("res.BytesPerRow = %f, want single-attempt %f (UniqueAckedBytes=%d NullIDRepeatBytes=%d)",
				res.BytesPerRow, wantSingleAttemptBPR, snap.UniqueAckedBytes, snap.NullIDRepeatBytes)
		}
	})

	t.Run("WarmupFaultRetryPassesWarmupAndSteadyStrictGate", func(t *testing.T) {
		cfgPath := writeNullIDCfg(t)
		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(true)
		fakeSrv.EnqueueFault(bqfake.Fault{
			Mode:  bqfake.FaultCommitThenStreamClosed,
			Table: "otel_logs",
		})

		cfg := RunnerConfig{
			Mode:             ModeCollector,
			CollectorBin:     collectorBin,
			CollectorConfig:  cfgPath,
			Signals:          []string{"logs"},
			WorkloadProfile:  WorkloadProfileAccessLogs,
			Workers:          1,
			BatchSize:        4,
			TargetRate:       4,
			WarmupDuration:   1500 * time.Millisecond,
			Duration:         1500 * time.Millisecond,
			SimulateAckDelay: time.Millisecond,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil || softErr != nil {
			t.Fatalf("runCollectorSingleSignalWithFake hard=%v soft=%v", hardErr, softErr)
		}
		if !res.UniqueDeliveryVerified || res.DeliveredRows != res.RecordsSubmitted || res.MissingRows != 0 || res.UnexpectedRows != 0 {
			t.Fatalf("verified=%v submitted=%d delivered=%d missing=%d unexpected=%d, want verified=true submitted==delivered and 0/0",
				res.UniqueDeliveryVerified, res.RecordsSubmitted, res.DeliveredRows, res.MissingRows, res.UnexpectedRows)
		}
		if lossErr := checkSignalResultLossless(cfg, "logs", res, softErr); lossErr != nil {
			t.Fatalf("checkSignalResultLossless unexpected error: %v", lossErr)
		}
		snap := fakeSrv.TableStatsSnapshotForTable("otel_logs")
		if snap.NullIDRepeatRows < 1 {
			t.Fatalf("expected warmup CommitThenStreamClosed replay (NullIDRepeatRows >= 1), got %+v", snap)
		}
		if res.Telemetry.ReplayedRows != 0 {
			t.Fatalf("expected steady-state ReplayedRows=0 after warmup consumed fault (confirming replay happened in warmup), got %d", res.Telemetry.ReplayedRows)
		}
	})

	t.Run("NonFaultNullIDDuplicateStillFailsStrictGate", func(t *testing.T) {
		cfgPath := writeNullIDCfg(t)
		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(true)
		fakeSrv.EnqueueFault(bqfake.Fault{
			Mode:  bqfake.FaultCommitThenStreamClosed,
			Table: "otel_logs",
		})

		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    collectorBin,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			WorkloadProfile: WorkloadProfileAccessLogs,
			Workers:         1,
			BatchSize:       4,
			maxBatches:      1,
			Duration:        5 * time.Second,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil {
			t.Fatalf("unexpected hardErr: %v", hardErr)
		}
		if res.DeliveredRows != 8 || res.UnexpectedRows != 4 || res.Telemetry.ReplayedRows != 0 {
			t.Fatalf("delivered=%d unexpected=%d replayed=%d, want 8/4/0",
				res.DeliveredRows, res.UnexpectedRows, res.Telemetry.ReplayedRows)
		}
		if lossErr := checkSignalResultLossless(cfg, "logs", res, softErr); lossErr == nil || !strings.Contains(lossErr.Error(), "delivered=8") || !strings.Contains(lossErr.Error(), "unexpected=4") {
			t.Fatalf("expected strict gate failure with delivered=8 unexpected=4, got %v", lossErr)
		}
	})
}

func TestCollectorPreflightRejectsFullExporterConfigBeforeEphemeralDataset(t *testing.T) {
	storageDir := t.TempDir()
	var nonExecBin, nonRegularBin string
	nonExecSkipReason := unixNonExecutableBinarySkipReason(runtime.GOOS)
	if nonExecSkipReason == "" {
		nonExecBin = filepath.Join(t.TempDir(), "non-exec-otelcol")
		if err := os.WriteFile(nonExecBin, []byte("#!/bin/sh\nexit 0\n"), 0o600); err != nil {
			t.Fatalf("write non-exec binary: %v", err)
		}
	}
	nonRegularSkipReason := unixSocketBinarySkipReason(runtime.GOOS)
	if nonRegularSkipReason == "" {
		sockDir, mkErr := os.MkdirTemp("", "bqcol-")
		if mkErr != nil {
			t.Fatalf("MkdirTemp: %v", mkErr)
		}
		t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
		nonRegularBin = filepath.Join(sockDir, "s")
		sockLis, sockErr := net.Listen("unix", nonRegularBin)
		if sockErr != nil {
			t.Fatalf("net.Listen(unix, %s): %v", nonRegularBin, sockErr)
		}
		defer func() { _ = sockLis.Close() }()
		if chErr := os.Chmod(nonRegularBin, 0o755); chErr != nil {
			t.Fatalf("Chmod(%s): %v", nonRegularBin, chErr)
		}
	}
	type preflightCase struct {
		name              string
		skipReason        string
		signals           []string
		redaction         bool
		collectorBin      string
		endpointURL       string
		endpointAdminURL  string
		endpointBlock     string
		extensionsBody    string
		serviceExtensions string
		exporterBody      string
		pipelinesBody     string
		wantSubstr        string
		forbidden         []string
	}
	tests := []preflightCase{
		{
			name:    "TracesNegativePartitionExpiration",
			signals: []string{"traces"},
			exporterBody: `
    traces:
      table: otel_spans
      partition_expiration_days: -1`,
			pipelinesBody: `
    traces:
      receivers: [otlp]
      exporters: [bigquery]`,
			wantSubstr: "traces.partition_expiration_days (-1) must not be negative",
		},
		{
			name:    "MetricsNegativePartitionExpiration",
			signals: []string{"metrics"},
			exporterBody: `
    metrics:
      table: otel_metrics
      partition_expiration_days: -1`,
			pipelinesBody: `
    metrics:
      receivers: [otlp]
      exporters: [bigquery]`,
			wantSubstr: "metrics.partition_expiration_days (-1) must not be negative",
		},
		{
			name:    "QuarantineNegativePartitionExpiration",
			signals: []string{"logs"},
			exporterBody: `
    logs:
      table: otel_logs
    quarantine:
      partition_expiration_days: -1`,
			pipelinesBody: `
    logs:
      receivers: [otlp]
      exporters: [bigquery]`,
			wantSubstr: "quarantine.partition_expiration_days (-1) must not be negative",
		},
		{
			name:    "InvalidTracesClusteringColumn",
			signals: []string{"traces"},
			exporterBody: `
    traces:
      table: otel_spans
      clustering:
        - nonexistent_column`,
			pipelinesBody: `
    traces:
      receivers: [otlp]
      exporters: [bigquery]`,
			wantSubstr: "traces.",
		},
		{
			name:    "UnknownExporterField",
			signals: []string{"logs"},
			exporterBody: `
    logs:
      table: otel_logs
    unknown_exporter_flag: true`,
			pipelinesBody: `
    logs:
      receivers: [otlp]
      exporters: [bigquery]`,
			wantSubstr: "unknown_exporter_flag",
		},
		{
			name:    "RedactsCredentialsAndAdminURLOnDecodeError",
			signals: []string{"logs"},
			exporterBody: `
    credentials:
      json: '{"type":"service_account","private_key":"SECRET_PRIV_KEY_DO_NOT_LEAK"}'
    logs:
      table: otel_logs
    bogus_preflight_key: 1`,
			pipelinesBody: `
    logs:
      receivers: [otlp]
      exporters: [bigquery]`,
			wantSubstr: "bogus_preflight_key",
			forbidden:  []string{"SECRET_PRIV_KEY_DO_NOT_LEAK", "secret_admin_pw"},
		},
		{
			name:    "SendingQueueNegativeNumConsumers",
			signals: []string{"logs"},
			exporterBody: `
    logs:
      table: otel_logs
    sending_queue:
      num_consumers: -1`,
			pipelinesBody: `
    logs:
      receivers: [otlp]
      exporters: [bigquery]`,
			wantSubstr: "num_consumers",
		},
		{
			name:    "SendingQueueZeroQueueSize",
			signals: []string{"logs"},
			exporterBody: `
    logs:
      table: otel_logs
    sending_queue:
      queue_size: 0`,
			pipelinesBody: `
    logs:
      receivers: [otlp]
      exporters: [bigquery]`,
			wantSubstr: "queue_size",
		},
		{
			name:    "SendingQueueBatchZeroFlushTimeout",
			signals: []string{"logs"},
			exporterBody: `
    logs:
      table: otel_logs
    sending_queue:
      batch:
        flush_timeout: 0s`,
			pipelinesBody: `
    logs:
      receivers: [otlp]
      exporters: [bigquery]`,
			wantSubstr: "flush_timeout",
		},
		{
			name:    "SendingQueueBatchMinExceedsMaxSize",
			signals: []string{"logs"},
			exporterBody: `
    logs:
      table: otel_logs
    sending_queue:
      batch:
        min_size: 100
        max_size: 10`,
			pipelinesBody: `
    logs:
      receivers: [otlp]
      exporters: [bigquery]`,
			wantSubstr: "max_size",
		},
		{
			name:              "SendingQueueWaitForResultWithPersistentStorage",
			signals:           []string{"logs"},
			extensionsBody:    fmt.Sprintf("\n  file_storage/bq_queue:\n    directory: %s", storageDir),
			serviceExtensions: "[health_check, file_storage/bq_queue]",
			exporterBody: `
    logs:
      table: otel_logs
    sending_queue:
      enabled: true
      wait_for_result: true
      storage: file_storage/bq_queue`,
			pipelinesBody: `
    logs:
      receivers: [otlp]
      exporters: [bigquery]`,
			wantSubstr: "wait_for_result",
		},
		{
			name:    "RetryOnFailureNegativeInitialInterval",
			signals: []string{"logs"},
			exporterBody: `
    logs:
      table: otel_logs
    retry_on_failure:
      initial_interval: -1s`,
			pipelinesBody: `
    logs:
      receivers: [otlp]
      exporters: [bigquery]`,
			wantSubstr: "initial_interval",
		},
		{
			name:    "RetryOnFailureInvalidRandomizationFactor",
			signals: []string{"logs"},
			exporterBody: `
    logs:
      table: otel_logs
    retry_on_failure:
      randomization_factor: 1.5`,
			pipelinesBody: `
    logs:
      receivers: [otlp]
      exporters: [bigquery]`,
			wantSubstr: "randomization_factor",
		},
		{
			name:      "InvalidYAMLRedactionPatternPreservedWithRedactionFlag",
			signals:   []string{"logs"},
			redaction: true,
			exporterBody: `
    logs:
      table: otel_logs
    redaction:
      blocked_value_patterns:
        - "("`,
			pipelinesBody: `
    logs:
      receivers: [otlp]
      exporters: [bigquery]`,
			wantSubstr: "redaction.",
		},
		{
			name:             "MalformedAdminURLRedactsCredentials",
			signals:          []string{"logs"},
			endpointAdminURL: "ftp://alice:secret_ftp_pw@private.example.test/bigquery/v2/?token=secret_ftp_tok",
			exporterBody: `
    logs:
      table: otel_logs`,
			pipelinesBody: `
    logs:
      receivers: [otlp]
      exporters: [bigquery]`,
			wantSubstr: "endpoint.admin_url must be an absolute http(s):// URL",
			forbidden:  []string{"secret_ftp_pw", "secret_ftp_tok", "alice", "private.example.test"},
		},
		{
			name:             "NonLoopbackHTTPAdminURLRedactsCredentials",
			signals:          []string{"logs"},
			endpointAdminURL: "http://bob:secret_http_pw@private.example.test:9050/bigquery/v2/?key=secret_http_tok",
			exporterBody: `
    logs:
      table: otel_logs`,
			pipelinesBody: `
    logs:
      receivers: [otlp]
      exporters: [bigquery]`,
			wantSubstr: "endpoint.admin_url must use https:// unless it is a loopback address",
			forbidden:  []string{"secret_http_pw", "secret_http_tok", "bob", "private.example.test"},
		},
		{
			name:        "NonLoopbackEndpointInsecureRedactsCredentials",
			signals:     []string{"logs"},
			endpointURL: "https://carol:secret_url_pw@private.example.test:443?sig=secret_url_sig",
			exporterBody: `
      insecure: true
    logs:
      table: otel_logs`,
			pipelinesBody: `
    logs:
      receivers: [otlp]
      exporters: [bigquery]`,
			wantSubstr: "endpoint.insecure is only allowed for a loopback endpoint",
			forbidden:  []string{"secret_url_pw", "secret_url_sig", "carol", "private.example.test"},
		},
		{
			name:        "NonLoopbackEndpointWithoutAuthRedactsCredentials",
			signals:     []string{"logs"},
			endpointURL: "https://dave:secret_noauth_pw@private.example.test:443?sig=secret_noauth_sig",
			exporterBody: `
      without_authentication: true
    logs:
      table: otel_logs`,
			pipelinesBody: `
    logs:
      receivers: [otlp]
      exporters: [bigquery]`,
			wantSubstr: "endpoint.without_authentication is only allowed for a loopback endpoint",
			forbidden:  []string{"secret_noauth_pw", "secret_noauth_sig", "dave", "private.example.test"},
		},
		{
			name:        "EmptyNormalizedEndpointURLRedactsRawValue",
			signals:     []string{"logs"},
			endpointURL: "https://   /",
			exporterBody: `
    logs:
      table: otel_logs`,
			pipelinesBody: `
    logs:
      receivers: [otlp]
      exporters: [bigquery]`,
			wantSubstr: "endpoint.url must specify a non-empty target",
			forbidden:  []string{"https://   /", "secret_admin_pw"},
		},
		{
			name:             "MalformedEndpointAdminURLRefRedactsCredentials",
			signals:          []string{"logs"},
			endpointAdminURL: "https://alice:secret_admin_pw@admin.example.test/bq?sig=secret_admin_sig#${bad:secret_ref}",
			exporterBody: `
    logs:
      table: otel_logs`,
			pipelinesBody: `
    logs:
      receivers: [otlp]
      exporters: [bigquery]`,
			wantSubstr: "unsupported collector config provider",
			forbidden:  []string{"alice", "secret_admin_pw", "secret_admin_sig", "secret_ref", "admin.example.test"},
		},
		{
			name:        "MalformedEndpointURLRefRedactsCredentials",
			signals:     []string{"logs"},
			endpointURL: "https://bob:secret_ep_pw@write.example.test:443?sig=secret_ep_sig#${env:}",
			exporterBody: `
    logs:
      table: otel_logs`,
			pipelinesBody: `
    logs:
      receivers: [otlp]
      exporters: [bigquery]`,
			wantSubstr: "empty environment variable name",
			forbidden:  []string{"bob", "secret_ep_pw", "secret_ep_sig", "write.example.test"},
		},
		{
			name:    "EndpointAdminURLSequenceTypeRedactsCredentials",
			signals: []string{"logs"},
			endpointBlock: `      url: 127.0.0.1:4317
      admin_url:
        - "https://carol:secret_seq_admin@admin.example.test?token=secret_seq_tok"`,
			exporterBody: `
    logs:
      table: otel_logs`,
			pipelinesBody: `
    logs:
      receivers: [otlp]
      exporters: [bigquery]`,
			wantSubstr: "endpoint.admin_url must be a string",
			forbidden:  []string{"carol", "secret_seq_admin", "secret_seq_tok", "admin.example.test"},
		},
		{
			name:    "EndpointURLMapTypeRedactsCredentials",
			signals: []string{"logs"},
			endpointBlock: `      url:
        nested: "https://dave:secret_map_url@write.example.test?token=secret_map_tok"
      admin_url: "https://admin.example.test/bigquery/v2/"`,
			exporterBody: `
    logs:
      table: otel_logs`,
			pipelinesBody: `
    logs:
      receivers: [otlp]
      exporters: [bigquery]`,
			wantSubstr: "endpoint.url must be a string",
			forbidden:  []string{"dave", "secret_map_url", "secret_map_tok", "write.example.test"},
		},
		{
			name:    "EndpointUnsupportedKeyRedactsValue",
			signals: []string{"logs"},
			endpointBlock: `      url: 127.0.0.1:4317
      bogus_endpoint_key: "https://eve:secret_bogus_pw@admin.example.test?token=secret_bogus_tok"`,
			exporterBody: `
    logs:
      table: otel_logs`,
			pipelinesBody: `
    logs:
      receivers: [otlp]
      exporters: [bigquery]`,
			wantSubstr: "unsupported key",
			forbidden:  []string{"eve", "secret_bogus_pw", "secret_bogus_tok", "admin.example.test"},
		},
		{
			name:    "EndpointInsecureStringTypeRedactsValue",
			signals: []string{"logs"},
			endpointBlock: `      url: 127.0.0.1:4317
      insecure: "secret_insecure_val"`,
			exporterBody: `
    logs:
      table: otel_logs`,
			pipelinesBody: `
    logs:
      receivers: [otlp]
      exporters: [bigquery]`,
			wantSubstr: "endpoint.insecure must be a boolean",
			forbidden:  []string{"secret_insecure_val"},
		},
	}
	tests = append(tests,
		preflightCase{
			name:         "NonExecutableCollectorBinaryRejectedBeforeEphemeralDataset",
			skipReason:   nonExecSkipReason,
			signals:      []string{"logs"},
			collectorBin: nonExecBin,
			exporterBody: `
    logs:
      table: otel_logs`,
			pipelinesBody: `
    logs:
      receivers: [otlp]
      exporters: [bigquery]`,
			wantSubstr: "not executable",
		},
		preflightCase{
			name:         "SocketNonRegularCollectorBinaryRejectedBeforeEphemeralDataset",
			skipReason:   nonRegularSkipReason,
			signals:      []string{"logs"},
			collectorBin: nonRegularBin,
			exporterBody: `
    logs:
      table: otel_logs`,
			pipelinesBody: `
    logs:
      receivers: [otlp]
      exporters: [bigquery]`,
			wantSubstr: "not a regular file",
		},
	)

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.skipReason != "" {
				t.Skip(tc.skipReason)
			}
			var adminHits atomic.Int64
			adminSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				adminHits.Add(1)
				http.Error(w, "unexpected admin request", http.StatusInternalServerError)
			}))
			defer adminSrv.Close()

			endpointURL := "127.0.0.1:4317"
			if tc.endpointURL != "" {
				endpointURL = tc.endpointURL
			}
			adminURL := adminSrv.URL + "/bigquery/v2/"
			if tc.endpointAdminURL != "" {
				adminURL = tc.endpointAdminURL
			} else if len(tc.forbidden) > 0 {
				adminURL = strings.Replace(adminURL, "http://", "http://alice:secret_admin_pw@", 1)
			}
			epBlock := tc.endpointBlock
			if epBlock == "" {
				epBlock = fmt.Sprintf("      url: %q\n      admin_url: %q", endpointURL, adminURL)
			}
			svcExts := tc.serviceExtensions
			if svcExts == "" {
				svcExts = "[health_check]"
			}
			colBin := os.Args[0]
			if tc.collectorBin != "" {
				colBin = tc.collectorBin
			}

			cfgPath := filepath.Join(t.TempDir(), "invalid-live-preflight.yaml")
			rawYAML := fmt.Sprintf(`
extensions:
  health_check:
    endpoint: 0.0.0.0:13133%s
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: my-live-proj
    dataset: otel_bench
    location: US
    endpoint:
%s%s
service:
  extensions: %s
  pipelines:%s
`, tc.extensionsBody, epBlock, tc.exporterBody, svcExts, tc.pipelinesBody)
			if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}

			cfg := RunnerConfig{
				Mode:               ModeCollector,
				CollectorAllowLive: true,
				EphemeralDataset:   true,
				Redaction:          tc.redaction,
				CollectorBin:       colBin,
				CollectorConfig:    cfgPath,
				ProjectID:          "my-live-proj",
				Location:           "US",
				Signals:            tc.signals,
				Workers:            1,
				BatchSize:          2,
				Duration:           time.Second,
			}
			_, runErr := Run(t.Context(), cfg)
			if runErr == nil {
				t.Fatalf("Run succeeded, want preflight error containing %q", tc.wantSubstr)
			}
			if !strings.Contains(runErr.Error(), tc.wantSubstr) {
				t.Fatalf("Run error = %q, want substring %q", runErr.Error(), tc.wantSubstr)
			}
			if hits := adminHits.Load(); hits != 0 {
				t.Fatalf("ephemeral dataset admin endpoint received %d HTTP requests, want 0 (preflight must fail before dataset creation)", hits)
			}
			for _, secret := range tc.forbidden {
				if strings.Contains(runErr.Error(), secret) {
					t.Fatalf("Run error leaked secret %q: %s", secret, runErr.Error())
				}
			}
		})
	}

	// Direct preflight check: invalid YAML redaction pattern is also rejected when
	// OffloadDir is populated alongside Redaction=true.
	t.Run("InvalidYAMLRedactionPatternPreservedWithLocalOffload", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "invalid-redaction-offload.yaml")
		rawYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      table: otel_logs
    redaction:
      blocked_value_patterns:
        - "("
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			Redaction:       true,
			OffloadDir:      t.TempDir(),
			CollectorBin:    os.Args[0],
			CollectorConfig: cfgPath,
			ProjectID:       "bench-project",
			DatasetID:       "otel_bench",
			Location:        "US",
			Signals:         []string{"logs"},
		}
		pfErr := validateCollectorPreflightConfig(cfg, "logs")
		if pfErr == nil || !strings.Contains(pfErr.Error(), "redaction.") {
			t.Fatalf("validateCollectorPreflightConfig = %v, want redaction pattern compilation error", pfErr)
		}
	})

	// Numeric env value in labels stays string and passes full confmap Unmarshal + Validate.
	t.Run("EnvResolvedNumericLabelPreservedAsString", func(t *testing.T) {
		t.Setenv("BENCH_NUMERIC_COHORT", "42")
		cfgPath := filepath.Join(t.TempDir(), "valid-label-env.yaml")
		rawYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    labels:
      cohort: "${env:BENCH_NUMERIC_COHORT}"
    traces:
      table: otel_spans
      partition_expiration_days: 7
service:
  extensions: [health_check]
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [bigquery]
`
		if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    os.Args[0],
			CollectorConfig: cfgPath,
			Signals:         []string{"traces"},
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		if err := validateCollectorPreflightConfig(cfg, "traces"); err != nil {
			t.Fatalf("validateCollectorPreflightConfig unexpected error: %v", err)
		}
	})
}

func TestCollectorWrongDatasetRowsDoNotSatisfyReconciliation(t *testing.T) {
	fakeSrv := bqfake.NewServer(t)
	fakeSrv.SeedDataset("bench-project", "otel_bench", "US")
	fakeSrv.SeedDataset("bench-project", "wrong_ds", "US")
	bin := configureCollectorHelperEnv(t, "wrong_dataset")

	cfgPath := filepath.Join(t.TempDir(), "wrong-ds-collector.yaml")
	rawYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    bin,
		CollectorConfig: cfgPath,
		Signals:         []string{"logs"},
		Workers:         1,
		BatchSize:       4,
		maxBatches:      1,
		Duration:        400 * time.Millisecond,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	_, _, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
	if hardErr == nil || !strings.Contains(hardErr.Error(), "accounted=0") || !strings.Contains(hardErr.Error(), "acked=4") {
		t.Fatalf("runCollectorSingleSignalWithFake hardErr = %v, want drain failure with accounted=0 and acked=4 when commits land in wrong_ds", hardErr)
	}
	expectedKey := bqfake.CanonicalTableKey("bench-project", "otel_bench", "otel_logs")
	if gotExpected := fakeSrv.AckedRowsForTable(expectedKey); gotExpected != 0 {
		t.Fatalf("AckedRowsForTable(%q) = %d, want 0", expectedKey, gotExpected)
	}
	wrongKey := bqfake.CanonicalTableKey("bench-project", "wrong_ds", "otel_logs")
	if gotWrong := fakeSrv.AckedRowsForTable(wrongKey); gotWrong != 4 {
		t.Fatalf("AckedRowsForTable(%q) = %d, want 4", wrongKey, gotWrong)
	}
}

func TestCollectorExtensionStorageDirInjectiveAndDistinct(t *testing.T) {
	t.Parallel()
	samples := []string{
		"file_storage",
		"file_storage/A",
		"file_storage/a",
		"file_storage/Ab",
		"file_storage/ab",
		"file_storage/AB",
		"file_storage/a_b",
		"file_storage/a/b",
		"file_storage/a_2fb",
		"file_storage/a.b",
		"file_storage/a_2eb",
		"",
		".",
		"..",
	}
	seen := make(map[string]string, len(samples))
	seenLower := make(map[string]string, len(samples))
	for _, id := range samples {
		san := sanitizeExtensionDirName(id)
		if san == "" || san == "." || san == ".." || strings.ContainsAny(san, `/\.`) {
			t.Fatalf("sanitizeExtensionDirName(%q) = %q contains unsafe path characters", id, san)
		}
		if san != strings.ToLower(san) {
			t.Fatalf("sanitizeExtensionDirName(%q) = %q contains uppercase characters unsafe for case-insensitive volumes", id, san)
		}
		if prev, dup := seen[san]; dup {
			t.Fatalf("sanitizeExtensionDirName collision: %q and %q both mapped to %q", prev, id, san)
		}
		lowerSan := strings.ToLower(san)
		if prev, dup := seenLower[lowerSan]; dup {
			t.Fatalf("case-folded sanitizeExtensionDirName collision: %q and %q both folded to %q", prev, id, lowerSan)
		}
		seen[san] = id
		seenLower[lowerSan] = id
	}

	rawYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
  file_storage/A: {}
  file_storage/a: {}
  file_storage/a_b: {}
  file_storage/a/b: {}
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: p
    dataset: d
    location: US
    sending_queue:
      enabled: true
      storage: file_storage/a_b
service:
  extensions: [health_check, file_storage/A, file_storage/a, file_storage/a_b, file_storage/a/b]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	rewritten, _, err := rewriteCollectorLoopbackConfig([]byte(rawYAML), RunnerConfig{
		Mode:      ModeCollector,
		ProjectID: "p",
		DatasetID: "d",
		Location:  "US",
	}, "logs", collectorEndpointOverride{
		otlpAddr:    "127.0.0.1:4317",
		healthAddr:  "127.0.0.1:13133",
		storageRoot: "/tmp/test-root",
		useBQFake:   true,
		fakeGRPCURL: "127.0.0.1:50051",
		fakeRESTURL: "http://127.0.0.1:8080/bigquery/v2/",
		dryRun:      true,
	})
	if err != nil {
		t.Fatalf("rewriteCollectorLoopbackConfig: %v", err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(rewritten, &doc); err != nil {
		t.Fatalf("yaml.Unmarshal rewritten: %v", err)
	}
	exts, _ := doc["extensions"].(map[string]any)
	dirA, _ := exts["file_storage/a_b"].(map[string]any)["directory"].(string)
	dirB, _ := exts["file_storage/a/b"].(map[string]any)["directory"].(string)
	if dirA == "" || dirB == "" || dirA == dirB {
		t.Fatalf("expected distinct queue directories for file_storage/a_b (%q) and file_storage/a/b (%q)", dirA, dirB)
	}
	dirUpperA, _ := exts["file_storage/A"].(map[string]any)["directory"].(string)
	dirLowerA, _ := exts["file_storage/a"].(map[string]any)["directory"].(string)
	if dirUpperA == "" || dirLowerA == "" || strings.EqualFold(dirUpperA, dirLowerA) {
		t.Fatalf("expected case-insensitively distinct queue directories for file_storage/A (%q) and file_storage/a (%q)", dirUpperA, dirLowerA)
	}
}

func TestCollectorEphemeralDatasetWithWithoutAuthProvisionsTablesViaParent(t *testing.T) {
	var (
		mu                sync.Mutex
		createdDS         = make(map[string]bool)
		createdTables     = make(map[string]map[string]any)
		updatedTables     = make(map[string]map[string]any)
		conflictOnceViews = make(map[string]map[string]any)
		deletedDS         bool
		tableQueried      bool
		authHeadersSeen   []string
	)
	var failTableCreateStatus atomic.Int32
	adminSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		authHeadersSeen = append(authHeadersSeen, r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/datasets/") && !strings.Contains(r.URL.Path, "/tables"):
			dsID := filepath.Base(r.URL.Path)
			mu.Lock()
			exists := createdDS[dsID]
			mu.Unlock()
			if !exists {
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"error":{"code":404,"message":"not found"}}`)
				return
			}
			_, _ = fmt.Fprintf(w, `{"datasetReference":{"projectId":"live-noauth-eph","datasetId":%q},"location":"US"}`, dsID)
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/tables/"):
			tid := filepath.Base(r.URL.Path)
			mu.Lock()
			existing := conflictOnceViews[tid]
			mu.Unlock()
			if existing == nil {
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"error":{"code":404,"message":"not found"}}`)
				return
			}
			_ = json.NewEncoder(w).Encode(existing)
		case (r.Method == http.MethodPatch || r.Method == http.MethodPut) && strings.Contains(r.URL.Path, "/tables/"):
			tid := filepath.Base(r.URL.Path)
			var patch map[string]any
			_ = json.NewDecoder(r.Body).Decode(&patch)
			mu.Lock()
			updatedTables[tid] = patch
			mu.Unlock()
			_, _ = fmt.Fprintf(w, `{"tableReference":{"projectId":"live-noauth-eph","datasetId":"ds","tableId":%q}}`, tid)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/datasets"):
			var body struct {
				DatasetReference struct {
					DatasetID string `json:"datasetId"`
				} `json:"datasetReference"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			createdDS[body.DatasetReference.DatasetID] = true
			mu.Unlock()
			_, _ = fmt.Fprintf(w, `{"datasetReference":{"projectId":"live-noauth-eph","datasetId":%q},"location":"US"}`, body.DatasetReference.DatasetID)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tables"):
			if code := int(failTableCreateStatus.Load()); code != 0 {
				w.WriteHeader(code)
				_, _ = io.WriteString(w, `{"error":{"code":403,"message":"table create denied"}}`)
				return
			}
			var tbl map[string]any
			_ = json.NewDecoder(r.Body).Decode(&tbl)
			ref, _ := tbl["tableReference"].(map[string]any)
			tid, _ := ref["tableId"].(string)
			mu.Lock()
			_, hasConflict := conflictOnceViews[tid]
			if !hasConflict {
				createdTables[tid] = tbl
			}
			mu.Unlock()
			if hasConflict {
				w.WriteHeader(http.StatusConflict)
				_, _ = io.WriteString(w, `{"error":{"code":409,"message":"already exists"}}`)
				return
			}
			_, _ = fmt.Fprintf(w, `{"tableReference":{"projectId":"live-noauth-eph","datasetId":"ds","tableId":%q}}`, tid)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/queries"):
			mu.Lock()
			tableQueried = true
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(&bigqueryapi.QueryResponse{
				JobComplete: true,
				Schema: &bigqueryapi.TableSchema{
					Fields: []*bigqueryapi.TableFieldSchema{
						{Name: "total_rows", Type: "INTEGER"},
						{Name: "total_logical_bytes", Type: "INTEGER"},
						{Name: "active_physical_bytes", Type: "INTEGER"},
						{Name: "long_term_physical_bytes", Type: "INTEGER"},
						{Name: "time_travel_physical_bytes", Type: "INTEGER"},
						{Name: "fail_safe_physical_bytes", Type: "INTEGER"},
					},
				},
				Rows: []*bigqueryapi.TableRow{{F: []*bigqueryapi.TableCell{
					{V: "4"}, {V: "4096"}, {V: "2048"}, {V: "0"}, {V: "512"}, {V: "256"},
				}}},
			})
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/datasets/"):
			dsID := filepath.Base(r.URL.Path)
			mu.Lock()
			deletedDS = true
			delete(createdDS, dsID)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer adminSrv.Close()

	cfgPath := filepath.Join(t.TempDir(), "collector-noauth-ephemeral.yaml")
	rawYAML := fmt.Sprintf(`
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: live-noauth-eph
    dataset: placeholder_ds
    location: US
    labels:
      env: soak
    logs:
      table: custom_ephemeral_logs
      labels:
        sig: logs
    traces:
      table: custom_ephemeral_spans
      labels:
        sig: traces
    metrics:
      table: custom_ephemeral_metrics
      labels:
        sig: metrics
    quarantine:
      table: custom_ephemeral_quarantine
    endpoint:
      url: 127.0.0.1:44321
      admin_url: %s/bigquery/v2/
      insecure: true
      without_authentication: true
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
    traces:
      receivers: [otlp]
      exporters: [bigquery]
    metrics:
      receivers: [otlp]
      exporters: [bigquery]
`, adminSrv.URL)
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	bin := configureCollectorHelperEnv(t, "live_ok")
	cfg := RunnerConfig{
		Mode:               ModeCollector,
		CollectorAllowLive: true,
		CollectorBin:       bin,
		CollectorConfig:    cfgPath,
		ProjectID:          "live-noauth-eph",
		Location:           "US",
		EphemeralDataset:   true,
		Signals:            []string{"logs"},
		Workers:            1,
		BatchSize:          4,
		maxBatches:         1,
		Duration:           400 * time.Millisecond,
	}

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	// Verify child YAML keeps auto_create.tables=false & companion_views=false so
	// exporter Config.Validate accepts endpoint.without_authentication=true.
	rewritten, meta, err := rewriteCollectorLoopbackConfig([]byte(rawYAML), cfg, "logs", collectorEndpointOverride{
		otlpAddr:    "127.0.0.1:4317",
		healthAddr:  "127.0.0.1:13133",
		storageRoot: "dry",
		useBQFake:   false,
		dryRun:      true,
	})
	if err != nil {
		t.Fatalf("rewriteCollectorLoopbackConfig: %v", err)
	}
	if !meta.effectiveEndpoint.WithoutAuthentication {
		t.Fatal("expected effectiveEndpoint.WithoutAuthentication=true")
	}
	var rewrittenDoc map[string]any
	if err := yaml.Unmarshal(rewritten, &rewrittenDoc); err != nil {
		t.Fatalf("unmarshal rewritten: %v", err)
	}
	exps, _ := rewrittenDoc["exporters"].(map[string]any)
	bqMap, _ := exps[meta.activeExporterID].(map[string]any)
	acMap, _ := bqMap["auto_create"].(map[string]any)
	if acMap["tables"] != false || acMap["companion_views"] != false {
		t.Fatalf("auto_create = %+v, want tables=false and companion_views=false with without_authentication=true", acMap)
	}

	rep, err := Run(ctx, cfg)
	if err != nil {
		t.Fatalf("Run(ephemeral + without_authentication + admin_url): %v", err)
	}
	if !rep.EphemeralDatasetDeleted {
		t.Fatal("expected EphemeralDatasetDeleted = true")
	}
	mu.Lock()
	gotRunTables := make([]string, 0, len(createdTables))
	for k := range createdTables {
		gotRunTables = append(gotRunTables, k)
	}
	slices.Sort(gotRunTables)
	gotDeleted := deletedDS
	gotQueried := tableQueried
	gotAuths := slices.Clone(authHeadersSeen)
	logsViewFromRun := createdTables["custom_ephemeral_logs_dedup"]
	createdTables = make(map[string]map[string]any)
	mu.Unlock()
	if !slices.Equal(gotRunTables, []string{"custom_ephemeral_logs", "custom_ephemeral_logs_dedup", "custom_ephemeral_quarantine"}) {
		t.Fatalf("Run parent-provisioned tables & views = %v, want [custom_ephemeral_logs custom_ephemeral_logs_dedup custom_ephemeral_quarantine]", gotRunTables)
	}
	if logsViewObj, _ := logsViewFromRun["view"].(map[string]any); logsViewObj == nil || logsViewObj["useLegacySql"] != false {
		t.Fatalf("Run custom_ephemeral_logs_dedup missing StandardSQL view definition: %+v", logsViewFromRun)
	}
	if !gotDeleted || !gotQueried {
		t.Fatalf("deleted=%v queried=%v, want true, true", gotDeleted, gotQueried)
	}
	for i, authHdr := range gotAuths {
		if authHdr != "" {
			t.Fatalf("REST call %d unexpectedly carried Authorization %q", i, authHdr)
		}
	}

	// Verify multi-signal (logs, traces, metrics) preflight + ensureEphemeralDatasetTables creates
	// all 3 base tables, 1 shared quarantine table (no quarantine_dedup), and all 3 _dedup views
	// with UseLegacySQL=false, canonical view SQL, and merged per-signal labels.
	multiCfg := cfg
	multiCfg.Signals = []string{"logs", "traces", "metrics"}
	if vErr := validateRunConfig(ctx, &multiCfg, nil); vErr != nil {
		t.Fatalf("validateRunConfig(logs, traces, metrics): %v", vErr)
	}
	if err := ensureEphemeralDatasetTables(
		ctx,
		"live-noauth-eph",
		"multi_ds",
		multiCfg.collectorEphemeralTables,
		option.WithEndpoint(adminSrv.URL+"/bigquery/v2/"),
		option.WithoutAuthentication(),
	); err != nil {
		t.Fatalf("ensureEphemeralDatasetTables(logs, traces, metrics): %v", err)
	}
	mu.Lock()
	gotTables := make([]string, 0, len(createdTables))
	for k := range createdTables {
		gotTables = append(gotTables, k)
	}
	slices.Sort(gotTables)
	logsView := createdTables["custom_ephemeral_logs_dedup"]
	tracesView := createdTables["custom_ephemeral_spans_dedup"]
	metricsView := createdTables["custom_ephemeral_metrics_dedup"]
	mu.Unlock()
	wantTables := []string{
		"custom_ephemeral_logs",
		"custom_ephemeral_logs_dedup",
		"custom_ephemeral_metrics",
		"custom_ephemeral_metrics_dedup",
		"custom_ephemeral_quarantine",
		"custom_ephemeral_spans",
		"custom_ephemeral_spans_dedup",
	}
	if !slices.Equal(gotTables, wantTables) {
		t.Fatalf("multi-signal parent-provisioned tables & views = %v, want %v", gotTables, wantTables)
	}
	for _, viewCheck := range []struct {
		name    string
		tbl     map[string]any
		baseTbl string
		sigLbl  string
	}{
		{name: "custom_ephemeral_logs_dedup", tbl: logsView, baseTbl: "custom_ephemeral_logs", sigLbl: "logs"},
		{name: "custom_ephemeral_spans_dedup", tbl: tracesView, baseTbl: "custom_ephemeral_spans", sigLbl: "traces"},
		{name: "custom_ephemeral_metrics_dedup", tbl: metricsView, baseTbl: "custom_ephemeral_metrics", sigLbl: "metrics"},
	} {
		viewObj, ok := viewCheck.tbl["view"].(map[string]any)
		if !ok || viewObj == nil {
			t.Fatalf("%s missing view definition: %+v", viewCheck.name, viewCheck.tbl)
		}
		if useLegacy, _ := viewObj["useLegacySql"].(bool); useLegacy {
			t.Fatalf("%s useLegacySql = true, want false", viewCheck.name)
		}
		queryStr, _ := viewObj["query"].(string)
		if !strings.Contains(queryStr, "`live-noauth-eph.multi_ds."+viewCheck.baseTbl+"`") {
			t.Fatalf("%s view query = %q, want reference to `live-noauth-eph.multi_ds.%s`", viewCheck.name, queryStr, viewCheck.baseTbl)
		}
		lbls, _ := viewCheck.tbl["labels"].(map[string]any)
		if lbls["env"] != "soak" || lbls["sig"] != viewCheck.sigLbl {
			t.Fatalf("%s labels = %+v, want env=soak sig=%s", viewCheck.name, lbls, viewCheck.sigLbl)
		}
	}

	// Verify 409 conflict on existing base table + stale _dedup view reconciles ViewQuery via Update.
	mu.Lock()
	createdTables = make(map[string]map[string]any)
	updatedTables = make(map[string]map[string]any)
	conflictOnceViews = map[string]map[string]any{
		"custom_ephemeral_logs": {
			"tableReference": map[string]any{"projectId": "live-noauth-eph", "datasetId": "conflict_ds", "tableId": "custom_ephemeral_logs"},
			"type":           "TABLE",
			"etag":           "etag-base",
		},
		"custom_ephemeral_logs_dedup": {
			"tableReference": map[string]any{"projectId": "live-noauth-eph", "datasetId": "conflict_ds", "tableId": "custom_ephemeral_logs_dedup"},
			"type":           "VIEW",
			"etag":           "etag-view-1",
			"view": map[string]any{
				"query":        "SELECT 1",
				"useLegacySql": true,
			},
		},
	}
	mu.Unlock()
	reconcileSpecs := []ephemeralTableSpec{{
		signal:   "logs",
		table:    "custom_ephemeral_logs",
		destOpts: schema.DestinationOptions{Labels: map[string]string{"env": "soak"}},
	}}
	if recErr := ensureEphemeralDatasetTables(
		ctx,
		"live-noauth-eph",
		"conflict_ds",
		reconcileSpecs,
		option.WithEndpoint(adminSrv.URL+"/bigquery/v2/"),
		option.WithoutAuthentication(),
	); recErr != nil {
		t.Fatalf("ensureEphemeralDatasetTables(409 stale view reconcile): %v", recErr)
	}
	mu.Lock()
	patchedView := updatedTables["custom_ephemeral_logs_dedup"]
	conflictOnceViews = make(map[string]map[string]any)
	mu.Unlock()
	patchViewMap, _ := patchedView["view"].(map[string]any)
	if patchViewMap == nil || patchViewMap["useLegacySql"] != false || !strings.Contains(fmt.Sprint(patchViewMap["query"]), "custom_ephemeral_logs") {
		t.Fatalf("stale 409 _dedup view update payload = %+v, want StandardSQL query referencing custom_ephemeral_logs", patchedView)
	}

	// Verify table creation failure cleans up the already-created ephemeral dataset.
	mu.Lock()
	deletedDS = false
	createdDS = make(map[string]bool)
	mu.Unlock()
	failTableCreateStatus.Store(http.StatusForbidden)
	_, failErr := Run(ctx, cfg)
	if failErr == nil || !strings.Contains(failErr.Error(), "creating ephemeral table") || !strings.Contains(failErr.Error(), "HTTP 403") {
		t.Fatalf("Run(table create 403) = %v, want sanitized creating ephemeral table HTTP 403", failErr)
	}
	mu.Lock()
	cleanupRan := deletedDS
	mu.Unlock()
	if !cleanupRan {
		t.Fatal("expected deferred dataset cleanup to delete owned ephemeral dataset when parent table provisioning fails")
	}
}

func TestCollectorWarmupFaultFreeDuplicateRejectedWithSimulateThrottleFlag(t *testing.T) {
	collectorBin := findCollectorDistBinary(t)

	const cfgYAML = `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  batch:
    send_batch_size: 4
    timeout: 20ms
exporters:
  bigquery:
    project: orig-proj
    dataset: orig_ds
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
`
	cfgPath := filepath.Join(t.TempDir(), "collector-warmup-fault-free-dup.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write collector config: %v", err)
	}

	fakeSrv := bqfake.NewServer(t)
	fakeSrv.SetDiscardRows(true)

	var injected atomic.Bool
	fakeSrv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
		if table != "otel_logs" || len(serialized) == 0 {
			return serialized
		}
		if !injected.Swap(true) {
			return append(slices.Clone(serialized), slices.Clone(serialized[0]))
		}
		return serialized
	})

	cfg := RunnerConfig{
		Mode:                  ModeCollector,
		CollectorBin:          collectorBin,
		CollectorConfig:       cfgPath,
		Signals:               []string{"logs"},
		Workers:               1,
		BatchSize:             4,
		TargetRate:            8,
		WarmupDuration:        300 * time.Millisecond,
		Duration:              300 * time.Millisecond,
		SimulateThrottleEvery: 2,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	_, _, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
	if hardErr == nil || !strings.Contains(hardErr.Error(), "collector warmup failed gate") {
		t.Fatalf("runCollectorSingleSignalWithFake error = %v, want collector warmup failed gate when fault-free warmup commits duplicate", hardErr)
	}
	if !injected.Load() {
		t.Fatal("expected warmup duplicate hook to fire")
	}
}

func TestCollectorEphemeralDatasetPropagatesKMSKeyAndLabelsAndRunRelativeClock(t *testing.T) {
	const wantKMSKey = "projects/live-noauth-eph/locations/us/keyRings/ring-1/cryptoKeys/key-1"

	var (
		mu              sync.Mutex
		activeDatasets  = make(map[string]*bigqueryapi.Dataset)
		capturedDSPosts []bigqueryapi.Dataset
		deletedCount    int
	)
	adminSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/datasets/") && !strings.Contains(r.URL.Path, "/tables"):
			dsID := filepath.Base(r.URL.Path)
			mu.Lock()
			found := activeDatasets[dsID]
			mu.Unlock()
			if found == nil {
				w.WriteHeader(http.StatusNotFound)
				_, _ = io.WriteString(w, `{"error":{"code":404,"message":"not found"}}`)
				return
			}
			_ = json.NewEncoder(w).Encode(found)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/datasets"):
			var ds bigqueryapi.Dataset
			if decErr := json.NewDecoder(r.Body).Decode(&ds); decErr != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			mu.Lock()
			capturedDSPosts = append(capturedDSPosts, ds)
			if ds.DatasetReference != nil {
				copied := ds
				activeDatasets[ds.DatasetReference.DatasetId] = &copied
			}
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(&ds)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/tables"):
			_, _ = io.WriteString(w, `{}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/queries"):
			_ = json.NewEncoder(w).Encode(&bigqueryapi.QueryResponse{
				JobComplete: true,
				Schema: &bigqueryapi.TableSchema{
					Fields: []*bigqueryapi.TableFieldSchema{
						{Name: "total_rows", Type: "INTEGER"},
						{Name: "total_logical_bytes", Type: "INTEGER"},
						{Name: "active_physical_bytes", Type: "INTEGER"},
						{Name: "long_term_physical_bytes", Type: "INTEGER"},
						{Name: "time_travel_physical_bytes", Type: "INTEGER"},
						{Name: "fail_safe_physical_bytes", Type: "INTEGER"},
					},
				},
				Rows: []*bigqueryapi.TableRow{{F: []*bigqueryapi.TableCell{
					{V: "4"}, {V: "4096"}, {V: "2048"}, {V: "0"}, {V: "512"}, {V: "256"},
				}}},
			})
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/datasets/"):
			dsID := filepath.Base(r.URL.Path)
			mu.Lock()
			deletedCount++
			delete(activeDatasets, dsID)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer adminSrv.Close()

	cfgPath := filepath.Join(t.TempDir(), "collector-kms-labels.yaml")
	rawYAML := fmt.Sprintf(`
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: live-noauth-eph
    dataset: placeholder_ds
    location: US
    kms_key_name: %q
    labels:
      cost_center: cc-42
      env: soak
      bq_otel_testbench_owner: spoofed-token
    logs:
      table: custom_kms_logs
    quarantine:
      table: custom_kms_quarantine
    endpoint:
      url: 127.0.0.1:44321
      admin_url: %s/bigquery/v2/
      insecure: true
      without_authentication: true
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`, wantKMSKey, adminSrv.URL)
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	bin := configureCollectorHelperEnv(t, "live_ok")
	cfg := RunnerConfig{
		Mode:               ModeCollector,
		CollectorAllowLive: true,
		CollectorBin:       bin,
		CollectorConfig:    cfgPath,
		ProjectID:          "live-noauth-eph",
		Location:           "US",
		EphemeralDataset:   true,
		Signals:            []string{"logs"},
		Workers:            1,
		BatchSize:          4,
		maxBatches:         1,
		Duration:           400 * time.Millisecond,
	}

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	rep, err := Run(ctx, cfg)
	if err != nil || !rep.EphemeralDatasetDeleted {
		t.Fatalf("Run failed or did not delete dataset: rep=%+v err=%v", rep, err)
	}
	if _, err := RunStreamPoolSweep(ctx, cfg, []int{1}); err != nil {
		t.Fatalf("RunStreamPoolSweep failed: %v", err)
	}

	mu.Lock()
	gotDatasets := slices.Clone(capturedDSPosts)
	gotDeleted := deletedCount
	mu.Unlock()
	if gotDeleted != 2 || len(gotDatasets) != 2 {
		t.Fatalf("captured datasets=%d deletedCount=%d, want 2, 2 (Run + RunStreamPoolSweep)", len(gotDatasets), gotDeleted)
	}
	for idx, ds := range gotDatasets {
		if ds.DefaultEncryptionConfiguration == nil || ds.DefaultEncryptionConfiguration.KmsKeyName != wantKMSKey {
			t.Fatalf("POST /datasets[%d] DefaultEncryptionConfiguration = %+v, want KmsKeyName=%q", idx, ds.DefaultEncryptionConfiguration, wantKMSKey)
		}
		if ds.Labels["cost_center"] != "cc-42" || ds.Labels["env"] != "soak" {
			t.Fatalf("POST /datasets[%d] Labels = %+v, want cost_center=cc-42 env=soak", idx, ds.Labels)
		}
		if owner := ds.Labels[ephemeralOwnerLabelKey]; owner == "" || owner == "spoofed-token" {
			t.Fatalf("POST /datasets[%d] owner label = %q, want generated ownership token", idx, owner)
		}
	}

	checkCfg := cfg
	if vErr := validateRunConfig(ctx, &checkCfg, nil); vErr != nil {
		t.Fatalf("validateRunConfig: %v", vErr)
	}
	if checkCfg.collectorDatasetKMSKey != wantKMSKey || checkCfg.collectorDatasetLabels["cost_center"] != "cc-42" || checkCfg.collectorDatasetLabels["env"] != "soak" {
		t.Fatalf("validateRunConfig propagated kms=%q labels=%+v, want kms=%q labels={cc-42, soak}", checkCfg.collectorDatasetKMSKey, checkCfg.collectorDatasetLabels, wantKMSKey)
	}
	if checkCfg.liveRunBaseTime.IsZero() || time.Since(checkCfg.liveRunBaseTime) > time.Minute || checkCfg.liveRunBaseTime.Equal(DefaultBaseTime) {
		t.Fatalf("liveRunBaseTime = %v, want recent UTC run-relative timestamp", checkCfg.liveRunBaseTime)
	}

	// Cross-signal kms_key_name / labels conflict rejection.
	conflictYAML := fmt.Sprintf(`
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery/logs:
    project: live-noauth-eph
    dataset: placeholder_ds
    location: US
    kms_key_name: %q
    labels:
      cost_center: cc-1
    endpoint:
      url: 127.0.0.1:44321
      admin_url: %s/bigquery/v2/
      insecure: true
      without_authentication: true
  bigquery/traces:
    project: live-noauth-eph
    dataset: placeholder_ds
    location: US
    kms_key_name: projects/live-noauth-eph/locations/us/keyRings/ring-2/cryptoKeys/key-2
    labels:
      cost_center: cc-1
    endpoint:
      url: 127.0.0.1:44321
      admin_url: %s/bigquery/v2/
      insecure: true
      without_authentication: true
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery/logs]
    traces:
      receivers: [otlp]
      exporters: [bigquery/traces]
`, wantKMSKey, adminSrv.URL, adminSrv.URL)
	conflictPath := filepath.Join(t.TempDir(), "conflict-kms.yaml")
	if wErr := os.WriteFile(conflictPath, []byte(conflictYAML), 0o600); wErr != nil {
		t.Fatalf("write conflictYAML: %v", wErr)
	}
	conflictCfg := cfg
	conflictCfg.CollectorConfig = conflictPath
	conflictCfg.Signals = []string{"logs", "traces"}
	if cErr := validateRunConfig(ctx, &conflictCfg, nil); cErr == nil || !strings.Contains(cErr.Error(), "conflicting collector kms_key_name") {
		t.Fatalf("validateRunConfig(kms conflict) = %v, want conflicting collector kms_key_name", cErr)
	}
	labelConflictYAML := strings.ReplaceAll(conflictYAML,
		"kms_key_name: projects/live-noauth-eph/locations/us/keyRings/ring-2/cryptoKeys/key-2\n    labels:\n      cost_center: cc-1",
		"kms_key_name: "+wantKMSKey+"\n    labels:\n      cost_center: cc-2",
	)
	labelConflictPath := filepath.Join(t.TempDir(), "conflict-labels.yaml")
	if wErr := os.WriteFile(labelConflictPath, []byte(labelConflictYAML), 0o600); wErr != nil {
		t.Fatalf("write labelConflictYAML: %v", wErr)
	}
	labelConflictCfg := conflictCfg
	labelConflictCfg.CollectorConfig = labelConflictPath
	if lErr := validateRunConfig(ctx, &labelConflictCfg, nil); lErr == nil || !strings.Contains(lErr.Error(), "conflicting collector labels") {
		t.Fatalf("validateRunConfig(labels conflict) = %v, want conflicting collector labels", lErr)
	}

	// Live generator timestamps use recent run-relative clock; bqfake keeps DefaultBaseTime (2026-01-01).
	before := time.Now().UTC().Truncate(time.Second)
	liveCfg := RunnerConfig{Mode: ModeCollector, CollectorAllowLive: true}
	liveBase := benchmarkGeneratorBaseTime(liveCfg)
	if liveBase.Before(before) || liveBase.After(time.Now().UTC().Add(2*time.Second)) {
		t.Fatalf("benchmarkGeneratorBaseTime(live) = %v, want around %v", liveBase, before)
	}
	mkLive, bErr := newCollectorBatchBuilder(liveCfg, "logs")
	if bErr != nil {
		t.Fatalf("newCollectorBatchBuilder(live): %v", bErr)
	}
	liveBatch, bErr := mkLive(1)
	if bErr != nil {
		t.Fatalf("mkLive(1): %v", bErr)
	}
	tsNano := liveBatch.logsReq.Logs().ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Timestamp().AsTime()
	if tsNano.Before(before) {
		t.Fatalf("live collector generated log timestamp = %v, want >= %v (not expired DefaultBaseTime)", tsNano, before)
	}
	fakeCfg := RunnerConfig{Mode: ModeCollector, CollectorAllowLive: false}
	if gotFake := benchmarkGeneratorBaseTime(fakeCfg); !gotFake.Equal(DefaultBaseTime) {
		t.Fatalf("benchmarkGeneratorBaseTime(fake) = %v, want DefaultBaseTime %v", gotFake, DefaultBaseTime)
	}
}

func TestCollectorRedactionEnvBlockedValuePatterns(t *testing.T) {
	ep := collectorEndpointOverride{
		otlpAddr:    "127.0.0.1:43179",
		healthAddr:  "127.0.0.1:13139",
		storageRoot: t.TempDir(),
		useBQFake:   true,
		fakeGRPCURL: "127.0.0.1:50051",
		fakeRESTURL: "http://127.0.0.1:8080",
		dryRun:      true,
	}
	baseYAML := func(patternsLine string) string {
		return fmt.Sprintf(`
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: orig-proj
    dataset: orig_ds
    location: US
    redaction:
      enabled: true
      blocked_value_patterns: %s
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`, patternsLine)
	}

	t.Run("JSONEnvListWithDollarAnchorsAndDeduplication", func(t *testing.T) {
		t.Setenv("BQ_TEST_BLOCKED_PATTERNS", fmt.Sprintf(
			`["^SEC_[0-9]+$", "COST_$$[0-9]+", "$${env:RAW_LITERAL}", %q]`,
			blockedSecretPatterns[0],
		))
		cfgPath := filepath.Join(t.TempDir(), "collector-env-json.yaml")
		raw := baseYAML("${env:BQ_TEST_BLOCKED_PATTERNS}")
		if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    os.Args[0],
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			Redaction:       true,
			ProjectID:       "bench-project",
			DatasetID:       "otel_bench",
			Location:        "US",
		}
		if _, err := validateCollectorPreflightConfigWithMeta(cfg, "logs"); err != nil {
			t.Fatalf("validateCollectorPreflightConfigWithMeta: %v", err)
		}
		out, meta, err := rewriteCollectorLoopbackConfig([]byte(raw), cfg, "logs", ep)
		if err != nil {
			t.Fatalf("rewriteCollectorLoopbackConfig: %v", err)
		}
		wantResolved := append([]string{"^SEC_[0-9]+$", "COST_$[0-9]+", "${env:RAW_LITERAL}"}, blockedSecretPatterns...)
		if !slices.Equal(meta.effectiveRedactionConfig.BlockedValuePatterns, wantResolved) {
			t.Fatalf("effective BlockedValuePatterns = %q, want %q", meta.effectiveRedactionConfig.BlockedValuePatterns, wantResolved)
		}

		var doc map[string]any
		if err := yaml.Unmarshal(out, &doc); err != nil {
			t.Fatalf("yaml.Unmarshal rewritten: %v", err)
		}
		exps, _ := doc["exporters"].(map[string]any)
		bqMap, _ := exps["bigquery"].(map[string]any)
		redMap, _ := bqMap["redaction"].(map[string]any)
		gotChildYAML, err := extractYAMLStringSlice(redMap["blocked_value_patterns"])
		if err != nil {
			t.Fatalf("extract child blocked_value_patterns: %v", err)
		}
		wantChildYAML := append([]string{"^SEC_[0-9]+$$", "COST_$$[0-9]+", "$${env:RAW_LITERAL}"}, blockedSecretPatterns...)
		if !slices.Equal(gotChildYAML, wantChildYAML) {
			t.Fatalf("child YAML blocked_value_patterns = %q, want %q", gotChildYAML, wantChildYAML)
		}
	})

	t.Run("MultilineYAMLEnvListAndPerElementEnvRefs", func(t *testing.T) {
		t.Setenv("BQ_TEST_YAML_LIST", "- '^ML_A_[0-9]+$'\n- 'PREFIX_$$10'\n")
		cfg := RunnerConfig{
			Mode:      ModeCollector,
			Redaction: true,
			ProjectID: "bench-project",
			DatasetID: "otel_bench",
			Location:  "US",
		}
		_, meta, err := rewriteCollectorLoopbackConfig([]byte(baseYAML("${env:BQ_TEST_YAML_LIST}")), cfg, "logs", ep)
		if err != nil {
			t.Fatalf("rewriteCollectorLoopbackConfig(multiline env): %v", err)
		}
		wantPrefix := []string{"^ML_A_[0-9]+$", "PREFIX_$10"}
		if len(meta.effectiveRedactionConfig.BlockedValuePatterns) < 2 || !slices.Equal(meta.effectiveRedactionConfig.BlockedValuePatterns[:2], wantPrefix) {
			t.Fatalf("effective BlockedValuePatterns = %q, want prefix %q", meta.effectiveRedactionConfig.BlockedValuePatterns, wantPrefix)
		}

		t.Setenv("BQ_TEST_ITEM_REGEX", "^ELEM_TOKEN_[0-9]+$")
		itemRaw := baseYAML("\n      - ${env:BQ_TEST_ITEM_REGEX}\n      - 'ANCHOR_$${env:KEEP}$'")
		_, itemMeta, err := rewriteCollectorLoopbackConfig([]byte(itemRaw), cfg, "logs", ep)
		if err != nil {
			t.Fatalf("rewriteCollectorLoopbackConfig(item env): %v", err)
		}
		wantItemPrefix := []string{"^ELEM_TOKEN_[0-9]+$", "ANCHOR_${env:KEEP}$"}
		if len(itemMeta.effectiveRedactionConfig.BlockedValuePatterns) < 2 || !slices.Equal(itemMeta.effectiveRedactionConfig.BlockedValuePatterns[:2], wantItemPrefix) {
			t.Fatalf("effective item BlockedValuePatterns = %q, want prefix %q", itemMeta.effectiveRedactionConfig.BlockedValuePatterns, wantItemPrefix)
		}
	})

	t.Run("NestedWordBoundaryEscapeAndExplicitEmptySequence", func(t *testing.T) {
		t.Setenv("BQ_TEST_NESTED_RX", `\bID-[0-9]+\b`)
		t.Setenv("BQ_TEST_OUTER_LIST", "${env:BQ_TEST_INNER_LIST}")
		t.Setenv("BQ_TEST_INNER_LIST", `["${env:BQ_TEST_NESTED_RX}"]`)
		for _, redactionFlag := range []bool{true, false} {
			t.Run(fmt.Sprintf("redaction=%t", redactionFlag), func(t *testing.T) {
				raw := baseYAML("${env:BQ_TEST_OUTER_LIST}")
				cfgPath := filepath.Join(t.TempDir(), "collector-nested-rx.yaml")
				if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
					t.Fatalf("write config: %v", err)
				}
				cfg := RunnerConfig{
					Mode:            ModeCollector,
					CollectorBin:    os.Args[0],
					CollectorConfig: cfgPath,
					Signals:         []string{"logs"},
					Redaction:       redactionFlag,
					ProjectID:       "bench-project",
					DatasetID:       "otel_bench",
					Location:        "US",
				}
				meta, err := validateCollectorPreflightConfigWithMeta(cfg, "logs")
				if err != nil {
					t.Fatalf("validateCollectorPreflightConfigWithMeta: %v", err)
				}
				wantPrefix := []string{`\bID-[0-9]+\b`}
				if len(meta.effectiveRedactionConfig.BlockedValuePatterns) == 0 || !slices.Equal(meta.effectiveRedactionConfig.BlockedValuePatterns[:1], wantPrefix) {
					t.Fatalf("BlockedValuePatterns = %q, want %q prefix (literal \\b preserved, not 0x08)", meta.effectiveRedactionConfig.BlockedValuePatterns, wantPrefix)
				}
				if strings.Contains(meta.effectiveRedactionConfig.BlockedValuePatterns[0], "\b") {
					t.Fatalf("pattern contains literal ASCII 0x08 backspace: %q", meta.effectiveRedactionConfig.BlockedValuePatterns[0])
				}

				// Explicit inline [], env '[]', and absent optional nil remain valid.
				t.Setenv("BQ_TEST_EXPLICIT_EMPTY", "[]")
				for _, emptyExpr := range []string{"[]", "${env:BQ_TEST_EXPLICIT_EMPTY}", "null"} {
					emptyPath := filepath.Join(t.TempDir(), "collector-empty.yaml")
					emptyRaw := baseYAML(emptyExpr)
					if err := os.WriteFile(emptyPath, []byte(emptyRaw), 0o600); err != nil {
						t.Fatalf("write config: %v", err)
					}
					emptyCfg := cfg
					emptyCfg.CollectorConfig = emptyPath
					if _, err := validateCollectorPreflightConfigWithMeta(emptyCfg, "logs"); err != nil {
						t.Fatalf("expr=%q redaction=%t: unexpected preflight error: %v", emptyExpr, redactionFlag, err)
					}
				}
			})
		}
	})

	t.Run("InvalidAndSecretValuesFailClosedWithoutLeak", func(t *testing.T) {
		for _, redactionFlag := range []bool{true, false} {
			modeLabel := fmt.Sprintf("redaction=%t", redactionFlag)
			t.Run(modeLabel, func(t *testing.T) {
				for _, tc := range []struct {
					name     string
					expr     string
					envVar   string
					envVal   string
					setEnv   bool
					secrets  []string
					wantSubs []string
				}{
					{
						name:     "UnsetEnvVarRejected",
						expr:     "${env:BQ_TEST_DEFINITELY_UNSET_PATTERNS}",
						wantSubs: []string{"redaction.blocked_value_patterns", "null"},
					},
					{
						name:     "EmptyEnvVarRejected",
						expr:     "${env:BQ_TEST_BAD_PATTERNS}",
						envVar:   "BQ_TEST_BAD_PATTERNS",
						envVal:   "",
						setEnv:   true,
						wantSubs: []string{"redaction.blocked_value_patterns", "null"},
					},
					{
						name:     "WhitespaceEnvVarRejected",
						expr:     "${env:BQ_TEST_BAD_PATTERNS}",
						envVar:   "BQ_TEST_BAD_PATTERNS",
						envVal:   "   \n",
						setEnv:   true,
						wantSubs: []string{"redaction.blocked_value_patterns", "null"},
					},
					{
						name:     "NullEnvVarRejected",
						expr:     "${env:BQ_TEST_BAD_PATTERNS}",
						envVar:   "BQ_TEST_BAD_PATTERNS",
						envVal:   "null",
						setEnv:   true,
						wantSubs: []string{"redaction.blocked_value_patterns", "null"},
					},
					{
						name:     "TildeNullEnvVarRejected",
						expr:     "${env:BQ_TEST_BAD_PATTERNS}",
						envVar:   "BQ_TEST_BAD_PATTERNS",
						envVal:   "~",
						setEnv:   true,
						wantSubs: []string{"redaction.blocked_value_patterns", "null"},
					},
					{
						name:     "InlineMapElementNeverLeaksMapKey",
						expr:     `[{SECRET_MAP_KEY: "SECRET_MAP_VALUE"}]`,
						secrets:  []string{"SECRET_MAP_KEY", "SECRET_MAP_VALUE"},
						wantSubs: []string{"blocked_value_patterns[0]", "expected string, got map"},
					},
					{
						name:     "EnvMapElementNeverLeaksMapKey",
						expr:     "${env:BQ_TEST_BAD_PATTERNS}",
						envVar:   "BQ_TEST_BAD_PATTERNS",
						envVal:   `[{"SECRET_MAP_KEY":"SECRET_MAP_VALUE"}]`,
						setEnv:   true,
						secrets:  []string{"SECRET_MAP_KEY", "SECRET_MAP_VALUE"},
						wantSubs: []string{"blocked_value_patterns[0]", "expected string, got map"},
					},
					{
						name:     "NonSequenceString",
						expr:     "${env:BQ_TEST_BAD_PATTERNS}",
						envVar:   "BQ_TEST_BAD_PATTERNS",
						envVal:   "SECRET_INLINE_SCALAR_NEVER_LEAK",
						setEnv:   true,
						secrets:  []string{"SECRET_INLINE_SCALAR_NEVER_LEAK"},
						wantSubs: []string{"redaction.blocked_value_patterns"},
					},
					{
						name:     "CommaScalarNotCoercedIntoSlice",
						expr:     "${env:BQ_TEST_BAD_PATTERNS}",
						envVar:   "BQ_TEST_BAD_PATTERNS",
						envVal:   "SECRET_A,SECRET_B",
						secrets:  []string{"SECRET_A", "SECRET_B"},
						wantSubs: []string{"redaction.blocked_value_patterns", "expected YAML sequence of strings"},
					},
					{
						name:     "NonStringSequenceItem",
						expr:     "${env:BQ_TEST_BAD_PATTERNS}",
						envVar:   "BQ_TEST_BAD_PATTERNS",
						envVal:   `[42, "SECRET_ELEM_NEVER_LEAK"]`,
						secrets:  []string{"SECRET_ELEM_NEVER_LEAK"},
						wantSubs: []string{"redaction.blocked_value_patterns"},
					},
					{
						name:     "InvalidYAMLSequence",
						expr:     "${env:BQ_TEST_BAD_PATTERNS}",
						envVar:   "BQ_TEST_BAD_PATTERNS",
						envVal:   `[unclosed_SECRET_YAML_LEAK`,
						secrets:  []string{"SECRET_YAML_LEAK"},
						wantSubs: []string{"redaction.blocked_value_patterns"},
					},
					{
						name:     "UnsupportedProviderScheme",
						expr:     "${file:/etc/shadow_secret_path}",
						secrets:  []string{"shadow_secret_path"},
						wantSubs: []string{"redaction.blocked_value_patterns"},
					},
					{
						name:     "InvalidRE2InEnvElementRedactsPattern",
						expr:     `["${env:BQ_SECRET_ENV}"]`,
						envVar:   "BQ_SECRET_ENV",
						envVal:   "sk-secret-[unclosed",
						secrets:  []string{"sk-secret", "[unclosed"},
						wantSubs: []string{"blocked_value_patterns[0]", "invalid regular expression"},
					},
					{
						name:     "EmptyMatchingRegexInEnvElementRedactsPattern",
						expr:     `["${env:BQ_SECRET_ENV}"]`,
						envVar:   "BQ_SECRET_ENV",
						envVal:   "secret-token|",
						secrets:  []string{"secret-token"},
						wantSubs: []string{"blocked_value_patterns[0]", "empty"},
					},
					{
						name:     "InvalidRE2ScalarEnvNeverCoercedOrLeaked",
						expr:     "${env:BQ_TEST_BAD_PATTERNS}",
						envVar:   "BQ_TEST_BAD_PATTERNS",
						envVal:   "SECRET_[unclosed",
						secrets:  []string{"SECRET_", "[unclosed"},
						wantSubs: []string{"redaction.blocked_value_patterns"},
					},
				} {
					t.Run(tc.name, func(t *testing.T) {
						if tc.setEnv || tc.envVar != "" {
							t.Setenv(tc.envVar, tc.envVal)
						}
						raw := baseYAML(tc.expr)
						cfgPath := filepath.Join(t.TempDir(), "collector-bad-patterns.yaml")
						if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
							t.Fatalf("write config: %v", err)
						}
						cfg := RunnerConfig{
							Mode:            ModeCollector,
							CollectorBin:    os.Args[0],
							CollectorConfig: cfgPath,
							Signals:         []string{"logs"},
							Redaction:       redactionFlag,
							ProjectID:       "bench-project",
							DatasetID:       "otel_bench",
							Location:        "US",
						}
						if _, _, err := rewriteCollectorLoopbackConfig([]byte(raw), cfg, "logs", ep); err == nil {
							t.Fatalf("rewriteCollectorLoopbackConfig expected error for %s (%s)", tc.name, modeLabel)
						} else {
							for _, want := range tc.wantSubs {
								if !strings.Contains(err.Error(), want) {
									t.Fatalf("rewrite error = %q, want %q", err.Error(), want)
								}
							}
							for _, secret := range tc.secrets {
								if strings.Contains(err.Error(), secret) {
									t.Fatalf("rewrite error leaked secret %q: %q", secret, err.Error())
								}
							}
						}
						if _, err := validateCollectorPreflightConfigWithMeta(cfg, "logs"); err == nil {
							t.Fatalf("validateCollectorPreflightConfigWithMeta expected error for %s (%s)", tc.name, modeLabel)
						} else {
							for _, want := range tc.wantSubs {
								if !strings.Contains(err.Error(), want) {
									t.Fatalf("preflight error = %q, want %q", err.Error(), want)
								}
							}
							for _, secret := range tc.secrets {
								if strings.Contains(err.Error(), secret) {
									t.Fatalf("preflight error leaked secret %q: %q", secret, err.Error())
								}
							}
						}
					})
				}
			})
		}
	})

	t.Run("WithoutRedactionFlagEnvSuppliedListStillValidatesAndPreservesDollars", func(t *testing.T) {
		t.Setenv("BQ_TEST_ENV_ONLY_PATTERNS", `["^YAML_SEC_[0-9]+$", "COST_$$[0-9]+"]`)
		raw := baseYAML("${env:BQ_TEST_ENV_ONLY_PATTERNS}")
		cfgPath := filepath.Join(t.TempDir(), "collector-env-yaml-redaction-only.yaml")
		if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    os.Args[0],
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			Redaction:       false,
			ProjectID:       "bench-project",
			DatasetID:       "otel_bench",
			Location:        "US",
		}
		meta, err := validateCollectorPreflightConfigWithMeta(cfg, "logs")
		if err != nil {
			t.Fatalf("validateCollectorPreflightConfigWithMeta(Redaction=false): %v", err)
		}
		if !meta.effectiveRedaction {
			t.Fatal("expected effectiveRedaction=true from YAML redaction.enabled=true")
		}
		want := []string{"^YAML_SEC_[0-9]+$", "COST_$[0-9]+"}
		if !slices.Equal(meta.effectiveRedactionConfig.BlockedValuePatterns, want) {
			t.Fatalf("effective BlockedValuePatterns = %q, want %q", meta.effectiveRedactionConfig.BlockedValuePatterns, want)
		}
		out, _, err := rewriteCollectorLoopbackConfig([]byte(raw), cfg, "logs", ep)
		if err != nil {
			t.Fatalf("rewriteCollectorLoopbackConfig(Redaction=false): %v", err)
		}
		var doc map[string]any
		if err := yaml.Unmarshal(out, &doc); err != nil {
			t.Fatalf("yaml.Unmarshal rewritten: %v", err)
		}
		exps, _ := doc["exporters"].(map[string]any)
		bqMap, _ := exps["bigquery"].(map[string]any)
		redMap, _ := bqMap["redaction"].(map[string]any)
		gotChildYAML, err := extractYAMLStringSlice(redMap["blocked_value_patterns"])
		if err != nil {
			t.Fatalf("extract child blocked_value_patterns: %v", err)
		}
		wantChildYAML := []string{"^YAML_SEC_[0-9]+$$", "COST_$$[0-9]+"}
		if !slices.Equal(gotChildYAML, wantChildYAML) {
			t.Fatalf("child YAML blocked_value_patterns = %q, want %q", gotChildYAML, wantChildYAML)
		}
	})

	t.Run("CrossFragmentEnvAndYAMLFlowRegexStrings", func(t *testing.T) {
		t.Setenv("REVIEW_DOLLAR", "$")
		t.Setenv("REVIEW_WORD", "prefix")
		t.Setenv("REVIEW_A", "$")
		t.Setenv("REVIEW_B", "$")
		t.Setenv("REVIEW_FLOW_RX", "[a-z]")
		t.Setenv("AUTH_RX", "token: [A-Z0-9]+")
		t.Setenv("AUTH_ESC_RX", "token: $${secret}")
		t.Setenv("TICKET_RX", "#ticket-[0-9]+")
		t.Setenv("TICKET_ESC_RX", "#ticket-$${id}")
		t.Setenv("NULL_RX", "null")
		t.Setenv("TILDE_RX", "~")
		t.Setenv("DASH_RX", "---")
		t.Setenv("ESC_ENV_RX", "foo$${literal")
		t.Setenv("REVIEW_SYNTHETIC_POLICY", `["\\Q\u0024\u0024{item}\\E"]`)
		t.Setenv("REVIEW_SINGLE_SEP_RX", "^---$")
		t.Setenv("REVIEW_NON_YAML_PERCENT_RX", "^%TOKEN$")
		t.Setenv("REVIEW_BOUNDARY_RX", `secret\b`)
		t.Setenv("REVIEW_COMBINED_ENV_LIST", `["^L${env:REVIEW_DOLLAR}{env:REVIEW_WORD}R$", "${env:REVIEW_FLOW_RX}", "${env:AUTH_RX}", "${env:AUTH_ESC_RX}", "${env:TICKET_RX}", "${env:TICKET_ESC_RX}", "${env:NULL_RX}", "${env:TILDE_RX}", "${env:DASH_RX}", "${env:ESC_ENV_RX}", "\\Q\u0024\u0024{item}\\E", "\\Q${env:REVIEW_A}${env:REVIEW_B}{item}\\E", "${env:REVIEW_SINGLE_SEP_RX}", "${env:REVIEW_BOUNDARY_RX}", "${env:REVIEW_NON_YAML_PERCENT_RX}"]`)

		// Verify lookupEnvConfmapProvider falls back verbatim on non-YAML regex strings like "[a-z",
		// while permitting single-doc "---\n[a-z" and "- a\n...\n".
		for _, tc := range []struct {
			name string
			val  string
			want string
		}{
			{name: "partial_char_class", val: "[a-z", want: "[a-z"},
			{name: "leading_doc_start_invalid_yaml", val: "---\n[a-z", want: "---\n[a-z"},
			{name: "single_doc_with_doc_end", val: "- a\n...\n"},
			{name: "bom_and_tab_yaml_directive_single_doc", val: "\uFEFF%YAML\t1.1\n---\n[a-z", want: "\uFEFF%YAML\t1.1\n---\n[a-z"},
			{name: "bom_and_tab_tag_directive_unicode_eol_single_doc", val: "\uFEFF%YAML\t1.2\u2028%TAG\t! !custom\u2028---\u2028[a-z", want: "\uFEFF%YAML\t1.2\u2028%TAG\t! !custom\u2028---\u2028[a-z"},
			{name: "bom_only_before_doc_start_single_doc", val: "\uFEFF---\r[a-z", want: "\uFEFF---\r[a-z"},
		} {
			provider := &lookupEnvConfmapProvider{
				lookupEnv: func(name string) (string, bool) {
					if name == "PARTIAL_VAR" {
						return tc.val, true
					}
					return "", false
				},
			}
			ret, rErr := provider.Retrieve(t.Context(), "env:PARTIAL_VAR", nil)
			if rErr != nil {
				t.Fatalf("lookupEnvConfmapProvider.Retrieve(%s) error: %v", tc.name, rErr)
			}
			if tc.want != "" {
				if s, sErr := ret.AsString(); sErr != nil || s != tc.want {
					t.Fatalf("Retrieve(%s) AsString = (%q, %v), want (%q, nil)", tc.name, s, sErr, tc.want)
				}
			}
			_ = ret.Close(t.Context())
		}

		for _, redactionFlag := range []bool{true, false} {
			for _, form := range []struct {
				name       string
				patterns   string
				wantPrefix []string
				wantChild  []string
			}{
				{
					name:       "inline_elements",
					patterns:   "\n        - '^L${env:REVIEW_DOLLAR}{env:REVIEW_WORD}R$'\n        - '\\Q${env:REVIEW_A}${env:REVIEW_B}{item}\\E'\n        - \"\\\\Q\\u0024\\u0024{inline}\\\\E\"\n        - '${env:REVIEW_FLOW_RX}'\n        - '${env:AUTH_RX}'\n        - '${env:AUTH_ESC_RX}'\n        - '${env:TICKET_RX}'\n        - '${env:TICKET_ESC_RX}'\n        - '${env:NULL_RX}'\n        - '${env:TILDE_RX}'\n        - '${env:DASH_RX}'\n        - '^label-$${literal'\n        - '^label-$$$${literal'\n        - '^label-$${env:LITERAL}'\n        - '^$${ok}-$${still_ok}'\n        - '${env:ESC_ENV_RX}'\n        - '${env:REVIEW_SINGLE_SEP_RX}'\n        - '${env:REVIEW_BOUNDARY_RX}'\n        - '^L$$'\n        - '[0-9]'",
					wantPrefix: []string{"^LprefixR$", `\Q${env:REVIEW_B}{item}\E`, `\Q${inline}\E`, "[a-z]", "token: [A-Z0-9]+", "token: ${secret}", "#ticket-[0-9]+", "#ticket-${id}", "null", "~", "---", "^label-${literal", "^label-$${literal", "^label-${env:LITERAL}", "^${ok}-${still_ok}", "foo${literal", "^---$", `secret\b`, "^L$", "[0-9]"},
					wantChild:  []string{"^LprefixR$$", `\Q$${env:REVIEW_B}{item}\E`, `\Q$${inline}\E`, "[a-z]", "token: [A-Z0-9]+", "token: $${secret}", "#ticket-[0-9]+", "#ticket-$${id}", "null", "~", "---", "^label-$${literal", "^label-$$$${literal", "^label-$${env:LITERAL}", "^$${ok}-$${still_ok}", "foo$${literal", "^---$$", `secret\b`, "^L$$", "[0-9]"},
				},
				{
					name:       "balanced_escaped_placeholder_default",
					patterns:   "\n        - '\\Q${env:REVIEW_FALLBACK:-$${item}}\\E'\n        - '${env:REVIEW_FALLBACK:-$${item1}-${env:OTHER:-$${item2}}}'\n        - '\\Q${env:LABEL:-$${item}\\E[{]\\Q}\\E'",
					wantPrefix: []string{`\Q${env:REVIEW_FALLBACK:-${item}}\E`, `${env:REVIEW_FALLBACK:-${item1}-${env:OTHER:-${item2}}}`, `\Q${env:LABEL:-${item}\E[{]\Q}\E`},
					wantChild:  []string{`\Q$${env:REVIEW_FALLBACK:-$${item}}\E`, `$${env:REVIEW_FALLBACK:-$${item1}-$${env:OTHER:-$${item2}}}`, `\Q$${env:LABEL:-$${item}\E[{]\Q}\E`},
				},
				{
					name:       "env_unicode_escaped_dollars",
					patterns:   "${env:REVIEW_SYNTHETIC_POLICY}",
					wantPrefix: []string{`\Q${item}\E`},
					wantChild:  []string{`\Q$${item}\E`},
				},
				{
					name:       "env_list",
					patterns:   "${env:REVIEW_COMBINED_ENV_LIST}",
					wantPrefix: []string{"^LprefixR$", "[a-z]", "token: [A-Z0-9]+", "token: ${secret}", "#ticket-[0-9]+", "#ticket-${id}", "null", "~", "---", "foo${literal", `\Q${item}\E`, `\Q${env:REVIEW_B}{item}\E`, "^---$", `secret\b`, "^%TOKEN$"},
					wantChild:  []string{"^LprefixR$$", "[a-z]", "token: [A-Z0-9]+", "token: $${secret}", "#ticket-[0-9]+", "#ticket-$${id}", "null", "~", "---", "foo$${literal", `\Q$${item}\E`, `\Q$${env:REVIEW_B}{item}\E`, "^---$$", `secret\b`, "^%TOKEN$$"},
				},
			} {
				t.Run(fmt.Sprintf("redaction=%t/%s", redactionFlag, form.name), func(t *testing.T) {
					raw := baseYAML(form.patterns)
					cfgPath := filepath.Join(t.TempDir(), "collector-confmap-parity.yaml")
					if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
						t.Fatalf("write config: %v", err)
					}
					cfg := RunnerConfig{
						Mode:            ModeCollector,
						CollectorBin:    os.Args[0],
						CollectorConfig: cfgPath,
						Signals:         []string{"logs"},
						Redaction:       redactionFlag,
						ProjectID:       "bench-project",
						DatasetID:       "otel_bench",
						Location:        "US",
					}
					meta, err := validateCollectorPreflightConfigWithMeta(cfg, "logs")
					if err != nil {
						t.Fatalf("validateCollectorPreflightConfigWithMeta: %v", err)
					}
					got := meta.effectiveRedactionConfig.BlockedValuePatterns
					if len(got) < len(form.wantPrefix) || !slices.Equal(got[:len(form.wantPrefix)], form.wantPrefix) {
						t.Fatalf("effective BlockedValuePatterns = %q, want prefix %q", got, form.wantPrefix)
					}
					out, _, err := rewriteCollectorLoopbackConfig([]byte(raw), cfg, "logs", ep)
					if err != nil {
						t.Fatalf("rewriteCollectorLoopbackConfig: %v", err)
					}
					var doc map[string]any
					if err := yaml.Unmarshal(out, &doc); err != nil {
						t.Fatalf("yaml.Unmarshal rewritten: %v", err)
					}
					exps, _ := doc["exporters"].(map[string]any)
					bqMap, _ := exps["bigquery"].(map[string]any)
					redMap, _ := bqMap["redaction"].(map[string]any)
					gotChildYAML, err := extractYAMLStringSlice(redMap["blocked_value_patterns"])
					if err != nil {
						t.Fatalf("extract child blocked_value_patterns: %v", err)
					}
					if len(gotChildYAML) < len(form.wantChild) || !slices.Equal(gotChildYAML[:len(form.wantChild)], form.wantChild) {
						t.Fatalf("child YAML blocked_value_patterns = %q, want prefix %q", gotChildYAML, form.wantChild)
					}
				})
			}
		}
	})

	t.Run("MultiDocumentYAMLAndNestedDefaultsFailClosedWithoutLeak", func(t *testing.T) {
		for _, redactionFlag := range []bool{true, false} {
			modeLabel := fmt.Sprintf("redaction=%t", redactionFlag)
			t.Run(modeLabel, func(t *testing.T) {
				for _, tc := range []struct {
					name     string
					expr     string
					envVars  map[string]string
					secrets  []string
					wantSubs []string
				}{
					{
						name: "MultiDocYAMLEnvOuter",
						expr: "${env:BQ_TEST_MULTIDOC}",
						envVars: map[string]string{
							"BQ_TEST_MULTIDOC": "- '^FIRST_SECRET$'\n---\n- '^SECOND_SECRET$'",
						},
						secrets:  []string{"FIRST_SECRET", "SECOND_SECRET"},
						wantSubs: []string{"redaction.blocked_value_patterns", "multi-document YAML"},
					},
					{
						name: "MultiDocYAMLSecondDocSyntaxErrorOuter",
						expr: "${env:BQ_TEST_MULTIDOC_SYNTAX}",
						envVars: map[string]string{
							"BQ_TEST_MULTIDOC_SYNTAX": "- '^FIRST_SECRET$'\n---\n[SECOND_BROKEN_SECRET",
						},
						secrets:  []string{"FIRST_SECRET", "SECOND_BROKEN_SECRET"},
						wantSubs: []string{"redaction.blocked_value_patterns", "multi-document YAML"},
					},
					{
						name: "MultiDocYAMLEnvElement",
						expr: `["${env:BQ_TEST_MULTIDOC_ELEM}"]`,
						envVars: map[string]string{
							"BQ_TEST_MULTIDOC_ELEM": "FIRST_ELEM_SECRET\n---\nSECOND_ELEM_SECRET",
						},
						secrets:  []string{"FIRST_ELEM_SECRET", "SECOND_ELEM_SECRET"},
						wantSubs: []string{"redaction.blocked_value_patterns", "multi-document YAML"},
					},
					{
						name: "NestedUnsupportedSchemeValidatedWhenOuterSet_Outer",
						expr: "${env:REVIEW_POLICY:-${unregistered:review_secret}}",
						envVars: map[string]string{
							"REVIEW_POLICY": `["^MARKER_SECRET_[0-9]+$"]`,
						},
						secrets:  []string{"MARKER_SECRET", "review_secret", "unregistered"},
						wantSubs: []string{"redaction.blocked_value_patterns", "unsupported collector config provider (only env is supported)"},
					},
					{
						name: "NestedUnsupportedSchemeValidatedWhenOuterSet_Element",
						expr: `["^L${env:REVIEW_POLICY:-${unregistered:review_secret}}R$"]`,
						envVars: map[string]string{
							"REVIEW_POLICY": "MARKER_PREFIX_SECRET",
						},
						secrets:  []string{"MARKER_PREFIX_SECRET", "review_secret", "unregistered"},
						wantSubs: []string{"redaction.blocked_value_patterns", "unsupported collector config provider (only env is supported)"},
					},
					{
						name: "NestedFileSchemeValidatedWhenOuterSet_ViaEnvIndirection",
						expr: "${env:REVIEW_WRAPPER}",
						envVars: map[string]string{
							"REVIEW_WRAPPER": `${env:REVIEW_POLICY:-${file:/etc/shadow_secret_path}}`,
							"REVIEW_POLICY":  `["^OK_SECRET$"]`,
						},
						secrets:  []string{"shadow_secret_path", "/etc/", "OK_SECRET", "file"},
						wantSubs: []string{"redaction.blocked_value_patterns", "unsupported collector config provider (only env is supported)"},
					},
					{
						name: "SensitiveProviderSchemeNeverEchoed_ElementEnv",
						expr: `["${env:P}"]`,
						envVars: map[string]string{
							"P": `${SENSITIVEMARKER:secret_value}`,
						},
						secrets:  []string{"SENSITIVEMARKER", "secret_value"},
						wantSubs: []string{"redaction.blocked_value_patterns", "unsupported collector config provider (only env is supported)"},
					},
					{
						name: "SensitiveProviderSchemeNeverEchoed_OuterEnv",
						expr: "${env:P}",
						envVars: map[string]string{
							"P": `${SENSITIVEMARKER:secret_value}`,
						},
						secrets:  []string{"SENSITIVEMARKER", "secret_value"},
						wantSubs: []string{"redaction.blocked_value_patterns", "unsupported collector config provider (only env is supported)"},
					},
					{
						name:     "SensitiveProviderSchemeNeverEchoed_DirectElement",
						expr:     `["${SENSITIVEMARKER:secret_value}"]`,
						secrets:  []string{"SENSITIVEMARKER", "secret_value"},
						wantSubs: []string{"redaction.blocked_value_patterns", "unsupported collector config provider (only env is supported)"},
					},
					{
						name: "SensitiveProviderSchemeNeverEchoed_NestedDefaultOuterSet",
						expr: "${env:REVIEW_POLICY:-${SENSITIVEMARKER:secret_value}}",
						envVars: map[string]string{
							"REVIEW_POLICY": `["^MARKER_SECRET$"]`,
						},
						secrets:  []string{"MARKER_SECRET", "SENSITIVEMARKER", "secret_value"},
						wantSubs: []string{"redaction.blocked_value_patterns", "unsupported collector config provider (only env is supported)"},
					},
					{
						name:     "UnclosedEnvRefInElementRejected",
						expr:     `["^label-${env:REVIEW_SUFFIX"]`,
						secrets:  []string{"REVIEW_SUFFIX", "^label-"},
						wantSubs: []string{"blocked_value_patterns[0]", "unclosed collector config reference"},
					},
					{
						name:     "UnclosedEnvRefAfterEscapedDollarInElementRejected",
						expr:     `["^label-$$${env:REVIEW_SUFFIX"]`,
						secrets:  []string{"REVIEW_SUFFIX", "^label-"},
						wantSubs: []string{"blocked_value_patterns[0]", "unclosed collector config reference"},
					},
					{
						name: "UnclosedCrossFragmentEnvRefRejected",
						expr: `["^L${env:REVIEW_DOLLAR}{env:UNCLOSED_SECRET"]`,
						envVars: map[string]string{
							"REVIEW_DOLLAR": "$",
						},
						secrets:  []string{"UNCLOSED_SECRET", "^L"},
						wantSubs: []string{"blocked_value_patterns[0]", "unclosed collector config reference"},
					},
					{
						name: "UnclosedEnvRefInsideEnvValueRejected",
						expr: `["${env:UNCLOSED_ENV_ELEM}"]`,
						envVars: map[string]string{
							"UNCLOSED_ENV_ELEM": "secret_${unclosed_elem",
						},
						secrets:  []string{"secret_", "unclosed_elem"},
						wantSubs: []string{"blocked_value_patterns[0]", "unclosed collector config reference"},
					},
					{
						name:     "UnclosedOuterEnvRefRejected",
						expr:     `"${env:UNCLOSED_OUTER_SECRET"`,
						secrets:  []string{"UNCLOSED_OUTER_SECRET"},
						wantSubs: []string{"redaction.blocked_value_patterns", "unclosed collector config reference"},
					},
					{
						name: "NestedMultiDocEnvValidatedWhenOuterSet",
						expr: `["^L${env:REVIEW_POLICY:-${env:BQ_TEST_NESTED_MULTIDOC}}R$"]`,
						envVars: map[string]string{
							"REVIEW_POLICY":           "MARKER_OK_SECRET",
							"BQ_TEST_NESTED_MULTIDOC": "doc1_SECRET\n---\ndoc2_SECRET",
						},
						secrets:  []string{"MARKER_OK_SECRET", "doc1_SECRET", "doc2_SECRET"},
						wantSubs: []string{"redaction.blocked_value_patterns", "multi-document YAML"},
					},
					{
						name: "MultiDocDoc1InvalidColonSeparatorRejected",
						expr: "${env:BQ_TEST_MULTIDOC_BAD_DOC1}",
						envVars: map[string]string{
							"BQ_TEST_MULTIDOC_BAD_DOC1": ":\n---\nsecond_SECRET",
						},
						secrets:  []string{"second_SECRET"},
						wantSubs: []string{"redaction.blocked_value_patterns", "multi-document YAML"},
					},
					{
						name: "MultiDocDoc1InvalidFlowOpenRejected",
						expr: "${env:BQ_TEST_MULTIDOC_BAD_FLOW}",
						envVars: map[string]string{
							"BQ_TEST_MULTIDOC_BAD_FLOW": "[\n---\n- second_SECRET",
						},
						secrets:  []string{"second_SECRET"},
						wantSubs: []string{"redaction.blocked_value_patterns", "multi-document YAML"},
					},
					{
						name: "MultiDocLeadingStartWithBadDoc1Rejected",
						expr: "${env:BQ_TEST_MULTIDOC_BAD_LEADING}",
						envVars: map[string]string{
							"BQ_TEST_MULTIDOC_BAD_LEADING": "---\n:\n---\nsecond_SECRET",
						},
						secrets:  []string{"second_SECRET"},
						wantSubs: []string{"redaction.blocked_value_patterns", "multi-document YAML"},
					},
					{
						name: "MultiDocDocEndMarkerWithInvalidDoc1Rejected",
						expr: "${env:BQ_TEST_MULTIDOC_BAD_DOTS}",
						envVars: map[string]string{
							"BQ_TEST_MULTIDOC_BAD_DOTS": ":\r\n...\r\nsecond_SECRET",
						},
						secrets:  []string{"second_SECRET"},
						wantSubs: []string{"redaction.blocked_value_patterns", "multi-document YAML"},
					},
					{
						name: "MultiDocUnicodeNELLineBreakRejected",
						expr: "${env:BQ_TEST_MULTIDOC_NEL}",
						envVars: map[string]string{
							"BQ_TEST_MULTIDOC_NEL": ":\u0085---\u0085second_NEL_SECRET",
						},
						secrets:  []string{"second_NEL_SECRET"},
						wantSubs: []string{"redaction.blocked_value_patterns", "multi-document YAML"},
					},
					{
						name: "MultiDocUnicodeLineSeparatorRejected",
						expr: "${env:BQ_TEST_MULTIDOC_LS}",
						envVars: map[string]string{
							"BQ_TEST_MULTIDOC_LS": ":\u2028---\u2028second_LS_SECRET",
						},
						secrets:  []string{"second_LS_SECRET"},
						wantSubs: []string{"redaction.blocked_value_patterns", "multi-document YAML"},
					},
					{
						name: "MultiDocUnicodeParagraphSeparatorRejected",
						expr: "${env:BQ_TEST_MULTIDOC_PS}",
						envVars: map[string]string{
							"BQ_TEST_MULTIDOC_PS": ":\u2029---\u2029second_PS_SECRET",
						},
						secrets:  []string{"second_PS_SECRET"},
						wantSubs: []string{"redaction.blocked_value_patterns", "multi-document YAML"},
					},
					{
						name: "MultiDocUnicodeLineSeparatorDocEndRejected",
						expr: "${env:BQ_TEST_MULTIDOC_LS_END}",
						envVars: map[string]string{
							"BQ_TEST_MULTIDOC_LS_END": ":\u2028...\u2028second_LS_END_SECRET",
						},
						secrets:  []string{"second_LS_END_SECRET"},
						wantSubs: []string{"redaction.blocked_value_patterns", "multi-document YAML"},
					},
					{
						name: "UnclosedSingleUnicodeDollarInEnvListRejected",
						expr: "${env:REVIEW_UNCLOSED}",
						envVars: map[string]string{
							"REVIEW_UNCLOSED": `["\\Q\u0024{SECRET_UNCLOSED_ITEM\\E"]`,
						},
						secrets:  []string{"SECRET_UNCLOSED_ITEM", `\Q`},
						wantSubs: []string{"blocked_value_patterns[0]", "unclosed collector config reference"},
					},
					{
						name: "UnclosedOddTripleUnicodeDollarInEnvListRejected",
						expr: "${env:REVIEW_UNCLOSED_TRIPLE}",
						envVars: map[string]string{
							"REVIEW_UNCLOSED_TRIPLE": `["\\Q\u0024\u0024\u0024{SECRET_TRIPLE_ITEM\\E"]`,
						},
						secrets:  []string{"SECRET_TRIPLE_ITEM", `\Q`},
						wantSubs: []string{"blocked_value_patterns[0]", "unclosed collector config reference"},
					},
					{
						name:     "EscapedDollarThenUnclosedRefRejected",
						expr:     `["^$${ok}-${env:UNCLOSED_SECRET"]`,
						secrets:  []string{"UNCLOSED_SECRET", "ok"},
						wantSubs: []string{"blocked_value_patterns[0]", "unclosed collector config reference"},
					},
					{
						name:     "TruncatedEscapedPlaceholderDefaultInQERejected",
						expr:     `['\Q${env:REVIEW_FALLBACK:-$${item}\E']`,
						secrets:  []string{"REVIEW_FALLBACK", "item"},
						wantSubs: []string{"blocked_value_patterns[0]", "unclosed collector config reference"},
					},
					{
						name:     "TruncatedEscapedPlaceholderDefaultNoCloseBraceRejected",
						expr:     `["${env:A:-$${item"]`,
						secrets:  []string{"item"},
						wantSubs: []string{"blocked_value_patterns[0]", "unclosed collector config reference"},
					},
					{
						name:     "TruncatedEscapedPlaceholderWithLiteralBraceClassRejected",
						expr:     `['\Q${env:LABEL:-$${item}\E[{']`,
						secrets:  []string{"LABEL", "item"},
						wantSubs: []string{"blocked_value_patterns[0]", "unclosed collector config reference"},
					},
					{
						name: "MultiDocUnicodeBOMBeforeLaterDocStartRejected",
						expr: "${env:BQ_TEST_MULTIDOC_BOM_LATER}",
						envVars: map[string]string{
							"BQ_TEST_MULTIDOC_BOM_LATER": ":\n\uFEFF---\nSECOND_BOM_LATER_SECRET",
						},
						secrets:  []string{"SECOND_BOM_LATER_SECRET"},
						wantSubs: []string{"redaction.blocked_value_patterns", "multi-document YAML"},
					},
					{
						name: "MultiDocUnicodeBOMBeforeLaterDocStartLSRejected",
						expr: "${env:BQ_TEST_MULTIDOC_BOM_LATER_LS}",
						envVars: map[string]string{
							"BQ_TEST_MULTIDOC_BOM_LATER_LS": ":\u2028\uFEFF---\u2028SECOND_BOM_LATER_LS_SECRET",
						},
						secrets:  []string{"SECOND_BOM_LATER_LS_SECRET"},
						wantSubs: []string{"redaction.blocked_value_patterns", "multi-document YAML"},
					},
					{
						name: "MultiDocUnicodeBOMTabYAMLDirectiveVariantsRejected",
						expr: "${env:BQ_TEST_MULTIDOC_BOM_TAB}",
						envVars: map[string]string{
							"BQ_TEST_MULTIDOC_BOM_TAB": "\uFEFF%YAML\t1.1\r\n%TAG\t! !t\r\n:\r\n---\r\nSECOND_BOM_TAB_SECRET",
						},
						secrets:  []string{"SECOND_BOM_TAB_SECRET"},
						wantSubs: []string{"redaction.blocked_value_patterns", "multi-document YAML"},
					},
					{
						name: "MultiDocUnicodeBOMTabYAMLDirectiveCRRejected",
						expr: "${env:BQ_TEST_MULTIDOC_BOM_CR}",
						envVars: map[string]string{
							"BQ_TEST_MULTIDOC_BOM_CR": "\uFEFF%YAML\t1.1\r:\r---\rSECOND_CR_SECRET",
						},
						secrets:  []string{"SECOND_CR_SECRET"},
						wantSubs: []string{"redaction.blocked_value_patterns", "multi-document YAML"},
					},
					{
						name: "MultiDocUnicodeBOMTabYAMLDirectiveNELRejected",
						expr: "${env:BQ_TEST_MULTIDOC_BOM_NEL}",
						envVars: map[string]string{
							"BQ_TEST_MULTIDOC_BOM_NEL": "\uFEFF%TAG\t! !x\u0085:\u0085---\u0085SECOND_BOM_NEL_SECRET",
						},
						secrets:  []string{"SECOND_BOM_NEL_SECRET"},
						wantSubs: []string{"redaction.blocked_value_patterns", "multi-document YAML"},
					},
					{
						name: "MultiDocUnicodeBOMTabYAMLDirectiveLSAndPSRejected",
						expr: "${env:BQ_TEST_MULTIDOC_BOM_LS_PS}",
						envVars: map[string]string{
							"BQ_TEST_MULTIDOC_BOM_LS_PS": "\uFEFF%YAML\t1.1\u2028:\u2029---\u2028SECOND_BOM_LSPS_SECRET",
						},
						secrets:  []string{"SECOND_BOM_LSPS_SECRET"},
						wantSubs: []string{"redaction.blocked_value_patterns", "multi-document YAML"},
					},
					{
						name:     "UnsetElementRejectedWithoutLiteralNull",
						expr:     `["${env:BQ_TEST_DEFINITELY_UNSET_ELEM}"]`,
						wantSubs: []string{"blocked_value_patterns[0]", "expected string, got null"},
					},
					{
						name: "EmptyAndWhitespaceEnvElementsRejectedAsNull",
						expr: `["${env:BQ_TEST_EMPTY_ELEM}", "${env:BQ_TEST_WS_ELEM}"]`,
						envVars: map[string]string{
							"BQ_TEST_EMPTY_ELEM": "",
							"BQ_TEST_WS_ELEM":    "   \n",
						},
						wantSubs: []string{"blocked_value_patterns[0]", "expected string, got null"},
					},
					{
						name: "PolicySequenceWithNullElementRejected",
						expr: "${env:POLICY}",
						envVars: map[string]string{
							"POLICY": `[null]`,
						},
						wantSubs: []string{"blocked_value_patterns[0]", "expected string, got null"},
					},
					{
						name: "PolicySequenceWithTildeNullElementRejected",
						expr: "${env:POLICY}",
						envVars: map[string]string{
							"POLICY": `[~]`,
						},
						wantSubs: []string{"blocked_value_patterns[0]", "expected string, got null"},
					},
					{
						name: "OuterCommentNullEnvRejectedAsNull",
						expr: "${env:OUTER_COMMENT_ONLY}",
						envVars: map[string]string{
							"OUTER_COMMENT_ONLY": "# just a comment",
						},
						secrets:  []string{"just a comment"},
						wantSubs: []string{"redaction.blocked_value_patterns", "null"},
					},
					{
						name: "NestedSequenceRejected",
						expr: "${env:BQ_TEST_NESTED_SEQ}",
						envVars: map[string]string{
							"BQ_TEST_NESTED_SEQ": `[["SECRET_INNER_SEQ"]]`,
						},
						secrets:  []string{"SECRET_INNER_SEQ"},
						wantSubs: []string{"blocked_value_patterns[0]", "expected string, got sequence"},
					},
					{
						name: "OuterEnvSequenceMapElementWithDelimiterNeverLeaks",
						expr: "${env:POLICY}",
						envVars: map[string]string{
							"POLICY": `[{"secret::key": "secret_policy_val"}]`,
						},
						secrets:  []string{"secret::key", "secret_policy_val", "::"},
						wantSubs: []string{"blocked_value_patterns[0]", "expected string, got map"},
					},
					{
						name: "OuterEnvSequenceValidMappingRegexThenRawMapBlamesExactIndex",
						expr: "${env:POLICY}",
						envVars: map[string]string{
							"AUTH_RX": "token: [A-Z0-9]+",
							"POLICY":  `["${env:AUTH_RX}", {"secret::key": "secret_policy_val"}]`,
						},
						secrets:  []string{"secret::key", "secret_policy_val", "token: [A-Z0-9]+", "::"},
						wantSubs: []string{"blocked_value_patterns[1]", "expected string, got map"},
					},
				} {
					t.Run(tc.name, func(t *testing.T) {
						for k, v := range tc.envVars {
							t.Setenv(k, v)
						}
						raw := baseYAML(tc.expr)
						cfgPath := filepath.Join(t.TempDir(), "collector-confmap-bad.yaml")
						if err := os.WriteFile(cfgPath, []byte(raw), 0o600); err != nil {
							t.Fatalf("write config: %v", err)
						}
						cfg := RunnerConfig{
							Mode:            ModeCollector,
							CollectorBin:    os.Args[0],
							CollectorConfig: cfgPath,
							Signals:         []string{"logs"},
							Redaction:       redactionFlag,
							ProjectID:       "bench-project",
							DatasetID:       "otel_bench",
							Location:        "US",
						}
						checkErr := func(label string, gotErr error) {
							t.Helper()
							if gotErr == nil {
								t.Fatalf("%s expected error for %s (%s)", label, tc.name, modeLabel)
							}
							for _, want := range tc.wantSubs {
								if !strings.Contains(gotErr.Error(), want) {
									t.Fatalf("%s error = %q, want %q", label, gotErr.Error(), want)
								}
							}
							for _, secret := range tc.secrets {
								if strings.Contains(gotErr.Error(), secret) {
									t.Fatalf("%s error leaked secret %q: %q", label, secret, gotErr.Error())
								}
							}
						}
						_, _, rwErr := rewriteCollectorLoopbackConfig([]byte(raw), cfg, "logs", ep)
						checkErr("rewriteCollectorLoopbackConfig", rwErr)
						_, preErr := validateCollectorPreflightConfigWithMeta(cfg, "logs")
						checkErr("validateCollectorPreflightConfigWithMeta", preErr)
					})
				}
			})
		}
	})
}

func TestHasMultiDocumentYAMLMarkersUnicodeBOMAndTabDirectives(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		val  string
		want bool
	}{
		{name: "bom_tab_yaml_single_lf", val: "\uFEFF%YAML\t1.1\n---\n- '^a$'", want: false},
		{name: "bom_tab_yaml_and_tag_single_cr", val: "\uFEFF%YAML\t1.1\r%TAG\t! !t\r---\r- '^a$'", want: false},
		{name: "bom_tab_yaml_single_crlf", val: "\uFEFF%YAML\t1.1\r\n---\r\n[broken", want: false},
		{name: "bom_tab_yaml_single_nel", val: "\uFEFF%YAML\t1.1\u0085---\u0085[broken", want: false},
		{name: "bom_tab_tag_single_ls", val: "\uFEFF%TAG\t! !t\u2028---\u2028[broken", want: false},
		{name: "bom_tab_yaml_single_ps", val: "\uFEFF%YAML\t1.1\u2029---\u2029[broken", want: false},
		{name: "bom_tab_yaml_multi_lf", val: "\uFEFF%YAML\t1.1\n:\n---\nsecond", want: true},
		{name: "bom_tab_yaml_multi_cr", val: "\uFEFF%YAML\t1.1\r:\r---\rsecond", want: true},
		{name: "bom_tab_yaml_multi_crlf", val: "\uFEFF%YAML\t1.1\r\n:\r\n---\r\nsecond", want: true},
		{name: "bom_tab_tag_multi_nel", val: "\uFEFF%TAG\t! !t\u0085:\u0085---\u0085second", want: true},
		{name: "bom_tab_yaml_multi_ls", val: "\uFEFF%YAML\t1.1\u2028:\u2028---\u2028second", want: true},
		{name: "bom_tab_yaml_multi_ps", val: "\uFEFF%YAML\t1.1\u2029:\u2029---\u2029second", want: true},
		{name: "bom_before_doc_start_then_end_content", val: "\uFEFF---\r\na\r\n...\r\nb", want: true},
		{name: "bom_before_comment_and_doc_start_single", val: "\uFEFF# comment\n---\n- '^a$'", want: false},
		{name: "bom_before_later_doc_start_after_bad_doc1_lf", val: ":\n\uFEFF---\nsecond", want: true},
		{name: "bom_before_later_doc_start_after_bad_doc1_cr", val: ":\r\uFEFF---\rsecond", want: true},
		{name: "bom_before_later_doc_start_after_bad_doc1_crlf", val: ":\r\n\uFEFF---\r\nsecond", want: true},
		{name: "bom_before_later_doc_start_after_bad_doc1_nel", val: ":\u0085\uFEFF---\u0085second", want: true},
		{name: "bom_before_later_doc_start_after_bad_doc1_ls", val: ":\u2028\uFEFF---\u2028second", want: true},
		{name: "bom_before_later_doc_start_after_bad_doc1_ps", val: ":\u2029\uFEFF---\u2029second", want: true},
		{name: "bom_before_later_doc_end_after_bad_doc1", val: ":\n\uFEFF...\nsecond", want: true},
		{name: "bom_on_non_marker_line_not_stripped_after_broken_single_doc", val: ":\n\uFEFFnonmarker", want: false},
		{name: "bom_on_non_marker_comment_line_after_directive", val: "%YAML\t1.1\n\uFEFF# comment\n[broken", want: false},
		{name: "bom_before_directive_after_content_not_stripped", val: ":\n\uFEFF%YAML\t1.1", want: false},
		{name: "bom_before_later_directive_and_doc_start_fails_naive_trim", val: "\n\uFEFF%YAML\t1.1\n---\n[broken", want: true},
		{name: "bom_before_directive_after_comment_and_doc_start", val: "# header\n\uFEFF%YAML\t1.1\n---\n[broken", want: true},
		{name: "bom_before_comment_after_doc_end_is_trailing_trivia", val: ":\n...\n\uFEFF# comment", want: false},
		{name: "bom_before_spaced_comment_after_doc_end_is_trailing_trivia", val: "a: 1\n...\n\uFEFF   # comment", want: false},
		{name: "bom_before_whitespace_after_doc_end_is_trailing_trivia", val: ":\n...\n\uFEFF   \t", want: false},
		{name: "repeated_bom_before_comment_after_doc_end_is_trailing_trivia", val: ":\n...\n\uFEFF\uFEFF# trailing comment", want: false},
		{name: "space_before_bom_comment_after_doc_end_is_trailing_trivia", val: ":\n...\n  \uFEFF# trailing comment", want: false},
		{name: "tab_space_bom_space_comment_after_doc_end_is_trailing_trivia", val: ":\n...\n\t \uFEFF  # trailing comment", want: false},
		{name: "space_bom_spaces_after_doc_end_is_trailing_trivia", val: ":\n...\n  \uFEFF   ", want: false},
		{name: "bom_before_second_doc_after_doc_end", val: ":\n...\n\uFEFFa: 1", want: true},
		{name: "space_before_bom_second_doc_after_doc_end", val: ":\n...\n  \uFEFFa: 1", want: true},
		{name: "repeated_bom_doc_start_after_doc_end", val: ":\n...\n\uFEFF\uFEFF---", want: true},
		{name: "space_before_bom_plain_text_after_doc_end", val: ":\n...\n  \uFEFFplain_text", want: true},
		{name: "bom_before_second_doc_start_after_doc_end", val: ":\n...\n\uFEFF---", want: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasMultiDocumentYAMLMarkers(tc.val); got != tc.want {
				t.Fatalf("hasMultiDocumentYAMLMarkers(%q) = %v, want %v", tc.val, got, tc.want)
			}
		})
	}

	t.Run("non_marker_bom_keeps_single_doc_error_not_multidoc", func(t *testing.T) {
		lookup := func(name string) (string, bool) {
			switch name {
			case "SINGLE_BOM_BROKEN":
				return "[unclosed\n\uFEFF# single doc markerless BOM line", true
			case "TRAILING_BOM_COMMENT":
				return ":\n...\n\uFEFF# trailing comment", true
			case "VALID_DOC1_TRAILING_BOM_COMMENT":
				return "- '^secret_pat$'\n...\n\uFEFF# trailing comment", true
			case "VALID_DOC1_TRAILING_REPEATED_BOM_COMMENT":
				return "- '^secret_pat$'\n...\n\uFEFF\uFEFF# trailing comment", true
			case "VALID_DOC1_TRAILING_SPACE_BOM_COMMENT":
				return "- '^secret_pat$'\n...\n\t \uFEFF  # trailing comment", true
			case "VALID_DOC1_TRAILING_BOM_BLANK":
				return "- '^secret_pat$'\n...\n\uFEFF   ", true
			case "VALID_DOC1_TRAILING_SPACE_BOM_BLANK":
				return "- '^secret_pat$'\n...\n  \uFEFF   ", true
			case "MULTI_BOM_DOC_START":
				return ":\u2028\uFEFF---\nsecond", true
			case "MULTI_BOM_AFTER_END":
				return ":\n...\n\uFEFFa: 1", true
			case "MULTI_SPACE_BOM_AFTER_END":
				return ":\n...\n  \uFEFFa: 1", true
			case "VALID_DOC1_MULTI_BOM_AFTER_END":
				return "- '^ok$'\n...\n\uFEFFa: 1", true
			default:
				return "", false
			}
		}
		for _, valid := range []string{
			"[unclosed\n\uFEFF# single doc markerless BOM line",
			":\n...\n\uFEFF# trailing comment",
			":\n...\n\uFEFF\uFEFF# trailing comment",
			":\n...\n  \uFEFF# trailing comment",
			":\n...\n\t \uFEFF  # trailing comment",
			"secret_pat\n...\n  \uFEFF   ",
			"secret_pat\n...\n\uFEFF# trailing comment",
			"verbosity: basic\n...\n\uFEFF# trailing comment",
			"---\n...\n\uFEFF# trailing comment",
			"secret_pat\n...\n\uFEFF   ",
		} {
			if err := validateSingleDocEnvYAML(valid); err != nil {
				t.Fatalf("validateSingleDocEnvYAML(%q) = %v, want nil", valid, err)
			}
		}
		for _, multi := range []string{
			"secret_pat\n...\n\uFEFFa: 1",
			"secret_pat\n...\n  \uFEFFa: 1",
			"secret_pat\n...\n\uFEFF\uFEFF---",
			"secret_pat\n...\n  \uFEFFplain_text",
			"secret_pat\n...\n\uFEFF---",
			"secret_pat\n...\nfoo",
			"a: 1\n---\n",
		} {
			if err := validateSingleDocEnvYAML(multi); err == nil || !strings.Contains(err.Error(), "multi-document YAML in environment variable is not allowed") {
				t.Fatalf("validateSingleDocEnvYAML(%q) = %v, want multi-document error", multi, err)
			}
		}
		_, errSingle := resolveAndValidateCollectorBlockedValuePatterns("${env:SINGLE_BOM_BROKEN}", "exporters.bigquery", lookup)
		if errSingle == nil || !strings.Contains(errSingle.Error(), "expected YAML sequence of strings, got string") || strings.Contains(errSingle.Error(), "multi-document YAML") {
			t.Fatalf("SINGLE_BOM_BROKEN err = %v, want non-multidoc sequence error", errSingle)
		}
		_, errTrailing := resolveAndValidateCollectorBlockedValuePatterns("${env:TRAILING_BOM_COMMENT}", "exporters.bigquery", lookup)
		if errTrailing == nil || strings.Contains(errTrailing.Error(), "multi-document YAML") {
			t.Fatalf("TRAILING_BOM_COMMENT err = %v, want non-multidoc error", errTrailing)
		}
		for _, k := range []string{
			"VALID_DOC1_TRAILING_BOM_COMMENT",
			"VALID_DOC1_TRAILING_REPEATED_BOM_COMMENT",
			"VALID_DOC1_TRAILING_SPACE_BOM_COMMENT",
			"VALID_DOC1_TRAILING_BOM_BLANK",
			"VALID_DOC1_TRAILING_SPACE_BOM_BLANK",
		} {
			got, err := resolveAndValidateCollectorBlockedValuePatterns("${env:"+k+"}", "exporters.bigquery", lookup)
			if err != nil || !slices.Equal(got, []string{"^secret_pat$"}) {
				t.Fatalf("%s = (%v, %v), want [^secret_pat$]", k, got, err)
			}
		}
		for _, k := range []string{"MULTI_BOM_DOC_START", "MULTI_BOM_AFTER_END", "MULTI_SPACE_BOM_AFTER_END", "VALID_DOC1_MULTI_BOM_AFTER_END"} {
			_, errMulti := resolveAndValidateCollectorBlockedValuePatterns("${env:"+k+"}", "exporters.bigquery", lookup)
			if errMulti == nil || !strings.Contains(errMulti.Error(), "multi-document YAML in environment variable is not allowed") {
				t.Fatalf("%s err = %v, want multi-document YAML error", k, errMulti)
			}
		}
	})
}

func TestPreEscapeConfmapExpanderMatchesUpstreamConfmap(t *testing.T) {
	t.Parallel()
	resolveUpstream := func(
		t *testing.T, inlineRoot any, lookupEnv func(string) (string, bool),
	) (any, []string, error, error) {
		t.Helper()
		const rootURI = collectorInlineConfmapScheme + ":blocked_value_patterns"
		rootFactory := confmap.NewProviderFactory(func(confmap.ProviderSettings) confmap.Provider {
			return &inlineConfmapProvider{
				scheme: collectorInlineConfmapScheme,
				uri:    rootURI,
				data:   map[string]any{"blocked_value_patterns": inlineRoot},
			}
		})
		envFactory := confmap.NewProviderFactory(func(confmap.ProviderSettings) confmap.Provider {
			return &lookupEnvConfmapProvider{lookupEnv: lookupEnv}
		})
		resolver, err := confmap.NewResolver(confmap.ResolverSettings{
			URIs:              []string{rootURI},
			ProviderFactories: []confmap.ProviderFactory{rootFactory, envFactory},
			DefaultScheme:     collectorEnvConfmapScheme,
		})
		if err != nil {
			return nil, nil, err, nil
		}
		defer func() {
			t.Helper()
			shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer shutCancel()
			if shutErr := resolver.Shutdown(shutCtx); shutErr != nil {
				t.Errorf("confmap resolver Shutdown: %v", shutErr)
			}
		}()
		resolvedConf, err := resolver.Resolve(t.Context())
		if err != nil {
			return nil, nil, err, nil
		}
		rawVal := resolvedConf.Get("blocked_value_patterns")
		var decoded struct {
			Patterns []string `mapstructure:"blocked_value_patterns"`
		}
		uErr := resolvedConf.Unmarshal(&decoded)
		return rawVal, decoded.Patterns, nil, uErr
	}

	var unescapePre func(v any) any
	unescapePre = func(v any) any {
		switch x := v.(type) {
		case preEscapeExpandedValue:
			return unescapePre(x.value)
		case string:
			return strings.ReplaceAll(x, "$$", "$")
		case []any:
			out := make([]any, len(x))
			for i, elem := range x {
				out[i] = unescapePre(elem)
			}
			return out
		case map[string]any:
			out := make(map[string]any, len(x))
			for k, mv := range x {
				out[k] = unescapePre(mv)
			}
			return out
		default:
			return x
		}
	}

	envMap := map[string]string{
		"SET_STR":        "tok_[0-9]+",
		"SET_NUM":        "12345",
		"SET_BOOL":       "true",
		"SET_FLOAT":      "3.14",
		"SET_HEX":        "0x2A",
		"SET_FLOAT_PAD":  "3.1400",
		"SET_BOOL_UPPER": "TRUE",
		"SET_EMPTY":      "",
		"DOLLAR":         "$",
		"INDIRECT":       "${env:SET_STR}",
		"COERCED_IN":     "${env:SET_NUM}",
		"COERCED_HEX":    "${env:SET_HEX}",
		"MAP_VAL":        "nested: 1",
		"MULTIDOC":       "doc1_SECRET\n---\ndoc2_SECRET",
		"BAD_SCHEME":     "${file:/etc/passwd}",
		"CYCLIC_A":       "${env:CYCLIC_B}",
		"CYCLIC_B":       "${env:CYCLIC_A}",
	}
	lookup := func(name string) (string, bool) {
		v, ok := envMap[name]
		return v, ok
	}

	corpus := []struct {
		name             string
		inlineRoot       any
		wantErr          bool
		wantVal          any
		wantStrings      []string
		wantDecodeErr    bool
		wantUnclosedPres bool
	}{
		{
			name:        "plain_env_expansion",
			inlineRoot:  []any{"${env:SET_STR}", "${SET_STR}"},
			wantVal:     []any{"tok_[0-9]+", "tok_[0-9]+"},
			wantStrings: []string{"tok_[0-9]+", "tok_[0-9]+"},
		},
		{
			name:        "defaults_set_and_unset",
			inlineRoot:  []any{"${env:SET_STR:-fb}", "${env:UNSET_VAR:-fb_[0-9]+}", "${env:UNSET_VAR:-}"},
			wantVal:     []any{"tok_[0-9]+", "fb_[0-9]+", ""},
			wantStrings: []string{"tok_[0-9]+", "fb_[0-9]+", ""},
		},
		{
			name:        "escaped_dollar_runs",
			inlineRoot:  []any{"$${literal}", "$$${SET_STR}", "$$$${literal}", "$$$$${literal}", "^L$$", "^$${ok}-$$$${bad}"},
			wantVal:     []any{"${literal}", "$tok_[0-9]+", "$${literal}", "$$", "^L$", "^${ok}-$${bad}"},
			wantStrings: []string{"${literal}", "$tok_[0-9]+", "$${literal}", "$$", "^L$", "^${ok}-$${bad}"},
		},
		{
			name:        "balanced_escaped_placeholder_default",
			inlineRoot:  []any{`\Q${env:REVIEW_FALLBACK:-$${item}}\E`},
			wantVal:     []any{`\Q${env:REVIEW_FALLBACK:-${item}}\E`},
			wantStrings: []string{`\Q${env:REVIEW_FALLBACK:-${item}}\E`},
		},
		{
			name:        "balanced_escaped_placeholder_with_literal_brace_class",
			inlineRoot:  []any{`\Q${env:LABEL:-$${item}\E[{]\Q}\E`},
			wantVal:     []any{`\Q${env:LABEL:-${item}\E[{]\Q}\E`},
			wantStrings: []string{`\Q${env:LABEL:-${item}\E[{]\Q}\E`},
		},
		{
			name:             "truncated_escaped_placeholder_default",
			inlineRoot:       []any{`\Q${env:REVIEW_FALLBACK:-$${item}\E`},
			wantVal:          []any{`\Q${env:REVIEW_FALLBACK:-${item}\E`},
			wantStrings:      []string{`\Q${env:REVIEW_FALLBACK:-${item}\E`},
			wantUnclosedPres: true,
		},
		{
			name:             "unclosed_after_odd_dollars",
			inlineRoot:       []any{"^label-$$${env:UNCLOSED"},
			wantVal:          []any{"^label-$${env:UNCLOSED"},
			wantStrings:      []string{"^label-$${env:UNCLOSED"},
			wantUnclosedPres: true,
		},
		{
			name:        "cross_fragment_dollar_valid",
			inlineRoot:  []any{"^L${env:DOLLAR}{env:SET_STR}R$"},
			wantVal:     []any{"^Ltok_[0-9]+R$"},
			wantStrings: []string{"^Ltok_[0-9]+R$"},
		},
		{
			name:             "cross_fragment_dollar_unclosed",
			inlineRoot:       []any{"^L${env:DOLLAR}{env:UNCLOSED"},
			wantVal:          []any{"^L${env:UNCLOSED"},
			wantStrings:      []string{"^L${env:UNCLOSED"},
			wantUnclosedPres: true,
		},
		{
			name:        "yaml_coerced_scalars_via_env",
			inlineRoot:  []any{"${env:SET_NUM}", "${env:SET_BOOL}", "${env:SET_FLOAT}", "${env:COERCED_IN}"},
			wantVal:     []any{12345, true, 3.14, 12345},
			wantStrings: []string{"12345", "true", "3.14", "12345"},
		},
		{
			name:        "yaml_coerced_noncanonical_scalar_spellings_via_env",
			inlineRoot:  []any{"${env:SET_HEX}", "${env:SET_FLOAT_PAD}", "${env:SET_BOOL_UPPER}", "${env:COERCED_HEX}"},
			wantVal:     []any{42, 3.14, true, 42},
			wantStrings: []string{"0x2A", "3.1400", "TRUE", "0x2A"},
		},
		{
			name:        "env_indirection_chain",
			inlineRoot:  []any{"${env:INDIRECT}", "${env:UNSET:-${env:SET_STR:-def}}"},
			wantVal:     []any{"tok_[0-9]+", "tok_[0-9]+"},
			wantStrings: []string{"tok_[0-9]+", "tok_[0-9]+"},
		},
		{
			name:        "nested_default_with_escaped_placeholder",
			inlineRoot:  []any{"${env:OUTER_UNSET:-${env:INNER_UNSET:-$${ok}}}"},
			wantVal:     []any{"${env:OUTER_UNSET:-${env:INNER_UNSET:-${ok}}}"},
			wantStrings: []string{"${env:OUTER_UNSET:-${env:INNER_UNSET:-${ok}}}"},
		},
		{
			name:        "outer_empty_or_unset",
			inlineRoot:  []any{"${env:SET_EMPTY}", "${env:MISSING_VAR}"},
			wantVal:     []any{nil, nil},
			wantStrings: []string{"", ""},
		},
		{name: "invalid_scheme_direct", inlineRoot: []any{"${file:/etc/passwd}"}, wantErr: true},
		{name: "invalid_scheme_nested_in_env", inlineRoot: []any{"${env:BAD_SCHEME}"}, wantErr: true},
		{name: "invalid_scheme_opaque_dollar", inlineRoot: []any{"${env:UNSET:-$foo}"}, wantErr: true},
		{name: "invalid_uri_empty_and_bad_scheme_chars", inlineRoot: []any{"${1bad:x}"}, wantErr: true},
		{name: "empty_braces_err", inlineRoot: []any{"${}"}, wantErr: true},
		{name: "cyclic_expansion_err", inlineRoot: []any{"${env:CYCLIC_A}"}, wantErr: true},
		{
			name:        "scalar_env_list",
			inlineRoot:  "${env:INDIRECT}",
			wantVal:     "tok_[0-9]+",
			wantStrings: []string{"tok_[0-9]+"},
		},
		{
			name:        "scalar_unset_embedded_expands_empty",
			inlineRoot:  "pre-${env:MISSING_VAR}-post",
			wantVal:     "pre--post",
			wantStrings: []string{"pre--post"},
		},
		{
			name:        "scalar_embedded_yaml_bytes_matches",
			inlineRoot:  "pre-${env:MAP_VAL}-post",
			wantVal:     "pre-nested: 1-post",
			wantStrings: []string{"pre-nested: 1-post"},
		},
		{
			name:          "map_element_decode_err_both_sides",
			inlineRoot:    []any{map[string]any{"k": "${env:SET_STR}"}},
			wantVal:       []any{map[string]any{"k": "tok_[0-9]+"}},
			wantDecodeErr: true,
		},
		{name: "scalar_embedded_multidoc_fails", inlineRoot: "pre-${env:MULTIDOC}-post", wantErr: true},
	}

	for _, tc := range corpus {
		t.Run(tc.name, func(t *testing.T) {
			upVal, upStrings, upErr, upDecodeErr := resolveUpstream(t, tc.inlineRoot, lookup)
			preExpanded, preErr := expandBlockedPatternsPreservingEscapedDollars(tc.inlineRoot, lookup)
			if tc.wantErr {
				if upErr == nil || preErr == nil {
					t.Fatalf("expected error from both resolvers: upErr=%v preErr=%v", upErr, preErr)
				}
				if gotUp, gotPre := sanitizeCollectorConfmapError(upErr).Error(), sanitizeCollectorConfmapError(preErr).Error(); gotUp != gotPre {
					t.Fatalf("sanitized error mismatch: upstream=%q preEscape=%q", gotUp, gotPre)
				}
				return
			}
			if upErr != nil || preErr != nil {
				t.Fatalf("unexpected error: upErr=%v preErr=%v", upErr, preErr)
			}
			gotPreVal := unescapePre(preExpanded)
			if !reflect.DeepEqual(gotPreVal, tc.wantVal) {
				t.Fatalf("preEscape value mismatch:\ngot:  %#v\nwant: %#v", gotPreVal, tc.wantVal)
			}
			if !reflect.DeepEqual(upVal, tc.wantVal) {
				t.Fatalf("upstream value mismatch:\ngot:  %#v\nwant: %#v", upVal, tc.wantVal)
			}
			if tc.wantDecodeErr {
				if upDecodeErr == nil {
					t.Fatalf("expected upstream Unmarshal([]string) decode error for value %#v", upVal)
				}
				preSeq, isSeq := preEscapeContainerAsValue(preExpanded).([]any)
				if !isSeq || len(preSeq) == 0 {
					t.Fatalf("expected non-empty sequence container for %#v", preExpanded)
				}
				if _, sOK := preEscapeElementAsString(preSeq[0]); sOK {
					t.Fatalf("expected non-stringifiable element in %#v", preSeq[0])
				}
				return
			}
			if upDecodeErr != nil {
				t.Fatalf("upstream Unmarshal([]string) unexpected error: %v", upDecodeErr)
			}
			if !slices.Equal(upStrings, tc.wantStrings) {
				t.Fatalf("upstream decoded strings = %q, want %q", upStrings, tc.wantStrings)
			}
			var preStrings []string
			unclosed := false
			if preSeq, isSeq := preEscapeContainerAsValue(preExpanded).([]any); isSeq {
				preStrings = make([]string, len(preSeq))
				for i, elem := range preSeq {
					s, sOK := preEscapeElementAsString(elem)
					if !sOK {
						t.Fatalf("element %d (%#v) lost string representation in preEscapeConfmapExpander", i, elem)
					}
					if hasUnclosedUnescapedConfmapInterpolation(s) {
						unclosed = true
					}
					preStrings[i] = strings.ReplaceAll(s, "$$", "$")
				}
			} else {
				s, sOK := preEscapeElementAsString(preExpanded)
				if !sOK {
					t.Fatalf("scalar (%#v) lost string representation in preEscapeConfmapExpander", preExpanded)
				}
				if hasUnclosedUnescapedConfmapInterpolation(s) {
					unclosed = true
				}
				preStrings = []string{strings.ReplaceAll(s, "$$", "$")}
			}
			if unclosed != tc.wantUnclosedPres {
				t.Fatalf("hasUnclosedUnescapedConfmapInterpolation = %v, want %v (expanded=%#v)", unclosed, tc.wantUnclosedPres, preExpanded)
			}
			if !slices.Equal(preStrings, tc.wantStrings) {
				t.Fatalf("preEscape decoded strings = %q, want %q", preStrings, tc.wantStrings)
			}
		})
	}
}

func TestCollectorIntegrationRedactionEnvBlockedValuePatterns(t *testing.T) {
	collectorBin := findCollectorDistBinary(t)
	t.Setenv("BQ_TEST_ENV_WORD_BOUNDARY_RX", `\bID-[0-9]+\b`)
	t.Setenv("BQ_TEST_ENV_REDACT_PATTERNS", `["CUSTOM_END_DOLLAR_[0-9]+$", "COST_\\$$[0-9]+", "${env:BQ_TEST_ENV_WORD_BOUNDARY_RX}"]`)

	cfgPath := filepath.Join(t.TempDir(), "collector-env-redact-integration.yaml")
	const rawYAML = `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  attributes/redact_samples:
    actions:
      - key: sample.anchor_match
        value: CUSTOM_END_DOLLAR_1234
        action: upsert
      - key: sample.anchor_nonmatch
        value: CUSTOM_END_DOLLAR_1234_suffix
        action: upsert
      - key: sample.cost_literal
        value: COST_$$99
        action: upsert
      - key: sample.word_boundary_match
        value: prefix ID-12345 suffix
        action: upsert
      - key: sample.word_boundary_nonmatch
        value: XID-12345
        action: upsert
      - key: sample.default_bearer
        value: Bearer sk-secret0123456789abcdef
        action: upsert
  batch:
    send_batch_size: 4
    timeout: 50ms
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      table: otel_logs
      synthesize_insert_id: true
    redaction:
      enabled: true
      blocked_value_patterns: ${env:BQ_TEST_ENV_REDACT_PATTERNS}
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [attributes/redact_samples, batch]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	fakeSrv := bqfake.NewServer(t)
	fakeSrv.SetDiscardRows(false)

	cfg := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    collectorBin,
		CollectorConfig: cfgPath,
		Signals:         []string{"logs"},
		WorkloadProfile: WorkloadProfileAccessLogs,
		Redaction:       true,
		Workers:         1,
		BatchSize:       4,
		maxBatches:      1,
		Duration:        5 * time.Second,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
	if hardErr != nil || softErr != nil {
		t.Fatalf("runCollectorSingleSignalWithFake hard=%v soft=%v", hardErr, softErr)
	}
	if lossErr := checkSignalResultLossless(cfg, "logs", res, softErr); lossErr != nil {
		t.Fatalf("checkSignalResultLossless: %v", lossErr)
	}
	if res.MatchedRows != 4 || res.DeliveredRows != 4 || res.Telemetry.RedactedValuesTotal <= 0 {
		t.Fatalf("matched=%d delivered=%d redacted=%d, want 4/4/>0",
			res.MatchedRows, res.DeliveredRows, res.Telemetry.RedactedValuesTotal)
	}
	rows := fakeSrv.Rows("otel_logs")
	if len(rows) != 4 {
		t.Fatalf("len(otel_logs) = %d, want 4", len(rows))
	}
	rawAttrs, ok := rows[0]["attributes"].(string)
	if !ok || rawAttrs == "" {
		t.Fatalf("row[0] missing attributes JSON string: %+v", rows[0])
	}
	var attrs map[string]any
	if err := json.Unmarshal([]byte(rawAttrs), &attrs); err != nil {
		t.Fatalf("unmarshal row[0] attributes: %v (%s)", err, rawAttrs)
	}
	if got := attrs["sample.anchor_match"]; got != "[REDACTED]" {
		t.Fatalf("sample.anchor_match = %v, want [REDACTED] (regex $ end anchor preserved)", got)
	}
	if got := attrs["sample.anchor_nonmatch"]; got != "CUSTOM_END_DOLLAR_1234_suffix" {
		t.Fatalf("sample.anchor_nonmatch = %v, want unredacted CUSTOM_END_DOLLAR_1234_suffix (regex $ anchor must not over-match)", got)
	}
	if got := attrs["sample.cost_literal"]; got != "[REDACTED]" {
		t.Fatalf("sample.cost_literal = %v, want [REDACTED] (literal $ escaped properly)", got)
	}
	if got := attrs["sample.word_boundary_match"]; got != "prefix [REDACTED] suffix" {
		t.Fatalf("sample.word_boundary_match = %v, want %q (nested \\b preserved, not decoded as backspace)", got, "prefix [REDACTED] suffix")
	}
	if got := attrs["sample.word_boundary_nonmatch"]; got != "XID-12345" {
		t.Fatalf("sample.word_boundary_nonmatch = %v, want unredacted XID-12345 (\\b word boundary enforced)", got)
	}
	if got := attrs["sample.default_bearer"]; got != "[REDACTED]" {
		t.Fatalf("sample.default_bearer = %v, want [REDACTED] (benchmark default secret pattern merged)", got)
	}
}

func TestCollectorIntegrationAllowPartialFailuresZeroMatchedRowsFails(t *testing.T) {
	collectorBin := findCollectorDistBinary(t)
	enc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(LogsTableSchema): %v", err)
	}

	cfgPath := filepath.Join(t.TempDir(), "collector-zero-match-partial.yaml")
	const rawYAML = `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  batch:
    send_batch_size: 2
    timeout: 50ms
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      table: otel_logs
      synthesize_insert_id: true
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
`
	if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	fakeSrv := bqfake.NewServer(t)
	fakeSrv.SetDiscardRows(true)

	unrelatedTS := time.Date(2026, 8, 12, 14, 35, 10, 0, time.UTC)
	var (
		nextID   atomic.Int64
		replaced atomic.Bool
	)
	fakeSrv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
		if table != "otel_logs" || len(serialized) == 0 {
			return serialized
		}
		replaced.Store(true)
		out := make([][]byte, 0, len(serialized))
		for range serialized {
			id := nextID.Add(1)
			raw, eErr := enc.Encode(transform.Row{
				"timestamp":               unrelatedTS.UnixMicro(),
				"timestamp_source":        "observed",
				"time_unix_nano":          unrelatedTS.UnixNano(),
				"observed_time_unix_nano": unrelatedTS.UnixNano(),
				"receive_time":            unrelatedTS.UnixMicro(),
				"receive_time_unix_nano":  unrelatedTS.UnixNano(),
				"log_name":                "projects/test-project/logs/unrelated",
				"insert_id":               fmt.Sprintf("unrelated-col-%d", id),
				"body":                    `"unrelated"`,
			})
			if eErr != nil {
				t.Errorf("Encode(unrelated-col-%d): %v", id, eErr)
				return serialized
			}
			out = append(out, raw)
		}
		return out
	})

	cfg := RunnerConfig{
		Mode:                 ModeCollector,
		CollectorBin:         collectorBin,
		CollectorConfig:      cfgPath,
		Signals:              []string{"logs"},
		WorkloadProfile:      WorkloadProfileAccessLogs,
		Workers:              1,
		BatchSize:            2,
		maxBatches:           1,
		Duration:             5 * time.Second,
		WarmupDuration:       0,
		AllowPartialFailures: true,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
	if hardErr != nil {
		t.Fatalf("runCollectorSingleSignalWithFake hardErr = %v, want nil", hardErr)
	}
	if !replaced.Load() {
		t.Fatal("before-commit replacement hook never fired")
	}
	if !res.Reconciled || res.DeliveredRows != res.RecordsSubmitted || res.MatchedRows != 0 || res.UnexpectedRows != res.RecordsSubmitted || res.MissingRows != res.RecordsSubmitted {
		t.Fatalf("got (reconciled=%v, delivered=%d, matched=%d, unexpected=%d, missing=%d, submitted=%d), want (true, %d, 0, %d, %d, %d)",
			res.Reconciled, res.DeliveredRows, res.MatchedRows, res.UnexpectedRows, res.MissingRows, res.RecordsSubmitted,
			res.RecordsSubmitted, res.RecordsSubmitted, res.RecordsSubmitted, res.RecordsSubmitted)
	}
	lossErr := checkSignalResultLossless(cfg, "logs", res, softErr)
	if lossErr == nil || !strings.Contains(lossErr.Error(), "matched 0 submitted rows") {
		t.Fatalf("checkSignalResultLossless(AllowPartialFailures=true, MatchedRows=0) = %v, want matched 0 submitted rows error", lossErr)
	}
}
