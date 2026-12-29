// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/plog/plogotlp"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/types/descriptorpb"
	"gopkg.in/yaml.v3"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/testbench/diagredact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

func TestModeCollectorNormalizeValidation(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "collector.yaml")
	if err := os.WriteFile(cfgPath, []byte("receivers: {}\nexporters: {}\nservice: {}\n"), 0o600); err != nil {
		t.Fatalf("write temp collector config: %v", err)
	}

	invalidMode := RunnerConfig{Mode: "invalid-mode"}
	if err := invalidMode.Normalize(); err == nil {
		t.Fatal("expected Normalize error for invalid mode")
	}

	missingBin := RunnerConfig{
		Mode:            ModeCollector,
		CollectorConfig: cfgPath,
	}
	if err := missingBin.Normalize(); err == nil {
		t.Fatal("expected Normalize error when CollectorBin is empty in collector mode")
	}

	valid := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    os.Args[0],
		CollectorConfig: cfgPath,
	}
	if err := valid.Normalize(); err != nil {
		t.Fatalf("Normalize() unexpected error: %v", err)
	}
	if valid.Mode != ModeCollector {
		t.Fatalf("Mode = %q, want %q", valid.Mode, ModeCollector)
	}
	if valid.ProjectID != "bench-project" || valid.DatasetID != "otel_bench" {
		t.Fatalf("default project/dataset = %q/%q, want bench-project/otel_bench", valid.ProjectID, valid.DatasetID)
	}
	if valid.StreamPoolSize != 0 || valid.ConnectionPoolSize != 0 || valid.MaxInflightRequests != 0 || valid.MaxRequestBytes != 0 {
		t.Fatalf("expected zero write.* fields in collector mode to inherit YAML settings, got stream=%d conn=%d inflight=%d reqBytes=%d",
			valid.StreamPoolSize, valid.ConnectionPoolSize, valid.MaxInflightRequests, valid.MaxRequestBytes)
	}

	nonCollector := RunnerConfig{Mode: ModeBQFake}
	if err := nonCollector.Normalize(); err != nil {
		t.Fatalf("ModeBQFake Normalize() unexpected error: %v", err)
	}
	if nonCollector.StreamPoolSize != 4 || nonCollector.ConnectionPoolSize != 4 || nonCollector.MaxInflightRequests != 32 || nonCollector.MaxRequestBytes != 8*1024*1024 {
		t.Fatalf("ModeBQFake write.* defaults = (%d, %d, %d, %d), want (4, 4, 32, 8388608)",
			nonCollector.StreamPoolSize, nonCollector.ConnectionPoolSize, nonCollector.MaxInflightRequests, nonCollector.MaxRequestBytes)
	}

	rejectExplicitLive := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    os.Args[0],
		CollectorConfig: cfgPath,
		ProjectID:       "my-prod-project",
		DatasetID:       "prod_ds",
	}
	if err := rejectExplicitLive.Normalize(); err == nil {
		t.Fatal("expected Normalize error for explicit live ProjectID/DatasetID when CollectorAllowLive is false")
	}

	rejectHermeticEphemeral := RunnerConfig{
		Mode:             ModeCollector,
		CollectorBin:     os.Args[0],
		CollectorConfig:  cfgPath,
		EphemeralDataset: true,
	}
	if err := rejectHermeticEphemeral.Normalize(); err == nil {
		t.Fatal("expected Normalize error for EphemeralDataset when CollectorAllowLive is false")
	}

	rejectLiveEmptyProject := RunnerConfig{
		Mode:               ModeCollector,
		CollectorBin:       os.Args[0],
		CollectorConfig:    cfgPath,
		CollectorAllowLive: true,
		DatasetID:          "my_ds",
	}
	if err := rejectLiveEmptyProject.Normalize(); err == nil {
		t.Fatal("expected Normalize error when CollectorAllowLive is true and ProjectID is empty")
	}

	rejectLiveBenchProject := RunnerConfig{
		Mode:               ModeCollector,
		CollectorBin:       os.Args[0],
		CollectorConfig:    cfgPath,
		CollectorAllowLive: true,
		ProjectID:          "bench-project",
		DatasetID:          "my_ds",
	}
	if err := rejectLiveBenchProject.Normalize(); err == nil {
		t.Fatal("expected Normalize error when CollectorAllowLive is true and ProjectID is bench-project")
	}

	validLive := RunnerConfig{
		Mode:               ModeCollector,
		CollectorBin:       os.Args[0],
		CollectorConfig:    cfgPath,
		CollectorAllowLive: true,
		ProjectID:          "my-live-proj",
		DatasetID:          "my_ds",
	}
	if err := validLive.Normalize(); err != nil {
		t.Fatalf("Normalize() unexpected error for valid live config: %v", err)
	}
	if validLive.ProjectID != "my-live-proj" || validLive.DatasetID != "my_ds" {
		t.Fatalf("live project/dataset = %q/%q, want my-live-proj/my_ds", validLive.ProjectID, validLive.DatasetID)
	}

	validLiveEphemeral := RunnerConfig{
		Mode:               ModeCollector,
		CollectorBin:       os.Args[0],
		CollectorConfig:    cfgPath,
		CollectorAllowLive: true,
		ProjectID:          "my-live-proj",
		EphemeralDataset:   true,
	}
	if err := validLiveEphemeral.Normalize(); err != nil {
		t.Fatalf("Normalize() unexpected error for live ephemeral config: %v", err)
	}
	if !strings.HasPrefix(validLiveEphemeral.DatasetID, "otel_bench_") {
		t.Fatalf("ephemeral DatasetID = %q, want otel_bench_* prefix", validLiveEphemeral.DatasetID)
	}

	rejectAllowLiveBQFake := RunnerConfig{
		Mode:               ModeBQFake,
		CollectorAllowLive: true,
	}
	if err := rejectAllowLiveBQFake.Normalize(); err == nil {
		t.Fatal("expected Normalize error when CollectorAllowLive is true with ModeBQFake")
	}
}

func TestRewriteCollectorLoopbackConfigPreservesTrimPipeline(t *testing.T) {
	t.Parallel()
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
  memory_limiter: {check_interval: 1s}
  resource/trim_access_logs: {attributes: []}
  attributes/trim_access_logs: {actions: []}
  transform/trim_access_logs: {log_statements: []}
  batch: {send_batch_size: 500}
exporters:
  bigquery:
    project: orig-project
    dataset: orig_dataset
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [memory_limiter, resource/trim_access_logs, attributes/trim_access_logs, transform/trim_access_logs, batch]
      exporters: [bigquery]
`
	cfg := RunnerConfig{
		ProjectID:           "bench-project",
		DatasetID:           "otel_bench",
		Location:            "US",
		StreamPoolSize:      8,
		ConnectionPoolSize:  8,
		MaxInflightRequests: 32,
		MaxRequestBytes:     8 * 1024 * 1024,
	}
	ep := collectorEndpointOverride{
		otlpAddr:    "127.0.0.1:43179",
		healthAddr:  "127.0.0.1:13139",
		useBQFake:   true,
		fakeGRPCURL: "127.0.0.1:50051",
		fakeRESTURL: "http://127.0.0.1:8080",
	}

	out, meta, err := rewriteCollectorLoopbackConfig([]byte(rawYAML), cfg, "logs", ep)
	if err != nil {
		t.Fatalf("rewriteCollectorLoopbackConfig() error: %v", err)
	}
	if !meta.hasHealthCheck {
		t.Fatal("expected meta.hasHealthCheck=true")
	}

	var got struct {
		Extensions struct {
			HealthCheck struct {
				Endpoint string `yaml:"endpoint"`
			} `yaml:"health_check"`
		} `yaml:"extensions"`
		Receivers struct {
			OTLP struct {
				Protocols struct {
					GRPC struct {
						Endpoint string `yaml:"endpoint"`
					} `yaml:"grpc"`
				} `yaml:"protocols"`
			} `yaml:"otlp"`
		} `yaml:"receivers"`
		Processors map[string]any `yaml:"processors"`
		Exporters  struct {
			BigQuery struct {
				Project  string `yaml:"project"`
				Dataset  string `yaml:"dataset"`
				Endpoint struct {
					URL                   string `yaml:"url"`
					AdminURL              string `yaml:"admin_url"`
					Insecure              bool   `yaml:"insecure"`
					WithoutAuthentication bool   `yaml:"without_authentication"`
				} `yaml:"endpoint"`
			} `yaml:"bigquery"`
		} `yaml:"exporters"`
		Service struct {
			Pipelines struct {
				Logs struct {
					Processors []string `yaml:"processors"`
				} `yaml:"logs"`
			} `yaml:"pipelines"`
		} `yaml:"service"`
	}
	if unmarshalErr := yaml.Unmarshal(out, &got); unmarshalErr != nil {
		t.Fatalf("unmarshal rewritten YAML: %v", unmarshalErr)
	}
	if got.Receivers.OTLP.Protocols.GRPC.Endpoint != ep.otlpAddr {
		t.Fatalf("otlp endpoint = %q, want %q", got.Receivers.OTLP.Protocols.GRPC.Endpoint, ep.otlpAddr)
	}
	if got.Extensions.HealthCheck.Endpoint != ep.healthAddr {
		t.Fatalf("health_check endpoint = %q, want %q", got.Extensions.HealthCheck.Endpoint, ep.healthAddr)
	}
	bqEP := got.Exporters.BigQuery.Endpoint
	if bqEP.URL != ep.fakeGRPCURL || bqEP.AdminURL != ep.fakeRESTURL || !bqEP.Insecure || !bqEP.WithoutAuthentication {
		t.Fatalf("unexpected bigquery fake endpoint rewrite: %+v", bqEP)
	}
	wantProcs := []string{
		"memory_limiter",
		"resource/trim_access_logs",
		"attributes/trim_access_logs",
		"transform/trim_access_logs",
		"batch",
	}
	if !slices.Equal(got.Service.Pipelines.Logs.Processors, wantProcs) {
		t.Fatalf("logs pipeline processors = %v, want %v", got.Service.Pipelines.Logs.Processors, wantProcs)
	}
	for _, proc := range wantProcs[1:4] {
		if _, ok := got.Processors[proc]; !ok {
			t.Fatalf("processor definition %q missing after rewrite", proc)
		}
	}
}

func TestRewriteCollectorLoopbackConfigSafetyAndFidelity(t *testing.T) {
	t.Parallel()
	const customExporterYAML = `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
        max_recv_msg_size_mib: 64
      http:
        endpoint: 0.0.0.0:4318
processors:
  batch:
    send_batch_size: 500
exporters:
  bigquery/custom:
    project: orig-project
    dataset: orig_dataset
    location: US
  bigquery/unused:
    project: untouched-prod-project
    dataset: untouched_prod_ds
  otlp/unused:
    endpoint: prod-traces.example.com:4317
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery/custom]
    traces:
      receivers: [otlp]
      processors: [batch]
      exporters: [otlp/unused]
`
	cfg := RunnerConfig{
		ProjectID:           "bench-project",
		DatasetID:           "otel_bench",
		Location:            "US",
		Redaction:           true,
		StreamPoolSize:      4,
		ConnectionPoolSize:  4,
		MaxInflightRequests: 16,
		MaxRequestBytes:     8 * 1024 * 1024,
	}
	ep := collectorEndpointOverride{
		otlpAddr:    "127.0.0.1:43179",
		healthAddr:  "127.0.0.1:13139",
		metricsHost: "127.0.0.1",
		metricsPort: 18889,
		useBQFake:   true,
		fakeGRPCURL: "127.0.0.1:50051",
		fakeRESTURL: "http://127.0.0.1:8080",
	}

	out, meta, err := rewriteCollectorLoopbackConfig([]byte(customExporterYAML), cfg, "logs", ep)
	if err != nil {
		t.Fatalf("rewriteCollectorLoopbackConfig() error: %v", err)
	}
	if !meta.hasHealthCheck {
		t.Fatal("expected meta.hasHealthCheck=true")
	}

	var rewritten struct {
		Receivers struct {
			OTLP struct {
				Protocols map[string]any `yaml:"protocols"`
			} `yaml:"otlp"`
		} `yaml:"receivers"`
		Exporters map[string]struct {
			Project  string `yaml:"project"`
			Dataset  string `yaml:"dataset"`
			Endpoint struct {
				URL                   string `yaml:"url"`
				AdminURL              string `yaml:"admin_url"`
				Insecure              bool   `yaml:"insecure"`
				WithoutAuthentication bool   `yaml:"without_authentication"`
			} `yaml:"endpoint"`
			Redaction struct {
				Enabled              bool     `yaml:"enabled"`
				RedactLogBody        bool     `yaml:"redact_log_body"`
				BlockedValuePatterns []string `yaml:"blocked_value_patterns"`
			} `yaml:"redaction"`
		} `yaml:"exporters"`
		Service struct {
			Pipelines map[string]struct {
				Exporters []string `yaml:"exporters"`
			} `yaml:"pipelines"`
			Telemetry struct {
				Metrics struct {
					Readers []struct {
						Pull struct {
							Exporter struct {
								Prometheus struct {
									Host string `yaml:"host"`
									Port int    `yaml:"port"`
								} `yaml:"prometheus"`
							} `yaml:"exporter"`
						} `yaml:"pull"`
					} `yaml:"readers"`
				} `yaml:"metrics"`
			} `yaml:"telemetry"`
		} `yaml:"service"`
	}
	if unmarshalErr := yaml.Unmarshal(out, &rewritten); unmarshalErr != nil {
		t.Fatalf("unmarshal rewritten YAML: %v", unmarshalErr)
	}

	if _, hasHTTP := rewritten.Receivers.OTLP.Protocols["http"]; hasHTTP {
		t.Fatal("expected receivers.otlp.protocols.http to be deleted")
	}
	grpcProto, ok := rewritten.Receivers.OTLP.Protocols["grpc"].(map[string]any)
	if !ok {
		t.Fatalf("receivers.otlp.protocols.grpc missing or invalid: %#v", rewritten.Receivers.OTLP.Protocols["grpc"])
	}
	if grpcProto["endpoint"] != ep.otlpAddr {
		t.Fatalf("grpc.endpoint = %v, want %q", grpcProto["endpoint"], ep.otlpAddr)
	}
	if grpcProto["max_recv_msg_size_mib"] != 64 {
		t.Fatalf("grpc.max_recv_msg_size_mib = %v, want 64", grpcProto["max_recv_msg_size_mib"])
	}

	if _, hasUnused := rewritten.Exporters["bigquery/unused"]; hasUnused {
		t.Fatal("expected unreferenced bigquery/unused exporter to be deleted")
	}
	if _, hasUnusedOTLP := rewritten.Exporters["otlp/unused"]; hasUnusedOTLP {
		t.Fatal("expected unreferenced otlp/unused exporter to be deleted")
	}
	customBQ, hasCustom := rewritten.Exporters["bigquery/custom"]
	if !hasCustom {
		t.Fatal("expected bigquery/custom exporter to be preserved and rewritten")
	}
	if customBQ.Project != cfg.ProjectID || customBQ.Dataset != cfg.DatasetID {
		t.Fatalf("bigquery/custom project/dataset = %q/%q, want %q/%q", customBQ.Project, customBQ.Dataset, cfg.ProjectID, cfg.DatasetID)
	}
	if customBQ.Endpoint.URL != ep.fakeGRPCURL || customBQ.Endpoint.AdminURL != ep.fakeRESTURL || !customBQ.Endpoint.Insecure || !customBQ.Endpoint.WithoutAuthentication {
		t.Fatalf("unexpected bigquery/custom endpoint rewrite: %+v", customBQ.Endpoint)
	}
	if !customBQ.Redaction.Enabled || !customBQ.Redaction.RedactLogBody || len(customBQ.Redaction.BlockedValuePatterns) == 0 {
		t.Fatalf("unexpected redaction config when cfg.Redaction=true: %+v", customBQ.Redaction)
	}

	if _, hasTraces := rewritten.Service.Pipelines["traces"]; hasTraces {
		t.Fatal("expected inactive traces pipeline to be deleted")
	}
	if !slices.Equal(rewritten.Service.Pipelines["logs"].Exporters, []string{"bigquery/custom"}) {
		t.Fatalf("logs pipeline exporters = %v, want [bigquery/custom]", rewritten.Service.Pipelines["logs"].Exporters)
	}

	if len(rewritten.Service.Telemetry.Metrics.Readers) == 0 {
		t.Fatal("expected service.telemetry.metrics Prometheus pull reader to be injected")
	}
	promCfg := rewritten.Service.Telemetry.Metrics.Readers[0].Pull.Exporter.Prometheus
	if promCfg.Host != ep.metricsHost || promCfg.Port != ep.metricsPort {
		t.Fatalf("prometheus reader host:port = %q:%d, want %q:%d", promCfg.Host, promCfg.Port, ep.metricsHost, ep.metricsPort)
	}

	const mixedExportersYAML = `
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: orig
    dataset: orig_ds
  debug: {}
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery, debug]
`
	if _, _, mixedErr := rewriteCollectorLoopbackConfig([]byte(mixedExportersYAML), cfg, "logs", ep); mixedErr == nil {
		t.Fatal("expected error when active pipeline references non-bigquery exporter [bigquery, debug]")
	}

	const nonBQExporterYAML = `
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  otlp/prod:
    endpoint: prod.example.com:4317
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [otlp/prod]
`
	if _, _, nonBQErr := rewriteCollectorLoopbackConfig([]byte(nonBQExporterYAML), cfg, "logs", ep); nonBQErr == nil {
		t.Fatal("expected error when active pipeline references non-bigquery exporter [otlp/prod]")
	}

	const liveAutoCreateYAML = `
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: orig-project
    dataset: orig_dataset
    location: US
    auto_create:
      dataset: false
      tables: false
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	liveEP := collectorEndpointOverride{
		otlpAddr:    "127.0.0.1:43179",
		metricsHost: "127.0.0.1",
		metricsPort: 18890,
		useBQFake:   false,
	}
	liveCfgExisting := RunnerConfig{
		ProjectID:           "my-live-proj",
		DatasetID:           "existing_ds",
		Location:            "US",
		EphemeralDataset:    false,
		StreamPoolSize:      4,
		ConnectionPoolSize:  4,
		MaxInflightRequests: 16,
		MaxRequestBytes:     8 * 1024 * 1024,
	}
	liveOutExisting, _, liveErr := rewriteCollectorLoopbackConfig([]byte(liveAutoCreateYAML), liveCfgExisting, "logs", liveEP)
	if liveErr != nil {
		t.Fatalf("rewriteCollectorLoopbackConfig() live existing error: %v", liveErr)
	}

	var liveParsedExisting struct {
		Exporters struct {
			BigQuery struct {
				AutoCreate struct {
					Tables bool `yaml:"tables"`
				} `yaml:"auto_create"`
			} `yaml:"bigquery"`
		} `yaml:"exporters"`
	}
	if unmarshalErr := yaml.Unmarshal(liveOutExisting, &liveParsedExisting); unmarshalErr != nil {
		t.Fatalf("unmarshal live existing YAML: %v", unmarshalErr)
	}
	if liveParsedExisting.Exporters.BigQuery.AutoCreate.Tables {
		t.Fatal("expected auto_create.tables=false when useBQFake=false and EphemeralDataset=false")
	}

	liveCfgEphemeral := liveCfgExisting
	liveCfgEphemeral.DatasetID = "otel_bench_ephemeral"
	liveCfgEphemeral.EphemeralDataset = true
	liveOutEphemeral, _, ephemErr := rewriteCollectorLoopbackConfig([]byte(liveAutoCreateYAML), liveCfgEphemeral, "logs", liveEP)
	if ephemErr != nil {
		t.Fatalf("rewriteCollectorLoopbackConfig() live ephemeral error: %v", ephemErr)
	}

	var liveParsedEphemeral struct {
		Exporters struct {
			BigQuery struct {
				AutoCreate struct {
					Tables bool `yaml:"tables"`
				} `yaml:"auto_create"`
			} `yaml:"bigquery"`
		} `yaml:"exporters"`
	}
	if unmarshalErr := yaml.Unmarshal(liveOutEphemeral, &liveParsedEphemeral); unmarshalErr != nil {
		t.Fatalf("unmarshal live ephemeral YAML: %v", unmarshalErr)
	}
	if !liveParsedEphemeral.Exporters.BigQuery.AutoCreate.Tables {
		t.Fatal("expected auto_create.tables=true when EphemeralDataset=true")
	}
}

func TestParseCollectorPrometheusMetricsAndDrainTimeout(t *testing.T) {
	t.Parallel()
	const exposition = `
# HELP otelcol_exporter_bigquery_acknowledged_rows Rows acknowledged by BigQuery
# TYPE otelcol_exporter_bigquery_acknowledged_rows counter
otelcol_exporter_bigquery_acknowledged_rows{signal="logs"} 500
otelcol_exporter_bigquery_acknowledged_rows{signal="spans"} 999
# HELP otelcol_exporter_bigquery_append_bytes Bytes appended to BigQuery
# TYPE otelcol_exporter_bigquery_append_bytes counter
otelcol_exporter_bigquery_append_bytes{signal="logs"} 387500
# HELP otelcol_exporter_bigquery_redacted_values Redacted field values
# TYPE otelcol_exporter_bigquery_redacted_values counter
otelcol_exporter_bigquery_redacted_values{match_type="value_pattern",signal="logs"} 12
# HELP otelcol_exporter_queue_size Exporter queue size
# TYPE otelcol_exporter_queue_size gauge
otelcol_exporter_queue_size 0
# HELP otelcol_exporter_bigquery_inflight_requests Inflight BigQuery append requests
# TYPE otelcol_exporter_bigquery_inflight_requests gauge
otelcol_exporter_bigquery_inflight_requests 0
# HELP otelcol_exporter_send_failed_log_records Failed log records
# TYPE otelcol_exporter_send_failed_log_records counter
otelcol_exporter_send_failed_log_records 3
`
	sample := parseCollectorPrometheusMetrics(exposition, "logs", "bigquery")
	if sample.Telemetry.AcknowledgedRows != 500 {
		t.Fatalf("Telemetry.AcknowledgedRows = %d, want 500", sample.Telemetry.AcknowledgedRows)
	}
	if sample.Telemetry.AppendBytesTotal != 387500 {
		t.Fatalf("Telemetry.AppendBytesTotal = %d, want 387500", sample.Telemetry.AppendBytesTotal)
	}
	if sample.Telemetry.RedactedValuesTotal != 12 {
		t.Fatalf("Telemetry.RedactedValuesTotal = %d, want 12", sample.Telemetry.RedactedValuesTotal)
	}
	if sample.QueueSize != 0 {
		t.Fatalf("QueueSize = %d, want 0", sample.QueueSize)
	}
	if sample.InflightRequests != 0 {
		t.Fatalf("InflightRequests = %d, want 0", sample.InflightRequests)
	}
	if sample.SendFailed != 3 {
		t.Fatalf("SendFailed = %d, want 3", sample.SendFailed)
	}
	if sample.HeapAllocBytes != 0 {
		t.Fatalf("HeapAllocBytes = %d, want 0", sample.HeapAllocBytes)
	}

	t.Run("TracesSpansSignalLabelsAndExporterHelperSuffix", func(t *testing.T) {
		const tracesExposition = `
otelcol_exporter_bigquery_acknowledged_rows_total{exporter="bigquery",signal="spans"} 40
otelcol_exporter_bigquery_acknowledged_rows_total{exporter="bigquery",signal="logs"} 999
otelcol_exporter_bigquery_rejected_rows_total{exporter="bigquery",signal="spans",reason="request_permanent"} 3
otelcol_exporter_bigquery_rejected_rows_total{exporter="bigquery",signal="logs",reason="row_error"} 88
otelcol_exporter_bigquery_append_bytes_total{exporter="bigquery",signal="spans"} 32768
otelcol_exporter_bigquery_append_bytes_total{exporter="bigquery",signal="logs"} 111111
otelcol_exporter_bigquery_append_result_wait_count{exporter="bigquery",signal="spans"} 5
otelcol_exporter_bigquery_append_result_wait_count{exporter="bigquery",signal="logs"} 99
otelcol_exporter_bigquery_append_result_wait_sum{exporter="bigquery",signal="spans"} 0.05
otelcol_exporter_bigquery_append_result_wait_sum{exporter="bigquery",signal="logs"} 9.9
otelcol_exporter_bigquery_redacted_values_total{exporter="bigquery",signal="spans",match_type="key_glob"} 7
otelcol_exporter_bigquery_redacted_values_total{exporter="bigquery",signal="spans",match_type="value_pattern"} 5
otelcol_exporter_bigquery_redacted_values_total{exporter="bigquery",signal="logs",match_type="key_glob"} 50
otelcol_exporter_bigquery_backpressure_level{exporter="bigquery",signal="spans"} 0.75
otelcol_exporter_bigquery_backpressure_level{exporter="bigquery",signal="logs"} 0.99
otelcol_exporter_bigquery_effective_request_bytes{exporter="bigquery",signal="spans"} 4194304
otelcol_exporter_bigquery_effective_request_bytes{exporter="bigquery",signal="logs"} 1048576
otelcol_exporter_bigquery_backpressure_events_total{exporter="bigquery",signal="spans",trigger="throttle"} 2
otelcol_exporter_bigquery_backpressure_events_total{exporter="bigquery",signal="logs",trigger="throttle"} 77
otelcol_exporter_sent_spans_total{exporter="bigquery"} 40
otelcol_exporter_sent_log_records_total{exporter="bigquery"} 999
otelcol_exporter_send_failed_spans_total{exporter="bigquery"} 3
otelcol_exporter_send_failed_log_records_total{exporter="bigquery"} 88
otelcol_exporter_enqueue_failed_spans_total{exporter="bigquery"} 2
otelcol_exporter_enqueue_failed_log_records_total{exporter="bigquery"} 77
`
		trSample := parseCollectorPrometheusMetrics(tracesExposition, "traces", "bigquery")
		if trSample.Telemetry.AcknowledgedRows != 40 {
			t.Fatalf("Telemetry.AcknowledgedRows = %d, want 40", trSample.Telemetry.AcknowledgedRows)
		}
		if trSample.Telemetry.RejectedRows != 3 || trSample.RejectedRequestPermanent != 3 || trSample.RejectedRowError != 0 {
			t.Fatalf("unexpected rejected counts: total=%d reqPerm=%d rowErr=%d",
				trSample.Telemetry.RejectedRows, trSample.RejectedRequestPermanent, trSample.RejectedRowError)
		}
		if trSample.Telemetry.AppendBytesTotal != 32768 {
			t.Fatalf("Telemetry.AppendBytesTotal = %d, want 32768", trSample.Telemetry.AppendBytesTotal)
		}
		if trSample.Telemetry.AppendWaitCount != 5 {
			t.Fatalf("Telemetry.AppendWaitCount = %d, want 5", trSample.Telemetry.AppendWaitCount)
		}
		if trSample.Telemetry.RedactedValuesTotal != 12 {
			t.Fatalf("Telemetry.RedactedValuesTotal = %d, want 12", trSample.Telemetry.RedactedValuesTotal)
		}
		if len(trSample.Telemetry.RedactedByMatchType) != 2 ||
			trSample.Telemetry.RedactedByMatchType["key_glob"] != 7 ||
			trSample.Telemetry.RedactedByMatchType["value_pattern"] != 5 {
			t.Fatalf("Telemetry.RedactedByMatchType = %v, want key_glob=7 value_pattern=5", trSample.Telemetry.RedactedByMatchType)
		}
		if trSample.Telemetry.BackpressureLevel != 0.75 {
			t.Fatalf("Telemetry.BackpressureLevel = %v, want 0.75", trSample.Telemetry.BackpressureLevel)
		}
		if trSample.Telemetry.EffectiveRequestBytes != 4194304 {
			t.Fatalf("Telemetry.EffectiveRequestBytes = %d, want 4194304", trSample.Telemetry.EffectiveRequestBytes)
		}
		if len(trSample.Telemetry.BackpressureEvents) != 1 || trSample.Telemetry.BackpressureEvents["throttle"] != 2 {
			t.Fatalf("Telemetry.BackpressureEvents = %v, want throttle=2", trSample.Telemetry.BackpressureEvents)
		}
		if !trSample.HasSentMetric || trSample.Sent != 40 {
			t.Fatalf("HasSentMetric=%v Sent=%d, want true/40", trSample.HasSentMetric, trSample.Sent)
		}
		if trSample.SendFailed != 3 {
			t.Fatalf("SendFailed = %d, want 3", trSample.SendFailed)
		}
		if trSample.EnqueueFailed != 2 {
			t.Fatalf("EnqueueFailed = %d, want 2", trSample.EnqueueFailed)
		}
	})

	var metricsPayload atomic.Pointer[string]
	incompleteMetrics := `
otelcol_exporter_bigquery_acknowledged_rows{signal="logs"} 6
otelcol_exporter_queue_size 0
otelcol_exporter_bigquery_inflight_requests 0
`
	metricsPayload.Store(&incompleteMetrics)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metrics" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		body := metricsPayload.Load()
		_, _ = w.Write([]byte(*body))
	}))
	defer srv.Close()

	ctx := context.Background()
	metricsAddr := srv.Listener.Addr().String()
	doneCh := make(chan struct{})
	var waitErr error
	diag := new(diagredact.BoundedDiagBuffer)

	_, timeoutErr := drainCollectorPipeline(
		ctx,
		srv.Client(),
		metricsAddr,
		"logs",
		"bigquery",
		collectorMetricsSample{},
		12,
		120*time.Millisecond,
		doneCh,
		&waitErr,
		diag,
	)
	if timeoutErr == nil {
		t.Fatal("expected non-nil timeout error when acknowledged_rows (6) < expectedSubmitted (12)")
	}

	// Quarantine double-count check: acknowledged=8, rejected=2, quarantined=2 => accounted=10 < 12.
	quarantineMetrics := `
otelcol_exporter_bigquery_acknowledged_rows{signal="logs"} 8
otelcol_exporter_bigquery_rejected_rows{signal="logs"} 2
otelcol_exporter_bigquery_quarantined_rows{signal="logs"} 2
otelcol_exporter_queue_size 0
otelcol_exporter_bigquery_inflight_requests 0
`
	metricsPayload.Store(&quarantineMetrics)
	_, qTimeoutErr := drainCollectorPipeline(
		ctx,
		srv.Client(),
		metricsAddr,
		"logs",
		"bigquery",
		collectorMetricsSample{},
		12,
		120*time.Millisecond,
		doneCh,
		&waitErr,
		diag,
	)
	if qTimeoutErr == nil {
		t.Fatal("expected drainCollectorPipeline timeout when acknowledged=8, rejected=2, quarantined=2 for expectedSubmitted=12")
	}

	completeMetrics := `
otelcol_exporter_bigquery_acknowledged_rows{signal="logs"} 12
otelcol_exporter_bigquery_append_bytes{signal="logs"} 9600
otelcol_exporter_queue_size 0
otelcol_exporter_bigquery_inflight_requests 0
`
	metricsPayload.Store(&completeMetrics)

	scraped, scrapeErr := scrapeCollectorMetrics(ctx, srv.Client(), metricsAddr, "logs", "bigquery")
	if scrapeErr != nil {
		t.Fatalf("scrapeCollectorMetrics() unexpected error: %v", scrapeErr)
	}
	if scraped.Telemetry.AcknowledgedRows != 12 {
		t.Fatalf("scraped AcknowledgedRows = %d, want 12", scraped.Telemetry.AcknowledgedRows)
	}

	drained, drainErr := drainCollectorPipeline(
		ctx,
		srv.Client(),
		metricsAddr,
		"logs",
		"bigquery",
		collectorMetricsSample{},
		12,
		2*time.Second,
		doneCh,
		&waitErr,
		diag,
	)
	if drainErr != nil {
		t.Fatalf("drainCollectorPipeline() unexpected error after full ack: %v", drainErr)
	}
	if drained.Telemetry.AcknowledgedRows != 12 || drained.QueueSize != 0 || drained.InflightRequests != 0 {
		t.Fatalf("unexpected drained sample: %+v", drained)
	}
}

type loopbackLogsOTLPServer struct {
	plogotlp.UnimplementedGRPCServer
}

func (s *loopbackLogsOTLPServer) Export(context.Context, plogotlp.ExportRequest) (plogotlp.ExportResponse, error) {
	return plogotlp.NewExportResponse(), nil
}

// Kept serial: asserts wall-clock pacing deadline bounds.
func TestRateLimitedCollectorWorkerPhaseRespectsDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var lc net.ListenConfig
	lis, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback OTLP server: %v", err)
	}

	grpcSrv := grpc.NewServer()
	plogotlp.RegisterGRPCServer(grpcSrv, &loopbackLogsOTLPServer{})
	go func() {
		_ = grpcSrv.Serve(lis)
	}()
	t.Cleanup(grpcSrv.Stop)

	conn, err := grpc.NewClient(
		lis.Addr().String(),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("create OTLP gRPC client: %v", err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
	})

	client := plogotlp.NewGRPCClient(conn)
	cfg := RunnerConfig{
		TargetRate: 1,
		BatchSize:  500,
		Workers:    2,
		Duration:   80 * time.Millisecond,
	}
	if err = cfg.Normalize(); err != nil {
		t.Fatalf("cfg.Normalize(): %v", err)
	}
	makeBatch, err := newCollectorBatchBuilder(cfg, "logs")
	if err != nil {
		t.Fatalf("newCollectorBatchBuilder() unexpected error: %v", err)
	}

	start := time.Now()
	phaseStats := runCollectorWorkerPhase(ctx, cfg, "logs", cfg.Duration, 0, nil, makeBatch, nil, client, nil, nil)
	if phaseStats.firstErr != nil {
		t.Fatalf("runCollectorWorkerPhase() unexpected error: %v", phaseStats.firstErr)
	}
	if elapsed := time.Since(start); elapsed < 70*time.Millisecond || elapsed >= 3*time.Second {
		t.Fatalf("runCollectorWorkerPhase() wall time = %v, want in [70ms, 3s)", elapsed)
	}
	if phaseStats.recordsSubmitted != 1 {
		t.Fatalf("recordsSubmitted = %d, want 1 (capped to phase budget)", phaseStats.recordsSubmitted)
	}
}

func TestReadPIDCPUAndMemoryHelpers(t *testing.T) {
	t.Parallel()
	if got, ok := readPIDCPUSeconds(0); got != 0 || ok {
		t.Fatalf("readPIDCPUSeconds(0) = (%v, %v), want (0, false)", got, ok)
	}
	if rss, hwm, ok := readPIDMemoryMB(0); rss != 0 || hwm != 0 || ok {
		t.Fatalf("readPIDMemoryMB(0) = (%v, %v, %v), want (0, 0, false)", rss, hwm, ok)
	}
	if rss, hwm, ok := readPIDMemoryMB(999999999); rss != 0 || hwm != 0 || ok {
		t.Fatalf("readPIDMemoryMB(non-existent) = (%v, %v, %v), want (0, 0, false)", rss, hwm, ok)
	}

	pid := os.Getpid()
	cpuBefore, okBefore := readPIDCPUSeconds(pid)
	cpuAfter, okAfter := readPIDCPUSeconds(pid)
	if okBefore && okAfter && (cpuBefore < 0 || cpuAfter < cpuBefore) {
		t.Fatalf("invalid CPU seconds for pid %d: before=%v after=%v", pid, cpuBefore, cpuAfter)
	}
	rssMB, hwmMB, memOK := readPIDMemoryMB(pid)
	if !memOK || rssMB <= 0 || hwmMB < rssMB {
		t.Fatalf("invalid memory MB for pid %d: rss=%v hwm=%v ok=%v", pid, rssMB, hwmMB, memOK)
	}
}

func TestRewriteExtensionsIsolationAndPruning(t *testing.T) {
	t.Parallel()
	origQueueDir := t.TempDir()
	sentinelPath := filepath.Join(origQueueDir, "sentinel.txt")
	if err := os.WriteFile(sentinelPath, []byte("keep-untouched"), 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}
	storageRoot := t.TempDir()

	yamlWithStorageAndInactiveHC := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
  file_storage/bq_logs:
    directory: ` + origQueueDir + `
    compaction:
      directory: ` + origQueueDir + `
receivers:
  otlp: {}
exporters:
  bigquery:
    sending_queue:
      enabled: true
      storage: file_storage/bq_logs
service:
  extensions: [file_storage/bq_logs]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	cfg := RunnerConfig{
		ProjectID:           "bench-project",
		DatasetID:           "otel_bench",
		Location:            "US",
		StreamPoolSize:      2,
		ConnectionPoolSize:  2,
		MaxInflightRequests: 8,
		MaxRequestBytes:     8 * 1024 * 1024,
	}
	ep := collectorEndpointOverride{
		otlpAddr:    "127.0.0.1:43170",
		healthAddr:  "127.0.0.1:13130",
		storageRoot: storageRoot,
		useBQFake:   true,
		fakeGRPCURL: "127.0.0.1:50051",
		fakeRESTURL: "http://127.0.0.1:8080",
	}

	out, meta, err := rewriteCollectorLoopbackConfig([]byte(yamlWithStorageAndInactiveHC), cfg, "logs", ep)
	if err != nil {
		t.Fatalf("rewriteCollectorLoopbackConfig() error: %v", err)
	}
	if meta.hasHealthCheck {
		t.Fatal("expected meta.hasHealthCheck=false when health_check is omitted from service.extensions")
	}

	var doc map[string]any
	if err := yaml.Unmarshal(out, &doc); err != nil {
		t.Fatalf("unmarshal out: %v", err)
	}
	extMap, _ := doc["extensions"].(map[string]any)
	if _, hasHC := extMap["health_check"]; hasHC {
		t.Fatal("expected inactive extensions.health_check to be pruned")
	}
	fsMap, ok := extMap["file_storage/bq_logs"].(map[string]any)
	if !ok {
		t.Fatalf("expected file_storage/bq_logs in extensions, got %#v", extMap)
	}
	gotQueueDir, _ := fsMap["directory"].(string)
	compMap, _ := fsMap["compaction"].(map[string]any)
	gotCompDir, _ := compMap["directory"].(string)
	if !strings.HasPrefix(gotQueueDir, storageRoot) || gotQueueDir == origQueueDir {
		t.Fatalf("file_storage directory = %q, want under %q", gotQueueDir, storageRoot)
	}
	if !strings.HasPrefix(gotCompDir, storageRoot) || gotCompDir == origQueueDir {
		t.Fatalf("file_storage compaction.directory = %q, want under %q", gotCompDir, storageRoot)
	}
	entries, err := os.ReadDir(origQueueDir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "sentinel.txt" {
		t.Fatalf("original queue dir modified: entries=%v err=%v", entries, err)
	}

	// Unenabled sending_queue.storage must fail.
	unenabledStorageYAML := `
extensions:
  file_storage:
    directory: /tmp/unused
receivers:
  otlp: {}
exporters:
  bigquery:
    sending_queue:
      storage: file_storage
service:
  extensions: []
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	if _, _, err := rewriteCollectorLoopbackConfig([]byte(unenabledStorageYAML), cfg, "logs", ep); err == nil {
		t.Fatal("expected error when sending_queue.storage is not in service.extensions")
	}

	// Unsupported sending_queue.storage must fail.
	badStorageYAML := `
extensions:
  redis_storage: {}
receivers:
  otlp: {}
exporters:
  bigquery:
    sending_queue:
      storage: redis_storage
service:
  extensions: [redis_storage]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	if _, _, err := rewriteCollectorLoopbackConfig([]byte(badStorageYAML), cfg, "logs", ep); err == nil {
		t.Fatal("expected error when sending_queue.storage references non-file_storage extension")
	}

	// Unsupported active extension must fail.
	badExtYAML := `
extensions:
  pprof:
    endpoint: 0.0.0.0:1777
receivers:
  otlp: {}
exporters:
  bigquery: {}
service:
  extensions: [pprof]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	if _, _, err := rewriteCollectorLoopbackConfig([]byte(badExtYAML), cfg, "logs", ep); err == nil {
		t.Fatal("expected error for unsupported active extension pprof")
	}
}

func TestRewriteOffloadRedactionPipelinesExportersReceiversAndMetadata(t *testing.T) {
	cfg := RunnerConfig{
		ProjectID:           "bench-project",
		DatasetID:           "otel_bench",
		Location:            "US",
		Redaction:           true,
		OffloadDir:          "/tmp/local-offload-ignored-in-collector",
		StreamPoolSize:      2,
		ConnectionPoolSize:  2,
		MaxInflightRequests: 8,
		MaxRequestBytes:     8 * 1024 * 1024,
	}
	ep := collectorEndpointOverride{
		otlpAddr:       "127.0.0.1:43171",
		extraOTLPAddrs: []string{"127.0.0.1:43172"},
		healthAddr:     "127.0.0.1:13131",
		storageRoot:    t.TempDir(),
		useBQFake:      true,
		fakeGRPCURL:    "127.0.0.1:50051",
		fakeRESTURL:    "http://127.0.0.1:8080",
	}

	// Offload enabled in fake mode must fail.
	offloadEnabledYAML := `
receivers:
  otlp: {}
exporters:
  bigquery:
    offload:
      enabled: true
      bucket: prod-bucket
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	if _, _, err := rewriteCollectorLoopbackConfig([]byte(offloadEnabledYAML), cfg, "logs", ep); err == nil || !strings.Contains(err.Error(), "--collector-allow-live") {
		t.Fatalf("expected --collector-allow-live error for offload.enabled in fake mode, got %v", err)
	}

	// Non-map offload reference (e.g. ${file:...}) must fail closed in both fake and live modes.
	offloadFileRefYAML := `
receivers:
  otlp: {}
exporters:
  bigquery:
    offload: "${file:/etc/collector/offload.yaml}"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	if _, _, err := rewriteCollectorLoopbackConfig([]byte(offloadFileRefYAML), cfg, "logs", ep); err == nil {
		t.Fatal("expected fail-closed error for non-map offload in fake mode")
	}
	liveEP := ep
	liveEP.useBQFake = false
	if _, _, err := rewriteCollectorLoopbackConfig([]byte(offloadFileRefYAML), cfg, "logs", liveEP); err == nil {
		t.Fatal("expected fail-closed error for non-map offload in live mode")
	}

	// ${env:...} offload.enabled resolves booleans: true fails in fake mode, false/unset succeeds, invalid fails.
	offloadEnvEnabledYAML := `
receivers:
  otlp: {}
exporters:
  bigquery:
    offload:
      enabled: "${env:TEST_OFFLOAD_ENABLED_BOOL}"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	if _, _, err := rewriteCollectorLoopbackConfig([]byte(offloadEnvEnabledYAML), cfg, "logs", ep); err != nil {
		t.Fatalf("expected unset ${env:TEST_OFFLOAD_ENABLED_BOOL} to resolve as false in fake mode, got %v", err)
	}
	t.Setenv("TEST_OFFLOAD_ENABLED_BOOL", "false")
	if _, _, err := rewriteCollectorLoopbackConfig([]byte(offloadEnvEnabledYAML), cfg, "logs", ep); err != nil {
		t.Fatalf("expected TEST_OFFLOAD_ENABLED_BOOL=false to succeed in fake mode, got %v", err)
	}
	t.Setenv("TEST_OFFLOAD_ENABLED_BOOL", "true")
	if _, _, err := rewriteCollectorLoopbackConfig([]byte(offloadEnvEnabledYAML), cfg, "logs", ep); err == nil || !strings.Contains(err.Error(), "--collector-allow-live") {
		t.Fatalf("expected --collector-allow-live error for TEST_OFFLOAD_ENABLED_BOOL=true in fake mode, got %v", err)
	}
	t.Setenv("TEST_OFFLOAD_ENABLED_BOOL", "yes")
	if _, _, err := rewriteCollectorLoopbackConfig([]byte(offloadEnvEnabledYAML), cfg, "logs", ep); err == nil {
		t.Fatal("expected error for invalid boolean TEST_OFFLOAD_ENABLED_BOOL=yes")
	}

	// Non-sequence redaction.blocked_value_patterns must fail.
	badRedactionPatternsYAML := `
receivers:
  otlp: {}
exporters:
  bigquery:
    redaction:
      blocked_value_patterns: "not-a-sequence"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	if _, _, err := rewriteCollectorLoopbackConfig([]byte(badRedactionPatternsYAML), cfg, "logs", ep); err == nil {
		t.Fatal("expected error when redaction.blocked_value_patterns is not a YAML sequence")
	}

	// Named pipeline logs/access + offload explicitly disabled + redaction patterns merged & deduplicated + custom health_check path + multi-OTLP receivers + YAML backpressure + custom table.
	namedPipelineYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
    path: readyz
receivers:
  otlp: {}
  otlp/edge: {}
exporters:
  bigquery/access:
    logs:
      table: custom_access_logs
    write:
      backpressure:
        enabled: true
    redaction:
      blocked_value_patterns:
        - 'CUSTOM_TOKEN_[0-9]+'
        - '` + blockedSecretPatterns[0] + `'
    offload:
      enabled: false
      bucket: unused-bucket
service:
  extensions: [health_check]
  pipelines:
    logs/access:
      receivers: [otlp, otlp/edge]
      exporters: [bigquery/access]
    traces/main:
      receivers: [otlp]
      exporters: [bigquery/access]
`
	out, meta, err := rewriteCollectorLoopbackConfig([]byte(namedPipelineYAML), cfg, "logs", ep)
	if err != nil {
		t.Fatalf("rewriteCollectorLoopbackConfig(namedPipeline) error: %v", err)
	}
	if meta.activePipelineKey != "logs/access" {
		t.Fatalf("activePipelineKey = %q, want logs/access", meta.activePipelineKey)
	}
	if meta.activeExporterID != "bigquery/access" {
		t.Fatalf("activeExporterID = %q, want bigquery/access", meta.activeExporterID)
	}
	if meta.effectiveTable != "custom_access_logs" {
		t.Fatalf("effectiveTable = %q, want custom_access_logs", meta.effectiveTable)
	}
	if !meta.hasHealthCheck || meta.healthCheckPath != "/readyz" {
		t.Fatalf("healthCheck meta = (has=%v, path=%q), want (true, /readyz)", meta.hasHealthCheck, meta.healthCheckPath)
	}
	if !meta.effectiveRedaction {
		t.Fatal("expected effectiveRedaction=true when cfg.Redaction=true even with OffloadDir set")
	}
	if !meta.effectiveBackpressure {
		t.Fatal("expected effectiveBackpressure=true from YAML write.backpressure.enabled=true")
	}
	if !slices.Equal(meta.extraOTLPAddrs, []string{"127.0.0.1:43172"}) {
		t.Fatalf("extraOTLPAddrs = %v, want [127.0.0.1:43172]", meta.extraOTLPAddrs)
	}

	var doc map[string]any
	if err := yaml.Unmarshal(out, &doc); err != nil {
		t.Fatalf("unmarshal namedPipeline out: %v", err)
	}
	exporters, _ := doc["exporters"].(map[string]any)
	bqAccess, _ := exporters["bigquery/access"].(map[string]any)
	offOut, hasOffload := bqAccess["offload"].(map[string]any)
	if !hasOffload || offOut["enabled"] != false || len(offOut) != 1 {
		t.Fatalf("expected offload={enabled:false} in fake mode, got %#v", bqAccess["offload"])
	}
	redMap, _ := bqAccess["redaction"].(map[string]any)
	if redMap == nil || redMap["enabled"] != true {
		t.Fatalf("expected redaction.enabled=true, got %#v", redMap)
	}
	gotPatterns, pErr := extractYAMLStringSlice(redMap["blocked_value_patterns"])
	if pErr != nil {
		t.Fatalf("extract merged blocked_value_patterns: %v", pErr)
	}
	if len(gotPatterns) != 1+len(blockedSecretPatterns) || gotPatterns[0] != "CUSTOM_TOKEN_[0-9]+" {
		t.Fatalf("merged blocked_value_patterns = %v, want CUSTOM_TOKEN_[0-9]+ followed by deduplicated %v", gotPatterns, blockedSecretPatterns)
	}
	recvs, _ := doc["receivers"].(map[string]any)
	r0 := recvs["otlp"].(map[string]any)["protocols"].(map[string]any)["grpc"].(map[string]any)["endpoint"]
	r1 := recvs["otlp/edge"].(map[string]any)["protocols"].(map[string]any)["grpc"].(map[string]any)["endpoint"]
	if r0 != "127.0.0.1:43171" || r1 != "127.0.0.1:43172" {
		t.Fatalf("receiver endpoints = (%v, %v), want (127.0.0.1:43171, 127.0.0.1:43172)", r0, r1)
	}

	// Fallback to 127.0.0.1:0 when extraOTLPAddrs is omitted.
	epNoExtra := ep
	epNoExtra.extraOTLPAddrs = nil
	_, metaFallback, err := rewriteCollectorLoopbackConfig([]byte(namedPipelineYAML), cfg, "logs", epNoExtra)
	if err != nil {
		t.Fatalf("rewriteCollectorLoopbackConfig(no extraOTLPAddrs) error: %v", err)
	}
	if !slices.Equal(metaFallback.extraOTLPAddrs, []string{"127.0.0.1:0"}) {
		t.Fatalf("fallback extraOTLPAddrs = %v, want [127.0.0.1:0]", metaFallback.extraOTLPAddrs)
	}

	// Multiple pipelines for same signal must fail.
	multiPipeYAML := `
receivers:
  otlp: {}
exporters:
  bigquery: {}
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
    logs/access:
      receivers: [otlp]
      exporters: [bigquery]
`
	if _, _, err := rewriteCollectorLoopbackConfig([]byte(multiPipeYAML), cfg, "logs", ep); err == nil {
		t.Fatal("expected error for multiple logs pipelines (logs and logs/access)")
	}

	// Multiple exporters in active pipeline must fail.
	multiExpYAML := `
receivers:
  otlp: {}
exporters:
  bigquery: {}
  bigquery/2: {}
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery, bigquery/2]
`
	if _, _, err := rewriteCollectorLoopbackConfig([]byte(multiExpYAML), cfg, "logs", ep); err == nil {
		t.Fatal("expected error for multiple bigquery exporters [bigquery, bigquery/2]")
	}

	// Metric exporter label filtering by activeExporterID.
	promBody := `
otelcol_exporter_bigquery_acknowledged_rows{exporter="bigquery/access",signal="logs"} 42
otelcol_exporter_bigquery_acknowledged_rows{exporter="bigquery/other",signal="logs"} 999
otelcol_exporter_queue_size{exporter="bigquery/access"} 3
otelcol_exporter_queue_size{exporter="bigquery/other"} 50
otelcol_exporter_send_failed_log_records{exporter="bigquery/access"} 1
otelcol_exporter_send_failed_log_records{exporter="bigquery/other"} 20
`
	filtered := parseCollectorPrometheusMetrics(promBody, "logs", "bigquery/access")
	if filtered.Telemetry.AcknowledgedRows != 42 || filtered.QueueSize != 3 || filtered.SendFailed != 1 {
		t.Fatalf("exporter label filtering mismatch: acked=%d queue=%d sendFailed=%d", filtered.Telemetry.AcknowledgedRows, filtered.QueueSize, filtered.SendFailed)
	}
}

func TestFormatCollectorExitErrAndZeroExitSubprocess(t *testing.T) {
	if os.Getenv("GO_WANT_COLLECTOR_HELPER") == "exit0" {
		_, _ = os.Stdout.WriteString("helper clean exit 0\n")
		os.Exit(0)
	}

	diag := &diagredact.BoundedDiagBuffer{}
	_, _ = diag.Write([]byte("clean shutdown"))
	errNil := formatCollectorExitErr("collector exited", nil, diag)
	if strings.Contains(errNil.Error(), "%!w") || !strings.Contains(errNil.Error(), "exit status 0") {
		t.Fatalf("unexpected nil exit err format: %q", errNil.Error())
	}

	sentinel := errors.New("exit status 2")
	errWrapped := formatCollectorExitErr("collector exited", sentinel, diag)
	if !errors.Is(errWrapped, sentinel) {
		t.Fatalf("expected wrapped sentinel error, got %v", errWrapped)
	}

	startExit0Helper := func(t *testing.T) (<-chan struct{}, *error, *diagredact.BoundedDiagBuffer) {
		t.Helper()
		d := &diagredact.BoundedDiagBuffer{}
		cmdCtx, cmdCancel := context.WithCancel(t.Context())
		defer cmdCancel()
		cmd := exec.CommandContext(cmdCtx, os.Args[0], "-test.run=^TestFormatCollectorExitErrAndZeroExitSubprocess$")
		cmd.Env = append(os.Environ(), "GO_WANT_COLLECTOR_HELPER=exit0")
		cmd.Stdout = d
		cmd.Stderr = d
		if err := cmd.Start(); err != nil {
			t.Fatalf("start exit0 helper: %v", err)
		}
		doneCh := make(chan struct{})
		var waitErr error
		go func() {
			waitErr = cmd.Wait()
			close(doneCh)
		}()
		awaitSubprocessDone(t, cmd, cmdCancel, doneCh, 10*time.Second, "exit0 helper subprocess")
		return doneCh, &waitErr, d
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	unreadySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer unreadySrv.Close()
	unreadyAddr := unreadySrv.Listener.Addr().String()

	doneCh1, waitErr1, diag1 := startExit0Helper(t)
	readyErr := waitCollectorReady(ctx, doneCh1, waitErr1, diag1, unreadyAddr, "/healthz", "", unreadyAddr, true)
	if readyErr == nil || strings.Contains(readyErr.Error(), "%!w") || !strings.Contains(readyErr.Error(), "exit status 0") {
		t.Fatalf("waitCollectorReady zero-exit error = %v, want clean exit status 0 without %%!w", readyErr)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("otelcol_exporter_bigquery_acknowledged_rows{signal=\"logs\"} 0\n"))
	}))
	defer srv.Close()

	doneCh2, waitErr2, diag2 := startExit0Helper(t)
	_, drainErr := drainCollectorPipeline(ctx, srv.Client(), srv.Listener.Addr().String(), "logs", "bigquery", collectorMetricsSample{}, 10, 5*time.Second, doneCh2, waitErr2, diag2)
	if drainErr == nil || strings.Contains(drainErr.Error(), "%!w") || !strings.Contains(drainErr.Error(), "exit status 0") {
		t.Fatalf("drainCollectorPipeline zero-exit error = %v, want clean exit status 0 without %%!w", drainErr)
	}
}

type fakeCollectorHelperServer struct {
	plogotlp.UnimplementedGRPCServer
	mode                 string
	bqWriteCli           storagepb.BigQueryWriteClient
	streamName           string
	rowDesc              *descriptorpb.DescriptorProto
	enc                  *protoenc.Encoder
	quarantineStreamName string
	quarantineRowDesc    *descriptorpb.DescriptorProto
	quarantineEnc        *protoenc.Encoder
	mu                   sync.Mutex
	ackedRows            atomic.Int64
	rejectedRows         atomic.Int64
	quarantinedRows      atomic.Int64
	appendBytes          atomic.Int64
	retries              atomic.Int64
	enqueueFailed        atomic.Int64
	batchSeq             atomic.Int64
	logNameAttr          string
	insertIDAttr         string
	synthesizeInsertID   bool
	storageDir           string
	warmupMu             sync.Mutex
	warmupRows           []transform.Row
	steadyWarmupReplayed bool
	pendingSigtermMu     sync.Mutex
	pendingSigtermRows   [][]byte
	lazyBackendAddr      string
	lazyBackendOnce      sync.Once
	lazyBackendMu        sync.Mutex
	lazyBackendConn      net.Conn
	leakFDTargetAfter    time.Duration
	leakFDCount          int
	firstExportAtMu      sync.Mutex
	firstExportAt        time.Time
	leakFDOnce           sync.Once
	leakedFilesMu        sync.Mutex
	leakedFilesClosed    bool
	leakedFiles          []*os.File
}

func (s *fakeCollectorHelperServer) closeLeakedFiles() {
	s.leakedFilesMu.Lock()
	s.leakedFilesClosed = true
	leaked := s.leakedFiles
	s.leakedFiles = nil
	s.leakedFilesMu.Unlock()
	for _, f := range leaked {
		_ = f.Close()
	}
}

func (s *fakeCollectorHelperServer) appendQuarantineRowToBQFake(ctx context.Context, rawPayload string) error {
	if s.bqWriteCli == nil || s.quarantineEnc == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	ts := time.Date(2026, 8, 12, 14, 35, 10, 0, time.UTC)
	raw, err := s.quarantineEnc.Encode(transform.Row{
		"ingest_time":   ts.UnixMicro(),
		"signal":        schema.SignalLogs,
		"error_code":    "value_size",
		"error_message": "attribute exceeds max value size",
		"raw_payload":   rawPayload,
	})
	if err != nil {
		return err
	}
	for attempt := range 6 {
		stream, sErr := s.bqWriteCli.AppendRows(ctx)
		if sErr != nil {
			return sErr
		}
		req := &storagepb.AppendRowsRequest{
			WriteStream: s.quarantineStreamName,
			Rows: &storagepb.AppendRowsRequest_ProtoRows{
				ProtoRows: &storagepb.AppendRowsRequest_ProtoData{
					WriterSchema: &storagepb.ProtoSchema{ProtoDescriptor: s.quarantineRowDesc},
					Rows:         &storagepb.ProtoRows{SerializedRows: [][]byte{raw}},
				},
			},
		}
		if sendErr := stream.Send(req); sendErr != nil {
			_ = stream.CloseSend()
			return sendErr
		}
		_ = stream.CloseSend()
		resp, recvErr := stream.Recv()
		if recvErr == nil && resp.GetError() == nil {
			s.rejectedRows.Add(1)
			s.quarantinedRows.Add(1)
			return nil
		}
		if attempt < 5 {
			if !waitTestbenchDelay(ctx, 5*time.Millisecond) {
				return ctx.Err()
			}
			continue
		}
		if recvErr != nil {
			return recvErr
		}
		return fmt.Errorf("bqfake quarantine status %d: %s", resp.GetError().GetCode(), resp.GetError().GetMessage())
	}
	return nil
}

func (s *fakeCollectorHelperServer) appendSerializedRowsToBQFake(ctx context.Context, serialized [][]byte) (int64, error) {
	if s.bqWriteCli == nil || len(serialized) == 0 {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	var totalBytes int64
	for _, raw := range serialized {
		totalBytes += int64(len(raw))
	}

	const maxAttempts = 16
	for attempt := range maxAttempts {
		stream, err := s.bqWriteCli.AppendRows(ctx)
		if err != nil {
			if attempt < maxAttempts-1 {
				s.retries.Add(1)
				if !waitTestbenchDelay(ctx, 5*time.Millisecond) {
					return 0, ctx.Err()
				}
				continue
			}
			return 0, err
		}
		req := &storagepb.AppendRowsRequest{
			WriteStream: s.streamName,
			Rows: &storagepb.AppendRowsRequest_ProtoRows{
				ProtoRows: &storagepb.AppendRowsRequest_ProtoData{
					WriterSchema: &storagepb.ProtoSchema{ProtoDescriptor: s.rowDesc},
					Rows:         &storagepb.ProtoRows{SerializedRows: serialized},
				},
			},
		}
		if sendErr := stream.Send(req); sendErr != nil {
			_ = stream.CloseSend()
			if attempt < maxAttempts-1 {
				s.retries.Add(1)
				if !waitTestbenchDelay(ctx, 5*time.Millisecond) {
					return 0, ctx.Err()
				}
				continue
			}
			return 0, sendErr
		}
		_ = stream.CloseSend()
		resp, recvErr := stream.Recv()
		if recvErr == nil && resp.GetError() == nil {
			s.ackedRows.Add(int64(len(serialized)))
			s.appendBytes.Add(totalBytes)
			return totalBytes, nil
		}
		if attempt < maxAttempts-1 {
			s.retries.Add(1)
			if !waitTestbenchDelay(ctx, 5*time.Millisecond) {
				return 0, ctx.Err()
			}
			continue
		}
		if recvErr != nil {
			return 0, recvErr
		}
		return 0, fmt.Errorf("bqfake status %d: %s", resp.GetError().GetCode(), resp.GetError().GetMessage())
	}
	return 0, nil
}

func (s *fakeCollectorHelperServer) appendEncodedRowsToBQFake(ctx context.Context, rows []transform.Row) (int64, error) {
	if s.bqWriteCli == nil || len(rows) == 0 {
		return 0, nil
	}
	serialized := make([][]byte, 0, len(rows))
	for _, r := range rows {
		raw, err := s.enc.Encode(r)
		if err != nil {
			return 0, err
		}
		serialized = append(serialized, raw)
	}
	return s.appendSerializedRowsToBQFake(ctx, serialized)
}

func (s *fakeCollectorHelperServer) appendRowsToBQFake(ctx context.Context, ids []string) (int64, error) {
	if s.bqWriteCli == nil || len(ids) == 0 {
		return 0, nil
	}
	ts := time.Date(2026, 8, 12, 14, 35, 10, 0, time.UTC)
	rows := make([]transform.Row, 0, len(ids))
	for _, id := range ids {
		rows = append(rows, transform.Row{
			"timestamp":               ts.UnixMicro(),
			"timestamp_source":        "observed",
			"time_unix_nano":          ts.UnixNano(),
			"observed_time_unix_nano": ts.UnixNano(),
			"receive_time":            ts.UnixMicro(),
			"receive_time_unix_nano":  ts.UnixNano(),
			"log_name":                "projects/test-project/logs/app",
			"insert_id":               id,
			"body":                    fmt.Sprintf("%q", "payload-"+id),
		})
	}
	return s.appendEncodedRowsToBQFake(ctx, rows)
}

func (s *fakeCollectorHelperServer) Export(ctx context.Context, req plogotlp.ExportRequest) (plogotlp.ExportResponse, error) {
	if s.lazyBackendAddr != "" {
		s.lazyBackendOnce.Do(func() {
			var d net.Dialer
			if c, err := d.DialContext(ctx, "tcp", s.lazyBackendAddr); err == nil {
				s.lazyBackendMu.Lock()
				s.lazyBackendConn = c
				s.lazyBackendMu.Unlock()
			}
		})
	}
	if s.leakFDCount > 0 {
		s.firstExportAtMu.Lock()
		if s.firstExportAt.IsZero() {
			s.firstExportAt = time.Now()
		}
		elapsed := time.Since(s.firstExportAt)
		s.firstExportAtMu.Unlock()
		if elapsed >= s.leakFDTargetAfter {
			s.leakFDOnce.Do(func() {
				var created []*os.File
				for range s.leakFDCount {
					if r, w, err := os.Pipe(); err == nil {
						created = append(created, r, w)
					}
				}
				s.leakedFilesMu.Lock()
				if s.leakedFilesClosed {
					s.leakedFilesMu.Unlock()
					for _, f := range created {
						_ = f.Close()
					}
					return
				}
				s.leakedFiles = append(s.leakedFiles, created...)
				s.leakedFilesMu.Unlock()
			})
		}
	}
	n := req.Logs().LogRecordCount()
	seq := s.batchSeq.Add(1)
	resp := plogotlp.NewExportResponse()

	if s.mode == "warmup_partial_reject" && seq == 1 && n > 1 {
		resp.PartialSuccess().SetRejectedLogRecords(1)
		n--
	}

	var firstTSNano int64
	hasFirstTS := false
	rlSlice := req.Logs().ResourceLogs()
	for i := 0; i < rlSlice.Len() && !hasFirstTS; i++ {
		slSlice := rlSlice.At(i).ScopeLogs()
		for j := 0; j < slSlice.Len() && !hasFirstTS; j++ {
			lrs := slSlice.At(j).LogRecords()
			if lrs.Len() > 0 {
				firstTSNano = int64(lrs.At(0).Timestamp())
				hasFirstTS = true
			}
		}
	}

	rows, _ := transform.LogRows(req.Logs(), transform.Options{
		Contract:           schema.ContractV1Candidate,
		Limits:             transform.DefaultLimits(),
		SynthesizeInsertID: s.synthesizeInsertID,
		LogNameAttribute:   s.logNameAttr,
		InsertIDAttribute:  s.insertIDAttr,
	})
	if n < len(rows) {
		rows = rows[:n]
	}

	switch s.mode {
	case "replay_warmup_rows":
		s.warmupMu.Lock()
		if hasFirstTS && isWarmupEventTime(DefaultBaseTime, firstTSNano) {
			s.warmupRows = append(s.warmupRows, rows...)
			s.warmupMu.Unlock()
			_, err := s.appendEncodedRowsToBQFake(ctx, rows)
			return resp, err
		}
		replayRows := rows
		if len(s.warmupRows) > 0 {
			replayRows = make([]transform.Row, len(rows))
			for i := range replayRows {
				replayRows[i] = s.warmupRows[i%len(s.warmupRows)]
			}
		}
		s.warmupMu.Unlock()
		_, err := s.appendEncodedRowsToBQFake(ctx, replayRows)
		return resp, err
	case "replay_warmup_alongside_steady":
		s.warmupMu.Lock()
		if hasFirstTS && isWarmupEventTime(DefaultBaseTime, firstTSNano) {
			if len(s.warmupRows) == 0 && len(rows) > 0 {
				s.warmupRows = append(s.warmupRows, rows[0])
			}
			s.warmupMu.Unlock()
			_, err := s.appendEncodedRowsToBQFake(ctx, rows)
			return resp, err
		}
		deliver := rows
		if len(s.warmupRows) > 0 && !s.steadyWarmupReplayed {
			s.steadyWarmupReplayed = true
			deliver = append(slices.Clone(rows), s.warmupRows[0])
		}
		s.warmupMu.Unlock()
		_, err := s.appendEncodedRowsToBQFake(ctx, deliver)
		return resp, err
	case "ack_without_commit":
		s.ackedRows.Add(int64(n))
		s.appendBytes.Add(int64(n) * 500)
		return resp, nil
	case "delayed_commit_200ms":
		rowsCopy := slices.Clone(rows)
		go func() {
			time.Sleep(200 * time.Millisecond)
			_, _ = s.appendEncodedRowsToBQFake(context.Background(), rowsCopy)
		}()
		return resp, nil
	case "drain_stall", "drain_stall_exit_error_on_sigterm":
		half := max(1, len(rows)/2)
		_, err := s.appendEncodedRowsToBQFake(ctx, rows[:half])
		return resp, err
	case "replay_with_drop":
		if len(rows) >= 2 {
			deliver := rows[:len(rows)-1]
			if _, err := s.appendEncodedRowsToBQFake(ctx, deliver); err != nil {
				return resp, err
			}
			// Replay first row twice so total ackedRows >= submitted while unique delivered < submitted.
			_, err := s.appendEncodedRowsToBQFake(ctx, []transform.Row{deliver[0], deliver[0]})
			return resp, err
		}
	case "replay_one_with_drop":
		if len(rows) >= 2 {
			deliver := rows[:len(rows)-1]
			if _, err := s.appendEncodedRowsToBQFake(ctx, deliver); err != nil {
				return resp, err
			}
			// Replay first row once so committedRows == submitted (4) while unique delivered == 3 and replayed == 1.
			_, err := s.appendEncodedRowsToBQFake(ctx, []transform.Row{deliver[0]})
			return resp, err
		}
	case "replay_all_delivered":
		if _, err := s.appendEncodedRowsToBQFake(ctx, rows); err != nil {
			return resp, err
		}
		if len(rows) > 0 {
			_, err := s.appendEncodedRowsToBQFake(ctx, rows[:1])
			return resp, err
		}
		return resp, nil
	case "extra_ack_no_replay":
		if _, err := s.appendEncodedRowsToBQFake(ctx, rows); err != nil {
			return resp, err
		}
		if seq == 1 {
			s.ackedRows.Add(1)
		}
		return resp, nil
	case "extra_distinct_row":
		ts := time.Date(2026, 8, 12, 14, 35, 10, 0, time.UTC)
		extraRow := transform.Row{
			"timestamp":               ts.UnixMicro(),
			"timestamp_source":        "observed",
			"time_unix_nano":          ts.UnixNano(),
			"observed_time_unix_nano": ts.UnixNano(),
			"receive_time":            ts.UnixMicro(),
			"receive_time_unix_nano":  ts.UnixNano(),
			"log_name":                "projects/test-project/logs/app",
			"insert_id":               fmt.Sprintf("extra-distinct-b%d", seq),
			"body":                    fmt.Sprintf("%q", fmt.Sprintf("payload-extra-distinct-b%d", seq)),
		}
		extra := append(slices.Clone(rows), extraRow)
		_, err := s.appendEncodedRowsToBQFake(ctx, extra)
		return resp, err
	case "quarantine_one_of_four":
		deliverIDs := []string{"q-log-0", "q-log-1", "q-log-2"}
		if n < 3 {
			deliverIDs = deliverIDs[:n]
		}
		if _, err := s.appendRowsToBQFake(ctx, deliverIDs); err != nil {
			return resp, err
		}
		if err := s.appendQuarantineRowToBQFake(ctx, strings.Repeat("Q", 2048)); err != nil {
			return resp, err
		}
		return resp, nil
	case "live_retry_inflation":
		s.ackedRows.Add(int64(n))
		s.appendBytes.Add(int64(n) * 2000)
		s.retries.Add(2)
		return resp, nil
	case "live_partial_delivery":
		acked := max(0, n-4)
		rejected := n - acked
		s.ackedRows.Add(int64(acked))
		s.rejectedRows.Add(int64(rejected))
		s.appendBytes.Add(10000)
		return resp, nil
	case "live_enqueue_failed":
		acked := max(0, n-2)
		enqFailed := n - acked
		s.ackedRows.Add(int64(acked))
		s.enqueueFailed.Add(int64(enqFailed))
		s.appendBytes.Add(int64(acked) * 500)
		return resp, nil
	case "live_missing_append_bytes":
		s.ackedRows.Add(int64(n))
		return resp, nil
	case "restart_storage_replay":
		if seq == 1 && s.storageDir != "" {
			replayedMarker := filepath.Join(s.storageDir, "replayed.marker")
			pendingPath := filepath.Join(s.storageDir, "pending_queue.json")
			if _, statErr := os.Stat(replayedMarker); errors.Is(statErr, os.ErrNotExist) {
				serialized := make([][]byte, 0, len(rows))
				for _, r := range rows {
					raw, encErr := s.enc.Encode(r)
					if encErr != nil {
						return resp, encErr
					}
					serialized = append(serialized, raw)
				}
				payload, mErr := json.Marshal(serialized)
				if mErr != nil {
					return resp, mErr
				}
				if wErr := os.WriteFile(pendingPath, payload, 0o600); wErr != nil {
					return resp, wErr
				}
				return resp, nil
			}
		}
		_, err := s.appendEncodedRowsToBQFake(ctx, rows)
		return resp, err
	case "restart_sigterm_flush":
		if seq == 1 && s.storageDir != "" {
			flushedMarker := filepath.Join(s.storageDir, "sigterm_flushed.marker")
			if _, statErr := os.Stat(flushedMarker); errors.Is(statErr, os.ErrNotExist) {
				serialized := make([][]byte, 0, len(rows))
				for _, r := range rows {
					raw, encErr := s.enc.Encode(r)
					if encErr != nil {
						return resp, encErr
					}
					serialized = append(serialized, raw)
				}
				s.pendingSigtermMu.Lock()
				s.pendingSigtermRows = append(s.pendingSigtermRows, serialized...)
				s.pendingSigtermMu.Unlock()
				return resp, nil
			}
		}
		_, err := s.appendEncodedRowsToBQFake(ctx, rows)
		return resp, err
	case "live_ok":
		s.ackedRows.Add(int64(n))
		s.appendBytes.Add(int64(n) * 640)
		return resp, nil
	default:
		_, err := s.appendEncodedRowsToBQFake(ctx, rows)
		return resp, err
	}
	return resp, nil
}

// fakeCollectorADCTokenURI is the token endpoint in the application default
// credentials file of TestCollectorLauncherRedactsADCFileSecretsWhateverItsName,
// which the exit1_echo_adc_token_uri helper prints on stderr.
const fakeCollectorADCTokenURI = "https://sts.launcher-adc-secret-4242.internal/v1/token"

func runFakeCollectorHelperMain(mode string) {
	switch mode {
	case "exit_immediately_code3":
		_, _ = os.Stderr.WriteString("child exited non-zero\n")
		os.Exit(3)
	case "exit1_split_bearer_across_streams":
		_, _ = os.Stdout.WriteString("Authorization: Bearer\n")
		_, _ = os.Stderr.WriteString("ya29." + "cross_stream_bearer_secret_987654\nError: bearer split failure\n")
		os.Exit(1)
	case "exit1_split_pem_across_streams":
		_, _ = os.Stdout.WriteString("-----BEGIN PRIVATE KEY-----\n")
		_, _ = os.Stderr.WriteString("MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSk_CROSS_STREAM_PEM_BODY\n-----END PRIVATE KEY-----\nError: pem split failure\n")
		os.Exit(1)
	case "exit1_split_benign_stderr_token":
		_, _ = os.Stdout.WriteString("collector startup stdout ok\n")
		_, _ = os.Stderr.WriteString("retryable_startup_status_token\nError: benign failure\n")
		os.Exit(1)
	case "exit1_echo_adc_token_uri":
		_, _ = os.Stderr.WriteString(`token exchange failed: Post "` + fakeCollectorADCTokenURI + `": tls: failed to verify certificate` + "\nError: adc token failure\n")
		os.Exit(1)
	case "exit1_echo_healthz_both_streams":
		_, _ = os.Stdout.WriteString("stdout healthz path=/launcher-hc-seg-817?token=launcher-hc-tok-918\n")
		_, _ = os.Stderr.WriteString("stderr healthz path=/launcher-hc-seg-817?token=launcher-hc-tok-918\nError: healthz startup failure\n")
		os.Exit(1)
	}
	var cfgPath string
	for _, arg := range os.Args[1:] {
		if after, ok := strings.CutPrefix(arg, "--config="); ok {
			cfgPath = after
		}
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "read config: %v\n", err)
		os.Exit(2)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "unmarshal config: %v\n", err)
		os.Exit(2)
	}

	recvs, _ := doc["receivers"].(map[string]any)
	otlpMap, _ := recvs["otlp"].(map[string]any)
	protos, _ := otlpMap["protocols"].(map[string]any)
	grpcMap, _ := protos["grpc"].(map[string]any)
	otlpEndpoint, _ := grpcMap["endpoint"].(string)

	var hcEndpoint, hcPath, fileStorageDir string
	if exts, ok := doc["extensions"].(map[string]any); ok {
		if hc, ok := exts["health_check"].(map[string]any); ok {
			hcEndpoint, _ = hc["endpoint"].(string)
			hcPath, _ = hc["path"].(string)
		}
		if fsExt, ok := exts["file_storage"].(map[string]any); ok {
			fileStorageDir, _ = fsExt["directory"].(string)
		}
	}
	if hcPath == "" {
		hcPath = "/"
	} else if !strings.HasPrefix(hcPath, "/") {
		hcPath = "/" + hcPath
	}

	svc, _ := doc["service"].(map[string]any)
	telem, _ := svc["telemetry"].(map[string]any)
	metricsCfg, _ := telem["metrics"].(map[string]any)
	readers, _ := metricsCfg["readers"].([]any)
	var metricsAddr string
	if len(readers) > 0 {
		r0, _ := readers[0].(map[string]any)
		pull, _ := r0["pull"].(map[string]any)
		exp, _ := pull["exporter"].(map[string]any)
		prom, _ := exp["prometheus"].(map[string]any)
		host, _ := prom["host"].(string)
		port, _ := prom["port"].(int)
		metricsAddr = net.JoinHostPort(host, strconv.Itoa(port))
	}

	exporters, _ := doc["exporters"].(map[string]any)
	var bqFakeURL, projectID, datasetID, tableID string
	var logNameAttr, insertIDAttr string
	synthesizeInsertID := true
	var activeExpID string
	for k, v := range exporters {
		activeExpID = k
		bqMap, _ := v.(map[string]any)
		projectID, _ = bqMap["project"].(string)
		datasetID, _ = bqMap["dataset"].(string)
		if logsMap, ok := bqMap["logs"].(map[string]any); ok {
			tableID, _ = logsMap["table"].(string)
			logNameAttr, _ = logsMap["log_name_attribute"].(string)
			insertIDAttr, _ = logsMap["insert_id_attribute"].(string)
			if rawSynth, hasSynth := logsMap["synthesize_insert_id"]; hasSynth {
				if synthBool, ok := rawSynth.(bool); ok {
					synthesizeInsertID = synthBool
				}
			}
		}
		if epMap, ok := bqMap["endpoint"].(map[string]any); ok {
			bqFakeURL, _ = epMap["url"].(string)
		}
	}
	if tableID == "" {
		tableID = "otel_logs"
	}

	collideFile := os.Getenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_FILE")
	var recordCollideAttempt func(outcome string)
	var attemptNum int
	if collideFile != "" {
		if existing, rErr := os.ReadFile(collideFile); rErr == nil {
			if trimmed := strings.TrimSpace(string(existing)); trimmed != "" {
				attemptNum = len(strings.Split(trimmed, "\n"))
			}
		} else if !errors.Is(rErr, os.ErrNotExist) {
			_, _ = fmt.Fprintf(os.Stderr, "read collide state file: %v\n", rErr)
			os.Exit(2)
		}
		attemptNum++
		recordCollideAttempt = func(outcome string) {
			f, fErr := os.OpenFile(collideFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
			if fErr != nil {
				_, _ = fmt.Fprintf(os.Stderr, "open collide state file: %v\n", fErr)
				os.Exit(2)
			}
			_, _ = fmt.Fprintf(f, "%s|%s|%s|%s\n", hcEndpoint, otlpEndpoint, metricsAddr, outcome)
			_ = f.Close()
		}

		failCount, _ := strconv.Atoi(os.Getenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_FAIL_COUNT"))
		if attemptNum <= failCount {
			target := os.Getenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_TARGET")
			switch target {
			case "cross_line_unrelated":
				recordCollideAttempt("scripted_bind_fail")
				_, _ = fmt.Fprintf(os.Stderr, "2026-12-13T00:00:00.000Z\tinfo\thealthcheckextension\tStarting healthcheck extension\t{\"Endpoint\": %q}\n", hcEndpoint)
				_, _ = fmt.Fprintln(os.Stderr, "Error: failed to start receivers: listen tcp 127.0.0.1:4317: bind: address already in use")
				os.Exit(1)
			case "info_then_nonbind":
				recordCollideAttempt("scripted_nonbind_fail")
				_, _ = fmt.Fprintf(os.Stderr, "2026-12-13T00:00:00.000Z\tinfo\thealthcheckextension\tStarting healthcheck extension\t{\"Endpoint\": %q}\n", hcEndpoint)
				_, _ = fmt.Fprintln(os.Stderr, "Error: cannot start pipelines: failed to resolve authenticator")
				os.Exit(1)
			case "stdout_only_bind_with_stderr_nonbind":
				recordCollideAttempt("scripted_nonbind_fail")
				_, _ = fmt.Fprintf(os.Stdout, "Error: failed to start extensions: failed to bind to address %s: listen tcp %s: bind: address already in use\n", hcEndpoint, hcEndpoint)
				_, _ = fmt.Fprintln(os.Stderr, "Error: cannot start pipelines: failed to resolve authenticator")
				os.Exit(1)
			case "verbose_stderr_and_stdout_prefix":
				recordCollideAttempt("scripted_bind_fail")
				_, _ = os.Stdout.WriteString(strings.Repeat("stdout startup noise line for buffer pressure\n", 2000))
				_, _ = os.Stderr.WriteString(strings.Repeat("2026-12-13T00:00:00.000Z\tinfo\tservice\tverbose startup log entry\n", 1400))
				_, _ = fmt.Fprintf(os.Stderr, "Error: failed to start extensions: failed to bind to address %s: listen tcp %s: bind: address already in use\n", hcEndpoint, hcEndpoint)
				os.Exit(1)
			case "early_bind_then_70kb_cleanup":
				recordCollideAttempt("scripted_bind_fail")
				_, _ = fmt.Fprintf(os.Stderr, "Error: failed to start extensions: failed to bind to address %s: listen tcp %s: bind: address already in use\n", hcEndpoint, hcEndpoint)
				_, _ = os.Stderr.WriteString(strings.Repeat("2026-12-14T00:00:00.000Z\tinfo\tservice\tcleanup shutdown log line\n", 1200))
				os.Exit(1)
			}
			targetAddr := hcEndpoint
			component := "extensions: failed to bind to address " + hcEndpoint + ":"
			switch target {
			case "otlp":
				targetAddr = otlpEndpoint
				component = "receivers:"
			case "metrics":
				targetAddr = metricsAddr
				component = "telemetry:"
			case "unrelated":
				targetAddr = "127.0.0.1:4317"
				component = "receivers:"
			}
			recordCollideAttempt("scripted_bind_fail")
			_, _ = fmt.Fprintf(os.Stderr, "Error: failed to start %s listen tcp %s: bind: address already in use\n", component, targetAddr)
			os.Exit(1)
		}
	}

	if mode == "fail_startup_with_exporter_id" {
		if recordCollideAttempt != nil {
			recordCollideAttempt("scripted_nonbind_fail")
		}
		_, _ = fmt.Fprintf(
			os.Stderr,
			"2026-11-23T00:00:00.000Z\tinfo\tbuilders/builders.go:28\tDevelopment component.\t{\"otelcol.component.id\": %q, \"otelcol.component.kind\": \"exporter\", \"otelcol.signal\": \"logs\"}\n"+
				"2026-11-23T00:00:00.001Z\twarn\tgrpc/clientconn.go:1\tconnect failed\t{\"target\": \"bigquerystorage.mtls.googleapis.com:443\"}\n"+
				"2026-11-23T00:00:00.002Z\terror\tgraph/graph.go:486\tFailed to start component\t{\"error\": \"failed to resolve authenticator \\\"missingauth\\\"\", \"type\": \"Receiver\", \"id\": \"otlp\"}\n"+
				"Error: cannot start pipelines: failed to start %q exporter: simulated failure (url=https://bigquery.googleapis.com)\n",
			activeExpID, activeExpID,
		)
		os.Exit(1)
	}

	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "build logs encoder: %v\n", err)
		os.Exit(2)
	}
	quarantineEnc, err := protoenc.New(schema.QuarantineTableSchema())
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "build quarantine encoder: %v\n", err)
		os.Exit(2)
	}
	helperStreamName := fmt.Sprintf("projects/%s/datasets/%s/tables/%s/streams/_default", projectID, datasetID, tableID)
	if mode == "wrong_dataset" {
		helperStreamName = fmt.Sprintf("projects/%s/datasets/wrong_ds/tables/%s/streams/_default", projectID, tableID)
	}
	helper := &fakeCollectorHelperServer{
		mode:                 mode,
		streamName:           helperStreamName,
		rowDesc:              logEnc.Descriptor(),
		enc:                  logEnc,
		quarantineStreamName: fmt.Sprintf("projects/%s/datasets/%s/tables/otel_quarantine/streams/_default", projectID, datasetID),
		quarantineRowDesc:    quarantineEnc.Descriptor(),
		quarantineEnc:        quarantineEnc,
		logNameAttr:          logNameAttr,
		insertIDAttr:         insertIDAttr,
		synthesizeInsertID:   synthesizeInsertID,
		storageDir:           fileStorageDir,
	}
	if bqFakeURL != "" {
		conn, dialErr := grpc.NewClient(bqFakeURL, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if dialErr != nil {
			_, _ = fmt.Fprintf(os.Stderr, "dial bqfake: %v\n", dialErr)
			os.Exit(2)
		}
		helper.bqWriteCli = storagepb.NewBigQueryWriteClient(conn)
	}
	if mode == "restart_storage_replay" && fileStorageDir != "" {
		pendingPath := filepath.Join(fileStorageDir, "pending_queue.json")
		if rawPending, readErr := os.ReadFile(pendingPath); readErr == nil {
			var pending [][]byte
			if uErr := json.Unmarshal(rawPending, &pending); uErr == nil && len(pending) > 0 {
				if _, repErr := helper.appendSerializedRowsToBQFake(context.Background(), pending); repErr != nil {
					_, _ = fmt.Fprintf(os.Stderr, "replay pending_queue.json: %v\n", repErr)
					os.Exit(2)
				}
			}
			_ = os.Remove(pendingPath)
			_ = os.WriteFile(filepath.Join(fileStorageDir, "replayed.marker"), []byte("ok\n"), 0o600)
		}
	}

	listenOutcome := func(listenErr error) string {
		if errors.Is(listenErr, syscall.EADDRINUSE) || hasCollectorBindPhrase(listenErr.Error()) {
			return "real_listen_bind_fail"
		}
		return "real_listen_other_fail"
	}

	otlpLis, err := net.Listen("tcp", otlpEndpoint)
	if err != nil {
		if recordCollideAttempt != nil {
			recordCollideAttempt(listenOutcome(err))
		}
		_, _ = fmt.Fprintf(os.Stderr, "listen otlp: %v\n", err)
		os.Exit(2)
	}

	var (
		hcLis      net.Listener
		hcSrv      *http.Server
		metricsLis net.Listener
	)
	if hcEndpoint != "" {
		var simulatedRealHold net.Listener
		if holdAttempt, _ := strconv.Atoi(os.Getenv("GO_WANT_FAKE_COLLECTOR_REAL_LISTEN_COLLIDE_ATTEMPT")); holdAttempt > 0 && attemptNum == holdAttempt {
			if holdLis, holdErr := net.Listen("tcp", hcEndpoint); holdErr == nil {
				simulatedRealHold = holdLis
			}
		}
		var hcErr error
		hcLis, hcErr = net.Listen("tcp", hcEndpoint)
		if simulatedRealHold != nil {
			_ = simulatedRealHold.Close()
		}
		if hcErr != nil {
			_ = otlpLis.Close()
			if recordCollideAttempt != nil {
				recordCollideAttempt(listenOutcome(hcErr))
			}
			_, _ = fmt.Fprintf(os.Stderr, "listen health_check: %v\n", hcErr)
			os.Exit(2)
		}
		hcMux := http.NewServeMux()
		hcMux.HandleFunc(hcPath, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})
		hcSrv = &http.Server{Handler: hcMux, ReadHeaderTimeout: 2 * time.Second}
	}
	if metricsAddr != "" {
		var mErr error
		metricsLis, mErr = net.Listen("tcp", metricsAddr)
		if mErr != nil {
			_ = otlpLis.Close()
			if hcLis != nil {
				_ = hcLis.Close()
			}
			if recordCollideAttempt != nil {
				recordCollideAttempt(listenOutcome(mErr))
			}
			_, _ = fmt.Fprintf(os.Stderr, "listen metrics: %v\n", mErr)
			os.Exit(2)
		}
	}

	// Complete all generation tracking, helper.* field initialization, and
	// /metrics wiring BEFORE serving OTLP gRPC, /metrics, or health_check so
	// handlers never race with startup writes and readiness is never advertised
	// before all endpoints are wired.
	fakeGen := 0
	if genFile := strings.TrimSpace(os.Getenv("GO_WANT_FAKE_COLLECTOR_GENERATION_FILE")); genFile != "" {
		if rawGen, rErr := os.ReadFile(genFile); rErr == nil {
			if n, pErr := strconv.Atoi(strings.TrimSpace(string(rawGen))); pErr == nil && n >= 0 {
				fakeGen = n
			}
		}
		if failGenRaw := strings.TrimSpace(os.Getenv("GO_WANT_FAKE_COLLECTOR_FAIL_ON_GEN")); failGenRaw != "" {
			if failGen, fgErr := strconv.Atoi(failGenRaw); fgErr == nil && fakeGen == failGen {
				_ = otlpLis.Close()
				if hcLis != nil {
					_ = hcLis.Close()
				}
				if metricsLis != nil {
					_ = metricsLis.Close()
				}
				_, _ = fmt.Fprintf(os.Stderr, "simulated startup failure on generation %d\n", fakeGen)
				os.Exit(2)
			}
		}
		_ = os.WriteFile(genFile, []byte(strconv.Itoa(fakeGen+1)), 0o600)
	}
	helper.lazyBackendAddr = strings.TrimSpace(os.Getenv("GO_WANT_FAKE_COLLECTOR_LAZY_BACKEND_ADDR"))
	if leakSpec := strings.TrimSpace(os.Getenv("GO_WANT_FAKE_COLLECTOR_LEAK_FD_ON_GEN")); leakSpec != "" {
		parts := strings.Split(leakSpec, ":")
		if len(parts) == 3 {
			targetGen, gErr := strconv.Atoi(strings.TrimSpace(parts[0]))
			afterMs, aErr := strconv.Atoi(strings.TrimSpace(parts[1]))
			count, cErr := strconv.Atoi(strings.TrimSpace(parts[2]))
			if gErr == nil && aErr == nil && cErr == nil && fakeGen == targetGen && count > 0 {
				helper.leakFDTargetAfter = time.Duration(afterMs) * time.Millisecond
				helper.leakFDCount = count
			}
		}
	}
	realGoroutines := os.Getenv("GO_WANT_FAKE_COLLECTOR_REAL_GOROUTINES") == "1"
	var (
		hasGenGoroutines                bool
		genGoroutinesStart              int
		genGoroutinesAfterAck           int
		hasGenUnresolved                bool
		genUnresolvedOmitAll            bool
		genUnresolvedDispatchWithoutRow bool
		genUnresolvedVal                int64
	)
	if rawSpec := strings.TrimSpace(os.Getenv("GO_WANT_FAKE_COLLECTOR_GOROUTINES_BY_GEN")); rawSpec != "" {
		parts := strings.Split(rawSpec, ",")
		idx := min(fakeGen, len(parts)-1)
		entry := strings.TrimSpace(parts[idx])
		if entry != "" && entry != "omit" {
			pair := strings.SplitN(entry, ":", 2)
			if startN, pErr := strconv.Atoi(strings.TrimSpace(pair[0])); pErr == nil {
				afterN := startN
				if len(pair) == 2 {
					if v, pErr2 := strconv.Atoi(strings.TrimSpace(pair[1])); pErr2 == nil {
						afterN = v
					}
				}
				hasGenGoroutines = true
				genGoroutinesStart = startN
				genGoroutinesAfterAck = afterN
			}
		}
	}
	if rawSpec := strings.TrimSpace(os.Getenv("GO_WANT_FAKE_COLLECTOR_UNRESOLVED_BY_GEN")); rawSpec != "" {
		parts := strings.Split(rawSpec, ",")
		idx := min(fakeGen, len(parts)-1)
		entry := strings.TrimSpace(parts[idx])
		switch entry {
		case "":
		case "no_exporter_series":
			genUnresolvedOmitAll = true
		case "dispatch_without_unresolved":
			genUnresolvedDispatchWithoutRow = true
		default:
			if v, pErr := strconv.ParseInt(entry, 10, 64); pErr == nil {
				hasGenUnresolved = true
				genUnresolvedVal = v
			}
		}
	}

	grpcSrv := grpc.NewServer()
	plogotlp.RegisterGRPCServer(grpcSrv, helper)
	go func() { _ = grpcSrv.Serve(otlpLis) }()

	if metricsLis != nil {
		mLis := metricsLis
		mMux := http.NewServeMux()
		mMux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
			acked := helper.ackedRows.Load()
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			appendBytesLine := fmt.Sprintf("otelcol_exporter_bigquery_append_bytes{exporter=%q,signal=\"logs\"} %d\n", activeExpID, helper.appendBytes.Load())
			if mode == "live_missing_append_bytes" {
				appendBytesLine = fmt.Sprintf("otelcol_exporter_sent_log_records{exporter=%q} %d\n", activeExpID, acked)
			}
			extraMetrics := ""
			if mode == "metrics_rss_and_goroutines" {
				rssBytes := int64(100 * 1024 * 1024)
				goroutines := 40
				if acked > 0 {
					rssBytes = int64(102 * 1024 * 1024)
					goroutines = 43
				}
				extraMetrics = fmt.Sprintf(
					"otelcol_process_memory_rss %d\n"+
						"go_goroutines %d\n",
					rssBytes, goroutines,
				)
			}
			if realGoroutines {
				extraMetrics += fmt.Sprintf("go_goroutines %d\n", runtime.NumGoroutine())
			} else if hasGenGoroutines {
				gVal := genGoroutinesStart
				if acked > 0 {
					gVal = genGoroutinesAfterAck
				}
				extraMetrics += fmt.Sprintf("go_goroutines %d\n", gVal)
			}
			if hasGenUnresolved {
				extraMetrics += fmt.Sprintf(
					"otelcol_exporter_bigquery_unresolved_results{exporter=%q,signal=\"logs\"} %d\n",
					activeExpID, genUnresolvedVal,
				)
			}
			if genUnresolvedOmitAll {
				_, _ = fmt.Fprintf(w,
					"otelcol_exporter_enqueue_failed_log_records{exporter=%q} %d\n"+
						"otelcol_exporter_queue_size{exporter=%q} 0\n"+
						"otelcol_process_runtime_heap_alloc_bytes 1048576\n%s",
					activeExpID, helper.enqueueFailed.Load(),
					activeExpID,
					extraMetrics,
				)
				return
			}
			if genUnresolvedDispatchWithoutRow {
				_, _ = fmt.Fprintf(w,
					"%s"+
						"otelcol_exporter_enqueue_failed_log_records{exporter=%q} %d\n"+
						"otelcol_exporter_queue_size{exporter=%q} 0\n"+
						"otelcol_process_runtime_heap_alloc_bytes 1048576\n%s",
					appendBytesLine,
					activeExpID, helper.enqueueFailed.Load(),
					activeExpID,
					extraMetrics,
				)
				return
			}
			_, _ = fmt.Fprintf(w,
				"otelcol_exporter_bigquery_acknowledged_rows{exporter=%q,signal=\"logs\"} %d\n"+
					"otelcol_exporter_bigquery_rejected_rows{exporter=%q,signal=\"logs\"} %d\n"+
					"otelcol_exporter_bigquery_quarantined_rows{exporter=%q,signal=\"logs\"} %d\n"+
					"%s"+
					"otelcol_exporter_bigquery_retries{exporter=%q,signal=\"logs\"} %d\n"+
					"otelcol_exporter_enqueue_failed_log_records{exporter=%q} %d\n"+
					"otelcol_exporter_queue_size{exporter=%q} 0\n"+
					"otelcol_exporter_bigquery_inflight_requests{exporter=%q,signal=\"logs\"} 0\n"+
					"otelcol_process_runtime_heap_alloc_bytes 1048576\n%s",
				activeExpID, acked,
				activeExpID, helper.rejectedRows.Load(),
				activeExpID, helper.quarantinedRows.Load(),
				appendBytesLine,
				activeExpID, helper.retries.Load(),
				activeExpID, helper.enqueueFailed.Load(),
				activeExpID, activeExpID,
				extraMetrics,
			)
		})
		mSrv := &http.Server{Handler: mMux, ReadHeaderTimeout: 2 * time.Second}
		go func() { _ = mSrv.Serve(mLis) }()
	}
	if hcSrv != nil && hcLis != nil {
		go func() { _ = hcSrv.Serve(hcLis) }()
	}

	if recordCollideAttempt != nil {
		recordCollideAttempt("started")
	}

	if mode == "crash_mid_phase" {
		time.Sleep(250 * time.Millisecond)
		_, _ = os.Stderr.WriteString("simulated mid-phase collector crash\n")
		os.Exit(2)
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	<-sigCh
	if mode == "drain_stall" || mode == "drain_stall_exit_error_on_sigterm" {
		// Flush extra rows during shutdown AFTER drain cutoff to verify pre-shutdown byte snapshot.
		_, _ = helper.appendRowsToBQFake(context.Background(), []string{"post-cutoff-1", "post-cutoff-2", "post-cutoff-3", "post-cutoff-4"})
	}
	if mode == "restart_sigterm_flush" {
		helper.pendingSigtermMu.Lock()
		pending := helper.pendingSigtermRows
		helper.pendingSigtermRows = nil
		helper.pendingSigtermMu.Unlock()
		if len(pending) > 0 {
			if _, flushErr := helper.appendSerializedRowsToBQFake(context.Background(), pending); flushErr != nil {
				_, _ = fmt.Fprintf(os.Stderr, "sigterm flush to bqfake: %v\n", flushErr)
				os.Exit(2)
			}
			if fileStorageDir != "" {
				_ = os.WriteFile(filepath.Join(fileStorageDir, "sigterm_flushed.marker"), []byte("ok\n"), 0o600)
			}
		}
	}
	grpcSrv.Stop()
	helper.lazyBackendMu.Lock()
	if helper.lazyBackendConn != nil {
		_ = helper.lazyBackendConn.Close()
	}
	helper.lazyBackendMu.Unlock()
	helper.closeLeakedFiles()
	if mode == "exit_error_on_sigterm" || mode == "drain_stall_exit_error_on_sigterm" {
		_, _ = os.Stderr.WriteString("post-drain fatal exit\n")
		os.Exit(3)
	}
	os.Exit(0)
}

func findCollectorDistBinary(t *testing.T) string {
	t.Helper()
	resolved := resolveCollectorConfigPath(filepath.Join("otelcol-bq-dist", "otelcol-bq"))
	info, err := os.Stat(resolved)
	if err != nil || info.IsDir() {
		if os.Getenv("BQ_TEST_COLLECTOR_INTEGRATION") == "1" {
			t.Fatalf("BQ_TEST_COLLECTOR_INTEGRATION=1 requires built collector binary at %q, but stat failed: %v", resolved, err)
		}
		t.Skipf("otelcol-bq binary not found at %q; skipping end-to-end collector binary test", resolved)
	}
	return resolved
}

func TestCollectorIntegrationNamedPipelineStorageIsolationAndFaults(t *testing.T) {
	t.Parallel()
	collectorBin := findCollectorDistBinary(t)

	origQueueDir := t.TempDir()
	sentinel := filepath.Join(origQueueDir, "untouched.marker")
	if err := os.WriteFile(sentinel, []byte("original"), 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}

	cfgYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
  file_storage/access:
    directory: ` + origQueueDir + `
    compaction:
      directory: ` + origQueueDir + `
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
processors:
  batch:
    send_batch_size: 50
    timeout: 20ms
exporters:
  bigquery/access:
    project: orig-proj
    dataset: orig_ds
    location: US
    logs:
      table: custom_access_logs
    sending_queue:
      enabled: true
      storage: file_storage/access
service:
  extensions: [health_check, file_storage/access]
  pipelines:
    logs/access:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery/access]
`
	cfgPath := filepath.Join(t.TempDir(), "collector-e2e.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write collector-e2e.yaml: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	// (a) Named pipeline logs/access + isolated file_storage + custom table, leaving origQueueDir untouched.
	cfgA := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    collectorBin,
		CollectorConfig: cfgPath,
		Signals:         []string{"logs"},
		Workers:         1,
		BatchSize:       25,
		Duration:        300 * time.Millisecond,
		WarmupDuration:  100 * time.Millisecond,
		maxBatches:      4,
	}
	if err := cfgA.Normalize(); err != nil {
		t.Fatalf("cfgA.Normalize(): %v", err)
	}
	resA, softErrA, hardErrA := runCollectorSingleSignal(ctx, cfgA, "logs")
	if hardErrA != nil || softErrA != nil {
		t.Fatalf("runCollectorSingleSignal(A) hardErr=%v softErr=%v", hardErrA, softErrA)
	}
	if resA.Telemetry.AcknowledgedRows <= 0 {
		t.Fatalf("expected AcknowledgedRows > 0, got %d", resA.Telemetry.AcknowledgedRows)
	}
	entries, err := os.ReadDir(origQueueDir)
	if err != nil || len(entries) != 1 || entries[0].Name() != "untouched.marker" {
		t.Fatalf("expected original file_storage directory untouched, got entries=%v err=%v", entries, err)
	}

	// (b) Periodic fault injection: -simulate-throttle-every=1 -simulate-ack-delay=50ms.
	cfgB := RunnerConfig{
		Mode:                  ModeCollector,
		CollectorBin:          collectorBin,
		CollectorConfig:       cfgPath,
		Signals:               []string{"logs"},
		Workers:               1,
		BatchSize:             20,
		Duration:              300 * time.Millisecond,
		WarmupDuration:        0,
		SimulateThrottleEvery: 1,
		SimulateAckDelay:      50 * time.Millisecond,
		Backpressure:          true,
		maxBatches:            2,
	}
	if err := cfgB.Normalize(); err != nil {
		t.Fatalf("cfgB.Normalize(): %v", err)
	}
	resB, softErrB, hardErrB := runCollectorSingleSignal(ctx, cfgB, "logs")
	if hardErrB != nil || softErrB != nil {
		t.Fatalf("runCollectorSingleSignal(B) hardErr=%v softErr=%v", hardErrB, softErrB)
	}
	if resB.Telemetry.Retries <= 0 {
		t.Fatalf("expected Telemetry.Retries > 0 under SimulateThrottleEvery=1, got %d", resB.Telemetry.Retries)
	}
	if resB.ElapsedSeconds < 0.04 {
		t.Fatalf("expected ElapsedSeconds >= 0.04 under SimulateAckDelay=50ms, got %v", resB.ElapsedSeconds)
	}
	if !resB.UniqueDeliveryVerified {
		t.Fatal("expected UniqueDeliveryVerified=true under SimulateThrottleEvery/SimulateAckDelay")
	}
	if resB.DeliveredRows != resB.RecordsSubmitted {
		t.Fatalf("DeliveredRows = %d, want RecordsSubmitted = %d", resB.DeliveredRows, resB.RecordsSubmitted)
	}

	// (c) SimulateThrottleEvery=2 verifies unique delivery without throughput/row-size inflation.
	cfgC := RunnerConfig{
		Mode:                  ModeCollector,
		CollectorBin:          collectorBin,
		CollectorConfig:       cfgPath,
		Signals:               []string{"logs"},
		Workers:               2,
		BatchSize:             55,
		Duration:              300 * time.Millisecond,
		WarmupDuration:        0,
		SimulateThrottleEvery: 2,
		maxBatches:            4,
	}
	if err := cfgC.Normalize(); err != nil {
		t.Fatalf("cfgC.Normalize(): %v", err)
	}
	resC, softErrC, hardErrC := runCollectorSingleSignal(ctx, cfgC, "logs")
	if hardErrC != nil || softErrC != nil {
		t.Fatalf("runCollectorSingleSignal(C) hardErr=%v softErr=%v", hardErrC, softErrC)
	}
	if resC.Telemetry.Retries <= 0 {
		t.Fatalf("expected Telemetry.Retries > 0 under SimulateThrottleEvery=2, got %d", resC.Telemetry.Retries)
	}
	if !resC.UniqueDeliveryVerified || resC.DeliveredRows != resC.RecordsSubmitted {
		t.Fatalf("unique delivery C mismatch: verified=%v delivered=%d submitted=%d", resC.UniqueDeliveryVerified, resC.DeliveredRows, resC.RecordsSubmitted)
	}
	if resC.BytesPerRow <= 0 {
		t.Fatalf("expected positive BytesPerRow, got %v", resC.BytesPerRow)
	}
}

func configureCollectorHelperEnv(t *testing.T, helperMode string) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("GO_WANT_FAKE_COLLECTOR", helperMode)
	return exe
}

func TestCollectorSubprocessHelper(t *testing.T) {
	baseYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
    path: readyz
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
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	cfgPath := filepath.Join(t.TempDir(), "helper-collector.yaml")
	if err := os.WriteFile(cfgPath, []byte(baseYAML), 0o600); err != nil {
		t.Fatalf("write helper-collector.yaml: %v", err)
	}

	t.Run("ShortSoakPacingAndCustomHealthCheckPath", func(t *testing.T) {
		bin := configureCollectorHelperEnv(t, "ok")
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    bin,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			Workers:         1,
			BatchSize:       100,
			TargetRate:      5,
			Duration:        600 * time.Millisecond,
			WarmupDuration:  0,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		res, softErr, hardErr := runCollectorSingleSignal(ctx, cfg, "logs")
		if hardErr != nil || softErr != nil {
			t.Fatalf("runCollectorSingleSignal hardErr=%v softErr=%v", hardErr, softErr)
		}
		if res.RecordsSubmitted != 3 || res.DeliveredRows != 3 {
			t.Fatalf("submitted=%d delivered=%d, want 3/3", res.RecordsSubmitted, res.DeliveredRows)
		}
		if res.ElapsedSeconds < 0.55 {
			t.Fatalf("ElapsedSeconds = %v, want >= 0.55s (phase must stay open until deadline)", res.ElapsedSeconds)
		}
		if res.AchievedRowsPerSec > 10.0 {
			t.Fatalf("AchievedRowsPerSec = %v, want ~5 rows/s (<= 10)", res.AchievedRowsPerSec)
		}
	})

	t.Run("WarmupMaxBatchesPacedAndUnpaced", func(t *testing.T) {
		t.Run("unpaced_warmup_and_steady_capped", func(t *testing.T) {
			fakeSrv, err := bqfake.New()
			if err != nil {
				t.Fatalf("bqfake.New: %v", err)
			}
			defer func() { _ = fakeSrv.Close() }()
			fakeSrv.SetDiscardRows(false)

			bin := configureCollectorHelperEnv(t, "default")
			cfg := RunnerConfig{
				Mode:             ModeCollector,
				CollectorBin:     bin,
				CollectorConfig:  cfgPath,
				Signals:          []string{"logs"},
				Workers:          1,
				BatchSize:        4,
				TargetRate:       0,
				WarmupDuration:   5 * time.Second,
				warmupMaxBatches: 2,
				Duration:         5 * time.Second,
				maxBatches:       3,
			}
			if err := cfg.Normalize(); err != nil {
				t.Fatalf("Normalize: %v", err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()

			res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
			if hardErr != nil || softErr != nil {
				t.Fatalf("runCollectorSingleSignalWithFake hardErr=%v softErr=%v", hardErr, softErr)
			}
			if res.RecordsSubmitted != 12 || res.DeliveredRows != 12 {
				t.Fatalf("submitted=%d delivered=%d, want 12/12", res.RecordsSubmitted, res.DeliveredRows)
			}
			if gotAcked := fakeSrv.AckedRowsForTable("otel_logs"); gotAcked != 20 {
				t.Fatalf("AckedRowsForTable(otel_logs) = %d, want 20 (8 warmup + 12 steady)", gotAcked)
			}
			if gotRows := len(fakeSrv.Rows("otel_logs")); gotRows != 20 {
				t.Fatalf("len(Rows(otel_logs)) = %d, want 20 (8 warmup + 12 steady)", gotRows)
			}
		})

		t.Run("paced_both_phases_capped", func(t *testing.T) {
			fakeSrv, err := bqfake.New()
			if err != nil {
				t.Fatalf("bqfake.New: %v", err)
			}
			defer func() { _ = fakeSrv.Close() }()
			fakeSrv.SetDiscardRows(false)

			bin := configureCollectorHelperEnv(t, "default")
			cfg := RunnerConfig{
				Mode:             ModeCollector,
				CollectorBin:     bin,
				CollectorConfig:  cfgPath,
				Signals:          []string{"logs"},
				Workers:          1,
				BatchSize:        4,
				TargetRate:       16,
				WarmupDuration:   5 * time.Second,
				warmupMaxBatches: 2,
				Duration:         5 * time.Second,
				maxBatches:       3,
			}
			if err := cfg.Normalize(); err != nil {
				t.Fatalf("Normalize: %v", err)
			}
			if collectorUsesDynamicPacing(cfg) {
				t.Fatal("collectorUsesDynamicPacing() = true when both warmup and steady are batch-capped, want false")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()

			res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
			if hardErr != nil || softErr != nil {
				t.Fatalf("runCollectorSingleSignalWithFake hardErr=%v softErr=%v", hardErr, softErr)
			}
			if res.RecordsSubmitted != 12 || res.DeliveredRows != 12 {
				t.Fatalf("submitted=%d delivered=%d, want 12/12", res.RecordsSubmitted, res.DeliveredRows)
			}
			if gotAcked := fakeSrv.AckedRowsForTable("otel_logs"); gotAcked != 20 {
				t.Fatalf("AckedRowsForTable(otel_logs) = %d, want 20 (8 warmup + 12 steady)", gotAcked)
			}
		})

		t.Run("paced_warmup_uncapped_steady_capped", func(t *testing.T) {
			fakeSrv, err := bqfake.New()
			if err != nil {
				t.Fatalf("bqfake.New: %v", err)
			}
			defer func() { _ = fakeSrv.Close() }()
			fakeSrv.SetDiscardRows(false)

			bin := configureCollectorHelperEnv(t, "default")
			cfg := RunnerConfig{
				Mode:             ModeCollector,
				CollectorBin:     bin,
				CollectorConfig:  cfgPath,
				Signals:          []string{"logs"},
				Workers:          1,
				BatchSize:        100,
				TargetRate:       8,
				WarmupDuration:   350 * time.Millisecond,
				warmupMaxBatches: 0,
				Duration:         5 * time.Second,
				maxBatches:       1,
			}
			if err := cfg.Normalize(); err != nil {
				t.Fatalf("Normalize: %v", err)
			}
			if !collectorUsesDynamicPacing(cfg) {
				t.Fatal("collectorUsesDynamicPacing() = false for uncapped warmup with TargetRate>0, want true")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()

			res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
			if hardErr != nil || softErr != nil {
				t.Fatalf("runCollectorSingleSignalWithFake hardErr=%v softErr=%v", hardErr, softErr)
			}
			if res.RecordsSubmitted != 100 || res.DeliveredRows != 100 {
				t.Fatalf("steady submitted=%d delivered=%d, want 100/100 (steady maxBatches=1 uses BatchSize=100 while uncapped warmup is dynamically paced)", res.RecordsSubmitted, res.DeliveredRows)
			}
			totalAcked := fakeSrv.AckedRowsForTable("otel_logs")
			warmupRows := totalAcked - res.DeliveredRows
			if warmupRows <= 0 || warmupRows >= 20 {
				t.Fatalf("warmupRows = %d (totalAcked=%d), want 0 < warmupRows < 20 under dynamic pacing (not 100-row static batch)", warmupRows, totalAcked)
			}
		})

		t.Run("paced_warmup_capped_steady_uncapped_dynamic", func(t *testing.T) {
			fakeSrv, err := bqfake.New()
			if err != nil {
				t.Fatalf("bqfake.New: %v", err)
			}
			defer func() { _ = fakeSrv.Close() }()
			fakeSrv.SetDiscardRows(false)

			bin := configureCollectorHelperEnv(t, "default")
			cfg := RunnerConfig{
				Mode:             ModeCollector,
				CollectorBin:     bin,
				CollectorConfig:  cfgPath,
				Signals:          []string{"logs"},
				Workers:          1,
				BatchSize:        4,
				TargetRate:       8,
				WarmupDuration:   5 * time.Second,
				warmupMaxBatches: 2,
				Duration:         1 * time.Second,
				maxBatches:       0,
			}
			if err := cfg.Normalize(); err != nil {
				t.Fatalf("Normalize: %v", err)
			}
			if !collectorUsesDynamicPacing(cfg) {
				t.Fatal("collectorUsesDynamicPacing() = false for capped warmup + uncapped paced steady phase, want true")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()

			res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
			if hardErr != nil || softErr != nil {
				t.Fatalf("runCollectorSingleSignalWithFake hardErr=%v softErr=%v", hardErr, softErr)
			}
			if res.RecordsSubmitted != 8 || res.DeliveredRows != 8 {
				t.Fatalf("steady submitted=%d delivered=%d, want 8/8", res.RecordsSubmitted, res.DeliveredRows)
			}
			if res.BatchesAttempted != 4 || res.BatchesSucceeded != 4 {
				t.Fatalf("steady batches attempted=%d succeeded=%d, want 4/4 (2 rows/batch dynamic pacing cap)", res.BatchesAttempted, res.BatchesSucceeded)
			}
			if gotAcked := fakeSrv.AckedRowsForTable("otel_logs"); gotAcked != 16 {
				t.Fatalf("AckedRowsForTable(otel_logs) = %d, want 16 (8 capped warmup + 8 dynamically paced steady)", gotAcked)
			}
			if gotRows := len(fakeSrv.Rows("otel_logs")); gotRows != 16 {
				t.Fatalf("len(Rows(otel_logs)) = %d, want 16", gotRows)
			}
		})
	})

	t.Run("MidPhaseCrashCancelsPromptly", func(t *testing.T) {
		bin := configureCollectorHelperEnv(t, "crash_mid_phase")
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    bin,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			Workers:         2,
			BatchSize:       10,
			TargetRate:      5,
			Duration:        10 * time.Second,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_, softErr, hardErr := runCollectorSingleSignal(ctx, cfg, "logs")
		elapsed := time.Since(start)
		if hardErr == nil && softErr == nil {
			t.Fatal("expected error when collector crashes mid-phase")
		}
		if elapsed >= 5*time.Second {
			t.Fatalf("mid-phase crash took %v, want < 5s (workers should cancel immediately on child exit)", elapsed)
		}
	})

	t.Run("WarmupPartialOTLPRejectionFailsGate", func(t *testing.T) {
		bin := configureCollectorHelperEnv(t, "warmup_partial_reject")
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    bin,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			Workers:         1,
			BatchSize:       10,
			TargetRate:      20,
			WarmupDuration:  200 * time.Millisecond,
			Duration:        200 * time.Millisecond,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_, _, hardErr := runCollectorSingleSignal(ctx, cfg, "logs")
		if hardErr == nil || !strings.Contains(hardErr.Error(), "otlp_rejected=1") {
			t.Fatalf("expected warmup gate error mentioning otlp_rejected=1, got %v", hardErr)
		}
	})

	t.Run("DrainTimeoutAllowPartialFailuresPreShutdownByteCutoff", func(t *testing.T) {
		prevMin := collectorMinDrainTimeout
		collectorMinDrainTimeout = 200 * time.Millisecond
		t.Cleanup(func() { collectorMinDrainTimeout = prevMin })

		bin := configureCollectorHelperEnv(t, "drain_stall")
		cfg := RunnerConfig{
			Mode:                 ModeCollector,
			CollectorBin:         bin,
			CollectorConfig:      cfgPath,
			Signals:              []string{"logs"},
			Workers:              1,
			BatchSize:            10,
			Duration:             150 * time.Millisecond,
			CallTimeout:          200 * time.Millisecond,
			AllowPartialFailures: true,
			maxBatches:           1,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		res, _, hardErr := runCollectorSingleSignal(ctx, cfg, "logs")
		if hardErr != nil {
			t.Fatalf("expected nil hardErr under AllowPartialFailures=true, got %v", hardErr)
		}
		if !res.IncompleteDrain || res.DrainWarning == "" {
			t.Fatalf("expected IncompleteDrain=true and non-empty DrainWarning, got incomplete=%v warn=%q", res.IncompleteDrain, res.DrainWarning)
		}
		if res.BatchesFailed < 1 {
			t.Fatalf("expected BatchesFailed >= 1 on incomplete drain, got %d", res.BatchesFailed)
		}
		// Helper wrote 5 rows before cutoff and 4 extra rows on SIGTERM after cutoff;
		// pre-shutdown snapshot ensures BytesPerRow equals AttemptedBytesPerAckedRow (~30B), not inflated by 9/5.
		if res.Telemetry.AcknowledgedRows != 5 {
			t.Fatalf("AcknowledgedRows = %d, want 5", res.Telemetry.AcknowledgedRows)
		}
		if res.BytesPerRow != res.AttemptedBytesPerAckedRow {
			t.Fatalf("BytesPerRow (%v) != AttemptedBytesPerAckedRow (%v); post-cutoff shutdown bytes leaked into snapshot", res.BytesPerRow, res.AttemptedBytesPerAckedRow)
		}
	})

	t.Run("ReplayedRowsAndUniqueDeliveryVerification", func(t *testing.T) {
		prevMin := collectorMinDrainTimeout
		collectorMinDrainTimeout = 250 * time.Millisecond
		t.Cleanup(func() { collectorMinDrainTimeout = prevMin })

		// 1) Replay masking a dropped row under fault simulation is caught by unique-ack drain!
		t.Run("replay_with_drop", func(t *testing.T) {
			binDrop := configureCollectorHelperEnv(t, "replay_with_drop")
			cfgDrop := RunnerConfig{
				Mode:                 ModeCollector,
				CollectorBin:         binDrop,
				CollectorConfig:      cfgPath,
				Signals:              []string{"logs"},
				Workers:              1,
				BatchSize:            4,
				Duration:             150 * time.Millisecond,
				CallTimeout:          200 * time.Millisecond,
				SimulateAckDelay:     5 * time.Millisecond,
				AllowPartialFailures: true,
				maxBatches:           1,
			}
			if err := cfgDrop.Normalize(); err != nil {
				t.Fatalf("Normalize: %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			resDrop, _, hardErr := runCollectorSingleSignal(ctx, cfgDrop, "logs")
			if hardErr != nil {
				t.Fatalf("unexpected hardErr: %v", hardErr)
			}
			if !resDrop.UniqueDeliveryVerified || resDrop.DeliveredRows != 3 || resDrop.Telemetry.AcknowledgedRows != 5 || resDrop.Telemetry.ReplayedRows != 2 || !resDrop.IncompleteDrain {
				t.Fatalf("expected unique delivery to catch masked drop (delivered=3, acked=5, replayed=2, incompleteDrain=true), got verified=%v delivered=%d acked=%d replayed=%d incomplete=%v",
					resDrop.UniqueDeliveryVerified, resDrop.DeliveredRows, resDrop.Telemetry.AcknowledgedRows, resDrop.Telemetry.ReplayedRows, resDrop.IncompleteDrain)
			}
		})

		// 2) Replay when all rows ARE uniquely delivered succeeds under fault simulation without inflating DeliveredRows or BytesPerRow.
		t.Run("replay_all_delivered", func(t *testing.T) {
			binAll := configureCollectorHelperEnv(t, "replay_all_delivered")
			cfgAll := RunnerConfig{
				Mode:             ModeCollector,
				CollectorBin:     binAll,
				CollectorConfig:  cfgPath,
				Signals:          []string{"logs"},
				Workers:          1,
				BatchSize:        4,
				Duration:         150 * time.Millisecond,
				SimulateAckDelay: 5 * time.Millisecond,
				maxBatches:       1,
			}
			if err := cfgAll.Normalize(); err != nil {
				t.Fatalf("Normalize: %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			resAll, softErrAll, hardErrAll := runCollectorSingleSignal(ctx, cfgAll, "logs")
			if hardErrAll != nil || softErrAll != nil {
				t.Fatalf("unexpected err: hard=%v soft=%v", hardErrAll, softErrAll)
			}
			if !resAll.UniqueDeliveryVerified || resAll.DeliveredRows != 4 || resAll.Telemetry.ReplayedRows != 1 {
				t.Fatalf("unexpected replay_all_delivered stats: verified=%v delivered=%d replayed=%d", resAll.UniqueDeliveryVerified, resAll.DeliveredRows, resAll.Telemetry.ReplayedRows)
			}
			if resAll.ObservedDelayedAckFaults < 1 || resAll.ObservedUncertainCommitFaults != 0 || resAll.Telemetry.Retries != 0 || resAll.UnexplainedReplayRows != 1 {
				t.Fatalf("unexpected replay_all_delivered fault accounting: delayed=%d uncertain=%d retries=%d unexplained=%d",
					resAll.ObservedDelayedAckFaults, resAll.ObservedUncertainCommitFaults, resAll.Telemetry.Retries, resAll.UnexplainedReplayRows)
			}
			if lossErr := checkSignalResultLossless(cfgAll, "logs", resAll, softErrAll); lossErr == nil || !strings.Contains(lossErr.Error(), "unexplained_replays=1") {
				t.Fatalf("checkSignalResultLossless(SimulateAckDelay>0, Retries=0, UnexplainedReplayRows=1) = %v, want failure citing unexplained_replays=1", lossErr)
			}
		})

		t.Run("ExtraAckWithoutReplayFailsStrictRun", func(t *testing.T) {
			binExtraAck := configureCollectorHelperEnv(t, "extra_ack_no_replay")
			cfgExtraAck := RunnerConfig{
				Mode:            ModeCollector,
				CollectorBin:    binExtraAck,
				CollectorConfig: cfgPath,
				Signals:         []string{"logs"},
				Workers:         1,
				BatchSize:       4,
				Duration:        150 * time.Millisecond,
				maxBatches:      1,
			}
			if err := cfgExtraAck.Normalize(); err != nil {
				t.Fatalf("Normalize: %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			report, runErr := Run(ctx, cfgExtraAck)
			if runErr == nil || !strings.Contains(runErr.Error(), "failed lossless delivery check") || !strings.Contains(runErr.Error(), "acked=5") {
				t.Fatalf("Run = %v, want strict lossless failure citing acked=5", runErr)
			}
			if len(report.Results) != 1 {
				t.Fatalf("len(report.Results) = %d, want 1", len(report.Results))
			}
			got := report.Results[0]
			if got.RecordsSubmitted != 4 || got.DeliveredRows != 4 || got.Telemetry.AcknowledgedRows != 5 || got.Telemetry.ReplayedRows != 0 {
				t.Fatalf("unexpected stats: submitted=%d delivered=%d acked=%d replayed=%d, want 4/4/5/0",
					got.RecordsSubmitted, got.DeliveredRows, got.Telemetry.AcknowledgedRows, got.Telemetry.ReplayedRows)
			}
		})

		t.Run("ExtraAckWithoutReplayWithFaultSimulationFailsStrictRun", func(t *testing.T) {
			binExtraAck := configureCollectorHelperEnv(t, "extra_ack_no_replay")
			cfgExtraAck := RunnerConfig{
				Mode:                  ModeCollector,
				CollectorBin:          binExtraAck,
				CollectorConfig:       cfgPath,
				Signals:               []string{"logs"},
				Workers:               1,
				BatchSize:             4,
				Duration:              150 * time.Millisecond,
				SimulateThrottleEvery: 1,
				maxBatches:            1,
			}
			if err := cfgExtraAck.Normalize(); err != nil {
				t.Fatalf("Normalize: %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			report, runErr := Run(ctx, cfgExtraAck)
			if runErr == nil || !strings.Contains(runErr.Error(), "failed lossless delivery check") || !strings.Contains(runErr.Error(), "acked=5") {
				t.Fatalf("Run = %v, want strict lossless failure citing acked=5 even with faultSimEnabled", runErr)
			}
			if len(report.Results) != 1 {
				t.Fatalf("len(report.Results) = %d, want 1", len(report.Results))
			}
			got := report.Results[0]
			if !got.UniqueDeliveryVerified || got.RecordsSubmitted != 4 || got.DeliveredRows != 4 || got.Telemetry.AcknowledgedRows != 5 || got.Telemetry.ReplayedRows != 0 {
				t.Fatalf("unexpected stats: verified=%v submitted=%d delivered=%d acked=%d replayed=%d, want true/4/4/5/0",
					got.UniqueDeliveryVerified, got.RecordsSubmitted, got.DeliveredRows, got.Telemetry.AcknowledgedRows, got.Telemetry.ReplayedRows)
			}
		})
	})

	t.Run("LiveModeRetriesMarkBytesPerRowUnavailable", func(t *testing.T) {
		bin := configureCollectorHelperEnv(t, "live_retry_inflation")
		cfg := RunnerConfig{
			Mode:               ModeCollector,
			CollectorBin:       bin,
			CollectorConfig:    cfgPath,
			CollectorAllowLive: true,
			ProjectID:          "live-test-proj",
			DatasetID:          "live_test_ds",
			Signals:            []string{"logs"},
			Workers:            1,
			BatchSize:          5,
			Duration:           150 * time.Millisecond,
			maxBatches:         1,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		res, softErr, hardErr := runCollectorSingleSignal(ctx, cfg, "logs")
		if hardErr != nil || softErr != nil {
			t.Fatalf("unexpected err: hard=%v soft=%v", hardErr, softErr)
		}
		if !res.BytesPerRowUnavailable || res.BytesPerRow != 0 || res.WireMBPerSec != 0 {
			t.Fatalf("expected BytesPerRowUnavailable=true and zero BytesPerRow/WireMBPerSec when live retries > 0, got unavail=%v bpr=%v wire=%v", res.BytesPerRowUnavailable, res.BytesPerRow, res.WireMBPerSec)
		}
		if res.AttemptedBytesPerAckedRow != 2000 {
			t.Fatalf("AttemptedBytesPerAckedRow = %v, want 2000", res.AttemptedBytesPerAckedRow)
		}
		if res.ByteLayers != nil {
			t.Fatalf("expected ByteLayers == nil when BytesPerRowUnavailable, got %+v", res.ByteLayers)
		}
	})

	t.Run("SimulateThrottleNeverFiredFailsClosed", func(t *testing.T) {
		bin := configureCollectorHelperEnv(t, "ok")
		cfg := RunnerConfig{
			Mode:                  ModeCollector,
			CollectorBin:          bin,
			CollectorConfig:       cfgPath,
			Signals:               []string{"logs"},
			Workers:               1,
			BatchSize:             4,
			Duration:              150 * time.Millisecond,
			SimulateThrottleEvery: 5, // 1 AppendRows request < 5 => 0 periodic throttles injected
			maxBatches:            1,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_, softErr, hardErr := runCollectorSingleSignal(ctx, cfg, "logs")
		if hardErr == nil || softErr == nil {
			t.Fatalf("expected fail-closed error when SimulateThrottleEvery never fired, got hard=%v soft=%v", hardErr, softErr)
		}
		if !strings.Contains(hardErr.Error(), "-simulate-throttle-every=5") || !strings.Contains(hardErr.Error(), "otel_logs") {
			t.Fatalf("expected error naming -simulate-throttle-every=5 and destination table otel_logs, got %v", hardErr)
		}
	})

	t.Run("QuarantinedRowsExcludedFromDeliveredAndBytes", func(t *testing.T) {
		logEnc, encErr := protoenc.New(schema.LogsTableSchema())
		if encErr != nil {
			t.Fatalf("protoenc.New(LogsTableSchema): %v", encErr)
		}
		ts := time.Date(2026, 8, 12, 14, 35, 10, 0, time.UTC)
		refLogBytes, encErr := logEnc.Encode(transform.Row{
			"timestamp":               ts.UnixMicro(),
			"timestamp_source":        "observed",
			"time_unix_nano":          ts.UnixNano(),
			"observed_time_unix_nano": ts.UnixNano(),
			"receive_time":            ts.UnixMicro(),
			"receive_time_unix_nano":  ts.UnixNano(),
			"log_name":                "projects/test-project/logs/app",
			"insert_id":               "q-log-0",
			"body":                    fmt.Sprintf("%q", "payload-q-log-0"),
		})
		if encErr != nil {
			t.Fatalf("encode reference log row: %v", encErr)
		}
		wantLogsRowBytes := round2(float64(len(refLogBytes)))

		bin := configureCollectorHelperEnv(t, "quarantine_one_of_four")
		cfg := RunnerConfig{
			Mode:                 ModeCollector,
			CollectorBin:         bin,
			CollectorConfig:      cfgPath,
			Signals:              []string{"logs"},
			Workers:              1,
			BatchSize:            4,
			Duration:             150 * time.Millisecond,
			SimulateAckDelay:     5 * time.Millisecond,
			AllowPartialFailures: true,
			maxBatches:           1,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		res, _, hardErr := runCollectorSingleSignal(ctx, cfg, "logs")
		if hardErr != nil {
			t.Fatalf("unexpected hardErr: %v", hardErr)
		}
		if res.IncompleteDrain {
			t.Fatalf("expected clean drain with 3 acked + 1 rejected == 4 submitted, got DrainWarning=%q", res.DrainWarning)
		}
		if res.DeliveredRows != 3 {
			t.Fatalf("DeliveredRows = %d, want 3 (quarantine row must be excluded)", res.DeliveredRows)
		}
		if res.Telemetry.AcknowledgedRows != 3 || res.Telemetry.RejectedRows != 1 || res.Telemetry.QuarantinedRows != 1 {
			t.Fatalf("unexpected telemetry: acked=%d rejected=%d quarantined=%d, want 3/1/1",
				res.Telemetry.AcknowledgedRows, res.Telemetry.RejectedRows, res.Telemetry.QuarantinedRows)
		}
		if res.BytesPerRow != wantLogsRowBytes {
			t.Fatalf("BytesPerRow = %v, want %v (must reflect only otel_logs rows and exclude 2 KiB otel_quarantine row)", res.BytesPerRow, wantLogsRowBytes)
		}
	})
}

func TestRewriteFailClosedNonMapSubmapsAndTableRefResolution(t *testing.T) {
	baseEP := collectorEndpointOverride{
		otlpAddr:    "127.0.0.1:4317",
		healthAddr:  "127.0.0.1:13133",
		storageRoot: t.TempDir(),
		useBQFake:   true,
		fakeGRPCURL: "127.0.0.1:50051",
		fakeRESTURL: "http://127.0.0.1:8080/bigquery/v2/",
	}
	baseCfg := RunnerConfig{
		ProjectID:           "bench-project",
		DatasetID:           "otel_bench",
		Location:            "US",
		StreamPoolSize:      2,
		ConnectionPoolSize:  2,
		MaxInflightRequests: 16,
		MaxRequestBytes:     8 * 1024 * 1024,
	}

	t.Run("RedactionExternalRefFailsClosedRegardlessOfCLIFlag", func(t *testing.T) {
		rawYAML := []byte(`
receivers:
  otlp: {}
exporters:
  bigquery:
    redaction: "${file:policy.yaml}"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`)
		cfgEnabled := baseCfg
		cfgEnabled.Redaction = true
		if _, _, err := rewriteCollectorLoopbackConfig(rawYAML, cfgEnabled, "logs", baseEP); err == nil {
			t.Fatal("expected rewriteCollectorLoopbackConfig error when cfg.Redaction=true and bq.redaction is a non-map reference")
		}

		cfgDisabled := baseCfg
		cfgDisabled.Redaction = false
		if _, _, err := rewriteCollectorLoopbackConfig(rawYAML, cfgDisabled, "logs", baseEP); err == nil {
			t.Fatal("expected rewriteCollectorLoopbackConfig error when cfg.Redaction=false and bq.redaction is a non-map reference")
		}
	})

	t.Run("SiblingSubmapsFailClosedWhenNonMap", func(t *testing.T) {
		nonMapCases := []struct {
			name string
			yaml string
			cfg  func(RunnerConfig) RunnerConfig
			ep   func(collectorEndpointOverride) collectorEndpointOverride
		}{
			{
				name: "exporters",
				yaml: "receivers:\n  otlp: {}\nexporters: \"${file:exporters.yaml}\"\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n",
			},
			{
				name: "exporters.bigquery",
				yaml: "receivers:\n  otlp: {}\nexporters:\n  bigquery: \"${file:bq.yaml}\"\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n",
			},
			{
				name: "service",
				yaml: "receivers:\n  otlp: {}\nexporters:\n  bigquery: {}\nservice: \"${file:service.yaml}\"\n",
			},
			{
				name: "service.pipelines",
				yaml: "receivers:\n  otlp: {}\nexporters:\n  bigquery: {}\nservice:\n  pipelines: \"${file:pipelines.yaml}\"\n",
			},
			{
				name: "service.pipelines.logs",
				yaml: "receivers:\n  otlp: {}\nexporters:\n  bigquery: {}\nservice:\n  pipelines:\n    logs: \"${file:logs-pipe.yaml}\"\n",
			},
			{
				name: "processors_with_pipeline",
				yaml: "receivers:\n  otlp: {}\nprocessors: \"${file:procs.yaml}\"\nexporters:\n  bigquery: {}\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n",
			},
			{
				name: "processors_with_empty_pipelines",
				yaml: "receivers:\n  otlp: {}\nprocessors: \"${file:procs.yaml}\"\nexporters:\n  bigquery: {}\nservice:\n  pipelines: {}\n",
			},
			{
				name: "receivers",
				yaml: "receivers: \"${file:receivers.yaml}\"\nexporters:\n  bigquery: {}\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n",
			},
			{
				name: "receivers.otlp",
				yaml: "receivers:\n  otlp: \"${file:otlp.yaml}\"\nexporters:\n  bigquery: {}\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n",
			},
			{
				name: "receivers.otlp.protocols",
				yaml: "receivers:\n  otlp:\n    protocols: \"${file:protos.yaml}\"\nexporters:\n  bigquery: {}\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n",
			},
			{
				name: "receivers.otlp.protocols.grpc",
				yaml: "receivers:\n  otlp:\n    protocols:\n      grpc: \"${file:grpc.yaml}\"\nexporters:\n  bigquery: {}\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n",
			},
			{
				name: "extensions_inactive",
				yaml: "extensions: \"${file:ext.yaml}\"\nreceivers:\n  otlp: {}\nexporters:\n  bigquery: {}\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n",
			},
			{
				name: "extensions.health_check",
				yaml: "extensions:\n  health_check: \"${file:hc.yaml}\"\nreceivers:\n  otlp: {}\nexporters:\n  bigquery: {}\nservice:\n  extensions: [health_check]\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n",
			},
			{
				name: "extensions.file_storage.compaction",
				yaml: "extensions:\n  file_storage:\n    compaction: \"${file:comp.yaml}\"\nreceivers:\n  otlp: {}\nexporters:\n  bigquery: {}\nservice:\n  extensions: [file_storage]\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n",
			},
			{
				name: "sending_queue",
				yaml: "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    sending_queue: \"${file:sq.yaml}\"\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n",
			},
			{
				name: "write",
				yaml: "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    write: \"${file:write.yaml}\"\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n",
			},
			{
				name: "write.backpressure_when_flag_true",
				yaml: "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    write:\n      backpressure: \"${file:bp.yaml}\"\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n",
				cfg:  func(c RunnerConfig) RunnerConfig { c.Backpressure = true; return c },
			},
			{
				name: "write.backpressure_when_flag_false",
				yaml: "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    write:\n      backpressure: \"${file:bp.yaml}\"\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n",
				cfg:  func(c RunnerConfig) RunnerConfig { c.Backpressure = false; return c },
			},
			{
				name: "redaction_when_flag_false",
				yaml: "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    redaction: \"${file:red.yaml}\"\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n",
				cfg:  func(c RunnerConfig) RunnerConfig { c.Redaction = false; return c },
			},
			{
				name: "offload_live_mode",
				yaml: "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    offload: \"${file:offload.yaml}\"\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n",
				ep:   func(e collectorEndpointOverride) collectorEndpointOverride { e.useBQFake = false; return e },
			},
			{
				name: "quarantine",
				yaml: "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    quarantine: \"${file:q.yaml}\"\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n",
			},
			{
				name: "service.telemetry",
				yaml: "receivers:\n  otlp: {}\nexporters:\n  bigquery: {}\nservice:\n  telemetry: \"${file:telem.yaml}\"\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n",
			},
			{
				name: "service.telemetry.metrics",
				yaml: "receivers:\n  otlp: {}\nexporters:\n  bigquery: {}\nservice:\n  telemetry:\n    metrics: \"${file:metrics.yaml}\"\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n",
			},
		}
		for _, tc := range nonMapCases {
			t.Run(tc.name, func(t *testing.T) {
				c := baseCfg
				if tc.cfg != nil {
					c = tc.cfg(c)
				}
				e := baseEP
				e.storageRoot = t.TempDir()
				if tc.ep != nil {
					e = tc.ep(e)
				}
				if _, _, err := rewriteCollectorLoopbackConfig([]byte(tc.yaml), c, "logs", e); err == nil {
					t.Fatalf("expected fail-closed error for non-map %s", tc.name)
				}
			})
		}
	})

	t.Run("EnvBooleanResolutionForRedactionAndBackpressure", func(t *testing.T) {
		envBoolYAML := []byte(`
receivers:
  otlp: {}
exporters:
  bigquery:
    write:
      backpressure:
        enabled: "${env:TEST_BP_ON:-true}"
    redaction:
      enabled: "${env:TEST_REDACT_ON}"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`)
		t.Setenv("TEST_REDACT_ON", "true")
		_, meta, err := rewriteCollectorLoopbackConfig(envBoolYAML, baseCfg, "logs", baseEP)
		if err != nil {
			t.Fatalf("rewriteCollectorLoopbackConfig(env bools) error: %v", err)
		}
		if !meta.effectiveRedaction {
			t.Fatal("expected effectiveRedaction=true when TEST_REDACT_ON=true")
		}
		if !meta.effectiveBackpressure {
			t.Fatal("expected effectiveBackpressure=true when TEST_BP_ON is unset with :-true default")
		}

		// Set-but-empty TEST_BP_ON="" keeps empty string under OTel envprovider :- (not default), resolving to false.
		t.Setenv("TEST_BP_ON", "")
		t.Setenv("TEST_REDACT_ON", "")
		_, metaEmpty, err := rewriteCollectorLoopbackConfig(envBoolYAML, baseCfg, "logs", baseEP)
		if err != nil {
			t.Fatalf("rewriteCollectorLoopbackConfig(empty env bools) error: %v", err)
		}
		if metaEmpty.effectiveRedaction || metaEmpty.effectiveBackpressure {
			t.Fatalf("expected false/false for empty env bools, got redact=%v bp=%v", metaEmpty.effectiveRedaction, metaEmpty.effectiveBackpressure)
		}

		// YAML 1.1 "yes" must be rejected by strconv.ParseBool.
		t.Setenv("TEST_BP_ON", "yes")
		if _, _, err := rewriteCollectorLoopbackConfig(envBoolYAML, baseCfg, "logs", baseEP); err == nil {
			t.Fatal("expected error when write.backpressure.enabled resolves to 'yes'")
		}
	})

	t.Run("EnvTableRawExprPreservedAndEscapedRefsNotDoubleExpanded", func(t *testing.T) {
		t.Setenv("TEST_BQ_LOGS_TABLE", "env_resolved_logs")
		t.Setenv("SCRATCH_TABLE_TARGET", "otel_logs")

		for _, tc := range []struct {
			name      string
			tableExpr string
			wantTable string
		}{
			{name: "env_scheme", tableExpr: "${env:TEST_BQ_LOGS_TABLE}", wantTable: "env_resolved_logs"},
			{name: "bare_var", tableExpr: "${TEST_BQ_LOGS_TABLE}", wantTable: "env_resolved_logs"},
			{name: "unset_with_default", tableExpr: "${env:TEST_UNSET_BQ_LOGS_TABLE_XYZ:-fallback_logs}", wantTable: "fallback_logs"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rawYAML := []byte(fmt.Sprintf(`
receivers:
  otlp: {}
exporters:
  bigquery:
    logs:
      table: %q
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`, tc.tableExpr))
				rewritten, meta, err := rewriteCollectorLoopbackConfig(rawYAML, baseCfg, "logs", baseEP)
				if err != nil {
					t.Fatalf("rewriteCollectorLoopbackConfig(%q) unexpected error: %v", tc.tableExpr, err)
				}
				if meta.effectiveTable != tc.wantTable {
					t.Fatalf("meta.effectiveTable = %q, want %q", meta.effectiveTable, tc.wantTable)
				}
				var doc map[string]any
				if err := yaml.Unmarshal(rewritten, &doc); err != nil {
					t.Fatalf("yaml.Unmarshal: %v", err)
				}
				logsMap := doc["exporters"].(map[string]any)["bigquery"].(map[string]any)["logs"].(map[string]any)
				if gotTable, _ := logsMap["table"].(string); gotTable != tc.tableExpr {
					t.Fatalf("rewritten logs.table = %q, want raw preserved expression %q", gotTable, tc.tableExpr)
				}
			})
		}

		// Escaped table expressions ($${...} or $$...) expand only once and must fail table-ID validation
		// in both loopback rewrite and live preflight without double-expanding SCRATCH_TABLE_TARGET.
		for _, escapedExpr := range []string{"$$literal_logs", "$${env:SCRATCH_TABLE_TARGET}"} {
			rawEscaped := []byte(fmt.Sprintf(`
receivers:
  otlp: {}
exporters:
  bigquery:
    logs:
      table: %q
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`, escapedExpr))
			if _, _, err := rewriteCollectorLoopbackConfig(rawEscaped, baseCfg, "logs", baseEP); err == nil || !strings.Contains(err.Error(), "must contain only letters, numbers and underscores") {
				t.Fatalf("loopback rewrite(%q) = %v, want invalid table ID error", escapedExpr, err)
			}
			liveEP := baseEP
			liveEP.useBQFake = false
			if _, _, err := rewriteCollectorLoopbackConfig(rawEscaped, baseCfg, "logs", liveEP); err == nil || !strings.Contains(err.Error(), "must contain only letters, numbers and underscores") {
				t.Fatalf("live rewrite(%q) = %v, want invalid table ID error", escapedExpr, err)
			}

			cfgPath := filepath.Join(t.TempDir(), "escaped-table.yaml")
			if err := os.WriteFile(cfgPath, rawEscaped, 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			liveCfg := baseCfg
			liveCfg.CollectorAllowLive = true
			liveCfg.CollectorConfig = cfgPath
			if _, err := validateCollectorPreflightConfigWithMeta(liveCfg, "logs"); err == nil || !strings.Contains(err.Error(), "must contain only letters, numbers and underscores") {
				t.Fatalf("live preflight(%q) = %v, want invalid table ID error", escapedExpr, err)
			}
		}

		// Under OTel Collector envprovider v1.71.0, :- uses default ONLY when unset (!ok),
		// so a set-but-empty env var stays "" and fails empty-table validation.
		t.Setenv("TEST_EMPTY_BQ_LOGS_TABLE", "")
		emptyWithDefault := []byte(`
receivers:
  otlp: {}
exporters:
  bigquery:
    logs:
      table: "${env:TEST_EMPTY_BQ_LOGS_TABLE:-fallback_from_empty}"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`)
		if _, _, err := rewriteCollectorLoopbackConfig(emptyWithDefault, baseCfg, "logs", baseEP); err == nil || !strings.Contains(err.Error(), "empty table name") {
			t.Fatalf("expected empty-table error for set-but-empty env var with :- default, got %v", err)
		}

		// Bare ${VAR:-default} without explicit env: scheme must fail closed.
		bareWithDefault := []byte(`
receivers:
  otlp: {}
exporters:
  bigquery:
    logs:
      table: "${TEST_MISSING_BQ_TABLE_999:-fallback}"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`)
		if _, _, err := rewriteCollectorLoopbackConfig(bareWithDefault, baseCfg, "logs", baseEP); err == nil || !strings.Contains(err.Error(), "requires explicit env: scheme") {
			t.Fatalf("expected explicit env: scheme error for bare ${VAR:-default}, got %v", err)
		}

		for _, badExpr := range []string{
			"${env:TEST_MISSING_BQ_TABLE_999}",
			"${env:TEST_EMPTY_BQ_LOGS_TABLE}",
			"${file:/etc/table}",
			"${http://example.com/table}",
			"${env:UNCLOSED",
			"${}",
			"${env:}",
			"${env:A:B}",
			"${env:${NESTED}}",
		} {
			rawBad := []byte(fmt.Sprintf(`
receivers:
  otlp: {}
exporters:
  bigquery:
    logs:
      table: %q
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`, badExpr))
			if _, _, badErr := rewriteCollectorLoopbackConfig(rawBad, baseCfg, "logs", baseEP); badErr == nil {
				t.Fatalf("expected fail-closed error for table=%q", badExpr)
			}
		}

		nonStringTable := []byte(`
receivers:
  otlp: {}
exporters:
  bigquery:
    logs:
      table: 123
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`)
		if _, _, err := rewriteCollectorLoopbackConfig(nonStringTable, baseCfg, "logs", baseEP); err == nil {
			t.Fatal("expected fail-closed error for non-string logs.table")
		}

		nonMapLogs := []byte(`
receivers:
  otlp: {}
exporters:
  bigquery:
    logs: "${file:logs.yaml}"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`)
		if _, _, err := rewriteCollectorLoopbackConfig(nonMapLogs, baseCfg, "logs", baseEP); err == nil {
			t.Fatal("expected fail-closed error for non-map exporter logs section")
		}
	})

	t.Run("LoopbackDropsCredentialsPrunesUnusedProcessorsAndPreservesAttrWhitespace", func(t *testing.T) {
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "/tmp/ambient-creds-must-be-ignored-in-loopback.json")
		rawYAML := []byte(`
receivers:
  otlp: {}
processors:
  batch: {}
  attributes/unused_trace:
    actions:
      - key: unused
        value: ${file:/nonexistent/unused.txt}
        action: upsert
exporters:
  bigquery:
    credentials:
      json: "${file:/nonexistent/missing-creds.json}"
    logs:
      table: otel_logs
      log_name_attribute: " event.name "
      insert_id_attribute: " custom.id "
service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
    traces:
      receivers: [otlp]
      processors: [attributes/unused_trace]
      exporters: [bigquery]
`)
		rewritten, meta, err := rewriteCollectorLoopbackConfig(rawYAML, baseCfg, "logs", baseEP)
		if err != nil {
			t.Fatalf("rewriteCollectorLoopbackConfig unexpected error: %v", err)
		}
		if meta.effectiveLogsLogNameAttr != " event.name " || meta.effectiveLogsInsertIDAttr != " custom.id " {
			t.Fatalf("whitespace lost in meta attrs: log_name=%q insert_id=%q",
				meta.effectiveLogsLogNameAttr, meta.effectiveLogsInsertIDAttr)
		}
		if len(meta.rawCredentialSecrets) != 0 {
			t.Fatalf("loopback discovered ambient/exporter credentials: %v", meta.rawCredentialSecrets)
		}
		if len(meta.adcCredentialPaths) != 0 {
			t.Fatalf("loopback recorded application default credentials files: %v", meta.adcCredentialPaths)
		}
		var doc map[string]any
		if err := yaml.Unmarshal(rewritten, &doc); err != nil {
			t.Fatalf("yaml.Unmarshal: %v", err)
		}
		bqCfg := doc["exporters"].(map[string]any)["bigquery"].(map[string]any)
		if _, hasCreds := bqCfg["credentials"]; hasCreds {
			t.Fatalf("expected credentials dropped in loopback rewrite, got %v", bqCfg["credentials"])
		}
		procs := doc["processors"].(map[string]any)
		if _, hasUnused := procs["attributes/unused_trace"]; hasUnused {
			t.Fatalf("expected unused processor pruned, got processors=%v", procs)
		}
		if _, hasBatch := procs["batch"]; !hasBatch {
			t.Fatalf("expected active batch processor preserved, got processors=%v", procs)
		}
	})

	t.Run("LiveRewriteRecordsADCCredentialFilesForRedaction", func(t *testing.T) {
		rawYAML := []byte(`
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`)
		liveEP := collectorEndpointOverride{
			otlpAddr:    "127.0.0.1:43179",
			metricsHost: "127.0.0.1",
			metricsPort: 18890,
		}
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("APPDATA", home)

		adcPath := filepath.Join(t.TempDir(), "credentials")
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", adcPath)
		_, meta, err := rewriteCollectorLoopbackConfig(rawYAML, baseCfg, "logs", liveEP)
		if err != nil {
			t.Fatalf("live rewrite error: %v", err)
		}
		if !slices.Equal(meta.adcCredentialPaths, []string{adcPath}) {
			t.Fatalf("adcCredentialPaths = %q, want only GOOGLE_APPLICATION_CREDENTIALS %q", meta.adcCredentialPaths, adcPath)
		}

		// Without GOOGLE_APPLICATION_CREDENTIALS the collector falls back to the
		// gcloud well-known file.
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", "")
		wellKnown := filepath.Join(home, ".config", "gcloud", "application_default_credentials.json")
		if runtime.GOOS == "windows" {
			wellKnown = filepath.Join(home, "gcloud", "application_default_credentials.json")
		}
		_, meta, err = rewriteCollectorLoopbackConfig(rawYAML, baseCfg, "logs", liveEP)
		if err != nil {
			t.Fatalf("live rewrite without GOOGLE_APPLICATION_CREDENTIALS error: %v", err)
		}
		if !slices.Equal(meta.adcCredentialPaths, []string{wellKnown}) {
			t.Fatalf("adcCredentialPaths = %q, want only the gcloud well-known file %q", meta.adcCredentialPaths, wellKnown)
		}
	})
}

type recordingLoopbackLogsOTLPServer struct {
	plogotlp.UnimplementedGRPCServer
	mu       sync.Mutex
	arrivals []time.Time
	counts   []int
}

func (s *recordingLoopbackLogsOTLPServer) Export(_ context.Context, req plogotlp.ExportRequest) (plogotlp.ExportResponse, error) {
	n := req.Logs().LogRecordCount()
	now := time.Now()
	s.mu.Lock()
	s.arrivals = append(s.arrivals, now)
	s.counts = append(s.counts, n)
	s.mu.Unlock()
	return plogotlp.NewExportResponse(), nil
}

// Kept serial: asserts real-time >= 500ms pacing spread across a 1s wall-clock
// window, matching sibling TestRateLimitedCollectorWorkerPhaseRespectsDeadline.
func TestRateLimitedCollectorWorkerPhaseSpreadsAcrossWorkers(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var lc net.ListenConfig
	lis, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback OTLP server: %v", err)
	}

	recSrv := &recordingLoopbackLogsOTLPServer{}
	grpcSrv := grpc.NewServer()
	plogotlp.RegisterGRPCServer(grpcSrv, recSrv)
	go func() {
		_ = grpcSrv.Serve(lis)
	}()
	t.Cleanup(grpcSrv.Stop)

	conn, err := grpc.NewClient(
		lis.Addr().String(),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatalf("create OTLP gRPC client: %v", err)
	}
	t.Cleanup(func() {
		_ = conn.Close()
	})

	client := plogotlp.NewGRPCClient(conn)
	cfg := RunnerConfig{
		TargetRate: 20,
		Workers:    4,
		Duration:   1 * time.Second,
		BatchSize:  500,
	}
	if err = cfg.Normalize(); err != nil {
		t.Fatalf("cfg.Normalize(): %v", err)
	}
	makeBatch, err := newCollectorBatchBuilder(cfg, "logs")
	if err != nil {
		t.Fatalf("newCollectorBatchBuilder() unexpected error: %v", err)
	}

	phaseStats := runCollectorWorkerPhase(ctx, cfg, "logs", cfg.Duration, 0, nil, makeBatch, nil, client, nil, nil)
	if phaseStats.firstErr != nil {
		t.Fatalf("runCollectorWorkerPhase() unexpected error: %v", phaseStats.firstErr)
	}
	if phaseStats.recordsSubmitted != 20 {
		t.Fatalf("recordsSubmitted = %d, want 20", phaseStats.recordsSubmitted)
	}

	recSrv.mu.Lock()
	counts := slices.Clone(recSrv.counts)
	arrivals := slices.Clone(recSrv.arrivals)
	recSrv.mu.Unlock()

	var totalRows int
	for _, c := range counts {
		totalRows += c
	}
	if totalRows != 20 {
		t.Fatalf("total exported rows = %d, want 20 (counts=%v)", totalRows, counts)
	}
	if len(counts) == 0 || counts[0] > 5 {
		t.Fatalf("first batch rows = %v, want <= 5 (counts=%v)", counts, counts)
	}
	if len(arrivals) < 2 {
		t.Fatalf("expected multiple paced dispatches across 1s window, got %d (%v)", len(counts), counts)
	}
	span := arrivals[len(arrivals)-1].Sub(arrivals[0])
	if span < 500*time.Millisecond {
		t.Fatalf("dispatch arrival span = %v, want >= 500ms (counts=%v)", span, counts)
	}
}

func TestRewriteBatchProcessorMetadataAndDrainIdleWait(t *testing.T) {
	ep := collectorEndpointOverride{
		otlpAddr:    "127.0.0.1:4317",
		healthAddr:  "127.0.0.1:13133",
		storageRoot: t.TempDir(),
		useBQFake:   true,
		fakeGRPCURL: "127.0.0.1:50051",
		fakeRESTURL: "http://127.0.0.1:8080/bigquery/v2/",
		dryRun:      true,
	}
	cfg := RunnerConfig{
		ProjectID:           "bench-project",
		DatasetID:           "otel_bench",
		Location:            "US",
		StreamPoolSize:      2,
		ConnectionPoolSize:  2,
		MaxInflightRequests: 16,
		MaxRequestBytes:     8 * 1024 * 1024,
	}

	yamlBatch20s := []byte(`
receivers:
  otlp: {}
processors:
  batch/logs:
    timeout: 20s
    send_batch_size: 4096
exporters:
  bigquery: {}
service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch/logs]
      exporters: [bigquery]
`)
	_, meta, err := rewriteCollectorLoopbackConfig(yamlBatch20s, cfg, "logs", ep)
	if err != nil {
		t.Fatalf("rewriteCollectorLoopbackConfig(batch 20s) unexpected error: %v", err)
	}
	if meta.batchProcessorTimeout != 20*time.Second {
		t.Fatalf("batchProcessorTimeout = %v, want 20s", meta.batchProcessorTimeout)
	}
	if meta.batchProcessorSendSize != 4096 {
		t.Fatalf("batchProcessorSendSize = %d, want 4096", meta.batchProcessorSendSize)
	}
	derivedDrain := max(collectorMinDrainTimeout, 2*meta.batchProcessorTimeout+5*time.Second)
	if derivedDrain != 45*time.Second {
		t.Fatalf("derived drainTimeout = %v, want 45s", derivedDrain)
	}

	for _, badBatch := range []string{
		"timeout: -1s",
		"timeout: 123",
		"timeout: not-a-duration",
		"send_batch_size: -5",
		`send_batch_size: "abc"`,
	} {
		rawBad := []byte(fmt.Sprintf(`
receivers:
  otlp: {}
processors:
  batch:
    %s
exporters:
  bigquery: {}
service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
`, badBatch))
		if _, _, badErr := rewriteCollectorLoopbackConfig(rawBad, cfg, "logs", ep); badErr == nil {
			t.Fatalf("expected fail-closed error for invalid batch setting %q", badBatch)
		}
	}

	// Exercise drainCollectorPipelineWithUnique against an httptest Prometheus server.
	var metricsPayload atomic.Pointer[string]
	var onMetricsServe atomic.Pointer[func()]
	initBody := ""
	metricsPayload.Store(&initBody)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metrics" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = w.Write([]byte(*metricsPayload.Load()))
		if fn := onMetricsServe.Load(); fn != nil {
			(*fn)()
		}
	}))
	defer func() {
		onMetricsServe.Store(nil)
		srv.Client().CloseIdleConnections()
		srv.Close()
	}()
	metricsAddr := srv.Listener.Addr().String()

	t.Run("IdleTailWaitAccumulatedAndCappedAtBatchTimeout", func(t *testing.T) {
		idleStalled := `
otelcol_exporter_bigquery_acknowledged_rows{signal="logs"} 6
otelcol_exporter_queue_size 0
otelcol_exporter_bigquery_inflight_requests{signal="logs"} 0
`
		flushed := `
otelcol_exporter_bigquery_acknowledged_rows{signal="logs"} 10
otelcol_exporter_queue_size 0
otelcol_exporter_bigquery_inflight_requests{signal="logs"} 0
`
		for _, tc := range []struct {
			name            string
			firstPollDelay  time.Duration
			secondPollDelay time.Duration
			drainTimeout    time.Duration
		}{
			{
				name:            "deterministic_second_stalled_poll_delay",
				firstPollDelay:  0,
				secondPollDelay: 250 * time.Millisecond,
				drainTimeout:    2 * time.Second,
			},
			{
				name:            "delayed_first_response_300ms",
				firstPollDelay:  300 * time.Millisecond,
				secondPollDelay: 250 * time.Millisecond,
				drainTimeout:    2 * time.Second,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				metricsPayload.Store(&idleStalled)
				stopCh := make(chan struct{})
				defer func() {
					onMetricsServe.Store(nil)
					close(stopCh)
				}()

				var pollCount atomic.Int32
				serveHook := func() {
					n := pollCount.Add(1)
					switch n {
					case 1:
						if tc.firstPollDelay > 0 {
							timer := time.NewTimer(tc.firstPollDelay)
							defer timer.Stop()
							select {
							case <-stopCh:
								return
							case <-timer.C:
							}
						}
					case 2:
						// Keep returning idleStalled for at least two scrapes and hold the
						// second response across batchTimeout so client scrape latency or
						// slow first polls never bypass idleBatchWait accumulation.
						timer := time.NewTimer(tc.secondPollDelay)
						defer timer.Stop()
						select {
						case <-stopCh:
							return
						case <-timer.C:
						}
						metricsPayload.Store(&flushed)
					}
				}
				onMetricsServe.Store(&serveHook)

				doneCh := make(chan struct{})
				var waitErr error
				diag := new(diagredact.BoundedDiagBuffer)
				batchTimeout := 150 * time.Millisecond
				_, idleWait, drainErr := drainCollectorPipelineWithUnique(
					context.Background(), srv.Client(), metricsAddr, "logs", "bigquery",
					collectorMetricsSample{}, 10, tc.drainTimeout, doneCh, &waitErr, diag,
					0, nil, batchTimeout, 100,
				)
				if drainErr != nil {
					t.Fatalf("drainCollectorPipelineWithUnique unexpected error: %v", drainErr)
				}
				if idleWait <= 0 || idleWait > batchTimeout {
					t.Fatalf("idleBatchWait = %v, want in (0, %v]", idleWait, batchTimeout)
				}
				if idleWait != batchTimeout {
					t.Fatalf("expected stalled second poll to cap idleBatchWait at batchTimeout=%v, got %v", batchTimeout, idleWait)
				}
				if gotPolls := pollCount.Load(); gotPolls < 4 {
					t.Fatalf("expected >= 4 metrics scrapes (2 stalled + 2 flushed), got %d", gotPolls)
				}
			})
		}
	})

	t.Run("ActiveBacklogDoesNotCountAsIdleBatchWait", func(t *testing.T) {
		for _, tc := range []struct {
			name          string
			stalledMetric string
			batchSendSize int
		}{
			{
				name: "exporter_queue_non_empty",
				stalledMetric: `
otelcol_exporter_bigquery_acknowledged_rows{signal="logs"} 6
otelcol_exporter_queue_size 2
otelcol_exporter_bigquery_inflight_requests{signal="logs"} 0
`,
				batchSendSize: 100,
			},
			{
				name: "inflight_requests_positive",
				stalledMetric: `
otelcol_exporter_bigquery_acknowledged_rows{signal="logs"} 6
otelcol_exporter_queue_size 0
otelcol_exporter_bigquery_inflight_requests{signal="logs"} 1
`,
				batchSendSize: 100,
			},
			{
				name: "pending_at_least_batch_send_size",
				stalledMetric: `
otelcol_exporter_bigquery_acknowledged_rows{signal="logs"} 0
otelcol_exporter_queue_size 0
otelcol_exporter_bigquery_inflight_requests{signal="logs"} 0
`,
				batchSendSize: 10,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				flushed := `
otelcol_exporter_bigquery_acknowledged_rows{signal="logs"} 10
otelcol_exporter_queue_size 0
otelcol_exporter_bigquery_inflight_requests{signal="logs"} 0
`
				stalled := tc.stalledMetric
				metricsPayload.Store(&stalled)

				stopCh := make(chan struct{})
				var bgWg sync.WaitGroup
				bgWg.Add(1)
				go func() {
					defer bgWg.Done()
					timer := time.NewTimer(140 * time.Millisecond)
					defer timer.Stop()
					select {
					case <-stopCh:
					case <-timer.C:
						metricsPayload.Store(&flushed)
					}
				}()
				defer func() {
					close(stopCh)
					drainTestbenchWaitGroup(t, &bgWg, 5*time.Second, "metrics payload updater goroutine")
				}()

				doneCh := make(chan struct{})
				var waitErr error
				diag := new(diagredact.BoundedDiagBuffer)
				_, idleWait, drainErr := drainCollectorPipelineWithUnique(
					context.Background(), srv.Client(), metricsAddr, "logs", "bigquery",
					collectorMetricsSample{}, 10, 2*time.Second, doneCh, &waitErr, diag,
					0, nil, 500*time.Millisecond, tc.batchSendSize,
				)
				if drainErr != nil {
					t.Fatalf("drainCollectorPipelineWithUnique unexpected error: %v", drainErr)
				}
				if idleWait != 0 {
					t.Fatalf("idleBatchWait = %v, want 0 during active backlog (%s)", idleWait, tc.name)
				}
			})
		}
	})
}

func TestCollectorLostAckCommitThenStreamClosedReplayAccounting(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "collector.yaml")
	const rawYAML = `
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
    project: orig
    dataset: orig_ds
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

	t.Run("FaultSimEnabledCountsRealReplayedRowsAndPassesLossless", func(t *testing.T) {
		fakeSrv, err := bqfake.New()
		if err != nil {
			t.Fatalf("bqfake.New: %v", err)
		}
		defer func() { _ = fakeSrv.Close() }()
		fakeSrv.SetDiscardRows(true)
		fakeSrv.EnqueueFault(bqfake.Fault{
			Mode:  bqfake.FaultCommitThenStreamClosed,
			Table: "otel_logs",
		})

		bin := configureCollectorHelperEnv(t, "default")
		cfg := RunnerConfig{
			Mode:             ModeCollector,
			CollectorBin:     bin,
			CollectorConfig:  cfgPath,
			Signals:          []string{"logs"},
			Workers:          1,
			BatchSize:        2,
			Duration:         500 * time.Millisecond,
			SimulateAckDelay: time.Millisecond,
			maxBatches:       2,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil {
			t.Fatalf("unexpected hardErr: %v", hardErr)
		}
		if gotCommitted := fakeSrv.AckedRowsForTable("otel_logs"); gotCommitted != 6 {
			t.Fatalf("fakeSrv.AckedRowsForTable(otel_logs) = %d, want 6 (4 unique + 2 replayed)", gotCommitted)
		}
		if gotUnique := fakeSrv.UniqueAckedRowsForTable("otel_logs"); gotUnique != 4 {
			t.Fatalf("fakeSrv.UniqueAckedRowsForTable(otel_logs) = %d, want 4", gotUnique)
		}
		if gotDelayed := fakeSrv.DelayedAcksInjectedForTable("otel_logs"); gotDelayed < 1 {
			t.Fatalf("fakeSrv.DelayedAcksInjectedForTable(otel_logs) = %d, want >= 1", gotDelayed)
		}
		if res.Telemetry.AcknowledgedRows != 4 {
			t.Fatalf("Telemetry.AcknowledgedRows = %d, want 4", res.Telemetry.AcknowledgedRows)
		}
		if res.Telemetry.Retries < 1 {
			t.Fatalf("Telemetry.Retries = %d, want >= 1", res.Telemetry.Retries)
		}
		if res.DeliveredRows != 4 || !res.UniqueDeliveryVerified {
			t.Fatalf("DeliveredRows=%d UniqueDeliveryVerified=%v, want 4/true", res.DeliveredRows, res.UniqueDeliveryVerified)
		}
		if res.Telemetry.ReplayedRows != 2 {
			t.Fatalf("Telemetry.ReplayedRows = %d, want 2", res.Telemetry.ReplayedRows)
		}
		if lossErr := checkSignalResultLossless(cfg, "logs", res, softErr); lossErr != nil {
			t.Fatalf("checkSignalResultLossless unexpected error: %v", lossErr)
		}
	})

	t.Run("FaultSimDisabledCountsRealReplayedRowsAndFailsLossless", func(t *testing.T) {
		fakeSrv, err := bqfake.New()
		if err != nil {
			t.Fatalf("bqfake.New: %v", err)
		}
		defer func() { _ = fakeSrv.Close() }()
		fakeSrv.SetDiscardRows(true)
		fakeSrv.EnqueueFault(bqfake.Fault{
			Mode:  bqfake.FaultCommitThenStreamClosed,
			Table: "otel_logs",
		})

		bin := configureCollectorHelperEnv(t, "default")
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    bin,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			Workers:         1,
			BatchSize:       2,
			Duration:        500 * time.Millisecond,
			maxBatches:      2,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		res, softErr, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil {
			t.Fatalf("unexpected hardErr: %v", hardErr)
		}
		if gotCommitted := fakeSrv.AckedRowsForTable("otel_logs"); gotCommitted != 6 {
			t.Fatalf("fakeSrv.AckedRowsForTable(otel_logs) = %d, want 6", gotCommitted)
		}
		if !res.UniqueDeliveryVerified || res.DeliveredRows != 4 {
			t.Fatalf("UniqueDeliveryVerified=%v DeliveredRows=%d, want true/4", res.UniqueDeliveryVerified, res.DeliveredRows)
		}
		if res.Telemetry.ReplayedRows != 2 {
			t.Fatalf("Telemetry.ReplayedRows = %d, want 2", res.Telemetry.ReplayedRows)
		}
		if lossErr := checkSignalResultLossless(cfg, "logs", res, softErr); lossErr == nil {
			t.Fatal("expected checkSignalResultLossless to fail closed when faultSimEnabled=false and ReplayedRows=2")
		}
	})
}

func TestCollectorRewritePreservesHighVolumeLogsYAMLWriteSettings(t *testing.T) {
	hvCfgPath := resolveCollectorConfigPath(filepath.Join("example", "otel-collector-high-volume-logs.yaml"))
	rawYAML, err := os.ReadFile(hvCfgPath)
	if err != nil {
		t.Fatalf("read %s: %v", hvCfgPath, err)
	}

	ep := collectorEndpointOverride{
		otlpAddr:    "127.0.0.1:43179",
		healthAddr:  "127.0.0.1:13139",
		storageRoot: t.TempDir(),
		useBQFake:   true,
		fakeGRPCURL: "127.0.0.1:50051",
		fakeRESTURL: "http://127.0.0.1:8080",
	}

	bareCfg := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    os.Args[0],
		CollectorConfig: hvCfgPath,
		Signals:         []string{"logs"},
	}
	if err := bareCfg.Normalize(); err != nil {
		t.Fatalf("bareCfg.Normalize: %v", err)
	}
	rewrittenBare, metaBare, err := rewriteCollectorLoopbackConfig(rawYAML, bareCfg, "logs", ep)
	if err != nil {
		t.Fatalf("rewriteCollectorLoopbackConfig(bare): %v", err)
	}
	if metaBare.effectiveStreamPoolSize != 8 || metaBare.effectiveConnectionPoolSize != 8 || metaBare.effectiveMaxInflightRequests != 16 {
		t.Fatalf("bare effective write.* = (%d, %d, %d), want (8, 8, 16)",
			metaBare.effectiveStreamPoolSize, metaBare.effectiveConnectionPoolSize, metaBare.effectiveMaxInflightRequests)
	}
	var docBare map[string]any
	if err := yaml.Unmarshal(rewrittenBare, &docBare); err != nil {
		t.Fatalf("yaml.Unmarshal(bare): %v", err)
	}
	writeBare := docBare["exporters"].(map[string]any)["bigquery"].(map[string]any)["write"].(map[string]any)
	if writeBare["stream_pool_size"] != 8 || writeBare["connection_pool_size"] != 8 || writeBare["max_inflight_requests"] != 16 {
		t.Fatalf("rewritten bare write map = %#v, want stream=8 conn=8 inflight=16", writeBare)
	}

	// Selective CLI override (-stream-pool-size=4) overrides only stream_pool_size while keeping YAML connection_pool_size=8 and max_inflight_requests=16.
	overrideCfg := bareCfg
	overrideCfg.StreamPoolSize = 4
	rewrittenOverride, metaOverride, err := rewriteCollectorLoopbackConfig(rawYAML, overrideCfg, "logs", ep)
	if err != nil {
		t.Fatalf("rewriteCollectorLoopbackConfig(StreamPoolSize=4): %v", err)
	}
	if metaOverride.effectiveStreamPoolSize != 4 || metaOverride.effectiveConnectionPoolSize != 8 || metaOverride.effectiveMaxInflightRequests != 16 {
		t.Fatalf("override effective write.* = (%d, %d, %d), want (4, 8, 16)",
			metaOverride.effectiveStreamPoolSize, metaOverride.effectiveConnectionPoolSize, metaOverride.effectiveMaxInflightRequests)
	}
	var docOverride map[string]any
	if err := yaml.Unmarshal(rewrittenOverride, &docOverride); err != nil {
		t.Fatalf("yaml.Unmarshal(override): %v", err)
	}
	writeOverride := docOverride["exporters"].(map[string]any)["bigquery"].(map[string]any)["write"].(map[string]any)
	if writeOverride["stream_pool_size"] != 4 || writeOverride["connection_pool_size"] != 8 || writeOverride["max_inflight_requests"] != 16 {
		t.Fatalf("rewritten override write map = %#v, want stream=4 conn=8 inflight=16", writeOverride)
	}

	// Subprocess run with omitted CLI write.* flags reports effective YAML pool sizes (8/8) in SignalResult.
	bin := configureCollectorHelperEnv(t, "default")
	runCfg := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    bin,
		CollectorConfig: hvCfgPath,
		Signals:         []string{"logs"},
		Workers:         1,
		BatchSize:       4,
		Duration:        150 * time.Millisecond,
		maxBatches:      1,
	}
	if err := runCfg.Normalize(); err != nil {
		t.Fatalf("runCfg.Normalize: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	res, softErr, hardErr := runCollectorSingleSignal(ctx, runCfg, "logs")
	if hardErr != nil || softErr != nil {
		t.Fatalf("runCollectorSingleSignal(hv logs): hard=%v soft=%v", hardErr, softErr)
	}
	if res.StreamPoolSize != 8 || res.ConnectionPoolSize != 8 {
		t.Fatalf("SignalResult pool sizes = (%d, %d), want (8, 8)", res.StreamPoolSize, res.ConnectionPoolSize)
	}
}

func TestCollectorEnvResolutionForHealthCheckStorageAndBatchProcessor(t *testing.T) {
	t.Setenv("TEST_SQ_EXT", "file_storage/access")
	t.Setenv("TEST_HC_PATH", "livez")
	t.Setenv("TEST_BATCH_TIMEOUT", "750ms")
	t.Setenv("TEST_BATCH_SIZE", "2048")

	rawYAML := []byte(`
extensions:
  health_check:
    path: "${env:TEST_HC_PATH}"
  file_storage/access: {}
receivers:
  otlp: {}
processors:
  batch:
    timeout: "${env:TEST_BATCH_TIMEOUT}"
    send_batch_size: "${env:TEST_BATCH_SIZE}"
exporters:
  bigquery:
    sending_queue:
      enabled: true
      storage: "${env:TEST_SQ_EXT}"
service:
  extensions: [health_check, file_storage/access]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
`)
	cfg := RunnerConfig{
		ProjectID: "bench-project",
		DatasetID: "otel_bench",
		Location:  "US",
	}
	ep := collectorEndpointOverride{
		otlpAddr:    "127.0.0.1:43179",
		healthAddr:  "127.0.0.1:13139",
		storageRoot: t.TempDir(),
		useBQFake:   true,
		fakeGRPCURL: "127.0.0.1:50051",
		fakeRESTURL: "http://127.0.0.1:8080",
	}
	_, meta, err := rewriteCollectorLoopbackConfig(rawYAML, cfg, "logs", ep)
	if err != nil {
		t.Fatalf("rewriteCollectorLoopbackConfig(env refs) error: %v", err)
	}
	if meta.healthCheckPath != "/livez" {
		t.Fatalf("meta.healthCheckPath = %q, want /livez", meta.healthCheckPath)
	}
	if meta.batchProcessorTimeout != 750*time.Millisecond || meta.batchProcessorSendSize != 2048 {
		t.Fatalf("batch meta = (%v, %d), want (750ms, 2048)", meta.batchProcessorTimeout, meta.batchProcessorSendSize)
	}

	for _, badCase := range []struct {
		name string
		yaml string
	}{
		{
			name: "file_ref_health_check_path",
			yaml: "extensions:\n  health_check:\n    path: \"${file:hcpath}\"\nreceivers:\n  otlp: {}\nexporters:\n  bigquery: {}\nservice:\n  extensions: [health_check]\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n",
		},
		{
			name: "file_ref_sending_queue_storage",
			yaml: "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    sending_queue:\n      storage: \"${file:sq}\"\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n",
		},
		{
			name: "file_ref_batch_timeout",
			yaml: "receivers:\n  otlp: {}\nprocessors:\n  batch:\n    timeout: \"${file:to}\"\nexporters:\n  bigquery: {}\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      processors: [batch]\n      exporters: [bigquery]\n",
		},
		{
			name: "file_ref_batch_send_batch_size",
			yaml: "receivers:\n  otlp: {}\nprocessors:\n  batch:\n    send_batch_size: \"${file:sbs}\"\nexporters:\n  bigquery: {}\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      processors: [batch]\n      exporters: [bigquery]\n",
		},
	} {
		t.Run(badCase.name, func(t *testing.T) {
			if _, _, badErr := rewriteCollectorLoopbackConfig([]byte(badCase.yaml), cfg, "logs", ep); badErr == nil {
				t.Fatalf("expected fail-closed error for %s", badCase.name)
			}
		})
	}
}

func TestDiffCollectorTelemetryPreservesSub10msWaitPrecision(t *testing.T) {
	t.Parallel()
	beforeProm := `
otelcol_exporter_bigquery_append_result_wait_count{exporter="bigquery",signal="logs"} 2
otelcol_exporter_bigquery_append_result_wait_sum{exporter="bigquery",signal="logs"} 0.0042
`
	afterProm := `
otelcol_exporter_bigquery_append_result_wait_count{exporter="bigquery",signal="logs"} 4
otelcol_exporter_bigquery_append_result_wait_sum{exporter="bigquery",signal="logs"} 0.0086
`
	beforeSample := parseCollectorPrometheusMetrics(beforeProm, "logs", "bigquery")
	afterSample := parseCollectorPrometheusMetrics(afterProm, "logs", "bigquery")
	delta, _ := diffCollectorTelemetry(beforeSample, afterSample)
	if delta.AppendWaitCount != 2 {
		t.Fatalf("AppendWaitCount = %d, want 2", delta.AppendWaitCount)
	}
	if delta.AppendWaitMeanMs != 2.2 {
		t.Fatalf("AppendWaitMeanMs = %v, want 2.2 (unrounded 0.0044s / 2)", delta.AppendWaitMeanMs)
	}
}

func TestCollectorLivePartialDeliveryMarksBytesPerRowUnavailable(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "collector.yaml")
	const rawYAML = `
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
    project: orig
    dataset: orig_ds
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

	bin := configureCollectorHelperEnv(t, "live_partial_delivery")
	cfg := RunnerConfig{
		Mode:                 ModeCollector,
		CollectorBin:         bin,
		CollectorConfig:      cfgPath,
		CollectorAllowLive:   true,
		AllowPartialFailures: true,
		ProjectID:            "live-test-proj",
		DatasetID:            "live_test_ds",
		Signals:              []string{"logs"},
		Workers:              1,
		BatchSize:            10,
		Duration:             150 * time.Millisecond,
		maxBatches:           1,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	res, _, hardErr := runCollectorSingleSignal(ctx, cfg, "logs")
	if hardErr != nil {
		t.Fatalf("unexpected hardErr: %v", hardErr)
	}
	if res.Telemetry.AcknowledgedRows != 6 || res.Telemetry.RejectedRows != 4 || res.Telemetry.Retries != 0 {
		t.Fatalf("unexpected telemetry: acked=%d rejected=%d retries=%d, want 6/4/0",
			res.Telemetry.AcknowledgedRows, res.Telemetry.RejectedRows, res.Telemetry.Retries)
	}
	if !res.BytesPerRowUnavailable || res.BytesPerRow != 0 || res.WireMBPerSec != 0 {
		t.Fatalf("expected BytesPerRowUnavailable=true and zero BytesPerRow/WireMBPerSec on live partial delivery, got unavail=%v bpr=%v wire=%v",
			res.BytesPerRowUnavailable, res.BytesPerRow, res.WireMBPerSec)
	}
}

func TestStopCollectorProcessAndPostDrainChildErrorExit(t *testing.T) {
	t.Run("AlreadyExitedProcessReturnsKilledFalse", func(t *testing.T) {
		cmdCtx, cmdCancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cmdCancel()
		cmd := exec.CommandContext(cmdCtx, os.Args[0], "-test.run=^$")
		if err := cmd.Start(); err != nil {
			t.Fatalf("cmd.Start: %v", err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatalf("cmd.Wait: %v", err)
		}
		if killed := stopCollectorProcess(cmd.Process); killed {
			t.Fatal("stopCollectorProcess on already-exited child returned true, want false")
		}
	})

	t.Run("AlreadyExitedNonZeroChildSurfacesExitError", func(t *testing.T) {
		diag := &diagredact.BoundedDiagBuffer{}
		cmdCtx, cmdCancel := context.WithCancel(t.Context())
		defer cmdCancel()
		cmd := exec.CommandContext(cmdCtx, os.Args[0])
		cmd.Env = append(os.Environ(), "GO_WANT_FAKE_COLLECTOR=exit_immediately_code3")
		cmd.Stdout = diag
		cmd.Stderr = diag
		if err := cmd.Start(); err != nil {
			t.Fatalf("cmd.Start: %v", err)
		}
		doneCh := make(chan struct{})
		var waitErr error
		go func() {
			waitErr = cmd.Wait()
			close(doneCh)
		}()
		awaitSubprocessDone(t, cmd, cmdCancel, doneCh, 10*time.Second, "exit_immediately_code3 helper subprocess")

		childDone, err := finalizeCollectorShutdown(cmd.Process, doneCh, &waitErr, nil, diag)
		if !childDone {
			t.Fatal("expected childDone=true")
		}
		if err == nil {
			t.Fatal("expected error when child already exited non-zero, got nil")
		}
		if !strings.Contains(err.Error(), "collector exited with error") {
			t.Fatalf("expected error containing %q, got %v", "collector exited with error", err)
		}
		if !strings.Contains(err.Error(), "child exited non-zero") {
			t.Fatalf("expected error containing %q, got %v", "child exited non-zero", err)
		}
	})

	t.Run("PostDrainChildNonZeroExitPreserved", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Windows has no SIGTERM graceful shutdown; already-exited non-zero preservation is covered by AlreadyExitedNonZeroChildSurfacesExitError")
		}
		cfgPath := filepath.Join(t.TempDir(), "collector.yaml")
		const rawYAML = `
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
    project: orig
    dataset: orig_ds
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

		bin := configureCollectorHelperEnv(t, "exit_error_on_sigterm")
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    bin,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			Workers:         1,
			BatchSize:       4,
			Duration:        150 * time.Millisecond,
			maxBatches:      1,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		_, _, hardErr := runCollectorSingleSignal(ctx, cfg, "logs")
		if hardErr == nil || !strings.Contains(hardErr.Error(), "collector exited with error") {
			t.Fatalf("expected collector exited with error when child exits non-zero after drain, got %v", hardErr)
		}

		// S1: Run must preserve the populated cutoff SignalResult even when
		// finalizeCollectorShutdown fails after clean pipeline drain.
		report, runErr := Run(ctx, cfg)
		if runErr == nil || !strings.Contains(runErr.Error(), "collector exited with error") {
			t.Fatalf("Run error = %v, want collector exited with error", runErr)
		}
		if report == nil || len(report.Results) != 1 {
			t.Fatalf("expected 1 preserved SignalResult in report, got %+v", report)
		}
		gotRes := report.Results[0]
		if gotRes.Signal != "logs" || gotRes.RecordsSubmitted <= 0 || gotRes.Telemetry.AcknowledgedRows <= 0 || gotRes.Latency.Samples <= 0 || gotRes.BytesPerRow <= 0 {
			t.Fatalf("expected populated cutoff SignalResult fields, got %+v", gotRes)
		}
	})
}

func TestDrainCollectorPipelineDoesNotDoubleCountPermanentRejections(t *testing.T) {
	t.Parallel()
	const beforeBufferedFlush = `
otelcol_exporter_bigquery_acknowledged_rows{signal="logs"} 4
otelcol_exporter_bigquery_rejected_rows{signal="logs",reason="request_permanent"} 4
otelcol_exporter_sent_log_records 4
otelcol_exporter_send_failed_log_records 4
otelcol_exporter_queue_size 0
otelcol_exporter_bigquery_inflight_requests{signal="logs"} 0
`
	const afterBufferedFlush = `
otelcol_exporter_bigquery_acknowledged_rows{signal="logs"} 6
otelcol_exporter_bigquery_rejected_rows{signal="logs",reason="request_permanent"} 4
otelcol_exporter_sent_log_records 6
otelcol_exporter_send_failed_log_records 4
otelcol_exporter_queue_size 0
otelcol_exporter_bigquery_inflight_requests{signal="logs"} 0
`

	var scrapes atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/metrics" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		if scrapes.Add(1) <= 2 {
			_, _ = w.Write([]byte(beforeBufferedFlush))
			return
		}
		_, _ = w.Write([]byte(afterBufferedFlush))
	}))
	defer srv.Close()

	doneCh := make(chan struct{})
	var waitErr error
	diag := new(diagredact.BoundedDiagBuffer)
	sample, drainErr := drainCollectorPipeline(
		context.Background(),
		srv.Client(),
		srv.Listener.Addr().String(),
		"logs",
		"bigquery",
		collectorMetricsSample{},
		10,
		2*time.Second,
		doneCh,
		&waitErr,
		diag,
	)
	if drainErr != nil {
		t.Fatalf("drainCollectorPipeline unexpected error: %v", drainErr)
	}
	if gotScrapes := scrapes.Load(); gotScrapes < 3 {
		t.Fatalf("scrapes = %d, want >= 3 (must not complete on scrape 2 when disjoint accounted is 8 < 10)", gotScrapes)
	}
	if sample.Telemetry.AcknowledgedRows != 6 {
		t.Fatalf("AcknowledgedRows = %d, want 6", sample.Telemetry.AcknowledgedRows)
	}
	if sample.Telemetry.RejectedRows != 4 {
		t.Fatalf("RejectedRows = %d, want 4", sample.Telemetry.RejectedRows)
	}
	if sample.Sent != 6 {
		t.Fatalf("Sent = %d, want 6", sample.Sent)
	}
	if sample.SendFailed != 4 {
		t.Fatalf("SendFailed = %d, want 4", sample.SendFailed)
	}

	t.Run("BaselineOffsetSubtraction", func(t *testing.T) {
		baseline := collectorMetricsSample{
			Telemetry: TelemetrySnapshot{
				AcknowledgedRows: 10,
				RejectedRows:     5,
			},
			RejectedRequestPermanent: 5,
			Sent:                     10,
			HasSentMetric:            true,
			SendFailed:               5,
			EnqueueFailed:            2,
		}
		cur := collectorMetricsSample{
			Telemetry: TelemetrySnapshot{
				AcknowledgedRows: 16,
				RejectedRows:     9,
			},
			RejectedRequestPermanent: 9,
			Sent:                     16,
			HasSentMetric:            true,
			SendFailed:               9,
			EnqueueFailed:            3,
		}
		deltaTelem, deltaSendFailed := diffCollectorTelemetry(baseline, cur)
		got := computeCollectorDrainAccounted(baseline, cur, deltaTelem, deltaSendFailed, 0, nil)
		// Disjoint terminal outcomes since baseline: 6 acked + 0 non-perm rejected + 4 send_failed + 1 enqueue_failed = 11.
		if got != 11 {
			t.Fatalf("computeCollectorDrainAccounted(baseline offset) = %d, want 11", got)
		}
	})

	t.Run("RowErrorAndOffloadPermanentClampedByHelperAccounted", func(t *testing.T) {
		base := collectorMetricsSample{
			HasSentMetric: true,
		}

		// retry_on_failure disabled, batch 1 (4 rows): 2 row_error + send_failed=4, sent=0 -> accounted=4 (not 6).
		curRowErrZeroSent := collectorMetricsSample{
			Telemetry: TelemetrySnapshot{
				AcknowledgedRows: 0,
				RejectedRows:     2,
			},
			RejectedRowError: 2,
			Sent:             0,
			HasSentMetric:    true,
			SendFailed:       4,
		}
		dtRow0, dsfRow0 := diffCollectorTelemetry(base, curRowErrZeroSent)
		if got := computeCollectorDrainAccounted(base, curRowErrZeroSent, dtRow0, dsfRow0, 0, nil); got != 4 {
			t.Fatalf("computeCollectorDrainAccounted(row_error=2, send_failed=4, sent=0) = %d, want 4", got)
		}

		// After buffered batch 2 (2 rows) flushes: ack=2, rejected=2, send_failed=4, sent=2 -> accounted=6 (not 8).
		curRowErrAfterFlush := collectorMetricsSample{
			Telemetry: TelemetrySnapshot{
				AcknowledgedRows: 2,
				RejectedRows:     2,
			},
			RejectedRowError: 2,
			Sent:             2,
			HasSentMetric:    true,
			SendFailed:       4,
		}
		dtRow2, dsfRow2 := diffCollectorTelemetry(base, curRowErrAfterFlush)
		if got := computeCollectorDrainAccounted(base, curRowErrAfterFlush, dtRow2, dsfRow2, 0, nil); got != 6 {
			t.Fatalf("computeCollectorDrainAccounted(ack=2, row_error=2, send_failed=4, sent=2) = %d, want 6", got)
		}

		// offload_permanent=2 with sent=0, send_failed=4 -> accounted=4.
		curOffloadPerm := collectorMetricsSample{
			Telemetry: TelemetrySnapshot{
				AcknowledgedRows: 0,
				RejectedRows:     2,
			},
			RejectedOffloadPermanent: 2,
			Sent:                     0,
			HasSentMetric:            true,
			SendFailed:               4,
		}
		dtOff, dsfOff := diffCollectorTelemetry(base, curOffloadPerm)
		if got := computeCollectorDrainAccounted(base, curOffloadPerm, dtOff, dsfOff, 0, nil); got != 4 {
			t.Fatalf("computeCollectorDrainAccounted(offload_permanent=2, send_failed=4, sent=0) = %d, want 4", got)
		}

		// Retries-on control: 4-row batch where 1 row_error was stripped and 3 rows acked (sent=4, send_failed=0) -> accounted=4.
		curRetriesOn := collectorMetricsSample{
			Telemetry: TelemetrySnapshot{
				AcknowledgedRows: 3,
				RejectedRows:     1,
			},
			RejectedRowError: 1,
			Sent:             4,
			HasSentMetric:    true,
			SendFailed:       0,
		}
		dtRetryOn, dsfRetryOn := diffCollectorTelemetry(base, curRetriesOn)
		if got := computeCollectorDrainAccounted(base, curRetriesOn, dtRetryOn, dsfRetryOn, 0, nil); got != 4 {
			t.Fatalf("computeCollectorDrainAccounted(retries-on control) = %d, want 4", got)
		}
	})

	t.Run("EnqueueFailedCountsOnceInTerminalOutcomes", func(t *testing.T) {
		base := collectorMetricsSample{
			Sent:          5,
			HasSentMetric: true,
			EnqueueFailed: 2,
		}
		cur := collectorMetricsSample{
			Telemetry: TelemetrySnapshot{
				AcknowledgedRows: 4,
			},
			Sent:          9, // deltaSent = 4
			HasSentMetric: true,
			EnqueueFailed: 5, // deltaEnqueueFailed = 3
		}
		dt, dsf := diffCollectorTelemetry(base, cur)
		if got := computeCollectorDrainAccounted(base, cur, dt, dsf, 0, nil); got != 7 {
			t.Fatalf("computeCollectorDrainAccounted(enqueue_failed without uniqueFn) = %d, want 7", got)
		}
		if gotUnique := computeCollectorDrainAccounted(base, cur, dt, dsf, 10, func() int64 { return 14 }); gotUnique != 7 {
			t.Fatalf("computeCollectorDrainAccounted(enqueue_failed with uniqueFn) = %d, want 7", gotUnique)
		}
	})
}

func TestRunCollectorLiveEnqueueFailedMarksBatchFailedAndUnreliableBytes(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "live-enqueue-failed.yaml")
	const rawYAML = `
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

	bin := configureCollectorHelperEnv(t, "live_enqueue_failed")
	cfg := RunnerConfig{
		Mode:                 ModeCollector,
		CollectorBin:         bin,
		CollectorConfig:      cfgPath,
		CollectorAllowLive:   true,
		ProjectID:            "live-test-proj",
		DatasetID:            "live_test_ds",
		AllowPartialFailures: true,
		Signals:              []string{"logs"},
		Workers:              1,
		BatchSize:            6,
		Duration:             200 * time.Millisecond,
		WarmupDuration:       0,
		maxBatches:           1,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	res, softErr, hardErr := runCollectorSingleSignal(ctx, cfg, "logs")
	if hardErr != nil {
		t.Fatalf("runCollectorSingleSignal hardErr = %v, want nil", hardErr)
	}
	if softErr == nil || !strings.Contains(softErr.Error(), "enqueue_failed=2") {
		t.Fatalf("softErr = %v, want non-nil mentioning enqueue_failed=2", softErr)
	}
	if res.BatchesFailed <= 0 {
		t.Fatalf("BatchesFailed = %d, want > 0", res.BatchesFailed)
	}
	if !res.BytesPerRowUnavailable {
		t.Fatal("expected BytesPerRowUnavailable=true when enqueue_failed > 0 in live collector mode")
	}
	if res.BytesPerRow != 0 || res.WireMBPerSec != 0 {
		t.Fatalf("BytesPerRow=%v WireMBPerSec=%v, want 0/0 when BytesPerRowUnavailable=true", res.BytesPerRow, res.WireMBPerSec)
	}

	cfgStrict := cfg
	cfgStrict.AllowPartialFailures = false
	if lossErr := checkSignalResultLossless(cfgStrict, "logs", res, softErr); lossErr == nil {
		t.Fatal("expected checkSignalResultLossless to fail when AllowPartialFailures=false and enqueue_failed > 0")
	}
	if _, runErr := Run(ctx, cfgStrict); runErr == nil || !strings.Contains(runErr.Error(), "failed lossless delivery check") {
		t.Fatalf("Run(AllowPartialFailures=false) err = %v, want lossless delivery failure", runErr)
	}
}

func TestCollectorIntegrationPermanentRejectionDrainsBufferedBatch(t *testing.T) {
	t.Parallel()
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
    timeout: 400ms
exporters:
  bigquery:
    project: orig-proj
    dataset: orig_ds
    location: US
    logs:
      table: otel_logs
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
`
	cfgPath := filepath.Join(t.TempDir(), "collector-perm-reject-drain.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write collector config: %v", err)
	}

	fakeSrv, err := bqfake.New()
	if err != nil {
		t.Fatalf("bqfake.New: %v", err)
	}
	defer func() { _ = fakeSrv.Close() }()

	fakeSrv.EnqueueFault(
		bqfake.Fault{Mode: bqfake.FaultNone},
		bqfake.Fault{Mode: bqfake.FaultPermissionDenied},
		bqfake.Fault{Mode: bqfake.FaultNone},
	)

	cfg := RunnerConfig{
		Mode:                 ModeCollector,
		CollectorBin:         collectorBin,
		CollectorConfig:      cfgPath,
		Signals:              []string{"logs"},
		Workers:              1,
		BatchSize:            2,
		maxBatches:           5,
		Duration:             5 * time.Second,
		WarmupDuration:       0,
		StreamPoolSize:       1,
		ConnectionPoolSize:   1,
		MaxInflightRequests:  8,
		MaxRequestBytes:      8 * 1024 * 1024,
		AllowPartialFailures: true,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("cfg.Normalize: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	res, _, hardErr := runCollectorSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
	if hardErr != nil {
		t.Fatalf("runCollectorSingleSignalWithFake hardErr = %v, want nil", hardErr)
	}
	if res.DeliveredRows != 6 {
		t.Fatalf("DeliveredRows = %d, want 6", res.DeliveredRows)
	}
	if res.Telemetry.AcknowledgedRows != 6 {
		t.Fatalf("Telemetry.AcknowledgedRows = %d, want 6", res.Telemetry.AcknowledgedRows)
	}
	if res.Telemetry.RejectedRows != 4 {
		t.Fatalf("Telemetry.RejectedRows = %d, want 4", res.Telemetry.RejectedRows)
	}
	if res.IncompleteDrain {
		t.Fatalf("IncompleteDrain = true (warning=%q), want false", res.DrainWarning)
	}
	if gotAcked := fakeSrv.AckedRowsForTable("otel_logs"); gotAcked != 6 {
		t.Fatalf("fakeSrv.AckedRowsForTable(otel_logs) = %d, want 6", gotAcked)
	}
}

func TestCollectorIntegrationTracesRedactionAndBackpressureMetrics(t *testing.T) {
	t.Parallel()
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
    send_batch_size: 20
    timeout: 20ms
exporters:
  bigquery:
    project: orig-proj
    dataset: orig_ds
    location: US
service:
  extensions: [health_check]
  pipelines:
    traces:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
`
	cfgPath := filepath.Join(t.TempDir(), "collector-traces-redaction-bp.yaml")
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write collector config: %v", err)
	}

	cfg := RunnerConfig{
		Mode:             ModeCollector,
		CollectorBin:     collectorBin,
		CollectorConfig:  cfgPath,
		Signals:          []string{"traces"},
		Workers:          1,
		BatchSize:        20,
		Duration:         300 * time.Millisecond,
		WarmupDuration:   0,
		maxBatches:       2,
		Redaction:        true,
		Backpressure:     true,
		SimulateAckDelay: 25 * time.Millisecond,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("cfg.Normalize: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	res, softErr, hardErr := runCollectorSingleSignal(ctx, cfg, "traces")
	if hardErr != nil || softErr != nil {
		t.Fatalf("runCollectorSingleSignal(traces) hardErr=%v softErr=%v, want nil/nil", hardErr, softErr)
	}
	if !res.Redaction {
		t.Fatal("expected res.Redaction=true")
	}
	if !res.Backpressure {
		t.Fatal("expected res.Backpressure=true")
	}
	if res.Telemetry.AcknowledgedRows <= 0 {
		t.Fatalf("Telemetry.AcknowledgedRows = %d, want > 0", res.Telemetry.AcknowledgedRows)
	}
	if res.Telemetry.RedactedValuesTotal <= 0 {
		t.Fatalf("Telemetry.RedactedValuesTotal = %d, want > 0", res.Telemetry.RedactedValuesTotal)
	}
	if res.Telemetry.EffectiveRequestBytes <= 0 {
		t.Fatalf("Telemetry.EffectiveRequestBytes = %d, want > 0", res.Telemetry.EffectiveRequestBytes)
	}
}

func TestCollectorPreflightWriteLimitsAndCLIOverride(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	writeTempCfg := func(t *testing.T, writeBlock string) string {
		t.Helper()
		raw := "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    project: orig-proj\n    dataset: orig_ds\n    write:\n" + writeBlock + "\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n"
		p := filepath.Join(t.TempDir(), "write-limits.yaml")
		if wErr := os.WriteFile(p, []byte(raw), 0o600); wErr != nil {
			t.Fatalf("write temp config: %v", wErr)
		}
		return p
	}

	cases := []struct {
		name         string
		writeBlock   string
		envKey       string
		envVal       string
		wantSub      string
		forbidSecret string
	}{
		{
			name:       "connection_pool_size_literal_17",
			writeBlock: "      connection_pool_size: 17",
			wantSub:    "effective write.connection_pool_size 17 must be between 1 and 16",
		},
		{
			name:         "connection_pool_size_env_17",
			writeBlock:   `      connection_pool_size: "${env:TEST_WRITE_CONN_POOL}"`,
			envKey:       "TEST_WRITE_CONN_POOL",
			envVal:       "17",
			wantSub:      "effective write.connection_pool_size must be between 1 and 16",
			forbidSecret: "17",
		},
		{
			name:       "stream_pool_size_literal_17",
			writeBlock: "      stream_pool_size: 17",
			wantSub:    "effective write.stream_pool_size 17 must be between 1 and 16",
		},
		{
			name:         "stream_pool_size_env_17",
			writeBlock:   `      stream_pool_size: "${env:TEST_WRITE_STREAM_POOL}"`,
			envKey:       "TEST_WRITE_STREAM_POOL",
			envVal:       "17",
			wantSub:      "effective write.stream_pool_size must be between 1 and 16",
			forbidSecret: "17",
		},
		{
			name:       "max_inflight_requests_literal_65537",
			writeBlock: "      max_inflight_requests: 65537",
			wantSub:    "effective write.max_inflight_requests 65537 must be between 1 and 65536",
		},
		{
			name:         "max_inflight_requests_env_65537",
			writeBlock:   `      max_inflight_requests: "${env:TEST_WRITE_MAX_INFLIGHT}"`,
			envKey:       "TEST_WRITE_MAX_INFLIGHT",
			envVal:       "65537",
			wantSub:      "effective write.max_inflight_requests must be between 1 and 65536",
			forbidSecret: "65537",
		},
		{
			name:       "max_request_bytes_literal_0",
			writeBlock: "      max_request_bytes: 0",
			wantSub:    "effective write.max_request_bytes 0 must be > 0",
		},
		{
			name:         "max_request_bytes_env_0",
			writeBlock:   `      max_request_bytes: "${env:TEST_WRITE_MAX_REQ_BYTES}"`,
			envKey:       "TEST_WRITE_MAX_REQ_BYTES",
			envVal:       "0",
			wantSub:      "effective write.max_request_bytes must be > 0",
			forbidSecret: " 0 ",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.envKey != "" {
				t.Setenv(tc.envKey, tc.envVal)
			}
			cfgPath := writeTempCfg(t, tc.writeBlock)
			cfg := RunnerConfig{
				Mode:            ModeCollector,
				CollectorBin:    exe,
				CollectorConfig: cfgPath,
				Signals:         []string{"logs"},
			}
			err := validateRunConfig(t.Context(), &cfg, nil)
			if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("validateRunConfig(%s) err = %v, want substring %q", tc.name, err, tc.wantSub)
			}
			if tc.forbidSecret != "" && strings.Contains(err.Error(), tc.forbidSecret) {
				t.Fatalf("validateRunConfig(%s) leaked %q in %q", tc.name, tc.forbidSecret, err.Error())
			}
			preErr := validateCollectorPreflightConfig(cfg, "logs")
			if preErr == nil || !strings.Contains(preErr.Error(), tc.wantSub) {
				t.Fatalf("validateCollectorPreflightConfig(%s) err = %v, want substring %q", tc.name, preErr, tc.wantSub)
			}
			if tc.forbidSecret != "" && strings.Contains(preErr.Error(), tc.forbidSecret) {
				t.Fatalf("validateCollectorPreflightConfig(%s) leaked %q in %q", tc.name, tc.forbidSecret, preErr.Error())
			}
		})
	}

	t.Run("explicit_cli_overrides_out_of_range_yaml_values", func(t *testing.T) {
		cfgPath := writeTempCfg(t, strings.Join([]string{
			"      stream_pool_size: 17",
			"      connection_pool_size: 17",
			"      max_inflight_requests: 65537",
			"      max_request_bytes: 0",
		}, "\n"))
		cfg := RunnerConfig{
			Mode:                ModeCollector,
			CollectorBin:        exe,
			CollectorConfig:     cfgPath,
			Signals:             []string{"logs"},
			StreamPoolSize:      4,
			ConnectionPoolSize:  8,
			MaxInflightRequests: 32,
			MaxRequestBytes:     8 * 1024 * 1024,
		}
		if err := validateRunConfig(t.Context(), &cfg, nil); err != nil {
			t.Fatalf("validateRunConfig(CLI overrides) unexpected error: %v", err)
		}
		if err := validateCollectorPreflightConfig(cfg, "logs"); err != nil {
			t.Fatalf("validateCollectorPreflightConfig(CLI overrides) unexpected error: %v", err)
		}
	})
}

// TestRewriteRecordsRedactionHMACKeyAsDiagnosticSecret checks that the
// Collector rewrite records redaction.hmac_key, as written and as resolved,
// among the secrets scrubbed from Collector diagnostics, against both the
// BigQuery fake and a live endpoint, so a Collector that echoes its
// configuration cannot leak the key through the testbench. That includes a
// key from ${env:...} that YAML would read as a number or a mapping, which
// the Collector keeps as the string it is.
func TestRewriteRecordsRedactionHMACKeyAsDiagnosticSecret(t *testing.T) {
	// Test data, not credentials.
	const (
		literalKey = "testbench-literal-hmac-key-01"
		envKey     = "testbench-env-hmac-key-0002"
		numericKey = "1234567890123456789012"
		mappingKey = "{rotation: 2026-01-01-key}"
	)
	t.Setenv("TESTBENCH_TEST_HMAC_KEY", envKey)
	t.Setenv("TESTBENCH_TEST_HMAC_KEY_NUMERIC", numericKey)
	t.Setenv("TESTBENCH_TEST_HMAC_KEY_MAPPING", mappingKey)
	modes := []struct {
		name string
		cfg  RunnerConfig
		ep   collectorEndpointOverride
	}{
		{
			name: "bigquery fake",
			cfg:  RunnerConfig{ProjectID: "bench-project", DatasetID: "otel_bench", Location: "US"},
			ep: collectorEndpointOverride{
				otlpAddr:    "127.0.0.1:4317",
				healthAddr:  "127.0.0.1:13133",
				storageRoot: t.TempDir(),
				useBQFake:   true,
				fakeGRPCURL: "127.0.0.1:50051",
				fakeRESTURL: "http://127.0.0.1:8080/bigquery/v2/",
			},
		},
		{
			name: "live endpoint",
			cfg: RunnerConfig{
				Mode:               ModeCollector,
				CollectorAllowLive: true,
				ProjectID:          "live-proj",
				DatasetID:          "live_ds",
				Location:           "US",
				Signals:            []string{"logs"},
			},
			ep: collectorEndpointOverride{
				otlpAddr:    "127.0.0.1:14317",
				healthAddr:  "127.0.0.1:13133",
				metricsHost: "127.0.0.1",
				metricsPort: 18888,
				storageRoot: t.TempDir(),
			},
		},
	}
	keys := []struct {
		name, hmacKey, resolved string
	}{
		{name: "literal", hmacKey: literalKey, resolved: literalKey},
		{name: "env reference", hmacKey: "${env:TESTBENCH_TEST_HMAC_KEY}", resolved: envKey},
		{name: "env reference to a numeric key", hmacKey: "${env:TESTBENCH_TEST_HMAC_KEY_NUMERIC}", resolved: numericKey},
		{name: "env reference to a mapping-shaped key", hmacKey: "${env:TESTBENCH_TEST_HMAC_KEY_MAPPING}", resolved: mappingKey},
	}
	for _, mode := range modes {
		for _, key := range keys {
			t.Run(mode.name+"/"+key.name, func(t *testing.T) {
				rawYAML := fmt.Sprintf(`
receivers:
  otlp: {}
exporters:
  bigquery:
    project: %s
    dataset: %s
    redaction:
      enabled: true
      hmac_key: %q
      pseudonymize_keys: [user.id]
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`, mode.cfg.ProjectID, mode.cfg.DatasetID, key.hmacKey)
				_, meta, err := rewriteCollectorLoopbackConfig([]byte(rawYAML), mode.cfg, "logs", mode.ep)
				if err != nil {
					t.Fatalf("rewriteCollectorLoopbackConfig: %v", err)
				}
				if got := string(meta.effectiveRedactionConfig.HMACKey); got != key.resolved {
					t.Fatalf("effective redaction.hmac_key was not resolved to the configured key")
				}
				if !slices.Contains(meta.rawCredentialSecrets, key.resolved) {
					t.Fatalf("meta.rawCredentialSecrets does not hold the resolved redaction.hmac_key (%d secrets recorded)", len(meta.rawCredentialSecrets))
				}
				_, stderrDiag := diagredact.NewCollectorDiagBuffers()
				stderrDiag.SetCredentialRedactionsWithFiles(meta.effectiveCredentials, meta.adcCredentialPaths, meta.rawCredentialSecrets...)
				if _, err := fmt.Fprintf(stderrDiag, "Error: invalid configuration: exporters::bigquery: redaction.hmac_key %s rejected\n", key.resolved); err != nil {
					t.Fatal(err)
				}
				if strings.Contains(stderrDiag.String(), key.resolved) {
					t.Fatal("Collector diagnostics kept redaction.hmac_key in the clear")
				}
			})
		}
	}
}

// TestCollectorPreflightKeepsHMACRedactionEnvValuesAsStrings checks that a
// standalone ${env:...} reference in redaction.hmac_key, hmac_key_id, or a
// pseudonymize_keys entry stays a string during collector-mode preflight, as
// the Collector keeps it for these string fields, so a numeric or
// date-stamped key id, a numeric or mapping-shaped key, and a numeric entry
// all pass.
func TestCollectorPreflightKeepsHMACRedactionEnvValuesAsStrings(t *testing.T) {
	const yml = `receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    redaction:
      enabled: true
      hmac_key: '${env:TESTBENCH_TEST_PREFLIGHT_HMAC_KEY}'
      hmac_key_id: '${env:TESTBENCH_TEST_PREFLIGHT_HMAC_KEY_ID}'
      pseudonymize_keys: ['${env:TESTBENCH_TEST_PREFLIGHT_PSEUDONYMIZE_KEY}']
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	// Test data, not credentials.
	const key, keyID, entry = "testbench-preflight-hmac-key", "k1", "user.id"
	for _, tc := range []struct {
		name              string
		key, keyID, entry string
	}{
		{name: "numeric key id", key: key, keyID: "202601", entry: entry},
		{name: "date-stamped key id", key: key, keyID: "2026-01-01", entry: entry},
		{name: "numeric key", key: "1234567890123456789012", keyID: keyID, entry: entry},
		{name: "mapping-shaped key", key: "{rotation: 2026-01-01-key}", keyID: keyID, entry: entry},
		{name: "numeric pseudonymize entry", key: key, keyID: keyID, entry: "12345"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("TESTBENCH_TEST_PREFLIGHT_HMAC_KEY", tc.key)
			t.Setenv("TESTBENCH_TEST_PREFLIGHT_HMAC_KEY_ID", tc.keyID)
			t.Setenv("TESTBENCH_TEST_PREFLIGHT_PSEUDONYMIZE_KEY", tc.entry)
			hide := func(err error) string { return strings.ReplaceAll(err.Error(), tc.key, "<hmac_key>") }

			for path, want := range map[string]string{
				"exporters.bigquery.redaction.hmac_key":             tc.key,
				"exporters.bigquery.redaction.hmac_key_id":          tc.keyID,
				"exporters.bigquery.redaction.pseudonymize_keys[0]": tc.entry,
			} {
				raw := "${env:TESTBENCH_TEST_PREFLIGHT_HMAC_KEY}"
				switch {
				case strings.HasSuffix(path, "hmac_key_id"):
					raw = "${env:TESTBENCH_TEST_PREFLIGHT_HMAC_KEY_ID}"
				case strings.HasSuffix(path, "]"):
					raw = "${env:TESTBENCH_TEST_PREFLIGHT_PSEUDONYMIZE_KEY}"
				}
				got, err := resolveCollectorEnvYAMLValueWithOptions(raw, path, os.LookupEnv, true)
				if err != nil {
					t.Fatalf("resolving %s: %s", path, hide(err))
				}
				if s, ok := got.(string); !ok || s != want {
					t.Errorf("%s resolved to a %T, want the string from the environment", path, got)
				}
			}

			p := filepath.Join(t.TempDir(), "collector.yaml")
			if err := os.WriteFile(p, []byte(yml), 0o600); err != nil {
				t.Fatalf("write: %v", err)
			}
			cfg := RunnerConfig{
				Mode:            ModeCollector,
				CollectorBin:    os.Args[0],
				CollectorConfig: p,
				Signals:         []string{"logs"},
				WorkloadProfile: WorkloadProfileAccessLogs,
				Workers:         1,
				BatchSize:       2,
				Duration:        5 * time.Second,
			}
			if err := validateRunConfig(t.Context(), &cfg, nil); err != nil {
				t.Fatalf("validateRunConfig = %s, want nil", hide(err))
			}
			if err := validateCollectorPreflightConfig(cfg, "logs"); err != nil {
				t.Fatalf("validateCollectorPreflightConfig = %s, want nil", hide(err))
			}
		})
	}
}

// TestCollectorValidationRedactsCSVPseudonymizeKeysFromEnv checks that a
// comma-separated redaction.pseudonymize_keys from one ${env:...} reference
// is split into entries, as redaction.blocked_keys is, when collector-mode
// validation redacts its errors, so no entry is quoted in the clear.
func TestCollectorValidationRedactsCSVPseudonymizeKeysFromEnv(t *testing.T) {
	if !isCSVStringToSlicePath([]string{"redaction", "pseudonymize_keys"}) {
		t.Error("isCSVStringToSlicePath([redaction pseudonymize_keys]) = false, want true")
	}
	t.Setenv("TESTBENCH_TEST_PSEUDONYMIZE_CSV", "other_pk,sec_pseudo_id")
	const yml = `receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      insert_id_attribute: sec_pseudo_id
    redaction:
      enabled: true
      hmac_key: testbench-csv-hmac-key-01
      pseudonymize_keys: '${env:TESTBENCH_TEST_PSEUDONYMIZE_CSV}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	p := filepath.Join(t.TempDir(), "collector.yaml")
	if err := os.WriteFile(p, []byte(yml), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    os.Args[0],
		CollectorConfig: p,
		Signals:         []string{"logs"},
		WorkloadProfile: WorkloadProfileAccessLogs,
		Workers:         1,
		BatchSize:       2,
		Duration:        5 * time.Second,
	}
	err := validateRunConfig(t.Context(), &cfg, nil)
	if err == nil {
		t.Fatal("validateRunConfig succeeded, want the insert_id_attribute rejection")
	}
	msg := err.Error()
	if want := "logs.insert_id_attribute [REDACTED] matches redaction.pseudonymize_keys"; !strings.Contains(msg, want) {
		t.Fatalf("validateRunConfig = %q, want substring %q", msg, want)
	}
	if strings.Contains(msg, "sec_pseudo_id") {
		t.Fatalf("validateRunConfig quoted a pseudonymize_keys entry in %q", msg)
	}
}

func TestTruncateTestbenchKeyReconciliationAndContractSeeding(t *testing.T) {
	t.Run("recordDispatchedKeys matches truncated spans, logs, and metrics in bqfake", func(t *testing.T) {
		lim := transform.DefaultLimits()
		lim.MaxValueBytes = 10
		lim.OnOversize = transform.OnOversizeTruncate
		ts := pcommon.Timestamp(DefaultBaseTime.UnixNano())

		// Traces
		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", "service-name-oversize")
		sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
		sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 8})
		sp.SetName("span-name-oversize")
		sp.SetStartTimestamp(ts)
		sp.SetEndTimestamp(ts + 1_000_000)

		spanEnc, err := protoenc.New(schema.SpansTableSchemaForContract(schema.ContractV1_1))
		if err != nil {
			t.Fatal(err)
		}
		spanSrv := bqfake.NewServer(t)
		if err := spanSrv.SeedTable("p", "d", "otel_spans", schema.SpansTableSchemaForContract(schema.ContractV1_1)); err != nil {
			t.Fatal(err)
		}
		spanSrv.SetTrackUniqueAcked(true)
		spanWires, _, sRej, _ := transform.StreamSpanRows(td, transform.Options{Limits: lim}, 0, spanEnc)
		if len(sRej) != 0 || len(spanWires) != 1 {
			t.Fatalf("StreamSpanRows rej=%+v len=%d", sRej, len(spanWires))
		}
		spanKeys := bqfake.NewSubmittedKeySet()
		recordDispatchedTracesKeys(spanKeys, td, traceKeyRecordOptions{limits: &lim})
		if err := appendRawRowsToBQFake(t, spanSrv, "p", "d", "otel_spans", spanEnc.Descriptor(), spanWires); err != nil {
			t.Fatalf("append span: %v", err)
		}
		if _, rec := spanSrv.ReconcileAndSnapshotForTable("otel_spans", spanKeys); rec.MatchedRows != 1 || rec.MissingRows != 0 || rec.UnexpectedRows != 0 {
			t.Fatalf("spans reconcile = %+v, want matched=1 missing=0 unexpected=0", rec)
		}

		// Logs
		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", "service-name-oversize")
		lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(ts)
		lr.SetSeverityNumber(plog.SeverityNumberInfo)
		lr.Attributes().PutStr("gcp.log_name", "custom-log-name-oversize")
		lr.Attributes().PutStr("logging.googleapis.com/insertId", "explicit-insert-id-oversize")

		logEnc, err := protoenc.New(schema.LogsTableSchemaForContract(schema.ContractV1_1))
		if err != nil {
			t.Fatal(err)
		}
		logSrv := bqfake.NewServer(t)
		if err := logSrv.SeedTable("p", "d", "otel_logs", schema.LogsTableSchemaForContract(schema.ContractV1_1)); err != nil {
			t.Fatal(err)
		}
		logSrv.SetTrackUniqueAcked(true)
		logWires, _, lRej, _ := transform.StreamLogRows(ld, transform.Options{Limits: lim, SynthesizeInsertID: true}, 0, logEnc)
		if len(lRej) != 0 || len(logWires) != 1 {
			t.Fatalf("StreamLogRows rej=%+v len=%d", lRej, len(logWires))
		}
		logKeys := bqfake.NewSubmittedKeySet()
		recordDispatchedLogsKeys(logKeys, ld, logKeyRecordOptions{synthesizeInsertID: true, predictDerivedTag: true, limits: &lim})
		if err := appendRawRowsToBQFake(t, logSrv, "p", "d", "otel_logs", logEnc.Descriptor(), logWires); err != nil {
			t.Fatalf("append log: %v", err)
		}
		if _, rec := logSrv.ReconcileAndSnapshotForTable("otel_logs", logKeys); rec.MatchedRows != 1 || rec.MissingRows != 0 || rec.UnexpectedRows != 0 {
			t.Fatalf("logs reconcile = %+v, want matched=1 missing=0 unexpected=0", rec)
		}

		// Metrics
		md := pmetric.NewMetrics()
		rm := md.ResourceMetrics().AppendEmpty()
		rm.Resource().Attributes().PutStr("service.name", "service-name-oversize")
		m := rm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		m.SetName("metric.name.oversize.suffix")
		m.SetUnit("milliseconds.oversize")
		dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
		dp.SetTimestamp(ts)
		dp.SetIntValue(7)

		metricEnc, err := protoenc.New(schema.MetricsTableSchemaForContract(schema.ContractV1_1))
		if err != nil {
			t.Fatal(err)
		}
		metricSrv := bqfake.NewServer(t)
		if err := metricSrv.SeedTable("p", "d", "otel_metrics", schema.MetricsTableSchemaForContract(schema.ContractV1_1)); err != nil {
			t.Fatal(err)
		}
		metricSrv.SetTrackUniqueAcked(true)
		metricWires, _, mRej, _ := transform.StreamMetricRows(md, transform.Options{Limits: lim}, 0, metricEnc)
		if len(mRej) != 0 || len(metricWires) != 1 {
			t.Fatalf("StreamMetricRows rej=%+v len=%d", mRej, len(metricWires))
		}
		metricKeys := bqfake.NewSubmittedKeySet()
		recordDispatchedMetricsKeys(metricKeys, md, metricKeyRecordOptions{predictDerivedTag: true, limits: &lim})
		if err := appendRawRowsToBQFake(t, metricSrv, "p", "d", "otel_metrics", metricEnc.Descriptor(), metricWires); err != nil {
			t.Fatalf("append metric: %v", err)
		}
		if _, rec := metricSrv.ReconcileAndSnapshotForTable("otel_metrics", metricKeys); rec.MatchedRows != 1 || rec.MissingRows != 0 || rec.UnexpectedRows != 0 {
			t.Fatalf("metrics reconcile = %+v, want matched=1 missing=0 unexpected=0", rec)
		}
	})

	t.Run("collector bqfake seeding upgrades default tables to ContractV1_1 for truncate", func(t *testing.T) {
		for _, sig := range []string{"traces", "logs", "metrics"} {
			t.Run(sig, func(t *testing.T) {
				srv := bqfake.NewServer(t)
				meta := collectorRewriteMeta{
					effectiveTable: collectorTargetTable(sig),
					effectiveLimits: bigqueryexporter.LimitsConfig{
						OnOversize: transform.OnOversizeTruncate,
					},
				}
				if err := seedCollectorBQFakeTable(srv, "bench-project", "otel_bench", sig, meta); err != nil {
					t.Fatalf("seedCollectorBQFakeTable: %v", err)
				}
				tbl, ok := srv.Table("bench-project", "otel_bench", collectorTargetTable(sig))
				if !ok || tbl == nil || tbl.Schema == nil {
					t.Fatalf("default table %s not seeded in bqfake", collectorTargetTable(sig))
				}
				found := false
				for _, f := range tbl.Schema.Fields {
					if f.Name == "is_truncated" {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("default table %s schema missing is_truncated after ContractV1_1 seeding", collectorTargetTable(sig))
				}
			})
		}
	})

	t.Run("buildCollectorEphemeralTableSpecs and ensureEphemeralDatasetTables use ContractV1_1 for truncate", func(t *testing.T) {
		expCfg := bigqueryexporter.NewFactory().CreateDefaultConfig().(*bigqueryexporter.Config)
		expCfg.Limits.OnOversize = transform.OnOversizeTruncate
		expCfg.Quarantine.Enabled = true
		specs := buildCollectorEphemeralTableSpecs("traces", "bigquery", true, expCfg)
		if len(specs) != 2 {
			t.Fatalf("len(specs) = %d, want 2", len(specs))
		}
		for _, sp := range specs {
			if sp.contract != schema.ContractV1_1 {
				t.Errorf("spec %s contract = %v, want ContractV1_1", sp.signal, sp.contract)
			}
		}

		srv := bqfake.NewServer(t)
		srv.SeedDataset("bench-project", "ephemeral_ds", "US")
		restOpts := []option.ClientOption{
			option.WithEndpoint(srv.RESTURL() + "/bigquery/v2/"),
			option.WithoutAuthentication(),
		}
		if err := ensureEphemeralDatasetTables(context.Background(), "bench-project", "ephemeral_ds", specs, restOpts...); err != nil {
			t.Fatalf("ensureEphemeralDatasetTables: %v", err)
		}
		tbl, ok := srv.Table("bench-project", "ephemeral_ds", "otel_spans")
		if !ok || tbl == nil || tbl.Schema == nil {
			t.Fatalf("ephemeral otel_spans not created")
		}
		hasTrunc := false
		for _, f := range tbl.Schema.Fields {
			if f.Name == "is_truncated" {
				hasTrunc = true
				break
			}
		}
		if !hasTrunc {
			t.Errorf("ephemeral otel_spans missing is_truncated column")
		}
		if tbl.Labels[schema.LabelSchemaMinor] != "1" {
			t.Errorf("ephemeral otel_spans otel_schema_minor = %q, want 1", tbl.Labels[schema.LabelSchemaMinor])
		}
		dedupView, ok := srv.Table("bench-project", "ephemeral_ds", "otel_spans_dedup")
		if !ok || dedupView == nil || dedupView.View == nil || !strings.Contains(dedupView.View.Query, "COALESCE(is_truncated, FALSE) ASC") {
			t.Errorf("ephemeral otel_spans_dedup view missing v1.1 COALESCE(is_truncated, FALSE) ASC: %+v", dedupView)
		}
		qTbl, ok := srv.Table("bench-project", "ephemeral_ds", "otel_quarantine")
		if !ok || qTbl == nil || qTbl.Labels[schema.LabelSchemaMinor] != "1" {
			t.Errorf("ephemeral otel_quarantine otel_schema_minor != 1: %+v", qTbl)
		}
	})
}

func appendRawRowsToBQFake(t *testing.T, srv *bqfake.Server, project, dataset, table string, desc *descriptorpb.DescriptorProto, rows [][]byte) error {
	t.Helper()
	conn, err := grpc.NewClient(srv.Addr(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	client := storagepb.NewBigQueryWriteClient(conn)
	stream, err := client.AppendRows(context.Background())
	if err != nil {
		return err
	}
	if err := stream.Send(&storagepb.AppendRowsRequest{
		WriteStream: fmt.Sprintf("projects/%s/datasets/%s/tables/%s/streams/_default", project, dataset, table),
		Rows: &storagepb.AppendRowsRequest_ProtoRows{
			ProtoRows: &storagepb.AppendRowsRequest_ProtoData{
				WriterSchema: &storagepb.ProtoSchema{ProtoDescriptor: desc},
				Rows:         &storagepb.ProtoRows{SerializedRows: rows},
			},
		},
	}); err != nil {
		return err
	}
	resp, err := stream.Recv()
	if err != nil {
		return err
	}
	if resp.GetError() != nil {
		return fmt.Errorf("append error: %v", resp.GetError())
	}
	_ = stream.CloseSend()
	return nil
}

func awaitTestbenchWaitGroup(t *testing.T, wg *sync.WaitGroup, timeout time.Duration, desc string) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		wg.Wait()
	}()
	awaitTestbenchSignal(t, done, timeout, desc)
}

func drainTestbenchWaitGroup(t *testing.T, wg *sync.WaitGroup, timeout time.Duration, desc string) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		wg.Wait()
	}()
	drainTestbenchSignal(t, done, timeout, desc)
}

func waitTestbenchDelay(ctx context.Context, d time.Duration) bool {
	if ctx.Err() != nil {
		return false
	}
	if d <= 0 {
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func TestCollectorRuntimeHandleRestartCancelsPreScrapePollTimer(t *testing.T) {
	t.Parallel()

	procCtx, procCancel := context.WithCancel(t.Context())
	defer procCancel()

	var scrapes atomic.Int32
	thirdScrape := make(chan struct{})
	var thirdOnce sync.Once
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := scrapes.Add(1)
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		// Keep inflight_requests > 0 so Restart enters its 25ms quiesce poll
		// loop and resets the reusable pollTimer across scrapes.
		_, _ = io.WriteString(w,
			"otelcol_exporter_bigquery_acknowledged_rows{exporter=\"bigquery\",signal=\"logs\"} 4\n"+
				"otelcol_exporter_queue_size{exporter=\"bigquery\"} 0\n"+
				"otelcol_exporter_bigquery_inflight_requests{exporter=\"bigquery\",signal=\"logs\"} 1\n",
		)
		// Cancel on scrape 3 so scrape 1 creates pollTimer and scrape 2 proves
		// pollTimer.Reset fired before cancellation.
		if n >= 3 {
			thirdOnce.Do(func() { close(thirdScrape) })
		}
	}))
	t.Cleanup(srv.Close)

	h := &collectorRuntimeHandle{
		procCtx:          procCtx,
		proc:             &startedCollectorProcess{metricsAddr: strings.TrimPrefix(srv.URL, "http://")},
		metricsHTTP:      srv.Client(),
		signal:           "logs",
		exporterID:       "bigquery",
		swapCh:           make(chan struct{}, 1),
		unexpectedExitCh: make(chan struct{}),
		batchWaitCfg: collectorBatchWaitConfig{
			batchProcTimeout:       time.Second,
			queueBatchFlushTimeout: time.Second,
		},
	}
	h.inflightCond = sync.NewCond(&h.inflightMu)

	var (
		cancelWg sync.WaitGroup
		cancelAt atomic.Int64
	)
	cancelStop := make(chan struct{})
	cancelStopOnce := sync.OnceFunc(func() { close(cancelStop) })
	t.Cleanup(func() {
		cancelStopOnce()
		drainTestbenchWaitGroup(t, &cancelWg, 5*time.Second, "restart procCtx cancel trigger")
	})
	cancelWg.Add(1)
	go func() {
		defer cancelWg.Done()
		fallback := time.NewTimer(5 * time.Second)
		defer fallback.Stop()
		select {
		case <-thirdScrape:
			cancelAt.Store(time.Now().UnixNano())
			procCancel()
		case <-fallback.C:
			procCancel() // unblock a wedged Restart; leaves cancelAt == 0
		case <-cancelStop:
		}
	}()

	err := h.Restart(t.Context())
	doneAt := time.Now()
	cancelStopOnce()

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Restart() error = %v, want context.Canceled", err)
	}
	if got := scrapes.Load(); got < 3 {
		t.Fatalf("pre-restart scrapes = %d, want >= 3 (reusable pollTimer must reset across iterations)", got)
	}
	cancelNS := cancelAt.Load()
	if cancelNS == 0 {
		t.Fatal("procCtx cancel trigger did not fire")
	}
	if postCancel := doneAt.Sub(time.Unix(0, cancelNS)); postCancel >= time.Second {
		t.Fatalf("Restart() took %v after procCtx cancellation, want < 1s", postCancel)
	}
	if h.restarting.Load() {
		t.Fatal("h.restarting remained true after canceled Restart")
	}
}

func TestRunCollectorSingleSignalBoundedConfigRead(t *testing.T) {
	t.Parallel()

	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable(): %v", err)
	}

	newCfg := func(cfgPath string) RunnerConfig {
		return RunnerConfig{
			Mode:            ModeCollector,
			ProjectID:       "test-proj",
			DatasetID:       "otel",
			Location:        "US",
			CollectorBin:    exePath,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			// Fail deterministically before subprocess launch if the bounded read
			// regresses back to unbounded os.ReadFile.
			FaultSchedule: "invalid_sentinel_never_reached",
		}
	}

	t.Run("oversized_rejected_at_launch", func(t *testing.T) {
		t.Parallel()
		fakeSrv := bqfake.NewServer(t)
		cfgPath := filepath.Join(t.TempDir(), "oversized-launch.yaml")
		oversized := []byte(strings.Repeat("#", maxCollectorConfigBytes+1))
		if err := os.WriteFile(cfgPath, oversized, 0o600); err != nil {
			t.Fatalf("write oversized config: %v", err)
		}

		_, softErr, hardErr := runCollectorSingleSignalWithFake(t.Context(), newCfg(cfgPath), "logs", fakeSrv)
		if softErr != nil {
			t.Fatalf("softErr = %v, want nil", softErr)
		}
		if hardErr == nil || !strings.Contains(hardErr.Error(), "exceeds maximum size") {
			t.Fatalf("hardErr = %v, want substring %q", hardErr, "exceeds maximum size")
		}
	})

	t.Run("directory_rejected_at_launch", func(t *testing.T) {
		t.Parallel()
		fakeSrv := bqfake.NewServer(t)
		dir := t.TempDir()

		_, softErr, hardErr := runCollectorSingleSignalWithFake(t.Context(), newCfg(dir), "logs", fakeSrv)
		if softErr != nil {
			t.Fatalf("softErr = %v, want nil", softErr)
		}
		if hardErr == nil || !strings.Contains(hardErr.Error(), "path is a directory") {
			t.Fatalf("hardErr = %v, want substring %q", hardErr, "path is a directory")
		}
	})

	t.Run("non_regular_device_rejected_at_launch", func(t *testing.T) {
		t.Parallel()
		if runtime.GOOS == "windows" {
			t.Skip("char device /dev/null check is Unix-specific")
		}
		fakeSrv := bqfake.NewServer(t)

		_, softErr, hardErr := runCollectorSingleSignalWithFake(t.Context(), newCfg(os.DevNull), "logs", fakeSrv)
		if softErr != nil {
			t.Fatalf("softErr = %v, want nil", softErr)
		}
		if hardErr == nil || !strings.Contains(hardErr.Error(), "not a regular file") {
			t.Fatalf("hardErr = %v, want substring %q", hardErr, "not a regular file")
		}
	})
}

type testbenchRoundTripFunc func(*http.Request) (*http.Response, error)

func (f testbenchRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type testbenchCountingBody struct {
	prefix    []byte
	remaining int64
	readBytes int64
	closed    bool
}

func (b *testbenchCountingBody) Read(p []byte) (int, error) {
	if len(b.prefix) > 0 {
		n := copy(p, b.prefix)
		b.prefix = b.prefix[n:]
		b.readBytes += int64(n)
		return n, nil
	}
	if b.remaining <= 0 {
		return 0, io.EOF
	}
	n := len(p)
	if int64(n) > b.remaining {
		n = int(b.remaining)
	}
	for i := range n {
		p[i] = 'a'
	}
	b.remaining -= int64(n)
	b.readBytes += int64(n)
	return n, nil
}

func (b *testbenchCountingBody) Close() error {
	b.closed = true
	return nil
}

type testbenchErrReadCloser struct {
	err error
}

func (r *testbenchErrReadCloser) Read([]byte) (int, error) {
	return 0, r.err
}

func (r *testbenchErrReadCloser) Close() error {
	return nil
}

func TestCollectorHTTPBoundsAndRedirectRefusal(t *testing.T) {
	t.Run("default_limits_match_expected_bounds", func(t *testing.T) {
		if maxCollectorMetricsScrapeBytes != 16<<20 {
			t.Fatalf(
				"maxCollectorMetricsScrapeBytes = %d, want %d",
				maxCollectorMetricsScrapeBytes, 16<<20,
			)
		}
		if maxCollectorDiscardBytes != 64<<10 {
			t.Fatalf(
				"maxCollectorDiscardBytes = %d, want %d",
				maxCollectorDiscardBytes, 64<<10,
			)
		}
		if collectorMetricsScrapeLimit != maxCollectorMetricsScrapeBytes {
			t.Fatalf(
				"collectorMetricsScrapeLimit = %d, want %d",
				collectorMetricsScrapeLimit, maxCollectorMetricsScrapeBytes,
			)
		}
	})

	t.Run("probeHTTPOK_bounds_body_drain", func(t *testing.T) {
		body := &testbenchCountingBody{remaining: maxCollectorDiscardBytes * 4}
		client := &http.Client{
			Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       body,
				}, nil
			}),
		}

		if err := probeHTTPOK(context.Background(), client, "http://127.0.0.1/healthz"); err != nil {
			t.Fatalf("probeHTTPOK() error = %v, want nil for HTTP 200", err)
		}
		if body.readBytes != maxCollectorDiscardBytes {
			t.Fatalf(
				"probeHTTPOK() drained %d bytes, want %d",
				body.readBytes, maxCollectorDiscardBytes,
			)
		}
		if !body.closed {
			t.Fatal("probeHTTPOK() did not close response body")
		}

		for _, tc := range []struct {
			name    string
			status  int
			wantErr string
		}{
			{name: "redirect_302", status: http.StatusFound, wantErr: "refused redirect status 302"},
			{name: "status_503", status: http.StatusServiceUnavailable, wantErr: "unexpected status 503"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				nonOKBody := &testbenchCountingBody{remaining: maxCollectorDiscardBytes * 4}
				nonOKClient := &http.Client{
					Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
						return &http.Response{
							StatusCode: tc.status,
							Header:     make(http.Header),
							Body:       nonOKBody,
						}, nil
					}),
				}
				err := probeHTTPOK(context.Background(), nonOKClient, "http://127.0.0.1/healthz")
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("probeHTTPOK(%d) error = %v, want %q", tc.status, err, tc.wantErr)
				}
				if nonOKBody.readBytes != maxCollectorDiscardBytes {
					t.Fatalf("probeHTTPOK(%d) drained %d bytes, want %d", tc.status, nonOKBody.readBytes, maxCollectorDiscardBytes)
				}
				if !nonOKBody.closed {
					t.Fatalf("probeHTTPOK(%d) did not close response body", tc.status)
				}
			})
		}
	})

	t.Run("scrapeCollectorMetrics_non_200_bounds_body_drain", func(t *testing.T) {
		body := &testbenchCountingBody{remaining: maxCollectorDiscardBytes * 4}
		client := &http.Client{
			Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusServiceUnavailable,
					Header:     make(http.Header),
					Body:       body,
				}, nil
			}),
		}

		_, err := scrapeCollectorMetrics(
			context.Background(), client, "127.0.0.1:8888", "logs", "bigquery",
		)
		if err == nil || !strings.Contains(err.Error(), "unexpected status 503") {
			t.Fatalf("scrapeCollectorMetrics(503) error = %v, want unexpected status 503", err)
		}
		if body.readBytes != maxCollectorDiscardBytes {
			t.Fatalf(
				"scrapeCollectorMetrics(503) drained %d bytes, want %d",
				body.readBytes, maxCollectorDiscardBytes,
			)
		}
		if !body.closed {
			t.Fatal("scrapeCollectorMetrics(503) did not close response body")
		}
	})

	t.Run("scrapeCollectorMetrics_rejects_oversized_200_body", func(t *testing.T) {
		prefix := []byte("# ")
		body := &testbenchCountingBody{
			prefix:    prefix,
			remaining: maxCollectorMetricsScrapeBytes + 64<<10 - int64(len(prefix)),
		}
		client := &http.Client{
			Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       body,
				}, nil
			}),
		}

		_, err := scrapeCollectorMetrics(
			context.Background(), client, "127.0.0.1:8888", "logs", "bigquery",
		)
		wantSize := fmt.Sprintf("%d bytes", maxCollectorMetricsScrapeBytes)
		if err == nil ||
			!strings.Contains(err.Error(), "exceeds maximum size") ||
			!strings.Contains(err.Error(), wantSize) {
			t.Fatalf(
				"scrapeCollectorMetrics(oversized) error = %v, want exceeds maximum size (%s)",
				err, wantSize,
			)
		}
		if body.readBytes != maxCollectorMetricsScrapeBytes+1 {
			t.Fatalf(
				"scrapeCollectorMetrics(oversized) read %d bytes, want %d",
				body.readBytes, maxCollectorMetricsScrapeBytes+1,
			)
		}
		if !body.closed {
			t.Fatal("scrapeCollectorMetrics(oversized) did not close response body")
		}
	})

	t.Run("scrapeCollectorMetrics_exact_limit_succeeds_and_limit_plus_one_fails", func(t *testing.T) {
		origLimit := collectorMetricsScrapeLimit
		const testLimit = int64(256)
		collectorMetricsScrapeLimit = testLimit
		t.Cleanup(func() {
			collectorMetricsScrapeLimit = origLimit
		})

		metricLine := []byte("otelcol_exporter_sent_log_records{exporter=\"bigquery\"} 42\n# ")
		exactBody := &testbenchCountingBody{
			prefix:    metricLine,
			remaining: testLimit - int64(len(metricLine)),
		}
		client := &http.Client{
			Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       exactBody,
				}, nil
			}),
		}

		sample, err := scrapeCollectorMetrics(
			context.Background(), client, "127.0.0.1:8888", "logs", "bigquery",
		)
		if err != nil {
			t.Fatalf("scrapeCollectorMetrics(exact limit) unexpected error: %v", err)
		}
		if !sample.HasSentMetric || sample.Sent != 42 {
			t.Fatalf(
				"scrapeCollectorMetrics(exact limit) sample = (has=%v, sent=%d), want (true, 42)",
				sample.HasSentMetric, sample.Sent,
			)
		}
		if exactBody.readBytes != testLimit {
			t.Fatalf(
				"scrapeCollectorMetrics(exact limit) read %d bytes, want %d",
				exactBody.readBytes, testLimit,
			)
		}
		if !exactBody.closed {
			t.Fatal("scrapeCollectorMetrics(exact limit) did not close response body")
		}

		overBody := &testbenchCountingBody{
			prefix:    metricLine,
			remaining: testLimit + 1 - int64(len(metricLine)),
		}
		overClient := &http.Client{
			Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Header:     make(http.Header),
					Body:       overBody,
				}, nil
			}),
		}

		_, err = scrapeCollectorMetrics(
			context.Background(), overClient, "127.0.0.1:8888", "logs", "bigquery",
		)
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum size of 256 bytes") {
			t.Fatalf(
				"scrapeCollectorMetrics(limit+1) error = %v, want exceeds maximum size of 256 bytes",
				err,
			)
		}
		if overBody.readBytes != testLimit+1 {
			t.Fatalf(
				"scrapeCollectorMetrics(limit+1) read %d bytes, want %d",
				overBody.readBytes, testLimit+1,
			)
		}
		if !overBody.closed {
			t.Fatal("scrapeCollectorMetrics(limit+1) did not close response body")
		}
	})

	for _, statusCode := range []int{http.StatusFound, http.StatusTemporaryRedirect} {
		t.Run(fmt.Sprintf("waitCollectorReady_refuses_%d_redirect", statusCode), func(t *testing.T) {
			var targetHits atomic.Int32
			targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				targetHits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(targetSrv.Close)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			var healthHits atomic.Int32
			healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hit := healthHits.Add(1)
				http.Redirect(w, r, targetSrv.URL+r.URL.Path, statusCode)
				if hit == 2 {
					cancel()
				}
			}))
			t.Cleanup(healthSrv.Close)

			otlpLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen otlpAddr: %v", err)
			}
			t.Cleanup(func() { _ = otlpLn.Close() })

			doneCh := make(chan struct{})
			var waitErr error
			var diag diagredact.DiagSource

			readyErr := waitCollectorReady(
				ctx, doneCh, &waitErr, diag,
				healthSrv.Listener.Addr().String(), "/healthz", "", otlpLn.Addr().String(), true,
			)
			if !errors.Is(readyErr, context.Canceled) {
				t.Fatalf(
					"waitCollectorReady(%d redirect) = %v, want context.Canceled",
					statusCode, readyErr,
				)
			}
			wantRedirect := fmt.Sprintf("refused redirect status %d", statusCode)
			if !strings.Contains(readyErr.Error(), "healthz probe") || !strings.Contains(readyErr.Error(), wantRedirect) {
				t.Fatalf(
					"waitCollectorReady(%d redirect) = %v, want healthz probe and %q",
					statusCode, readyErr, wantRedirect,
				)
			}
			if healthHits.Load() < 2 {
				t.Fatalf("health redirect server received %d hit(s), want >= 2", healthHits.Load())
			}
			if got := targetHits.Load(); got != 0 {
				t.Fatalf(
					"redirect target received %d hit(s), want 0 (redirect must be refused)",
					got,
				)
			}
		})

		t.Run(fmt.Sprintf("metrics_client_refuses_%d_redirect", statusCode), func(t *testing.T) {
			var targetHits atomic.Int32
			targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				targetHits.Add(1)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("otelcol_exporter_sent_log_records{exporter=\"bigquery\"} 9\n"))
			}))
			t.Cleanup(targetSrv.Close)

			var metricsHits atomic.Int32
			metricsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				metricsHits.Add(1)
				http.Redirect(w, r, targetSrv.URL+r.URL.Path, statusCode)
			}))
			t.Cleanup(metricsSrv.Close)

			client, transport := newCollectorMetricsHTTPClient()
			t.Cleanup(transport.CloseIdleConnections)
			if client.Timeout != 2*time.Second {
				t.Fatalf("metrics client Timeout = %s, want 2s", client.Timeout)
			}
			if transport.MaxConnsPerHost != 1 || transport.MaxIdleConnsPerHost != 1 {
				t.Fatalf(
					"metrics transport limits = (maxConns=%d, maxIdle=%d), want (1, 1)",
					transport.MaxConnsPerHost, transport.MaxIdleConnsPerHost,
				)
			}

			_, err := scrapeCollectorMetrics(
				context.Background(), client, metricsSrv.Listener.Addr().String(), "logs", "bigquery",
			)
			wantStatus := fmt.Sprintf("unexpected status %d", statusCode)
			if err == nil || !strings.Contains(err.Error(), wantStatus) {
				t.Fatalf(
					"scrapeCollectorMetrics(%d redirect) error = %v, want %q",
					statusCode, err, wantStatus,
				)
			}
			if got := metricsHits.Load(); got != 1 {
				t.Fatalf("metrics redirect server received %d hit(s), want 1", got)
			}
			if got := targetHits.Load(); got != 0 {
				t.Fatalf(
					"redirect target received %d hit(s), want 0 (redirect must be refused)",
					got,
				)
			}
		})
	}

	t.Run("waitCollectorReady_timeout_reports_failing_probe_and_reason", func(t *testing.T) {
		okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(okSrv.Close)

		unhealthySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		t.Cleanup(unhealthySrv.Close)

		redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, okSrv.URL+r.URL.Path, http.StatusTemporaryRedirect)
		}))
		t.Cleanup(redirectSrv.Close)

		otlpLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen otlpAddr: %v", err)
		}
		t.Cleanup(func() { _ = otlpLn.Close() })

		// Port 0 on loopback is never bound by a listener, avoiding ephemeral
		// port-reuse races with concurrent tests while failing dials deterministically.
		const closedAddr = "127.0.0.1:0"

		doneCh := make(chan struct{})
		var waitErr error
		var diagBuf strings.Builder
		diagBuf.WriteString("collector-diag-sentinel")
		var diag diagredact.DiagSource = &diagBuf

		if readyErr := waitCollectorReadyWithTimeout(
			context.Background(), doneCh, &waitErr, diag,
			okSrv.Listener.Addr().String(), "/healthz",
			okSrv.Listener.Addr().String(), otlpLn.Addr().String(),
			true, time.Second,
		); readyErr != nil {
			t.Fatalf("waitCollectorReadyWithTimeout(all healthy) = %v, want nil", readyErr)
		}

		for _, tc := range []struct {
			name        string
			healthAddr  string
			metricsAddr string
			otlpAddr    string
			wantSubstrs []string
		}{
			{
				name:        "healthz_503",
				healthAddr:  unhealthySrv.Listener.Addr().String(),
				metricsAddr: okSrv.Listener.Addr().String(),
				otlpAddr:    otlpLn.Addr().String(),
				wantSubstrs: []string{"timed out after 10ms", "healthz probe", "unexpected status 503", "collector-diag-sentinel"},
			},
			{
				name:        "metrics_307_redirect",
				healthAddr:  okSrv.Listener.Addr().String(),
				metricsAddr: redirectSrv.Listener.Addr().String(),
				otlpAddr:    otlpLn.Addr().String(),
				wantSubstrs: []string{"timed out after 10ms", "metrics probe", "refused redirect status 307", "collector-diag-sentinel"},
			},
			{
				name:        "otlp_dial_error",
				healthAddr:  okSrv.Listener.Addr().String(),
				metricsAddr: okSrv.Listener.Addr().String(),
				otlpAddr:    closedAddr,
				wantSubstrs: []string{"timed out after 10ms", "otlp probe", closedAddr, "collector-diag-sentinel"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				err := waitCollectorReadyWithTimeout(
					context.Background(), doneCh, &waitErr, diag,
					tc.healthAddr, "/healthz", tc.metricsAddr, tc.otlpAddr,
					true, 10*time.Millisecond,
				)
				if err == nil {
					t.Fatal("waitCollectorReadyWithTimeout() = nil, want timeout error")
				}
				for _, want := range tc.wantSubstrs {
					if !strings.Contains(err.Error(), want) {
						t.Fatalf("waitCollectorReadyWithTimeout() error = %v, want substring %q", err, want)
					}
				}
			})
		}

		t.Run("pre_canceled_context_records_probe_error_without_panic", func(t *testing.T) {
			preCanceledCtx, cancel := context.WithCancel(context.Background())
			cancel()

			err := waitCollectorReadyWithTimeout(
				preCanceledCtx, doneCh, &waitErr, diag,
				okSrv.Listener.Addr().String(), "/healthz",
				okSrv.Listener.Addr().String(), otlpLn.Addr().String(),
				true, time.Second,
			)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("waitCollectorReadyWithTimeout(pre-canceled) = %v, want context.Canceled", err)
			}
			if !strings.Contains(err.Error(), "last probe error:") || !strings.Contains(err.Error(), "healthz probe") {
				t.Fatalf("waitCollectorReadyWithTimeout(pre-canceled) = %v, want last probe error and healthz probe", err)
			}
			if strings.Contains(err.Error(), "collector exited") {
				t.Fatalf("waitCollectorReadyWithTimeout(pre-canceled) = %v, must not report collector exit", err)
			}
			if strings.Contains(err.Error(), "timed out after") {
				t.Fatalf("waitCollectorReadyWithTimeout(pre-canceled) = %v, must not report startup timeout", err)
			}
		})

		t.Run("changing_failure_reports_latest_probe_error", func(t *testing.T) {
			var healthHits atomic.Int32
			flakyHealthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if healthHits.Add(1) <= 2 {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(flakyHealthSrv.Close)

			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()

			var metricsHits atomic.Int32
			metricsRedirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hit := metricsHits.Add(1)
				http.Redirect(w, r, okSrv.URL+r.URL.Path, http.StatusTemporaryRedirect)
				if hit == 2 {
					cancel()
				}
			}))
			t.Cleanup(metricsRedirectSrv.Close)

			err := waitCollectorReadyWithTimeout(
				ctx, doneCh, &waitErr, diag,
				flakyHealthSrv.Listener.Addr().String(), "/healthz",
				metricsRedirectSrv.Listener.Addr().String(), otlpLn.Addr().String(),
				true, 5*time.Second,
			)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("waitCollectorReadyWithTimeout(changing failure) = %v, want context.Canceled", err)
			}
			if !strings.Contains(err.Error(), "metrics probe") ||
				!strings.Contains(err.Error(), "refused redirect status 307") {
				t.Fatalf("waitCollectorReadyWithTimeout(changing failure) = %v, want metrics probe 307", err)
			}
			if strings.Contains(err.Error(), "unexpected status 503") {
				t.Fatalf("waitCollectorReadyWithTimeout(changing failure) = %v, must not report stale healthz 503", err)
			}
			if healthHits.Load() < 3 || metricsHits.Load() < 2 {
				t.Fatalf("hits = (health=%d, metrics=%d), want (>=3, >=2)", healthHits.Load(), metricsHits.Load())
			}
		})

		t.Run("healthz_probe_redacts_secret_path_and_query", func(t *testing.T) {
			const (
				secretPathSeg = "secret-healthz-path"
				secretToken   = "super-secret-token"
				secretPath    = "/" + secretPathSeg + "?token=" + secretToken
				invalidPath   = "/" + secretPathSeg + "?token=" + secretToken + "\x7fbad"
			)

			assertNoSecretLeak := func(t *testing.T, label string, err error) {
				t.Helper()
				if err == nil {
					t.Fatalf("%s = nil, want error", label)
				}
				var uerr *url.Error
				if errors.As(err, &uerr) {
					t.Fatalf("%s = %v, must strip *url.Error wrapper", label, err)
				}
				msg := err.Error()
				for _, forbidden := range []string{secretPathSeg, secretToken, "http://"} {
					if strings.Contains(msg, forbidden) {
						t.Fatalf("%s = %q, must not leak %q", label, msg, forbidden)
					}
				}
			}

			probeClient := newCollectorHTTPClient(500*time.Millisecond, nil)
			t.Cleanup(probeClient.CloseIdleConnections)

			// 1. HTTP 503 status failure.
			err503 := probeCollectorReady(
				context.Background(), probeClient,
				unhealthySrv.Listener.Addr().String(), secretPath,
				okSrv.Listener.Addr().String(), otlpLn.Addr().String(), true,
			)
			assertNoSecretLeak(t, "probeCollectorReady(503)", err503)
			wantHealthPrefix := fmt.Sprintf("healthz probe (%s):", unhealthySrv.Listener.Addr().String())
			if !strings.Contains(err503.Error(), wantHealthPrefix) || !strings.Contains(err503.Error(), "unexpected status 503") {
				t.Fatalf("probeCollectorReady(503) = %v, want %q and unexpected status 503", err503, wantHealthPrefix)
			}

			// 2. Refused 3xx redirect.
			err307 := probeCollectorReady(
				context.Background(), probeClient,
				redirectSrv.Listener.Addr().String(), secretPath,
				okSrv.Listener.Addr().String(), otlpLn.Addr().String(), true,
			)
			assertNoSecretLeak(t, "probeCollectorReady(307)", err307)
			if !strings.Contains(err307.Error(), "refused redirect status 307") {
				t.Fatalf("probeCollectorReady(307) = %v, want refused redirect status 307", err307)
			}

			// 3. Transport/dial error strips *url.Error while preserving *net.OpError
			// deterministically without relying on a closed ephemeral port.
			refusedDialErr := &net.OpError{
				Op:   "dial",
				Net:  "tcp",
				Addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 13133},
				Err:  syscall.ECONNREFUSED,
			}
			refusedClient := newCollectorHTTPClient(500*time.Millisecond, &http.Transport{
				DialContext: func(context.Context, string, string) (net.Conn, error) {
					return nil, refusedDialErr
				},
			})
			t.Cleanup(refusedClient.CloseIdleConnections)
			errDial := probeCollectorReady(
				context.Background(), refusedClient,
				"127.0.0.1:13133", secretPath,
				okSrv.Listener.Addr().String(), otlpLn.Addr().String(), true,
			)
			assertNoSecretLeak(t, "probeCollectorReady(dial)", errDial)
			var netOpErr *net.OpError
			if !errors.As(errDial, &netOpErr) || !errors.Is(errDial, syscall.ECONNREFUSED) {
				t.Fatalf("probeCollectorReady(dial) = %v, want wrapped *net.OpError (ECONNREFUSED)", errDial)
			}
			if !strings.Contains(errDial.Error(), netOpErr.Error()) ||
				!strings.Contains(strings.ToLower(errDial.Error()), "refused") {
				t.Fatalf(
					"probeCollectorReady(dial) = %q, want refused dial text (%q)",
					errDial.Error(), netOpErr.Error(),
				)
			}

			// 4. Context deadline exceeded preserves errors.Is while omitting URL.
			expiredCtx, cancelExpired := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
			defer cancelExpired()
			errDeadline := probeCollectorReady(
				expiredCtx, probeClient,
				okSrv.Listener.Addr().String(), secretPath,
				okSrv.Listener.Addr().String(), otlpLn.Addr().String(), true,
			)
			assertNoSecretLeak(t, "probeCollectorReady(deadline)", errDeadline)
			if !errors.Is(errDeadline, context.DeadlineExceeded) {
				t.Fatalf("probeCollectorReady(deadline) = %v, want context.DeadlineExceeded", errDeadline)
			}

			// 5. Invalid URL parse error in http.NewRequestWithContext returns a
			// fixed URL-free error without *url.Error.
			errParse := probeCollectorReady(
				context.Background(), probeClient,
				okSrv.Listener.Addr().String(), invalidPath,
				okSrv.Listener.Addr().String(), otlpLn.Addr().String(), true,
			)
			assertNoSecretLeak(t, "probeCollectorReady(invalid URL)", errParse)
			if !strings.Contains(errParse.Error(), "parse: invalid probe URL") {
				t.Fatalf("probeCollectorReady(invalid URL) = %v, want 'parse: invalid probe URL'", errParse)
			}

			// 6. Canceled caller context preserves errors.Is while omitting URL.
			canceledCtx, cancelNow := context.WithCancel(context.Background())
			cancelNow()
			errCanceled := probeCollectorReady(
				canceledCtx, probeClient,
				okSrv.Listener.Addr().String(), secretPath,
				okSrv.Listener.Addr().String(), otlpLn.Addr().String(), true,
			)
			assertNoSecretLeak(t, "probeCollectorReady(canceled)", errCanceled)
			if !errors.Is(errCanceled, context.Canceled) {
				t.Fatalf("probeCollectorReady(canceled) = %v, want context.Canceled", errCanceled)
			}
			if !strings.Contains(errCanceled.Error(), context.Canceled.Error()) {
				t.Fatalf("probeCollectorReady(canceled) = %q, want %q", errCanceled.Error(), context.Canceled.Error())
			}

			// 7. Arbitrary transport error embedding rawURL emits fixed safe text
			// while keeping the underlying error chain via Unwrap.
			sentinelErr := errors.New("leaky transport sentinel")
			rawURL := "http://" + okSrv.Listener.Addr().String() + secretPath
			leakyClient := &http.Client{
				Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
					return nil, fmt.Errorf("transport failed for %s: %w", rawURL, sentinelErr)
				}),
			}
			errLeaky := probeHTTPOK(context.Background(), leakyClient, rawURL)
			assertNoSecretLeak(t, "probeHTTPOK(leaky inner)", errLeaky)
			if errLeaky.Error() != "Get: request failed" {
				t.Fatalf("probeHTTPOK(leaky inner) = %q, want %q", errLeaky.Error(), "Get: request failed")
			}
			if !errors.Is(errLeaky, sentinelErr) {
				t.Fatalf("probeHTTPOK(leaky inner) = %v, must preserve Unwrap chain", errLeaky)
			}

			// 8. Malformed Location header echoing secret path/token (parsed by
			// net/http before CheckRedirect runs) never leaks in error text.
			badLocSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Location", "https://localhost:badport"+secretPath)
				w.WriteHeader(http.StatusFound)
			}))
			t.Cleanup(badLocSrv.Close)

			errBadLoc := probeCollectorReady(
				context.Background(), probeClient,
				badLocSrv.Listener.Addr().String(), secretPath,
				okSrv.Listener.Addr().String(), otlpLn.Addr().String(), true,
			)
			assertNoSecretLeak(t, "probeCollectorReady(malformed Location)", errBadLoc)
			if !strings.Contains(errBadLoc.Error(), "Get: refused redirect with invalid Location header") {
				t.Fatalf("probeCollectorReady(malformed Location) = %v, want invalid Location header message", errBadLoc)
			}

			// 9. Raw TCP server echoing the request line inside an invalid HTTP
			// response never leaks the secret path/token.
			echoLn, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen echoLn: %v", err)
			}
			var echoWg sync.WaitGroup
			t.Cleanup(echoWg.Wait)
			t.Cleanup(func() { _ = echoLn.Close() })
			echoWg.Add(1)
			go func() {
				defer echoWg.Done()
				for {
					conn, acceptErr := echoLn.Accept()
					if acceptErr != nil {
						return
					}
					echoWg.Add(1)
					go func(c net.Conn) {
						defer echoWg.Done()
						defer func() { _ = c.Close() }()
						_ = c.SetDeadline(time.Now().Add(time.Second))
						buf := make([]byte, 512)
						n, _ := c.Read(buf)
						firstLine := strings.SplitN(string(buf[:n]), "\r\n", 2)[0]
						_, _ = io.WriteString(c, firstLine+" GARBAGE\r\n\r\n")
					}(conn)
				}
			}()

			errEcho := probeCollectorReady(
				context.Background(), probeClient,
				echoLn.Addr().String(), secretPath,
				okSrv.Listener.Addr().String(), otlpLn.Addr().String(), true,
			)
			assertNoSecretLeak(t, "probeCollectorReady(malformed HTTP echo)", errEcho)
			if !strings.Contains(errEcho.Error(), "Get: malformed HTTP response") {
				t.Fatalf("probeCollectorReady(malformed HTTP echo) = %v, want 'Get: malformed HTTP response'", errEcho)
			}

			// 10. io.EOF, io.ErrUnexpectedEOF, and http.ErrSchemeMismatch preserve
			// cause text and errors.Is without leaking the secret path/token.
			for _, knownErr := range []error{io.EOF, io.ErrUnexpectedEOF, http.ErrSchemeMismatch} {
				knownClient := &http.Client{
					Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
						return nil, knownErr
					}),
				}
				gotKnown := probeHTTPOK(context.Background(), knownClient, rawURL)
				assertNoSecretLeak(t, "probeHTTPOK("+knownErr.Error()+")", gotKnown)
				if !errors.Is(gotKnown, knownErr) || !strings.Contains(gotKnown.Error(), knownErr.Error()) {
					t.Fatalf("probeHTTPOK(%v) = %v, want wrapped %v", knownErr, gotKnown, knownErr)
				}
			}

			// 11. waitCollectorReadyWithTimeout startup timeout redacts secret path
			// across HTTP status, transport, parse, Location, and malformed echo errors.
			for _, tc := range []struct {
				name       string
				healthAddr string
				healthPath string
			}{
				{name: "timeout_503", healthAddr: unhealthySrv.Listener.Addr().String(), healthPath: secretPath},
				{name: "timeout_dial", healthAddr: closedAddr, healthPath: secretPath},
				{name: "timeout_invalid_url", healthAddr: okSrv.Listener.Addr().String(), healthPath: invalidPath},
				{name: "timeout_malformed_location", healthAddr: badLocSrv.Listener.Addr().String(), healthPath: secretPath},
				{name: "timeout_malformed_echo", healthAddr: echoLn.Addr().String(), healthPath: secretPath},
			} {
				err := waitCollectorReadyWithTimeout(
					context.Background(), doneCh, &waitErr, diag,
					tc.healthAddr, tc.healthPath,
					okSrv.Listener.Addr().String(), otlpLn.Addr().String(),
					true, 10*time.Millisecond,
				)
				assertNoSecretLeak(t, "waitCollectorReadyWithTimeout("+tc.name+")", err)
			}

			// 12. Defensive unit checks for sanitizeHTTPProbeError(nil), nested
			// *url.Error stripping, non-*url.Error wrapping (empty op), and
			// nonRetryableScrapeError.Unwrap.
			if got := sanitizeHTTPProbeError(nil); got != nil {
				t.Fatalf("sanitizeHTTPProbeError(nil) = %v, want nil", got)
			}
			nestedURLErr := &url.Error{
				Op:  "Get",
				URL: rawURL,
				Err: fmt.Errorf("redirect hop: %w", &url.Error{
					Op:  "parse",
					URL: "https://user:pass@evil.example" + secretPath,
					Err: sentinelErr,
				}),
			}
			gotNested := sanitizeHTTPProbeError(nestedURLErr)
			assertNoSecretLeak(t, "sanitizeHTTPProbeError(nested *url.Error)", gotNested)
			if gotNested.Error() != "Get: request failed" || !errors.Is(gotNested, sentinelErr) {
				t.Fatalf("sanitizeHTTPProbeError(nested) = %v, want 'Get: request failed' wrapping sentinel", gotNested)
			}
			nonURLErr := errors.New("raw error leaking " + secretPath)
			gotNonURL := sanitizeHTTPProbeError(nonURLErr)
			assertNoSecretLeak(t, "sanitizeHTTPProbeError(non-url)", gotNonURL)
			if gotNonURL.Error() != "request failed" || !errors.Is(gotNonURL, nonURLErr) {
				t.Fatalf("sanitizeHTTPProbeError(non-url) = %v, want 'request failed' wrapping sentinel", gotNonURL)
			}
			gotBareCancel := sanitizeHTTPProbeError(context.Canceled)
			assertNoSecretLeak(t, "sanitizeHTTPProbeError(Canceled)", gotBareCancel)
			if gotBareCancel.Error() != context.Canceled.Error() ||
				!errors.Is(gotBareCancel, context.Canceled) {
				t.Fatalf("sanitizeHTTPProbeError(Canceled) = %v, want wrapped context.Canceled", gotBareCancel)
			}
			scrapeSentinel := errors.New("refused redirect sentinel")
			wrappedScrape := &nonRetryableScrapeError{err: scrapeSentinel}
			if unwrapped := errors.Unwrap(wrappedScrape); !errors.Is(unwrapped, scrapeSentinel) ||
				!errors.Is(wrappedScrape, scrapeSentinel) ||
				!isNonRetryableScrapeError(wrappedScrape) {
				t.Fatalf("nonRetryableScrapeError unwrap failed: unwrap=%v is=%v nonRetryable=%v",
					unwrapped, errors.Is(wrappedScrape, scrapeSentinel),
					isNonRetryableScrapeError(wrappedScrape))
			}
		})

		t.Run("diag_redactions_scrub_non_default_healthz_path_only", func(t *testing.T) {
			defaultPaths := []string{
				"", " ", "/", "/healthz", "healthz", "/HEALTHZ/",
				"/health", "/healthcheck", "healthcheck", "/HEALTHCHECK/",
				"/health_check", "health_check", "/healthy", "/alive",
				"readyz", "/livez", "/ready", "/live",
				"/status", "/STATUS/", "/ping", "/metrics",
			}
			for _, defPath := range defaultPaths {
				if got := healthCheckDiagSecrets(defPath); len(got) != 0 {
					t.Fatalf("healthCheckDiagSecrets(%q) = %v, want empty for default path", defPath, got)
				}
			}
			// Common health paths must not redact ordinary collector or log words.
			const ordinaryLog = "healthcheckextension.go otelcol.component.id=health_check healthy alive address already in use, status 403, dropping metrics, live probe"
			for _, defPath := range []string{"/healthcheck", "/health_check", "/healthy", "/alive", "/ready", "/live", "/status", "/ping", "/metrics"} {
				_, defStderr := diagredact.NewCollectorDiagBuffers()
				configureCollectorDiagRedactions(defStderr, collectorRewriteMeta{healthCheckPath: defPath}, false)
				_, _ = io.WriteString(defStderr, ordinaryLog+"\n")
				if got := defStderr.String(); got != ordinaryLog {
					t.Fatalf("default path %q corrupted log line: got %q, want %q", defPath, got, ordinaryLog)
				}
			}
			// Enforce minimum 4-byte literal threshold while still scrubbing
			// short custom paths such as /tok1.
			if got := healthCheckDiagSecrets("/ok"); len(got) != 0 {
				t.Fatalf("healthCheckDiagSecrets(%q) = %v, want empty below 4-byte threshold", "/ok", got)
			}
			if got := healthCheckDiagSecrets("/tok1"); !slices.Contains(got, "/tok1") || !slices.Contains(got, "tok1") {
				t.Fatalf("healthCheckDiagSecrets(%q) = %v, want /tok1 and tok1", "/tok1", got)
			}
			_, shortStderr := diagredact.NewCollectorDiagBuffers()
			configureCollectorDiagRedactions(shortStderr, collectorRewriteMeta{healthCheckPath: "/tok1"}, false)
			_, _ = io.WriteString(shortStderr, "listening path=/tok1 id=tok1\n")
			if got := shortStderr.String(); strings.Contains(got, "tok1") {
				t.Fatalf("short custom path /tok1 leaked in diag: %q", got)
			}

			// Common query/fragment words (e.g. true, false, json) must not
			// mangle JSON/log fields while real tokens in paths, queries,
			// malformed partial queries, escaped paths, and fragments are scrubbed.
			verboseSecrets := healthCheckDiagSecrets("/healthz?verbose=true")
			if slices.Contains(verboseSecrets, "true") || !slices.Contains(verboseSecrets, "verbose=true") {
				t.Fatalf("healthCheckDiagSecrets(/healthz?verbose=true) = %v, want verbose=true without bare true", verboseSecrets)
			}
			_, verboseStderr := diagredact.NewCollectorDiagBuffers()
			configureCollectorDiagRedactions(verboseStderr, collectorRewriteMeta{healthCheckPath: "/healthz?verbose=true"}, false)
			const jsonLogLine = `{"ok": true, "level": "info", "format": "json"}`
			_, _ = io.WriteString(verboseStderr, jsonLogLine+"\n")
			if got := verboseStderr.String(); got != jsonLogLine {
				t.Fatalf("/healthz?verbose=true corrupted JSON log: got %q, want %q", got, jsonLogLine)
			}

			// Bare common path word without leading slash must not register bare word.
			bareCommonSecrets := healthCheckDiagSecrets("true")
			if slices.Contains(bareCommonSecrets, "true") || !slices.Contains(bareCommonSecrets, "/true") {
				t.Fatalf("healthCheckDiagSecrets(true) = %v, want /true without bare true", bareCommonSecrets)
			}

			// Multi-segment path under default prefix scrubs non-default segment
			// without scrubbing default segment name.
			segSecrets := healthCheckDiagSecrets("/healthz/pathtok1")
			if !slices.Contains(segSecrets, "/healthz/pathtok1") ||
				!slices.Contains(segSecrets, "pathtok1") ||
				slices.Contains(segSecrets, "healthz") {
				t.Fatalf("healthCheckDiagSecrets(/healthz/pathtok1) = %v, want full path and pathtok1 without healthz", segSecrets)
			}

			// Percent-encoded and space-containing paths register both forms.
			encPathSecrets := healthCheckDiagSecrets("/healthz/sec%20seg1")
			if !slices.Contains(encPathSecrets, "sec%20seg1") || !slices.Contains(encPathSecrets, "sec seg1") {
				t.Fatalf("healthCheckDiagSecrets(/healthz/sec%%20seg1) = %v, want raw and unescaped segments", encPathSecrets)
			}
			spacePathSecrets := healthCheckDiagSecrets("/healthz/sec seg2")
			if !slices.Contains(spacePathSecrets, "sec seg2") || !slices.Contains(spacePathSecrets, "sec%20seg2") {
				t.Fatalf("healthCheckDiagSecrets(/healthz/sec seg2) = %v, want raw and escaped segments", spacePathSecrets)
			}

			// Valueless query token, encoded + literal + query values, partial
			// ParseQuery with malformed escape, and #key=value fragment tokens.
			for _, tc := range []struct {
				rawPath string
				want    []string
				forbid  []string
			}{
				{
					rawPath: "/healthz?baretok1",
					want:    []string{"/healthz?baretok1", "baretok1"},
				},
				{
					rawPath: "/healthz?verbose=true&baretok1",
					want:    []string{"verbose=true", "baretok1"},
					forbid:  []string{"true"},
				},
				{
					rawPath: "/healthz?k=a%2Btok1",
					want:    []string{"k=a%2Btok1", "a%2Btok1", "a+tok1"},
				},
				{
					rawPath: "/healthz?k=a+tok1",
					want:    []string{"k=a+tok1", "a+tok1", "a tok1"},
				},
				{
					rawPath: "/healthz?bad=%ZZ&token=real%2Btok1",
					want:    []string{"token=real%2Btok1", "real%2Btok1", "real+tok1"},
				},
				{
					rawPath: "/healthz#token=fragsecret",
					want:    []string{"/healthz#token=fragsecret", "token=fragsecret", "fragsecret"},
				},
				{
					rawPath: "/healthz#true",
					want:    []string{"/healthz#true"},
					forbid:  []string{"true"},
				},
			} {
				got := healthCheckDiagSecrets(tc.rawPath)
				for _, w := range tc.want {
					if !slices.Contains(got, w) {
						t.Fatalf("healthCheckDiagSecrets(%q) = %v, want %q", tc.rawPath, got, w)
					}
				}
				for _, f := range tc.forbid {
					if slices.Contains(got, f) {
						t.Fatalf("healthCheckDiagSecrets(%q) = %v, must not contain %q", tc.rawPath, got, f)
					}
				}
			}

			// A .json value in healthCheckPath must never trigger a local disk read
			// via configureCollectorDiagRedactions.
			const jsonFileSecret = "unintended-disk-read-secret-7788"
			diskCredBytes, marshalErr := json.Marshal(map[string]string{
				"type":          "authorized_user",
				"client_secret": jsonFileSecret,
			})
			if marshalErr != nil {
				t.Fatalf("json.Marshal: %v", marshalErr)
			}
			diskJSONPath := filepath.Join(t.TempDir(), "probe_target.json")
			if writeErr := os.WriteFile(diskJSONPath, diskCredBytes, 0o600); writeErr != nil {
				t.Fatalf("os.WriteFile: %v", writeErr)
			}
			_, jsonQueryStderr := diagredact.NewCollectorDiagBuffers()
			configureCollectorDiagRedactions(jsonQueryStderr, collectorRewriteMeta{
				healthCheckPath: "/healthz?cfg=" + diskJSONPath,
			}, false)
			_, _ = io.WriteString(jsonQueryStderr, "path="+diskJSONPath+" other="+jsonFileSecret+"\n")
			gotJSONQuery := jsonQueryStderr.String()
			if strings.Contains(gotJSONQuery, diskJSONPath) {
				t.Fatalf("diag with .json query value = %q, want literal %q redacted", gotJSONQuery, diskJSONPath)
			}
			if !strings.Contains(gotJSONQuery, jsonFileSecret) {
				t.Fatalf("diag with .json query value = %q, must not read secrets from %q on disk", gotJSONQuery, diskJSONPath)
			}

			const (
				secretPathSeg = "secret-healthz-path"
				secretToken   = "super-secret-token"
				secretPath    = "/" + secretPathSeg + "?token=" + secretToken
			)
			stdoutDiag, stderrDiag := diagredact.NewCollectorDiagBuffers()
			meta := collectorRewriteMeta{healthCheckPath: secretPath}
			configureCollectorDiagRedactions(stdoutDiag, meta, false)
			configureCollectorDiagRedactions(stderrDiag, meta, false)
			_, _ = io.WriteString(stderrDiag, "health_check extension listening on 127.0.0.1:13133 path="+secretPath+"\n")
			_, _ = io.WriteString(stdoutDiag, "configured health probe token="+secretToken+" seg="+secretPathSeg+"\n")
			redactedDiag := &diagredact.CombinedCollectorDiag{Stdout: stdoutDiag, Stderr: stderrDiag}

			timeoutErr := waitCollectorReadyWithTimeout(
				context.Background(), doneCh, &waitErr, redactedDiag,
				unhealthySrv.Listener.Addr().String(), secretPath,
				okSrv.Listener.Addr().String(), otlpLn.Addr().String(),
				true, 10*time.Millisecond,
			)
			if timeoutErr == nil {
				t.Fatal("waitCollectorReadyWithTimeout(redacted diag) = nil, want error")
			}
			for _, forbidden := range []string{secretPathSeg, secretToken} {
				if strings.Contains(timeoutErr.Error(), forbidden) {
					t.Fatalf("waitCollectorReadyWithTimeout(redacted diag) = %q, must scrub %q", timeoutErr.Error(), forbidden)
				}
			}

			closedDoneCh := make(chan struct{})
			close(closedDoneCh)
			exitErr := waitCollectorReadyWithTimeout(
				context.Background(), closedDoneCh, &waitErr, redactedDiag,
				unhealthySrv.Listener.Addr().String(), secretPath,
				okSrv.Listener.Addr().String(), otlpLn.Addr().String(),
				true, time.Second,
			)
			if exitErr == nil || !strings.Contains(exitErr.Error(), "collector exited before becoming ready") {
				t.Fatalf("waitCollectorReadyWithTimeout(early exit) = %v, want early exit error", exitErr)
			}
			for _, forbidden := range []string{secretPathSeg, secretToken} {
				if strings.Contains(exitErr.Error(), forbidden) {
					t.Fatalf("waitCollectorReadyWithTimeout(early exit) = %q, must scrub %q", exitErr.Error(), forbidden)
				}
			}

			// Default /healthz with a non-generic query parameter name or
			// fragment must scrub the value (including standalone occurrences)
			// without corrupting plain "healthz" log text or emitting <4B values.
			const (
				probeVal = "hchk-9f2a7c4e1b8d"
				fragVal  = "hchk-frag-3c8e5a1d"
			)
			shortQuerySecrets := healthCheckDiagSecrets("/healthz?k=ab&probe=" + probeVal)
			if slices.Contains(shortQuerySecrets, "ab") || !slices.Contains(shortQuerySecrets, probeVal) {
				t.Fatalf("healthCheckDiagSecrets(short+long query) = %v, want %q without %q",
					shortQuerySecrets, probeVal, "ab")
			}
			queryFragSecrets := healthCheckDiagSecrets("/healthz?probe=" + probeVal + "#" + fragVal)
			if !slices.Contains(queryFragSecrets, probeVal) || !slices.Contains(queryFragSecrets, fragVal) {
				t.Fatalf("healthCheckDiagSecrets(query+frag) = %v, want %q and %q",
					queryFragSecrets, probeVal, fragVal)
			}

			queryStdout, queryStderr := diagredact.NewCollectorDiagBuffers()
			queryMeta := collectorRewriteMeta{healthCheckPath: "/healthz?probe=" + probeVal}
			configureCollectorDiagRedactions(queryStdout, queryMeta, false)
			configureCollectorDiagRedactions(queryStderr, queryMeta, false)
			queryLine := "healthz extension ready path=/healthz?probe=" + probeVal + " val=" + probeVal + "\n"
			_, _ = io.WriteString(queryStderr, queryLine)
			gotQueryDiag := (&diagredact.CombinedCollectorDiag{Stdout: queryStdout, Stderr: queryStderr}).String()
			if strings.Contains(gotQueryDiag, probeVal) {
				t.Fatalf("diag with default path + query value = %q, must scrub %q", gotQueryDiag, probeVal)
			}
			if !strings.Contains(gotQueryDiag, "healthz extension ready") {
				t.Fatalf("diag with default path + query value = %q, must preserve plain healthz text", gotQueryDiag)
			}

			fragStdout, fragStderr := diagredact.NewCollectorDiagBuffers()
			fragMeta := collectorRewriteMeta{healthCheckPath: "/healthz#" + fragVal}
			configureCollectorDiagRedactions(fragStdout, fragMeta, false)
			configureCollectorDiagRedactions(fragStderr, fragMeta, false)
			_, _ = io.WriteString(fragStderr, "healthz extension ready path=/healthz#"+fragVal+" ref="+fragVal+"\n")
			gotFragDiag := (&diagredact.CombinedCollectorDiag{Stdout: fragStdout, Stderr: fragStderr}).String()
			if strings.Contains(gotFragDiag, fragVal) {
				t.Fatalf("diag with default path + fragment = %q, must scrub %q", gotFragDiag, fragVal)
			}
			if !strings.Contains(gotFragDiag, "healthz extension ready") {
				t.Fatalf("diag with default path + fragment = %q, must preserve plain healthz text", gotFragDiag)
			}
		})

		t.Run("canceled_ctx_beats_elapsed_startup_timeout_on_ticker_race", func(t *testing.T) {
			const (
				iterations        = 25
				concurrency       = 5
				maxFallbackRounds = 5
				totalSlots        = iterations + maxFallbackRounds
			)
			cancels := make([]context.CancelFunc, totalSlots)
			ctxs := make([]context.Context, totalSlots)
			for i := range totalSlots {
				ctxs[i], cancels[i] = context.WithCancel(context.Background())
				t.Cleanup(cancels[i])
			}

			raceSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				idxStr := strings.TrimPrefix(r.URL.Path, "/race/")
				idx, convErr := strconv.Atoi(idxStr)
				// Exceed both the 10ms startup timeout and the 50ms ticker so
				// ctx.Done() and ticker.C are simultaneously ready in select.
				timer := time.NewTimer(65 * time.Millisecond)
				defer timer.Stop()
				select {
				case <-timer.C:
				case <-r.Context().Done():
				}
				if convErr == nil && idx >= 0 && idx < len(cancels) {
					cancels[idx]()
				}
				// A round's canceled connection must not serve another round.
				w.Header().Set("Connection", "close")
				w.WriteHeader(http.StatusServiceUnavailable)
			}))
			t.Cleanup(raceSrv.Close)

			runRound := func(idx int) error {
				return waitCollectorReadyWithTimeout(
					ctxs[idx], doneCh, &waitErr, diag,
					raceSrv.Listener.Addr().String(), fmt.Sprintf("/race/%d", idx),
					okSrv.Listener.Addr().String(), otlpLn.Addr().String(),
					true, 10*time.Millisecond,
				)
			}
			checkRound := func(idx int, gotErr error) bool {
				// On a heavily loaded machine the probe can hit its own 500ms
				// limit before the handler cancels; such a round proves nothing
				// about ticker vs cancellation priority.
				if gotErr != nil &&
					!strings.Contains(gotErr.Error(), "unexpected status 503") &&
					!strings.Contains(gotErr.Error(), "Get: context canceled") {
					return false
				}
				if !errors.Is(gotErr, context.Canceled) {
					t.Fatalf("iteration %d: waitCollectorReadyWithTimeout = %v, want context.Canceled", idx, gotErr)
				}
				if strings.Contains(gotErr.Error(), "timed out after") {
					t.Fatalf(
						"iteration %d: waitCollectorReadyWithTimeout = %v, want ctx.Err() over timeout",
						idx, gotErr,
					)
				}
				return true
			}

			errs := make([]error, iterations)
			sem := make(chan struct{}, concurrency)
			var wg sync.WaitGroup
			for i := range iterations {
				wg.Add(1)
				sem <- struct{}{}
				go func(idx int) {
					defer wg.Done()
					defer func() { <-sem }()
					errs[idx] = runRound(idx)
				}(i)
			}
			wg.Wait()

			checkedRounds := 0
			var lastErr error
			for i, gotErr := range errs {
				lastErr = gotErr
				if checkRound(i, gotErr) {
					checkedRounds++
				}
			}
			for extra := range maxFallbackRounds {
				if checkedRounds > 0 {
					break
				}
				idx := iterations + extra
				lastErr = runRound(idx)
				if checkRound(idx, lastErr) {
					checkedRounds++
				}
			}
			if checkedRounds == 0 {
				t.Fatalf("all %d rounds skipped without observing 503 or cancel (last err: %v)",
					totalSlots, lastErr)
			}
		})

		t.Run("startup_timeout_does_not_wrap_probe_deadline_exceeded", func(t *testing.T) {
			releaseCh := make(chan struct{})
			hangSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				select {
				case <-releaseCh:
				case <-r.Context().Done():
				}
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(hangSrv.Close)
			t.Cleanup(func() { close(releaseCh) })

			err := waitCollectorReadyWithTimeout(
				context.Background(), doneCh, &waitErr, diag,
				hangSrv.Listener.Addr().String(), "/healthz?token=super-secret-token",
				"", otlpLn.Addr().String(),
				true, 100*time.Millisecond,
			)
			if err == nil {
				t.Fatal("waitCollectorReadyWithTimeout(hanging probe) = nil, want timeout error")
			}
			if !strings.Contains(err.Error(), "timed out after 100ms") ||
				!strings.Contains(err.Error(), "healthz probe") ||
				!strings.Contains(err.Error(), context.DeadlineExceeded.Error()) {
				t.Fatalf("waitCollectorReadyWithTimeout(hanging probe) = %v, want startup timeout with probe deadline text", err)
			}
			if errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("waitCollectorReadyWithTimeout(hanging probe) = %v, must not match context.DeadlineExceeded while caller ctx is live", err)
			}
			if strings.Contains(err.Error(), "super-secret-token") {
				t.Fatalf("waitCollectorReadyWithTimeout(hanging probe) = %v, must not leak healthz query token", err)
			}
		})

		t.Run("early_exit_beats_elapsed_startup_timeout_on_ticker_race", func(t *testing.T) {
			const (
				iterations        = 25
				concurrency       = 5
				maxFallbackRounds = 5
				totalSlots        = iterations + maxFallbackRounds
			)
			doneChs := make([]chan struct{}, totalSlots)
			closeOnces := make([]sync.Once, totalSlots)
			for i := range totalSlots {
				doneChs[i] = make(chan struct{})
			}

			raceSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				idxStr := strings.TrimPrefix(r.URL.Path, "/exitrace/")
				idx, convErr := strconv.Atoi(idxStr)
				// Exceed both the 10ms startup timeout and the 50ms ticker so
				// doneCh and ticker.C are simultaneously ready in select.
				timer := time.NewTimer(65 * time.Millisecond)
				defer timer.Stop()
				select {
				case <-timer.C:
				case <-r.Context().Done():
				}
				if convErr == nil && idx >= 0 && idx < len(doneChs) {
					closeOnces[idx].Do(func() { close(doneChs[idx]) })
				}
				w.Header().Set("Connection", "close")
				w.WriteHeader(http.StatusServiceUnavailable)
			}))
			t.Cleanup(raceSrv.Close)

			runRound := func(idx int) error {
				var localWaitErr error
				return waitCollectorReadyWithTimeout(
					context.Background(), doneChs[idx], &localWaitErr, diag,
					raceSrv.Listener.Addr().String(), fmt.Sprintf("/exitrace/%d", idx),
					okSrv.Listener.Addr().String(), otlpLn.Addr().String(),
					true, 10*time.Millisecond,
				)
			}
			checkRound := func(idx int, gotErr error) bool {
				if gotErr == nil {
					t.Fatalf("iteration %d: waitCollectorReadyWithTimeout = nil, want early exit error", idx)
				}
				if strings.Contains(gotErr.Error(), "timed out after") {
					if strings.Contains(gotErr.Error(), context.DeadlineExceeded.Error()) {
						// Under heavy load the 500ms probe timed out before the
						// handler closed doneCh; retry via fallback rounds.
						return false
					}
					t.Fatalf(
						"iteration %d: waitCollectorReadyWithTimeout = %v, want early exit over startup timeout",
						idx, gotErr,
					)
				}
				if !strings.Contains(gotErr.Error(), "collector exited before becoming ready") {
					t.Fatalf("iteration %d: waitCollectorReadyWithTimeout = %v, want early exit error", idx, gotErr)
				}
				return true
			}

			errs := make([]error, iterations)
			sem := make(chan struct{}, concurrency)
			var wg sync.WaitGroup
			for i := range iterations {
				wg.Add(1)
				sem <- struct{}{}
				go func(idx int) {
					defer wg.Done()
					defer func() { <-sem }()
					errs[idx] = runRound(idx)
				}(i)
			}
			wg.Wait()

			checkedRounds := 0
			var lastErr error
			for i, gotErr := range errs {
				lastErr = gotErr
				if checkRound(i, gotErr) {
					checkedRounds++
				}
			}
			for extra := range maxFallbackRounds {
				if checkedRounds > 0 {
					break
				}
				idx := iterations + extra
				lastErr = runRound(idx)
				if checkRound(idx, lastErr) {
					checkedRounds++
				}
			}
			if checkedRounds == 0 {
				t.Fatalf("all %d rounds hit probe deadline without observing early exit (last err: %v)",
					totalSlots, lastErr)
			}
		})

		t.Run("launcher_redacts_healthz_path_on_both_stdout_and_stderr", func(t *testing.T) {
			const baseYAML = `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
    path: /launcher-hc-seg-817?token=launcher-hc-tok-918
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
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
			cfg := RunnerConfig{
				Mode:      ModeCollector,
				ProjectID: "bench-project",
				DatasetID: "otel_bench",
				Location:  "US",
				Signals:   []string{"logs"},
				Workers:   1,
				BatchSize: 4,
				Duration:  5 * time.Second,
			}
			bin := configureCollectorHelperEnv(t, "exit1_echo_healthz_both_streams")
			launchCtx, launchCancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer launchCancel()
			_, launchErr := startCollectorWithLoopbackRetryWithMaxAttempts(launchCtx, collectorLaunchSpec{
				collectorBin:    bin,
				collectorBinArg: bin,
				rawYAML:         []byte(baseYAML),
				cfg:             cfg,
				signal:          "logs",
			}, 1)
			if launchErr == nil {
				t.Fatal("startCollectorWithLoopbackRetryWithMaxAttempts() = nil, want non-nil error")
			}
			msg := launchErr.Error()
			for _, forbidden := range []string{"launcher-hc-seg-817", "launcher-hc-tok-918"} {
				if strings.Contains(msg, forbidden) {
					t.Fatalf("launcher error leaked %q across stdout/stderr: %v", forbidden, launchErr)
				}
			}
			for _, want := range []string{"stdout healthz path=[REDACTED]", "stderr healthz path=[REDACTED]", "Error: healthz startup failure"} {
				if !strings.Contains(msg, want) {
					t.Fatalf("launcher error missing %q: %v", want, launchErr)
				}
			}
		})
	})

	t.Run("drainCollectorPipelineWithOptions_fails_fast_on_non_retryable_scrape_errors", func(t *testing.T) {
		t.Run("oversized_metrics_response", func(t *testing.T) {
			origLimit := collectorMetricsScrapeLimit
			const testLimit = int64(256)
			collectorMetricsScrapeLimit = testLimit
			t.Cleanup(func() {
				collectorMetricsScrapeLimit = origLimit
			})

			var scrapeHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				scrapeHits.Add(1)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(strings.Repeat("a", int(testLimit+16))))
			}))
			t.Cleanup(srv.Close)

			client, transport := newCollectorMetricsHTTPClient()
			t.Cleanup(transport.CloseIdleConnections)

			doneCh := make(chan struct{})
			var waitErr error
			var diag diagredact.DiagSource

			start := time.Now()
			_, _, err := drainCollectorPipelineWithOptions(
				context.Background(), client, srv.Listener.Addr().String(),
				"logs", "bigquery", collectorMetricsSample{}, 10, 5*time.Second,
				doneCh, &waitErr, diag, 0, nil, collectorBatchWaitConfig{}, collectorDrainOptions{},
			)
			elapsed := time.Since(start)
			const wantZeroCounters = "(submitted=10, accounted=0, acked=0, rejected=0, quarantined=0, send_failed=0, queue_size=0, inflight=0)"
			if err == nil ||
				!strings.Contains(err.Error(), "non-retryable") ||
				!strings.Contains(err.Error(), wantZeroCounters) ||
				!strings.Contains(err.Error(), "exceeds maximum size of 256 bytes") {
				t.Fatalf("drain error = %v, want non-retryable %q and oversized metrics error", err, wantZeroCounters)
			}
			if got := scrapeHits.Load(); got != 1 {
				t.Fatalf("oversized metrics scrape hits = %d, want 1 (must fail fast)", got)
			}
			if elapsed >= time.Second {
				t.Fatalf("oversized metrics drain took %v, want fast fail < 1s", elapsed)
			}
		})

		for _, statusCode := range []int{http.StatusFound, http.StatusTemporaryRedirect} {
			t.Run(fmt.Sprintf("refused_%d_redirect", statusCode), func(t *testing.T) {
				var targetHits atomic.Int32
				targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					targetHits.Add(1)
					w.WriteHeader(http.StatusOK)
				}))
				t.Cleanup(targetSrv.Close)

				var scrapeHits atomic.Int32
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					scrapeHits.Add(1)
					http.Redirect(w, r, targetSrv.URL+r.URL.Path, statusCode)
				}))
				t.Cleanup(srv.Close)

				client, transport := newCollectorMetricsHTTPClient()
				t.Cleanup(transport.CloseIdleConnections)

				doneCh := make(chan struct{})
				var waitErr error
				var diag diagredact.DiagSource

				start := time.Now()
				_, _, err := drainCollectorPipelineWithOptions(
					context.Background(), client, srv.Listener.Addr().String(),
					"logs", "bigquery", collectorMetricsSample{}, 10, 5*time.Second,
					doneCh, &waitErr, diag, 0, nil, collectorBatchWaitConfig{}, collectorDrainOptions{},
				)
				elapsed := time.Since(start)
				wantStatus := fmt.Sprintf("unexpected status %d", statusCode)
				const wantZeroCounters = "(submitted=10, accounted=0, acked=0, rejected=0, quarantined=0, send_failed=0, queue_size=0, inflight=0)"
				if err == nil ||
					!strings.Contains(err.Error(), "non-retryable") ||
					!strings.Contains(err.Error(), wantZeroCounters) ||
					!strings.Contains(err.Error(), wantStatus) {
					t.Fatalf("drain(%d redirect) error = %v, want non-retryable %q and %q", statusCode, err, wantZeroCounters, wantStatus)
				}
				if got := scrapeHits.Load(); got != 1 {
					t.Fatalf("redirect metrics scrape hits = %d, want 1 (must fail fast)", got)
				}
				if got := targetHits.Load(); got != 0 {
					t.Fatalf("redirect target hits = %d, want 0", got)
				}
				if elapsed >= time.Second {
					t.Fatalf("redirect drain took %v, want fast fail < 1s", elapsed)
				}
			})
		}

		t.Run("transient_503_still_retries_until_drained", func(t *testing.T) {
			var scrapeHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				hit := scrapeHits.Add(1)
				if hit <= 2 {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(
					"otelcol_exporter_bigquery_acknowledged_rows{signal=\"logs\"} 10\n" +
						"otelcol_exporter_sent_log_records{exporter=\"bigquery\"} 10\n" +
						"otelcol_exporter_queue_size{exporter=\"bigquery\"} 0\n",
				))
			}))
			t.Cleanup(srv.Close)

			client, transport := newCollectorMetricsHTTPClient()
			t.Cleanup(transport.CloseIdleConnections)

			doneCh := make(chan struct{})
			var waitErr error
			var diag diagredact.DiagSource

			sample, _, err := drainCollectorPipelineWithOptions(
				context.Background(), client, srv.Listener.Addr().String(),
				"logs", "bigquery", collectorMetricsSample{}, 10, 5*time.Second,
				doneCh, &waitErr, diag, 0, nil, collectorBatchWaitConfig{}, collectorDrainOptions{},
			)
			if err != nil {
				t.Fatalf("drain(transient 503) unexpected error: %v", err)
			}
			if sample.Telemetry.AcknowledgedRows != 10 {
				t.Fatalf("acknowledged rows = %d, want 10", sample.Telemetry.AcknowledgedRows)
			}
			if got := scrapeHits.Load(); got < 4 {
				t.Fatalf("transient 503 scrape hits = %d, want >= 4", got)
			}
		})

		const drainedMetricsBody = "otelcol_exporter_bigquery_acknowledged_rows{signal=\"logs\"} 10\n" +
			"otelcol_exporter_sent_log_records{exporter=\"bigquery\"} 10\n" +
			"otelcol_exporter_queue_size{exporter=\"bigquery\"} 0\n"

		for _, tc := range []struct {
			name string
			fail func() (*http.Response, error)
		}{
			{
				name: "transient_transport_error_still_retries_until_drained",
				fail: func() (*http.Response, error) {
					return nil, errors.New("transient dial error")
				},
			},
			{
				name: "transient_body_read_error_still_retries_until_drained",
				fail: func() (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     make(http.Header),
						Body:       &testbenchErrReadCloser{err: errors.New("transient body read error")},
					}, nil
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var scrapeHits atomic.Int32
				client := &http.Client{
					Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
						if scrapeHits.Add(1) <= 2 {
							return tc.fail()
						}
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     make(http.Header),
							Body:       io.NopCloser(strings.NewReader(drainedMetricsBody)),
						}, nil
					}),
				}

				doneCh := make(chan struct{})
				var waitErr error
				var diag diagredact.DiagSource

				sample, _, err := drainCollectorPipelineWithOptions(
					context.Background(), client, "127.0.0.1:8888",
					"logs", "bigquery", collectorMetricsSample{}, 10, 5*time.Second,
					doneCh, &waitErr, diag, 0, nil, collectorBatchWaitConfig{}, collectorDrainOptions{},
				)
				if err != nil {
					t.Fatalf("drain(%s) unexpected error: %v", tc.name, err)
				}
				if sample.Telemetry.AcknowledgedRows != 10 {
					t.Fatalf("acknowledged rows = %d, want 10", sample.Telemetry.AcknowledgedRows)
				}
				if got := scrapeHits.Load(); got < 4 {
					t.Fatalf("%s scrape hits = %d, want >= 4", tc.name, got)
				}
			})
		}

		partialBaseline := collectorMetricsSample{
			Telemetry: TelemetrySnapshot{
				AcknowledgedRows: 10,
				RejectedRows:     2,
				QuarantinedRows:  5,
			},
			Sent:          12,
			HasSentMetric: true,
			SendFailed:    1,
		}
		const partialProgressMetricsBody = "otelcol_exporter_bigquery_acknowledged_rows{signal=\"logs\"} 22\n" +
			"otelcol_exporter_bigquery_rejected_rows{signal=\"logs\",reason=\"row_error\"} 5\n" +
			"otelcol_exporter_bigquery_quarantined_rows{signal=\"logs\"} 12\n" +
			"otelcol_exporter_send_failed_log_records{exporter=\"bigquery\"} 3\n" +
			"otelcol_exporter_sent_log_records{exporter=\"bigquery\"} 27\n" +
			"otelcol_exporter_queue_size{exporter=\"bigquery\"} 4\n" +
			"otelcol_exporter_bigquery_inflight_requests{signal=\"logs\"} 2\n"
		const wantPartialCounters = "(submitted=25, accounted=17, acked=12, rejected=3, quarantined=7, send_failed=2, queue_size=4, inflight=2)"

		t.Run("preserves_partial_progress_counters_on_refused_redirect", func(t *testing.T) {
			var targetHits atomic.Int32
			targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				targetHits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(targetSrv.Close)

			var scrapeHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if scrapeHits.Add(1) == 1 {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(partialProgressMetricsBody))
					return
				}
				http.Redirect(w, r, targetSrv.URL+r.URL.Path, http.StatusTemporaryRedirect)
			}))
			t.Cleanup(srv.Close)

			client, transport := newCollectorMetricsHTTPClient()
			t.Cleanup(transport.CloseIdleConnections)

			doneCh := make(chan struct{})
			var waitErr error
			var diag diagredact.DiagSource

			start := time.Now()
			sample, _, err := drainCollectorPipelineWithOptions(
				context.Background(), client, srv.Listener.Addr().String(),
				"logs", "bigquery", partialBaseline, 25, 5*time.Second,
				doneCh, &waitErr, diag, 0, nil, collectorBatchWaitConfig{}, collectorDrainOptions{},
			)
			elapsed := time.Since(start)
			if err == nil ||
				!isNonRetryableScrapeError(err) ||
				!strings.Contains(err.Error(), wantPartialCounters) ||
				!strings.Contains(err.Error(), "unexpected status 307") {
				t.Fatalf("drain(partial->307) error = %v, want non-retryable %q and status 307", err, wantPartialCounters)
			}
			if sample.Telemetry.AcknowledgedRows != 22 || sample.QueueSize != 4 || sample.InflightRequests != 2 {
				t.Fatalf("drain(partial->307) sample = (acked=%d, queue=%d, inflight=%d), want (22, 4, 2)",
					sample.Telemetry.AcknowledgedRows, sample.QueueSize, sample.InflightRequests)
			}
			if got := scrapeHits.Load(); got != 2 {
				t.Fatalf("drain(partial->307) hits = %d, want 2 (1 valid + 1 fast-fail)", got)
			}
			if got := targetHits.Load(); got != 0 {
				t.Fatalf("drain(partial->307) redirect target hits = %d, want 0", got)
			}
			if elapsed >= time.Second {
				t.Fatalf("drain(partial->307) took %v, want fast fail < 1s", elapsed)
			}
		})

		t.Run("preserves_partial_progress_counters_on_oversized_response", func(t *testing.T) {
			origLimit := collectorMetricsScrapeLimit
			const testLimit = int64(1024)
			collectorMetricsScrapeLimit = testLimit
			t.Cleanup(func() {
				collectorMetricsScrapeLimit = origLimit
			})

			var scrapeHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if scrapeHits.Add(1) == 1 {
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte(partialProgressMetricsBody))
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(strings.Repeat("a", int(testLimit+16))))
			}))
			t.Cleanup(srv.Close)

			client, transport := newCollectorMetricsHTTPClient()
			t.Cleanup(transport.CloseIdleConnections)

			doneCh := make(chan struct{})
			var waitErr error
			var diag diagredact.DiagSource

			start := time.Now()
			sample, _, err := drainCollectorPipelineWithOptions(
				context.Background(), client, srv.Listener.Addr().String(),
				"logs", "bigquery", partialBaseline, 25, 5*time.Second,
				doneCh, &waitErr, diag, 0, nil, collectorBatchWaitConfig{}, collectorDrainOptions{},
			)
			elapsed := time.Since(start)
			if err == nil ||
				!isNonRetryableScrapeError(err) ||
				!strings.Contains(err.Error(), wantPartialCounters) ||
				!strings.Contains(err.Error(), "exceeds maximum size of 1024 bytes") {
				t.Fatalf("drain(partial->oversized) error = %v, want non-retryable %q and oversized", err, wantPartialCounters)
			}
			if sample.Telemetry.AcknowledgedRows != 22 || sample.QueueSize != 4 || sample.InflightRequests != 2 {
				t.Fatalf("drain(partial->oversized) sample = (acked=%d, queue=%d, inflight=%d), want (22, 4, 2)",
					sample.Telemetry.AcknowledgedRows, sample.QueueSize, sample.InflightRequests)
			}
			if got := scrapeHits.Load(); got != 2 {
				t.Fatalf("drain(partial->oversized) hits = %d, want 2 (1 valid + 1 fast-fail)", got)
			}
			if elapsed >= time.Second {
				t.Fatalf("drain(partial->oversized) took %v, want fast fail < 1s", elapsed)
			}
		})

		t.Run("malformed_redirect_location_fails_fast_without_leaking_credentials", func(t *testing.T) {
			const (
				locUser   = "loc-secret-user"
				locPass   = "loc-secret-pass"
				locSecret = "loc-secret-token-4455"
				badLoc    = "https://" + locUser + ":" + locPass + "@evil.example:badport/" + locSecret
			)
			var scrapeHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				scrapeHits.Add(1)
				w.Header().Set("Location", badLoc)
				w.WriteHeader(http.StatusFound)
			}))
			t.Cleanup(srv.Close)

			client, transport := newCollectorMetricsHTTPClient()
			t.Cleanup(transport.CloseIdleConnections)

			doneCh := make(chan struct{})
			var waitErr error
			var diag diagredact.DiagSource

			start := time.Now()
			_, _, err := drainCollectorPipelineWithOptions(
				context.Background(), client, srv.Listener.Addr().String(),
				"logs", "bigquery", collectorMetricsSample{}, 10, 5*time.Second,
				doneCh, &waitErr, diag, 0, nil, collectorBatchWaitConfig{}, collectorDrainOptions{},
			)
			elapsed := time.Since(start)
			if err == nil ||
				!isNonRetryableScrapeError(err) ||
				!strings.Contains(err.Error(), "non-retryable") ||
				!strings.Contains(err.Error(), "refused redirect with invalid Location header") {
				t.Fatalf("drain(malformed Location) error = %v, want non-retryable invalid Location header", err)
			}
			var uerr *url.Error
			if errors.As(err, &uerr) {
				t.Fatalf("drain(malformed Location) = %v, must strip *url.Error", err)
			}
			for _, forbidden := range []string{locUser, locPass, locSecret, "evil.example", "https://"} {
				if strings.Contains(err.Error(), forbidden) {
					t.Fatalf("drain(malformed Location) leaked %q: %v", forbidden, err)
				}
			}
			if got := scrapeHits.Load(); got != 1 {
				t.Fatalf("drain(malformed Location) scrape hits = %d, want 1 (must fail fast)", got)
			}
			if elapsed >= time.Second {
				t.Fatalf("drain(malformed Location) took %v, want fast fail < 1s", elapsed)
			}

			// Invalid metrics URL build errors also strip *url.Error and omit the raw address.
			_, parseErr := scrapeCollectorMetrics(context.Background(), client, "secret-metrics-host\x7f:8888", "logs", "bigquery")
			if parseErr == nil || !strings.Contains(parseErr.Error(), "parse: invalid metrics URL") {
				t.Fatalf("scrapeCollectorMetrics(invalid URL) = %v, want 'parse: invalid metrics URL'", parseErr)
			}
			var parseURLErr *url.Error
			if errors.As(parseErr, &parseURLErr) || strings.Contains(parseErr.Error(), "secret-metrics-host") {
				t.Fatalf("scrapeCollectorMetrics(invalid URL) = %v, must strip *url.Error and host", parseErr)
			}
		})

		t.Run("drain_timeout_does_not_wrap_internal_scrape_deadline_exceeded", func(t *testing.T) {
			deadlineClient := &http.Client{
				Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
					return nil, context.DeadlineExceeded
				}),
			}
			doneCh := make(chan struct{})
			var waitErr error
			var diag diagredact.DiagSource

			_, _, err := drainCollectorPipelineWithOptions(
				context.Background(), deadlineClient, "127.0.0.1:8888",
				"logs", "bigquery", collectorMetricsSample{}, 10, 10*time.Millisecond,
				doneCh, &waitErr, diag, 0, nil, collectorBatchWaitConfig{}, collectorDrainOptions{},
			)
			if err == nil {
				t.Fatal("drain(internal scrape deadline) = nil, want timeout error")
			}
			if !strings.Contains(err.Error(), "timed out after 10ms") ||
				!strings.Contains(err.Error(), "last_scrape_err=") ||
				!strings.Contains(err.Error(), context.DeadlineExceeded.Error()) {
				t.Fatalf("drain(internal scrape deadline) = %v, want drain timeout with last_scrape_err text", err)
			}
			if errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("drain(internal scrape deadline) = %v, must not wrap context.DeadlineExceeded when caller ctx is live", err)
			}
		})
	})

	t.Run("scrapeCollectorMetricsWithRetry_respects_retryability", func(t *testing.T) {
		var redirectHits atomic.Int32
		redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			redirectHits.Add(1)
			http.Redirect(w, r, "http://127.0.0.1/other", http.StatusFound)
		}))
		t.Cleanup(redirectSrv.Close)

		client, transport := newCollectorMetricsHTTPClient()
		t.Cleanup(transport.CloseIdleConnections)

		_, err := scrapeCollectorMetricsWithRetry(
			context.Background(), client, redirectSrv.Listener.Addr().String(), "logs", "bigquery", 3,
		)
		if err == nil || !strings.Contains(err.Error(), "unexpected status 302") {
			t.Fatalf("scrapeCollectorMetricsWithRetry(302) error = %v, want unexpected status 302", err)
		}
		if got := redirectHits.Load(); got != 1 {
			t.Fatalf("scrapeCollectorMetricsWithRetry(302) hits = %d, want 1", got)
		}

		var transientHits atomic.Int32
		transientSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if transientHits.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("otelcol_exporter_sent_log_records{exporter=\"bigquery\"} 7\n"))
		}))
		t.Cleanup(transientSrv.Close)

		sample, err := scrapeCollectorMetricsWithRetry(
			context.Background(), client, transientSrv.Listener.Addr().String(), "logs", "bigquery", 3,
		)
		if err != nil {
			t.Fatalf("scrapeCollectorMetricsWithRetry(503->200) unexpected error: %v", err)
		}
		if sample.Sent != 7 || transientHits.Load() != 2 {
			t.Fatalf("sample.Sent=%d hits=%d, want 7 and 2", sample.Sent, transientHits.Load())
		}

		for _, tc := range []struct {
			name string
			fail func() (*http.Response, error)
		}{
			{
				name: "transport_error_retries_and_succeeds",
				fail: func() (*http.Response, error) {
					return nil, errors.New("transient dial error")
				},
			},
			{
				name: "body_read_error_retries_and_succeeds",
				fail: func() (*http.Response, error) {
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     make(http.Header),
						Body:       &testbenchErrReadCloser{err: errors.New("transient body read error")},
					}, nil
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var hits atomic.Int32
				rtClient := &http.Client{
					Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
						if hits.Add(1) == 1 {
							return tc.fail()
						}
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     make(http.Header),
							Body:       io.NopCloser(strings.NewReader("otelcol_exporter_sent_log_records{exporter=\"bigquery\"} 7\n")),
						}, nil
					}),
				}
				sample, err := scrapeCollectorMetricsWithRetry(
					context.Background(), rtClient, "127.0.0.1:8888", "logs", "bigquery", 3,
				)
				if err != nil {
					t.Fatalf("scrapeCollectorMetricsWithRetry(%s) unexpected error: %v", tc.name, err)
				}
				if sample.Sent != 7 || hits.Load() != 2 {
					t.Fatalf("%s: sample.Sent=%d hits=%d, want 7 and 2", tc.name, sample.Sent, hits.Load())
				}
			})
		}

		t.Run("status_classification_bounds", func(t *testing.T) {
			for _, tc := range []struct {
				status           int
				wantNonRetryable bool
			}{
				{status: http.StatusMultipleChoices, wantNonRetryable: true},
				{status: http.StatusMovedPermanently, wantNonRetryable: true},
				{status: http.StatusSeeOther, wantNonRetryable: true},
				{status: http.StatusPermanentRedirect, wantNonRetryable: true},
				{status: http.StatusBadRequest, wantNonRetryable: false},
				{status: http.StatusNotFound, wantNonRetryable: false},
				{status: http.StatusTooManyRequests, wantNonRetryable: false},
				{status: http.StatusInternalServerError, wantNonRetryable: false},
			} {
				statusClient := &http.Client{
					Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
						return &http.Response{
							StatusCode: tc.status,
							Header:     make(http.Header),
							Body:       io.NopCloser(strings.NewReader("")),
						}, nil
					}),
				}
				_, err := scrapeCollectorMetrics(context.Background(), statusClient, "127.0.0.1:8888", "logs", "bigquery")
				if err == nil {
					t.Fatalf("scrapeCollectorMetrics(%d) error = nil, want status error", tc.status)
				}
				if got := isNonRetryableScrapeError(err); got != tc.wantNonRetryable {
					t.Fatalf("isNonRetryableScrapeError(%d) = %v, want %v", tc.status, got, tc.wantNonRetryable)
				}
			}
		})
	})

	t.Run("runWarmRebaseline_fails_fast_on_non_retryable_scrape_errors", func(t *testing.T) {
		newWarmTestHandle := func(t *testing.T, readFDs func(int) (int, bool)) (*collectorRuntimeHandle, chan struct{}) {
			t.Helper()
			client, transport := newCollectorMetricsHTTPClient()
			t.Cleanup(transport.CloseIdleConnections)
			doneCh := make(chan struct{})
			h := &collectorRuntimeHandle{
				procCtx:            t.Context(),
				metricsHTTP:        client,
				signal:             "logs",
				exporterID:         "bigquery",
				generation:         1,
				pendingWarmGen:     1,
				fdBefore:           20,
				fdBeforeOK:         true,
				goroutinesBefore:   40,
				goroutinesBeforeOK: true,
				trafficCh:          make(chan struct{}, 1),
				readFDs:            readFDs,
			}
			return h, doneCh
		}

		launchWarm := func(t *testing.T, h *collectorRuntimeHandle, metricsAddr string, doneCh <-chan struct{}, waitCfg collectorBatchWaitConfig) {
			t.Helper()
			warmCtx, warmCancel := context.WithTimeout(t.Context(), 3*time.Second)
			stopIdleCh := make(chan struct{})
			h.warmCancel = warmCancel
			h.stopIdleCh = stopIdleCh
			h.warmWg.Add(1)
			t.Cleanup(func() {
				warmCancel()
				h.warmWg.Wait()
			})
			go h.runWarmRebaseline(
				warmCtx, warmCancel, stopIdleCh, 1, 12345, metricsAddr, doneCh,
				0, waitCfg, h.readFDs,
			)
		}

		assertBaselineUnavailable := func(t *testing.T, h *collectorRuntimeHandle) {
			t.Helper()
			h.mu.RLock()
			defer h.mu.RUnlock()
			if h.fdBeforeOK || !h.fdUnavailable || h.goroutinesBeforeOK || !h.goroutinesUnavailable || h.pendingWarmGen != 0 {
				t.Fatalf(
					"warm baseline state = (fdOK=%v fdUnavail=%v gOK=%v gUnavail=%v pending=%d), want (false, true, false, true, 0)",
					h.fdBeforeOK, h.fdUnavailable, h.goroutinesBeforeOK, h.goroutinesUnavailable, h.pendingWarmGen,
				)
			}
		}

		const quiescedActiveMetricsBody = "otelcol_exporter_bigquery_acknowledged_rows{exporter=\"bigquery\",signal=\"logs\"} 4\n" +
			"otelcol_exporter_queue_size{exporter=\"bigquery\"} 0\n" +
			"otelcol_exporter_bigquery_inflight_requests{exporter=\"bigquery\",signal=\"logs\"} 0\n" +
			"go_goroutines 55\n"

		t.Run("step3_refused_redirect_aborts_immediately", func(t *testing.T) {
			var targetHits atomic.Int32
			targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				targetHits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(targetSrv.Close)

			var scrapeHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				scrapeHits.Add(1)
				http.Redirect(w, r, targetSrv.URL+r.URL.Path, http.StatusTemporaryRedirect)
			}))
			t.Cleanup(srv.Close)

			h, doneCh := newWarmTestHandle(t, func(int) (int, bool) { return 28, true })
			h.postRestartBatches.Store(1)

			start := time.Now()
			launchWarm(t, h, srv.Listener.Addr().String(), doneCh, collectorBatchWaitConfig{batchProcTimeout: 1500 * time.Millisecond})
			h.warmWg.Wait()
			elapsed := time.Since(start)

			assertBaselineUnavailable(t, h)
			if got := scrapeHits.Load(); got != 1 {
				t.Fatalf("step3 redirect scrape hits = %d, want 1 (must fast-fail)", got)
			}
			if got := targetHits.Load(); got != 0 {
				t.Fatalf("step3 redirect target hits = %d, want 0", got)
			}
			if elapsed >= 500*time.Millisecond {
				t.Fatalf("step3 redirect warm re-baseline took %v, want fast fail < 500ms", elapsed)
			}
		})

		t.Run("step3_oversized_response_aborts_immediately", func(t *testing.T) {
			origLimit := collectorMetricsScrapeLimit
			const testLimit = int64(256)
			collectorMetricsScrapeLimit = testLimit
			t.Cleanup(func() {
				collectorMetricsScrapeLimit = origLimit
			})

			var scrapeHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				scrapeHits.Add(1)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(strings.Repeat("a", int(testLimit+16))))
			}))
			t.Cleanup(srv.Close)

			h, doneCh := newWarmTestHandle(t, func(int) (int, bool) { return 28, true })
			h.postRestartBatches.Store(1)

			start := time.Now()
			launchWarm(t, h, srv.Listener.Addr().String(), doneCh, collectorBatchWaitConfig{batchProcTimeout: 1500 * time.Millisecond})
			h.warmWg.Wait()
			elapsed := time.Since(start)

			assertBaselineUnavailable(t, h)
			if got := scrapeHits.Load(); got != 1 {
				t.Fatalf("step3 oversized scrape hits = %d, want 1 (must fast-fail)", got)
			}
			if elapsed >= 500*time.Millisecond {
				t.Fatalf("step3 oversized warm re-baseline took %v, want fast fail < 500ms", elapsed)
			}
		})

		t.Run("step3_transient_503_still_retries_and_updates_baseline", func(t *testing.T) {
			var scrapeHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if scrapeHits.Add(1) <= 2 {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, quiescedActiveMetricsBody)
			}))
			t.Cleanup(srv.Close)

			h, doneCh := newWarmTestHandle(t, func(int) (int, bool) { return 28, true })
			h.postRestartBatches.Store(1)

			launchWarm(t, h, srv.Listener.Addr().String(), doneCh, collectorBatchWaitConfig{batchProcTimeout: 1500 * time.Millisecond})
			h.warmWg.Wait()

			h.mu.RLock()
			gotFD, fdOK, fdUnavail := h.fdBefore, h.fdBeforeOK, h.fdUnavailable
			gotG, gOK, gUnavail := h.goroutinesBefore, h.goroutinesBeforeOK, h.goroutinesUnavailable
			h.mu.RUnlock()
			if gotFD != 28 || !fdOK || fdUnavail || gotG != 55 || !gOK || gUnavail {
				t.Fatalf("step3 transient 503 baseline = (fd=%d ok=%v unavail=%v g=%d ok=%v unavail=%v), want (28, true, false, 55, true, false)",
					gotFD, fdOK, fdUnavail, gotG, gOK, gUnavail)
			}
			if got := scrapeHits.Load(); got != 3 {
				t.Fatalf("step3 transient 503 scrape hits = %d, want 3", got)
			}
		})

		t.Run("step1_poll_refused_redirect_aborts_immediately", func(t *testing.T) {
			var targetHits atomic.Int32
			targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				targetHits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			t.Cleanup(targetSrv.Close)

			var scrapeHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				scrapeHits.Add(1)
				http.Redirect(w, r, targetSrv.URL+r.URL.Path, http.StatusTemporaryRedirect)
			}))
			t.Cleanup(srv.Close)

			h, doneCh := newWarmTestHandle(t, func(int) (int, bool) { return 31, true })
			// postRestartBatches stays 0 so runWarmRebaseline enters Step 1 poll loop.

			start := time.Now()
			launchWarm(t, h, srv.Listener.Addr().String(), doneCh, collectorBatchWaitConfig{batchProcTimeout: 1500 * time.Millisecond})
			h.warmWg.Wait()
			elapsed := time.Since(start)

			assertBaselineUnavailable(t, h)
			if got := scrapeHits.Load(); got != 1 {
				t.Fatalf("step1 redirect scrape hits = %d, want 1 (must fast-fail)", got)
			}
			if got := targetHits.Load(); got != 0 {
				t.Fatalf("step1 redirect target hits = %d, want 0", got)
			}
			if elapsed >= 500*time.Millisecond {
				t.Fatalf("step1 redirect warm re-baseline took %v, want fast fail < 500ms", elapsed)
			}
		})

		t.Run("step1_poll_oversized_response_aborts_immediately", func(t *testing.T) {
			origLimit := collectorMetricsScrapeLimit
			const testLimit = int64(256)
			collectorMetricsScrapeLimit = testLimit
			t.Cleanup(func() {
				collectorMetricsScrapeLimit = origLimit
			})

			var scrapeHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				scrapeHits.Add(1)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(strings.Repeat("a", int(testLimit+16))))
			}))
			t.Cleanup(srv.Close)

			h, doneCh := newWarmTestHandle(t, func(int) (int, bool) { return 31, true })

			start := time.Now()
			launchWarm(t, h, srv.Listener.Addr().String(), doneCh, collectorBatchWaitConfig{batchProcTimeout: 1500 * time.Millisecond})
			h.warmWg.Wait()
			elapsed := time.Since(start)

			assertBaselineUnavailable(t, h)
			if got := scrapeHits.Load(); got != 1 {
				t.Fatalf("step1 oversized scrape hits = %d, want 1 (must fast-fail)", got)
			}
			if elapsed >= 500*time.Millisecond {
				t.Fatalf("step1 oversized warm re-baseline took %v, want fast fail < 500ms", elapsed)
			}
		})

		t.Run("step1_poll_transient_503_recovers_on_subsequent_poll", func(t *testing.T) {
			var scrapeHits atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if scrapeHits.Add(1) == 1 {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, quiescedActiveMetricsBody)
			}))
			t.Cleanup(srv.Close)

			h, doneCh := newWarmTestHandle(t, func(int) (int, bool) { return 31, true })
			launchWarm(t, h, srv.Listener.Addr().String(), doneCh, collectorBatchWaitConfig{batchProcTimeout: 1500 * time.Millisecond})
			h.warmWg.Wait()

			h.mu.RLock()
			gotFD, fdOK, fdUnavail := h.fdBefore, h.fdBeforeOK, h.fdUnavailable
			gotG, gOK, gUnavail := h.goroutinesBefore, h.goroutinesBeforeOK, h.goroutinesUnavailable
			h.mu.RUnlock()
			if gotFD != 31 || !fdOK || fdUnavail || gotG != 55 || !gOK || gUnavail {
				t.Fatalf("step1 transient 503 baseline = (fd=%d ok=%v unavail=%v g=%d ok=%v unavail=%v), want (31, true, false, 55, true, false)",
					gotFD, fdOK, fdUnavail, gotG, gOK, gUnavail)
			}
			if got := scrapeHits.Load(); got < 3 {
				t.Fatalf("step1 transient 503 scrape hits = %d, want >= 3 (1x 503 + Step 1 active + Step 3 quiesced)", got)
			}
		})

		t.Run("step1_poll_canceled_during_non_retryable_scrape_preserves_baseline", func(t *testing.T) {
			h, doneCh := newWarmTestHandle(t, func(int) (int, bool) { return 31, true })
			warmCtx, warmCancel := context.WithTimeout(t.Context(), 3*time.Second)
			stopIdleCh := make(chan struct{})
			h.warmCancel = warmCancel
			h.stopIdleCh = stopIdleCh

			var scrapeHits atomic.Int32
			h.metricsHTTP = &http.Client{
				CheckRedirect: refuseCollectorRedirects,
				Transport: testbenchRoundTripFunc(func(*http.Request) (*http.Response, error) {
					scrapeHits.Add(1)
					warmCancel()
					return &http.Response{
						StatusCode: http.StatusTemporaryRedirect,
						Header:     http.Header{"Location": []string{"http://127.0.0.1/other"}},
						Body:       io.NopCloser(strings.NewReader("")),
					}, nil
				}),
			}

			h.warmWg.Add(1)
			t.Cleanup(func() {
				warmCancel()
				h.warmWg.Wait()
			})
			go h.runWarmRebaseline(
				warmCtx, warmCancel, stopIdleCh, 1, 12345, "127.0.0.1:8888", doneCh,
				0, collectorBatchWaitConfig{batchProcTimeout: 1500 * time.Millisecond}, h.readFDs,
			)
			h.warmWg.Wait()

			if got := scrapeHits.Load(); got != 1 {
				t.Fatalf("step1 canceled non-retryable scrape hits = %d, want 1", got)
			}
			h.mu.RLock()
			fdBefore, fdOK, fdUnavail := h.fdBefore, h.fdBeforeOK, h.fdUnavailable
			gBefore, gOK, gUnavail := h.goroutinesBefore, h.goroutinesBeforeOK, h.goroutinesUnavailable
			pending := h.pendingWarmGen
			h.mu.RUnlock()
			if fdBefore != 20 || !fdOK || fdUnavail || gBefore != 40 || !gOK || gUnavail || pending != 0 {
				t.Fatalf(
					"baseline state after canceled non-retryable scrape = (fd=%d ok=%v unavail=%v g=%d ok=%v unavail=%v pending=%d), want preserved (20, true, false, 40, true, false, 0)",
					fdBefore, fdOK, fdUnavail, gBefore, gOK, gUnavail, pending,
				)
			}
		})
	})
}
