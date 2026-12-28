// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/collector/config/configopaque"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	bigqueryapi "google.golang.org/api/bigquery/v2"
	"google.golang.org/api/option"
	"google.golang.org/protobuf/reflect/protoreflect"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/offload"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/redact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

func TestRunnerConfigNormalizeRejectsUnsupportedCombinations(t *testing.T) {
	tests := []struct {
		name    string
		cfg     RunnerConfig
		wantSub string
	}{
		{
			name: "offload_dir in collector mode",
			cfg: RunnerConfig{
				Mode:         ModeCollector,
				CollectorBin: os.Args[0],
				OffloadDir:   t.TempDir(),
			},
			wantSub: `offload_dir is not supported in mode "collector"`,
		},
		{
			name: "offload_gcs_bucket in collector mode without allow live",
			cfg: RunnerConfig{
				Mode:             ModeCollector,
				CollectorBin:     os.Args[0],
				OffloadGCSBucket: "my-bucket",
			},
			wantSub: `offload_gcs_bucket in mode "collector" requires --collector-allow-live`,
		},
		{
			name: "simulate_ack_delay in live mode",
			cfg: RunnerConfig{
				Mode:             ModeLive,
				ProjectID:        "my-proj",
				DatasetID:        "my_ds",
				SimulateAckDelay: 10 * time.Millisecond,
			},
			wantSub: "simulate_ack_delay and simulate_throttle_every are supported only against bqfake",
		},
		{
			name: "simulate_throttle_every in collector allow live mode",
			cfg: RunnerConfig{
				Mode:                  ModeCollector,
				CollectorBin:          os.Args[0],
				CollectorAllowLive:    true,
				ProjectID:             "my-proj",
				DatasetID:             "my_ds",
				SimulateThrottleEvery: 2,
			},
			wantSub: "simulate_ack_delay and simulate_throttle_every are supported only against bqfake",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			err := cfg.Normalize()
			if err == nil {
				t.Fatalf("Normalize() succeeded, want error containing %q", tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Fatalf("Normalize() error = %q, want substring %q", err.Error(), tc.wantSub)
			}
		})
	}
}

func TestFormatMarkdownPeakRSSUnavailable(t *testing.T) {
	t.Parallel()
	report := &BenchmarkReport{
		Config:    RunnerConfig{Mode: ModeBQFake, WorkloadProfile: WorkloadProfileGenAIMixed},
		GoVersion: "go1.25",
		GOOS:      "linux",
		GOARCH:    "amd64",
		NumCPU:    4,
		Results: []SignalResult{
			{
				Signal: "logs",
				Memory: MemorySummary{PeakRSSMB: 0, PeakRSSUnavailable: true},
			},
			{
				Signal: "traces",
				Memory: MemorySummary{PeakRSSMB: 128.4, PeakRSSUnavailable: false},
			},
		},
	}

	md := FormatMarkdown(report)
	if !strings.Contains(md, "| unavailable |") {
		t.Fatalf("FormatMarkdown missing '| unavailable |' cell:\n%s", md)
	}
	if !strings.Contains(md, "| 128.4 |") {
		t.Fatalf("FormatMarkdown missing '| 128.4 |' cell:\n%s", md)
	}
}

func TestCollectorModeDefaultWorkloadAndSignalsAlignment(t *testing.T) {
	cfg := RunnerConfig{
		Mode:         ModeCollector,
		CollectorBin: os.Args[0],
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize() unexpected error: %v", err)
	}
	if cfg.CollectorConfig != "example/otel-collector-high-volume-logs.yaml" {
		t.Fatalf("CollectorConfig = %q, want default logs config", cfg.CollectorConfig)
	}
	if cfg.WorkloadProfile != WorkloadProfileAccessLogs {
		t.Fatalf("WorkloadProfile = %q, want %q", cfg.WorkloadProfile, WorkloadProfileAccessLogs)
	}
	if len(cfg.Signals) != 1 || cfg.Signals[0] != "logs" {
		t.Fatalf("Signals = %v, want [logs]", cfg.Signals)
	}
	if cfg.ResourceAttrs != DefaultAccessLogsResourceAttrs {
		t.Fatalf("ResourceAttrs = %d, want %d", cfg.ResourceAttrs, DefaultAccessLogsResourceAttrs)
	}

	cfgExplicitTraces := RunnerConfig{
		Mode:         ModeCollector,
		CollectorBin: os.Args[0],
		Signals:      []string{"traces"},
	}
	if err := cfgExplicitTraces.Normalize(); err != nil {
		t.Fatalf("Normalize(explicit traces) unexpected error: %v", err)
	}
	if cfgExplicitTraces.WorkloadProfile != WorkloadProfileGenAIMixed {
		t.Fatalf("explicit traces WorkloadProfile = %q, want %q", cfgExplicitTraces.WorkloadProfile, WorkloadProfileGenAIMixed)
	}

	cfgCustomCollector := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    os.Args[0],
		CollectorConfig: "custom/collector.yaml",
	}
	if err := cfgCustomCollector.Normalize(); err != nil {
		t.Fatalf("Normalize(custom config) unexpected error: %v", err)
	}
	if cfgCustomCollector.WorkloadProfile != WorkloadProfileGenAIMixed {
		t.Fatalf("custom config WorkloadProfile = %q, want %q", cfgCustomCollector.WorkloadProfile, WorkloadProfileGenAIMixed)
	}
	if len(cfgCustomCollector.Signals) != 1 || cfgCustomCollector.Signals[0] != "traces" {
		t.Fatalf("custom config Signals = %v, want [traces]", cfgCustomCollector.Signals)
	}
}

func TestFormatMarkdownUnavailableMetricsAndDrainWarning(t *testing.T) {
	t.Parallel()
	report := &BenchmarkReport{
		Config:    RunnerConfig{Mode: ModeCollector, WorkloadProfile: WorkloadProfileAccessLogs},
		GoVersion: "go1.25",
		GOOS:      "darwin",
		GOARCH:    "arm64",
		NumCPU:    8,
		Results: []SignalResult{
			{
				Signal:                 "logs",
				StreamPoolSize:         4,
				BytesPerRowUnavailable: true,
				IncompleteDrain:        true,
				DrainWarning:           "acknowledged 900 of 1000 rows before drain timeout",
				Memory: MemorySummary{
					CPUUnavailable:     true,
					PeakRSSUnavailable: true,
				},
				ByteLayers: &ByteLayersSummary{
					SourceContentBytesPerRow: 180.0,
					OTLPBytesPerRow:          310.0,
					ProtoRowsBytesPerRow:     0,
				},
			},
			{
				Signal:          "traces",
				StreamPoolSize:  4,
				IncompleteDrain: true,
			},
		},
	}

	md := FormatMarkdown(report)
	if !strings.Contains(md, "| `logs` | 4 | `false` | `false` | 0 | 0.0 | unavailable | unavailable | 0.00 | 0.00 | 0.00 | unavailable | 0.00 | unavailable |") {
		t.Fatalf("FormatMarkdown missing unavailable row cells:\n%s", md)
	}
	if !strings.Contains(md, "| `logs` | 180.0 | 310.0 | unavailable | - | - | - | - | - |") {
		t.Fatalf("FormatMarkdown missing unavailable 5-layer ProtoRows cells:\n%s", md)
	}
	if !strings.Contains(md, "> **Incomplete Drain Warning (`logs`)**: acknowledged 900 of 1000 rows before drain timeout") {
		t.Fatalf("FormatMarkdown missing custom Incomplete Drain Warning for logs:\n%s", md)
	}
	if !strings.Contains(md, "> **Incomplete Drain Warning (`traces`)**: collector pipeline drain did not complete cleanly") {
		t.Fatalf("FormatMarkdown missing default Incomplete Drain Warning for traces:\n%s", md)
	}
}

func TestCheckSignalResultLosslessUniqueAndReplayAccounting(t *testing.T) {
	t.Parallel()
	cfg := RunnerConfig{AllowPartialFailures: false}

	// 1. UniqueDeliveryVerified=true fails closed when DeliveredRows < RecordsSubmitted
	// even if retry/replay inflated AcknowledgedRows >= RecordsSubmitted.
	resDup := SignalResult{
		BatchesAttempted:       2,
		BatchesSucceeded:       2,
		RecordsSubmitted:       100,
		DeliveredRows:          80,
		UniqueDeliveryVerified: true,
		Latency:                LatencySummary{Samples: 2},
		Telemetry: TelemetrySnapshot{
			AcknowledgedRows: 120,
			ReplayedRows:     40,
		},
	}
	err := checkSignalResultLossless(cfg, "logs", resDup, nil)
	if err == nil || !strings.Contains(err.Error(), "delivered=80") || !strings.Contains(err.Error(), "unique_delivery_verified=true") {
		t.Fatalf("checkSignalResultLossless(unique shortfall) = %v, want error mentioning delivered=80 and unique_delivery_verified=true", err)
	}

	// 2. UniqueDeliveryVerified=true passes when all submitted rows are uniquely delivered,
	// fault simulation is enabled, AND observed uncertain-commit fault counters explain ReplayedRows;
	// zero observed retries/faults or unexplained replays fail closed even with SimulateThrottleEvery > 0.
	resUniqueNoObservedFault := resDup
	resUniqueNoObservedFault.DeliveredRows = 100
	cfgFaultSim := RunnerConfig{AllowPartialFailures: false, SimulateThrottleEvery: 2}
	if err := checkSignalResultLossless(cfgFaultSim, "logs", resUniqueNoObservedFault, nil); err == nil || !strings.Contains(err.Error(), "replayed=40") {
		t.Fatalf("checkSignalResultLossless(faultSim=true, retries=0, uncertain=0) = %v, want failure citing replayed=40", err)
	}

	resUniqueOK := resUniqueNoObservedFault
	resUniqueOK.ObservedUncertainCommitFaults = 1
	resUniqueOK.ObservedUncertainCommitRows = 40
	resUniqueOK.Telemetry.Retries = 1
	if err := checkSignalResultLossless(cfgFaultSim, "logs", resUniqueOK, nil); err != nil {
		t.Fatalf("checkSignalResultLossless(faultSim=true, observed uncertain=1/40, unique delivered=100) unexpected error: %v", err)
	}

	resExceedsObserved := resUniqueOK
	resExceedsObserved.ObservedUncertainCommitRows = 20
	if err := checkSignalResultLossless(cfgFaultSim, "logs", resExceedsObserved, nil); err == nil || !strings.Contains(err.Error(), "replayed=40") {
		t.Fatalf("checkSignalResultLossless(replayed=40 > observed_uncertain_rows=20) = %v, want failure citing replayed=40", err)
	}

	resUnexplained := resUniqueOK
	resUnexplained.UnexplainedReplayRows = 1
	if err := checkSignalResultLossless(cfgFaultSim, "logs", resUnexplained, nil); err == nil || !strings.Contains(err.Error(), "unexplained_replays=1") {
		t.Fatalf("checkSignalResultLossless(unexplained_replays=1) = %v, want failure citing unexplained_replays=1", err)
	}

	// 2b. Without fault simulation enabled, strict runs fail closed on any ReplayedRows > 0
	// even when UniqueDeliveryVerified=true and DeliveredRows == RecordsSubmitted.
	err = checkSignalResultLossless(cfg, "logs", resUniqueOK, nil)
	if err == nil || !strings.Contains(err.Error(), "replayed=40") {
		t.Fatalf("checkSignalResultLossless(faultSim=false, replayed=40) = %v, want error mentioning replayed=40", err)
	}

	// 3. UniqueDeliveryVerified=false fails closed when ReplayedRows > 0.
	resUnverifiedReplay := SignalResult{
		BatchesAttempted:       2,
		BatchesSucceeded:       2,
		RecordsSubmitted:       100,
		UniqueDeliveryVerified: false,
		Latency:                LatencySummary{Samples: 2},
		Telemetry: TelemetrySnapshot{
			AcknowledgedRows: 120,
			ReplayedRows:     20,
		},
	}
	err = checkSignalResultLossless(cfg, "logs", resUnverifiedReplay, nil)
	if err == nil || !strings.Contains(err.Error(), "replayed=20") || !strings.Contains(err.Error(), "unique_delivery_verified=false") {
		t.Fatalf("checkSignalResultLossless(unverified replay) = %v, want error mentioning replayed=20 and unique_delivery_verified=false", err)
	}
}

func TestGeneratorAllSevenFrameworksAndMCP(t *testing.T) {
	t.Parallel()
	// Verify DefaultFrameworks matches testdata/otlp/manifest.yaml and fixture
	// scope/service conventions 1-to-1 so any mutation to ScopeName/ServiceName fails.
	wantFrameworks := map[string]FrameworkSpec{
		"google_adk": {
			Framework:     "google_adk",
			System:        "gcp.vertex.agent",
			Model:         "gemini-2.5-pro",
			ResponseModel: "gemini-2.5-pro-001",
			AgentName:     "weather_coordinator",
			AgentID:       "agent-adk-01",
			ToolName:      "get_forecast",
			ScopeName:     "gcp.vertex.agent",
			ScopeVer:      "2.6.3",
			ServiceName:   "adk-weather-agent",
			ServiceVer:    "2.6.3",
		},
		"langgraph": {
			Framework:     "langgraph",
			System:        "langsmith",
			Model:         "gpt-4o",
			ResponseModel: "gpt-4o",
			AgentName:     "research_supervisor",
			AgentID:       "agent-lg-01",
			ToolName:      "vector_store_lookup",
			ScopeName:     "langsmith.otel",
			ScopeVer:      "0.10.18",
			ServiceName:   "langgraph-research-graph",
			ServiceVer:    "1.2.0",
		},
		"openai_agents": {
			Framework:     "openai_agents",
			Provider:      "openai",
			Model:         "gpt-4o",
			ResponseModel: "gpt-4o-2024-08-06",
			AgentName:     "billing_triage",
			AgentID:       "agent-oai-01",
			ToolName:      "fetch_customer_ledger",
			ScopeName:     "opentelemetry.instrumentation.openai_agents",
			ScopeVer:      "1.0b0",
			ServiceName:   "openai-triage-agent",
			ServiceVer:    "0.20.0",
		},
		"anthropic_agent_sdk": {
			Framework:     "anthropic_agent_sdk",
			System:        "anthropic",
			Model:         "anthropic-v4-default",
			ResponseModel: "anthropic-v4-default-20260514",
			AgentName:     "code-assistant",
			AgentID:       "agent-anth-01",
			ToolName:      "sandbox_bash_exec",
			ScopeName:     "com.anthropic.agent.sdk",
			ScopeVer:      "2.1.229",
			ServiceName:   "anthropic-agent-cli",
			ServiceVer:    "2.1.229",
		},
		"crewai": {
			Framework:     "crewai",
			Model:         "gpt-4o-mini",
			ResponseModel: "gpt-4o-mini",
			AgentName:     "crew_financial_analyst",
			AgentID:       "agent-crew-01",
			ToolName:      "sec_filing_extractor",
			ScopeName:     "openinference.instrumentation.crewai",
			ScopeVer:      "1.1.12",
			ServiceName:   "crewai-analyst-crew",
			ServiceVer:    "1.15.15",
		},
		"aws_bedrock": {
			Framework:     "aws_bedrock",
			System:        "aws.bedrock",
			Model:         "amazon.nova-pro-v1:0",
			ResponseModel: "amazon.nova-pro-v1:0",
			AgentName:     "bedrock_router",
			AgentID:       "agent-bdrk-01",
			ToolName:      "retrieve_and_generate",
			ScopeName:     "opentelemetry.instrumentation.botocore.bedrock-runtime",
			ScopeVer:      "0.65b0",
			ServiceName:   "bedrock-converse-worker",
			ServiceVer:    "0.65b0",
		},
		"microsoft_agent_framework": {
			Framework:     "microsoft_agent_framework",
			Provider:      "microsoft.agent_framework",
			Model:         "gpt-4o",
			ResponseModel: "gpt-4o",
			AgentName:     "support_orchestrator",
			AgentID:       "maf-agent-09",
			ToolName:      "graph_calendar_query",
			ScopeName:     "agent_framework.observability",
			ScopeVer:      "1.12.0",
			ServiceName:   "maf-orchestrator",
			ServiceVer:    "1.12.0",
		},
	}
	gotFrameworks := DefaultFrameworks()
	if len(gotFrameworks) != 7 {
		t.Fatalf("len(DefaultFrameworks()) = %d, want 7", len(gotFrameworks))
	}
	for _, fw := range gotFrameworks {
		want, ok := wantFrameworks[fw.Framework]
		if !ok {
			t.Fatalf("unexpected framework %q", fw.Framework)
		}
		if fw != want {
			t.Fatalf("DefaultFrameworks()[%q] = %+v, want %+v", fw.Framework, fw, want)
		}
	}

	genCfg := GeneratorConfig{
		PayloadBytes:   8192,
		PlantSecrets:   true,
		UniquePayloads: true,
		Seed:           7,
		BaseTime:       time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC),
	}
	gen := NewGenerator(genCfg)
	gen2 := NewGenerator(genCfg)

	// 28 spans = 7 frameworks * 4-span tree (invoke_agent, chat, execute_tool, mcp).
	td := gen.TracesBatch(28)
	td2 := gen2.TracesBatch(28)
	if got := td.SpanCount(); got != 28 {
		t.Fatalf("TracesBatch(28) SpanCount = %d, want 28", got)
	}
	traceBytes1, err := (&ptrace.ProtoMarshaler{}).MarshalTraces(td)
	if err != nil {
		t.Fatalf("MarshalTraces(td) error: %v", err)
	}
	traceBytes2, err := (&ptrace.ProtoMarshaler{}).MarshalTraces(td2)
	if err != nil {
		t.Fatalf("MarshalTraces(td2) error: %v", err)
	}
	if !bytes.Equal(traceBytes1, traceBytes2) {
		t.Fatal("TracesBatch protobuf bytes differ across two fresh NewGenerator instances with identical config")
	}

	seenFrameworks := make(map[string]bool)
	seenOps := make(map[string]int)
	seenOpenInferenceKinds := make(map[string]int)
	seenMCP := make(map[string]bool)
	spanServiceByPair := make(map[string]string)
	var secretSpans int

	rss := td.ResourceSpans()
	for i := 0; i < rss.Len(); i++ {
		rs := rss.At(i)
		fwAttr, ok := rs.Resource().Attributes().Get("gen_ai.framework")
		if !ok {
			t.Fatalf("resource %d missing gen_ai.framework", i)
		}
		fwName := fwAttr.Str()
		seenFrameworks[fwName] = true
		wantFW := wantFrameworks[fwName]

		svcAttr, _ := rs.Resource().Attributes().Get("service.name")
		if svcAttr.Str() != wantFW.ServiceName {
			t.Fatalf("framework %s resource service.name = %q, want %q", fwName, svcAttr.Str(), wantFW.ServiceName)
		}
		sss := rs.ScopeSpans()
		for j := 0; j < sss.Len(); j++ {
			scope := sss.At(j).Scope()
			if scope.Name() != wantFW.ScopeName || scope.Version() != wantFW.ScopeVer {
				t.Fatalf("framework %s scope = (%q, %q), want (%q, %q)",
					fwName, scope.Name(), scope.Version(), wantFW.ScopeName, wantFW.ScopeVer)
			}
			spans := sss.At(j).Spans()
			for k := 0; k < spans.Len(); k++ {
				sp := spans.At(k)
				pairKey := sp.TraceID().String() + "/" + sp.SpanID().String()
				spanServiceByPair[pairKey] = svcAttr.Str()

				if op, ok := sp.Attributes().Get("gen_ai.operation.name"); ok {
					seenOps[op.Str()]++
				}
				if oiKind, ok := sp.Attributes().Get("openinference.span.kind"); ok {
					seenOpenInferenceKinds[oiKind.Str()]++
					if fwName != "crewai" {
						t.Errorf("unexpected openinference.span.kind on framework %s", fwName)
					}
					if _, hasGenAIOp := sp.Attributes().Get("gen_ai.operation.name"); hasGenAIOp {
						t.Errorf("CrewAI OpenInference span (%s) should not carry gen_ai.operation.name", oiKind.Str())
					}
				}
				if fwName == "google_adk" {
					for _, adkKey := range []string{
						"gcp.vertex.agent.invocation_id",
						"gcp.vertex.agent.session_id",
						"gcp.vertex.agent.event_id",
						"user.id",
					} {
						if v, ok := sp.Attributes().Get(adkKey); !ok || v.Str() == "" {
							t.Errorf("google_adk span missing %s", adkKey)
						}
					}
				}
				if fwName == "langgraph" {
					if v, ok := sp.Attributes().Get("langsmith.metadata.graph_node"); !ok || v.Str() == "" {
						t.Error("langgraph span missing langsmith.metadata.graph_node")
					}
				}
				if mcpMethod, ok := sp.Attributes().Get("mcp.method.name"); ok {
					m := mcpMethod.Str()
					seenMCP[m] = true
					if _, ok := sp.Attributes().Get("server.address"); !ok {
						t.Errorf("MCP span (%s) missing server.address", m)
					}
					if _, ok := sp.Attributes().Get("jsonrpc.request.id"); !ok {
						t.Errorf("MCP span (%s) missing jsonrpc.request.id", m)
					}
					switch m {
					case "tools/call":
						if _, ok := sp.Attributes().Get("gen_ai.tool.name"); !ok {
							t.Error("MCP tools/call span missing gen_ai.tool.name")
						}
						if callID, ok := sp.Attributes().Get("gen_ai.tool.call.id"); !ok || callID.Str() == "" {
							t.Error("MCP tools/call span missing non-empty gen_ai.tool.call.id")
						}
					case "resources/read":
						if _, ok := sp.Attributes().Get("mcp.resource.uri"); !ok {
							t.Error("MCP resources/read span missing mcp.resource.uri")
						}
					case "prompts/get":
						if _, ok := sp.Attributes().Get("gen_ai.prompt.name"); !ok {
							t.Error("MCP prompts/get span missing gen_ai.prompt.name")
						}
					}
				}
				if _, ok := sp.Attributes().Get("client.api_key"); ok {
					secretSpans++
				}
				for _, payloadKey := range []string{"gen_ai.input.messages", "gen_ai.output.messages", "gen_ai.tool.call.result", "mcp.payload.content", "input.value", "output.value"} {
					if msg, ok := sp.Attributes().Get(payloadKey); ok {
						if len(msg.Str()) != 8192 {
							t.Fatalf("%s len = %d, want 8192", payloadKey, len(msg.Str()))
						}
						if !json.Valid([]byte(msg.Str())) {
							t.Fatalf("%s is not valid JSON: %.120s", payloadKey, msg.Str())
						}
					}
				}
			}
		}
	}

	if len(seenFrameworks) != 7 {
		t.Fatalf("seenFrameworks = %d (%v), want all 7 frameworks", len(seenFrameworks), seenFrameworks)
	}
	if seenOps["invoke_agent"] != 6 || seenOps["chat"] != 6 || seenOps["execute_tool"] != 12 {
		t.Fatalf("unexpected gen_ai.operation.name counts across 6 GenAI frameworks: %v, want invoke_agent=6, chat=6, execute_tool=12", seenOps)
	}
	if seenOpenInferenceKinds["AGENT"] != 1 || seenOpenInferenceKinds["LLM"] != 1 || seenOpenInferenceKinds["TOOL"] != 2 {
		t.Fatalf("unexpected CrewAI OpenInference span kinds: %v, want AGENT=1, LLM=1, TOOL=2", seenOpenInferenceKinds)
	}
	for _, wantMethod := range []string{"tools/call", "resources/read", "prompts/get"} {
		if !seenMCP[wantMethod] {
			t.Fatalf("missing MCP method %q in %v", wantMethod, seenMCP)
		}
	}
	if secretSpans == 0 {
		t.Fatal("expected planted secret attributes when PlantSecrets=true")
	}

	ld := gen.LogsBatch(28)
	ld2 := gen2.LogsBatch(28)
	if got := ld.LogRecordCount(); got != 28 {
		t.Fatalf("LogsBatch(28) LogRecordCount = %d, want 28", got)
	}
	logBytes1, err := (&plog.ProtoMarshaler{}).MarshalLogs(ld)
	if err != nil {
		t.Fatalf("MarshalLogs(ld) error: %v", err)
	}
	logBytes2, err := (&plog.ProtoMarshaler{}).MarshalLogs(ld2)
	if err != nil {
		t.Fatalf("MarshalLogs(ld2) error: %v", err)
	}
	if !bytes.Equal(logBytes1, logBytes2) {
		t.Fatal("LogsBatch protobuf bytes differ across two fresh NewGenerator instances with identical config")
	}
	for i := 0; i < ld.ResourceLogs().Len(); i++ {
		rl := ld.ResourceLogs().At(i)
		svc, _ := rl.Resource().Attributes().Get("service.name")
		fwAttr, _ := rl.Resource().Attributes().Get("gen_ai.framework")
		sls := rl.ScopeLogs()
		for j := 0; j < sls.Len(); j++ {
			lrs := sls.At(j).LogRecords()
			for k := 0; k < lrs.Len(); k++ {
				lr := lrs.At(k)
				key := lr.TraceID().String() + "/" + lr.SpanID().String()
				wantSvc, ok := spanServiceByPair[key]
				if !ok {
					t.Fatalf("log record correlated pair %s not found in emitted TracesBatch(28)", key)
				}
				if svc.Str() != wantSvc {
					t.Fatalf("log record pair %s service.name = %q, want %q (matching span service.name)", key, svc.Str(), wantSvc)
				}
				if fwAttr.Str() == "google_adk" {
					for _, adkKey := range []string{
						"gcp.vertex.agent.invocation_id",
						"gcp.vertex.agent.session_id",
						"gcp.vertex.agent.event_id",
						"user.id",
					} {
						if v, ok := lr.Attributes().Get(adkKey); !ok || v.Str() == "" {
							t.Errorf("google_adk log missing %s", adkKey)
						}
					}
				}
			}
		}
	}

	md := gen.MetricsBatch(28)
	md2 := gen2.MetricsBatch(28)
	if got := md.DataPointCount(); got != 28 {
		t.Fatalf("MetricsBatch(28) DataPointCount = %d, want 28", got)
	}
	metricBytes1, err := (&pmetric.ProtoMarshaler{}).MarshalMetrics(md)
	if err != nil {
		t.Fatalf("MarshalMetrics(md) error: %v", err)
	}
	metricBytes2, err := (&pmetric.ProtoMarshaler{}).MarshalMetrics(md2)
	if err != nil {
		t.Fatalf("MarshalMetrics(md2) error: %v", err)
	}
	if !bytes.Equal(metricBytes1, metricBytes2) {
		t.Fatal("MetricsBatch protobuf bytes differ across two fresh NewGenerator instances with identical config")
	}

	seenMetricNames := make(map[string]int)
	for i := 0; i < md.ResourceMetrics().Len(); i++ {
		rm := md.ResourceMetrics().At(i)
		svc, _ := rm.Resource().Attributes().Get("service.name")
		sms := rm.ScopeMetrics()
		for j := 0; j < sms.Len(); j++ {
			ms := sms.At(j).Metrics()
			for k := 0; k < ms.Len(); k++ {
				m := ms.At(k)
				seenMetricNames[m.Name()] += m.Histogram().DataPoints().Len()
				dps := m.Histogram().DataPoints()
				for d := 0; d < dps.Len(); d++ {
					dp := dps.At(d)
					bounds := dp.ExplicitBounds().AsRaw()
					buckets := dp.BucketCounts().AsRaw()
					if len(buckets) != len(bounds)+1 {
						t.Fatalf("metric %s dp[%d] len(buckets)=%d, want len(bounds)+1=%d", m.Name(), d, len(buckets), len(bounds)+1)
					}
					var bucketSum uint64
					firstNonEmpty, lastNonEmpty := -1, -1
					for bIdx, c := range buckets {
						bucketSum += c
						if c > 0 {
							if firstNonEmpty == -1 {
								firstNonEmpty = bIdx
							}
							lastNonEmpty = bIdx
						}
					}
					if bucketSum != dp.Count() {
						t.Fatalf("metric %s dp[%d] sum(buckets)=%d, want Count=%d", m.Name(), d, bucketSum, dp.Count())
					}
					if !dp.HasMin() || !dp.HasMax() || dp.Min() > dp.Max() {
						t.Fatalf("metric %s dp[%d] invalid min/max: hasMin=%t hasMax=%t min=%v max=%v",
							m.Name(), d, dp.HasMin(), dp.HasMax(), dp.Min(), dp.Max())
					}
					if firstNonEmpty < 0 || lastNonEmpty < 0 {
						t.Fatalf("metric %s dp[%d] has 0 non-empty buckets", m.Name(), d)
					}
					if firstNonEmpty > 0 && dp.Min() <= bounds[firstNonEmpty-1] {
						t.Fatalf("metric %s dp[%d] Min=%v <= lower bound %v of first non-empty bucket %d",
							m.Name(), d, dp.Min(), bounds[firstNonEmpty-1], firstNonEmpty)
					}
					if firstNonEmpty < len(bounds) && dp.Min() > bounds[firstNonEmpty] {
						t.Fatalf("metric %s dp[%d] Min=%v > upper bound %v of first non-empty bucket %d",
							m.Name(), d, dp.Min(), bounds[firstNonEmpty], firstNonEmpty)
					}
					if lastNonEmpty > 0 && dp.Max() <= bounds[lastNonEmpty-1] {
						t.Fatalf("metric %s dp[%d] Max=%v <= lower bound %v of last non-empty bucket %d",
							m.Name(), d, dp.Max(), bounds[lastNonEmpty-1], lastNonEmpty)
					}
					if lastNonEmpty < len(bounds) && dp.Max() > bounds[lastNonEmpty] {
						t.Fatalf("metric %s dp[%d] Max=%v > upper bound %v of last non-empty bucket %d",
							m.Name(), d, dp.Max(), bounds[lastNonEmpty], lastNonEmpty)
					}
					var impliedMinSum, impliedMaxSum float64
					for bIdx, c := range buckets {
						if c == 0 {
							continue
						}
						lo := dp.Min()
						if bIdx > 0 && bounds[bIdx-1] > lo {
							lo = bounds[bIdx-1]
						}
						hi := dp.Max()
						if bIdx < len(bounds) && bounds[bIdx] < hi {
							hi = bounds[bIdx]
						}
						switch {
						case bIdx == firstNonEmpty && firstNonEmpty == lastNonEmpty:
							if c == 1 {
								impliedMinSum += dp.Min()
								impliedMaxSum += dp.Max()
							} else {
								impliedMinSum += dp.Min() + dp.Max() + float64(c-2)*lo
								impliedMaxSum += dp.Min() + dp.Max() + float64(c-2)*hi
							}
						case bIdx == firstNonEmpty:
							impliedMinSum += dp.Min() + float64(c-1)*lo
							impliedMaxSum += dp.Min() + float64(c-1)*hi
						case bIdx == lastNonEmpty:
							impliedMinSum += dp.Max() + float64(c-1)*lo
							impliedMaxSum += dp.Max() + float64(c-1)*hi
						default:
							impliedMinSum += float64(c) * lo
							impliedMaxSum += float64(c) * hi
						}
					}
					if dp.Sum() < impliedMinSum-1e-9 || dp.Sum() > impliedMaxSum+1e-9 {
						t.Fatalf("metric %s dp[%d] Sum=%v outside bucket/min/max implied range [%v, %v]",
							m.Name(), d, dp.Sum(), impliedMinSum, impliedMaxSum)
					}

					ex := dp.Exemplars().At(0)
					key := ex.TraceID().String() + "/" + ex.SpanID().String()
					wantSvc, ok := spanServiceByPair[key]
					if !ok {
						t.Fatalf("metric exemplar correlated pair %s not found in emitted TracesBatch(28)", key)
					}
					if svc.Str() != wantSvc {
						t.Fatalf("metric exemplar pair %s service.name = %q, want %q (required by v_gen_ai_metric_exemplars join)", key, svc.Str(), wantSvc)
					}
				}
			}
		}
	}
	if seenMetricNames["gen_ai.client.token.usage"] != 14 || seenMetricNames["gen_ai.client.operation.duration"] != 14 {
		t.Fatalf("unexpected metric breakdown in MetricsBatch(28): %v", seenMetricNames)
	}

	// Transform all 3 batches through internal/transform and verify row counts and
	// cross-signal trace_id/span_id/service_name join keys.
	tOpts := transform.Options{Limits: transform.DefaultLimits()}
	spanRows, spanErrs := transform.SpanRows(td, tOpts)
	if len(spanErrs) != 0 || len(spanRows) != 28 {
		t.Fatalf("transform.SpanRows: len=%d, errs=%v", len(spanRows), spanErrs)
	}
	logRows, logErrs := transform.LogRows(ld, tOpts)
	if len(logErrs) != 0 || len(logRows) != 28 {
		t.Fatalf("transform.LogRows: len=%d, errs=%v", len(logRows), logErrs)
	}
	metricRows, metricErrs := transform.MetricRows(md, tOpts)
	if len(metricErrs) != 0 || len(metricRows) != 28 {
		t.Fatalf("transform.MetricRows: len=%d, errs=%v", len(metricRows), metricErrs)
	}
	spanRowService := make(map[string]string, len(spanRows))
	for _, sr := range spanRows {
		key := sr["trace_id"].(string) + "/" + sr["span_id"].(string)
		spanRowService[key] = sr["service_name"].(string)
	}
	for _, lr := range logRows {
		key := lr["trace_id"].(string) + "/" + lr["span_id"].(string)
		if spanRowService[key] != lr["service_name"].(string) {
			t.Fatalf("transformed LogRow %s service_name = %q, want %q", key, lr["service_name"], spanRowService[key])
		}
	}
	for _, mr := range metricRows {
		exs, ok := mr["exemplars"].([]transform.Row)
		if !ok || len(exs) != 1 {
			t.Fatalf("transformed MetricRow exemplars = %T (len %d), want []transform.Row len 1", mr["exemplars"], len(exs))
		}
		key := exs[0]["trace_id"].(string) + "/" + exs[0]["span_id"].(string)
		if spanRowService[key] != mr["service_name"].(string) {
			t.Fatalf("transformed MetricRow %s service_name = %q, want %q", key, mr["service_name"], spanRowService[key])
		}
	}

	// Evaluate transformed SpanRows, LogRows, and MetricRows against the exact SQL
	// view filter predicates and parent-child trajectory invariants from
	// internal/schema/schema.go (v_gen_ai_spans, v_gen_ai_agent_trajectory,
	// v_mcp_spans, v_gen_ai_logs, v_gen_ai_metrics, v_gen_ai_metric_exemplars).
	parseAttrs := func(raw any) map[string]any {
		s, _ := raw.(string)
		if s == "" {
			return nil
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(s), &m); err != nil {
			t.Fatalf("invalid attributes JSON %q: %v", s, err)
		}
		return m
	}
	hasNonEmptyAttr := func(attrs map[string]any, keys ...string) bool {
		for _, k := range keys {
			if v, ok := attrs[k]; ok && v != nil && v != "" {
				return true
			}
		}
		return false
	}
	matchesGenAISpansView := func(attrs map[string]any) bool {
		return hasNonEmptyAttr(attrs,
			"gen_ai.operation.name",
			"gen_ai.system",
			"gen_ai.provider.name",
			"gcp.vertex.agent.invocation_id",
			"gen_ai.main_agent.name",
			"gen_ai.main_agent.id",
		)
	}
	matchesMCPSpansView := func(attrs map[string]any) bool {
		return hasNonEmptyAttr(attrs,
			"mcp.method.name",
			"mcp.session.id",
			"mcp.resource.uri",
		)
	}

	genAISpanSet := make(map[string]bool)
	var (
		genAISpanCount       int
		crewAIGenAISpanCount int
		mcpSpanCount         int
		mcpAlsoInGenAICount  int
		mcpCrewAIOnlyCount   int
	)
	for _, sr := range spanRows {
		attrs := parseAttrs(sr["attributes"])
		svc, _ := sr["service_name"].(string)
		traceID, _ := sr["trace_id"].(string)
		spanID, _ := sr["span_id"].(string)
		inGenAI := matchesGenAISpansView(attrs)
		if inGenAI {
			genAISpanCount++
			genAISpanSet[traceID+"/"+spanID+"/"+svc] = true
			if svc == "crewai-analyst-crew" {
				crewAIGenAISpanCount++
			}
		}
		if matchesMCPSpansView(attrs) {
			mcpSpanCount++
			if inGenAI {
				mcpAlsoInGenAICount++
			} else if svc == "crewai-analyst-crew" {
				mcpCrewAIOnlyCount++
			}
		}
	}
	if genAISpanCount != 24 || crewAIGenAISpanCount != 0 {
		t.Fatalf("v_gen_ai_spans matched %d/28 spans (crewai=%d), want 24/28 (crewai=0)", genAISpanCount, crewAIGenAISpanCount)
	}
	if mcpSpanCount != 7 || mcpAlsoInGenAICount != 6 || mcpCrewAIOnlyCount != 1 {
		t.Fatalf("v_mcp_spans matched %d/28 spans (also_in_gen_ai_view=%d, crewai_only=%d), want 7 (6 and 1)",
			mcpSpanCount, mcpAlsoInGenAICount, mcpCrewAIOnlyCount)
	}

	// Verify v_gen_ai_agent_trajectory parent-child linkage: every non-root span
	// in v_gen_ai_spans must have its (trace_id, parent_span_id, service_name)
	// present in v_gen_ai_spans so is_orphan is FALSE for all 24 GenAI spans.
	var (
		trajectoryRoots    int
		trajectoryChildren int
		trajectoryOrphans  int
	)
	for _, sr := range spanRows {
		attrs := parseAttrs(sr["attributes"])
		if !matchesGenAISpansView(attrs) {
			continue
		}
		svc, _ := sr["service_name"].(string)
		traceID, _ := sr["trace_id"].(string)
		parentSpanID, _ := sr["parent_span_id"].(string)
		if parentSpanID == "" {
			trajectoryRoots++
			continue
		}
		if genAISpanSet[traceID+"/"+parentSpanID+"/"+svc] {
			trajectoryChildren++
		} else {
			trajectoryOrphans++
		}
	}
	if trajectoryRoots != 6 || trajectoryChildren != 18 || trajectoryOrphans != 0 {
		t.Fatalf("v_gen_ai_agent_trajectory roots=%d, children=%d, orphans=%d, want 6, 18, 0",
			trajectoryRoots, trajectoryChildren, trajectoryOrphans)
	}

	// Verify v_gen_ai_logs and v_gen_ai_metrics view predicates across all 28 rows.
	for i, lr := range logRows {
		attrs := parseAttrs(lr["attributes"])
		evName, _ := lr["event_name"].(string)
		if evName == "" {
			if v, ok := attrs["event.name"].(string); ok {
				evName = v
			}
		}
		inGenAILogs := strings.HasPrefix(evName, "gen_ai.") ||
			hasNonEmptyAttr(attrs, "gen_ai.system", "gen_ai.provider.name", "gcp.vertex.agent.invocation_id")
		if !inGenAILogs {
			t.Fatalf("logRow[%d] did not satisfy v_gen_ai_logs WHERE predicate: event_name=%q attrs=%v", i, evName, attrs)
		}
	}
	for i, mr := range metricRows {
		mName, _ := mr["metric_name"].(string)
		if !strings.HasPrefix(mName, "gen_ai.") {
			t.Fatalf("metricRow[%d] metric_name = %q, want prefix 'gen_ai.' for v_gen_ai_metrics", i, mName)
		}
	}

	// Verify payloadFor produces valid JSON across all UniquePayloads x PlantSecrets
	// combinations at 1024 B and across every small PayloadBytes value in 1..128
	// (covering compact JSON fallbacks and exact prefix+suffix boundary sizes).
	for _, unique := range []bool{false, true} {
		for _, secrets := range []bool{false, true} {
			gCombo := NewGenerator(GeneratorConfig{
				PayloadBytes:   1024,
				UniquePayloads: unique,
				PlantSecrets:   secrets,
			})
			for seq := uint64(0); seq < 16; seq++ {
				p := gCombo.payloadFor(seq)
				if len(p) != 1024 {
					t.Fatalf("payloadFor(seq=%d, unique=%t, secrets=%t) len = %d, want 1024", seq, unique, secrets, len(p))
				}
				if !json.Valid([]byte(p)) {
					t.Fatalf("payloadFor(seq=%d, unique=%t, secrets=%t) invalid JSON: %s", seq, unique, secrets, p)
				}
			}

			for payloadBytes := 1; payloadBytes <= 128; payloadBytes++ {
				gSmall := NewGenerator(GeneratorConfig{
					PayloadBytes:   payloadBytes,
					UniquePayloads: unique,
					PlantSecrets:   secrets,
					Seed:           3,
				})
				for seq := uint64(0); seq < 16; seq++ {
					p := gSmall.payloadFor(seq)
					if !json.Valid([]byte(p)) {
						t.Fatalf("payloadFor(payloadBytes=%d, seq=%d, unique=%t, secrets=%t) invalid JSON: %s",
							payloadBytes, seq, unique, secrets, p)
					}
					if !unique && !secrets && payloadBytes >= 18 && len(p) != payloadBytes {
						t.Fatalf("payloadFor(payloadBytes=%d, seq=%d, unique=false, secrets=false) len = %d, want %d",
							payloadBytes, seq, len(p), payloadBytes)
					}
				}
				smallTraces := gSmall.TracesBatch(8)
				for i := 0; i < smallTraces.ResourceSpans().Len(); i++ {
					sss := smallTraces.ResourceSpans().At(i).ScopeSpans()
					for j := 0; j < sss.Len(); j++ {
						spans := sss.At(j).Spans()
						for k := 0; k < spans.Len(); k++ {
							sp := spans.At(k)
							for _, key := range []string{"gen_ai.input.messages", "gen_ai.output.messages", "gen_ai.tool.call.result", "mcp.payload.content", "input.value", "output.value"} {
								if v, ok := sp.Attributes().Get(key); ok && !json.Valid([]byte(v.Str())) {
									t.Fatalf("TracesBatch(payloadBytes=%d, unique=%t, secrets=%t) attr %s invalid JSON: %s",
										payloadBytes, unique, secrets, key, v.Str())
								}
							}
						}
					}
				}
				smallLogs := gSmall.LogsBatch(4)
				for i := 0; i < smallLogs.ResourceLogs().Len(); i++ {
					sls := smallLogs.ResourceLogs().At(i).ScopeLogs()
					for j := 0; j < sls.Len(); j++ {
						lrs := sls.At(j).LogRecords()
						for k := 0; k < lrs.Len(); k++ {
							if v, ok := lrs.At(k).Body().Map().Get("content"); ok && !json.Valid([]byte(v.Str())) {
								t.Fatalf("LogsBatch(payloadBytes=%d, unique=%t, secrets=%t) body.content invalid JSON: %s",
									payloadBytes, unique, secrets, v.Str())
							}
						}
					}
				}
				if got := gSmall.MetricsBatch(4).DataPointCount(); got != 4 {
					t.Fatalf("MetricsBatch(4) DataPointCount = %d, want 4", got)
				}
			}
		}
	}
}

func TestRunBQFakeAllSignalsAndRedaction(t *testing.T) {
	// Safe in parallel: asserts only positive counters across the 250ms window,
	// with no wall-clock rate or arrival-spread threshold.
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	cfg := RunnerConfig{
		Mode:               ModeBQFake,
		Signals:            []string{"traces", "logs", "metrics"},
		TargetRate:         2000,
		Duration:           250 * time.Millisecond,
		BatchSize:          50,
		Workers:            2,
		StreamPoolSize:     2,
		ConnectionPoolSize: 2,
		Redaction:          true,
		PayloadBytes:       1024,
	}

	report, err := Run(ctx, cfg)
	if err != nil {
		t.Fatalf("Run() unexpected error: %v", err)
	}
	if len(report.Results) != 3 {
		t.Fatalf("len(report.Results) = %d, want 3", len(report.Results))
	}

	for _, res := range report.Results {
		if res.Telemetry.AcknowledgedRows <= 0 {
			t.Errorf("signal %s AcknowledgedRows = %d, want > 0", res.Signal, res.Telemetry.AcknowledgedRows)
		}
		if res.Telemetry.AppendBytesTotal <= 0 {
			t.Errorf("signal %s AppendBytesTotal = %d, want > 0", res.Signal, res.Telemetry.AppendBytesTotal)
		}
		if res.AchievedRowsPerSec <= 0 {
			t.Errorf("signal %s AchievedRowsPerSec = %f, want > 0", res.Signal, res.AchievedRowsPerSec)
		}
		if res.Latency.Samples <= 0 {
			t.Errorf("signal %s Latency.Samples = %d, want > 0", res.Signal, res.Latency.Samples)
		}
		if res.Telemetry.RedactedValuesTotal <= 0 {
			t.Errorf("signal %s RedactedValuesTotal = %d, want > 0 when Redaction=true", res.Signal, res.Telemetry.RedactedValuesTotal)
		}
		if res.Telemetry.RedactedByMatchType["key"] <= 0 || res.Telemetry.RedactedByMatchType["value"] <= 0 {
			t.Errorf("signal %s RedactedByMatchType = %v, want key > 0 and value > 0", res.Signal, res.Telemetry.RedactedByMatchType)
		}
	}

	rawJSON, err := FormatJSON(report)
	if err != nil {
		t.Fatalf("FormatJSON() error: %v", err)
	}
	var decoded BenchmarkReport
	if err := json.Unmarshal([]byte(rawJSON), &decoded); err != nil {
		t.Fatalf("json.Unmarshal(FormatJSON) error: %v", err)
	}
	if len(decoded.Results) != 3 {
		t.Fatalf("decoded results = %d, want 3", len(decoded.Results))
	}

	md := FormatMarkdown(report)
	for _, want := range []string{"| `traces` |", "| `logs` |", "| `metrics` |", "Achieved Rows/s"} {
		if !strings.Contains(md, want) {
			t.Errorf("FormatMarkdown missing %q:\n%s", want, md)
		}
	}
}

func TestRunBQFakeBackpressureAndLocalOffload(t *testing.T) {
	// Safe in parallel: asserts only non-zero offload, backpressure, and retry
	// counts under deterministic simulated faults (no wall-clock rate threshold).
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	offloadDir := t.TempDir()
	cfg := RunnerConfig{
		Mode:                  ModeBQFake,
		Signals:               []string{"traces", "logs"},
		Duration:              800 * time.Millisecond,
		BatchSize:             32,
		Workers:               2,
		StreamPoolSize:        2,
		ConnectionPoolSize:    2,
		Redaction:             true,
		Backpressure:          true,
		SimulateAckDelay:      15 * time.Millisecond,
		SimulateThrottleEvery: 2,
		PayloadBytes:          4096,
		OffloadDir:            offloadDir,
		OffloadThresholdBytes: 2048,
	}

	report, err := Run(ctx, cfg)
	if err != nil {
		t.Fatalf("Run() with backpressure and offload error: %v", err)
	}
	for _, res := range report.Results {
		if res.Telemetry.OffloadedPayloads <= 0 {
			t.Errorf("signal %s OffloadedPayloads = %d, want > 0", res.Signal, res.Telemetry.OffloadedPayloads)
		}
		if res.Telemetry.OffloadedBytes <= 0 {
			t.Errorf("signal %s OffloadedBytes = %d, want > 0", res.Signal, res.Telemetry.OffloadedBytes)
		}
		if res.Telemetry.OffloadDedupHits <= 0 {
			t.Errorf("signal %s OffloadDedupHits = %d, want > 0", res.Signal, res.Telemetry.OffloadDedupHits)
		}
		if res.Telemetry.RedactedValuesTotal <= 0 {
			t.Errorf("signal %s RedactedValuesTotal = %d, want > 0 when Redaction=true with local offload", res.Signal, res.Telemetry.RedactedValuesTotal)
		}
		if len(res.Telemetry.BackpressureEvents) == 0 {
			t.Errorf("signal %s expected BackpressureEvents to be recorded", res.Signal)
		}
		if res.Telemetry.BackpressureLevel <= 0 {
			t.Errorf("signal %s BackpressureLevel = %f, want > 0 under simulated ack delay and throttling", res.Signal, res.Telemetry.BackpressureLevel)
		}
		if res.Telemetry.Retries <= 0 {
			t.Errorf("signal %s Retries = %d, want > 0 under SimulateThrottleEvery=%d", res.Signal, res.Telemetry.Retries, cfg.SimulateThrottleEvery)
		}
	}

	// Verify Step-0 redaction ran before local-dir offload so no cleartext
	// secret patterns ever reached disk, and at least one offloaded blob on
	// disk contains the "[REDACTED]" mask replacement (non-vacuous proof that
	// planted secrets inside >= OffloadThresholdBytes payloads were redacted
	// prior to offload).
	var (
		totalBlobs    int
		redactedBlobs int
	)
	err = filepath.WalkDir(offloadDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		totalBlobs++
		raw, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		content := string(raw)
		for _, forbidden := range []string{"sk-proj-", "ya29.", "AKIA", "secret-key-"} {
			if strings.Contains(content, forbidden) {
				t.Errorf("offloaded file %s contains unredacted secret substring %q", path, forbidden)
			}
		}
		if strings.Contains(content, "[REDACTED]") {
			redactedBlobs++
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walking offloadDir: %v", err)
	}
	if totalBlobs == 0 {
		t.Fatal("expected offloaded files on disk in offloadDir, found 0")
	}
	if redactedBlobs == 0 {
		t.Fatalf("expected >= 1 offloaded file in %s to contain [REDACTED] placeholder, found 0 across %d files", offloadDir, totalBlobs)
	}
}

func TestRunMultiWorkerFaultsSurviveCrossWorkerCompletion(t *testing.T) {
	// Safe in parallel: bounded by deterministic maxBatches=4 and a 20s timeout.
	t.Parallel()
	// With Workers > 1 and local offload latency between EnqueueFault and
	// AppendRows, one worker can overtake another, pop its FaultDelayedAck, and
	// cancel its own callCtx while its own FaultResourceExhausted is still queued
	// in bqfake. Scoped to signalCtx, every FaultResourceExhausted across all 4
	// batches (seq=2,4 => 2 throttles) must survive and trigger retries.
	for attempt := 0; attempt < 10; attempt++ {
		attemptCtx, cancelAttempt := context.WithTimeout(t.Context(), 20*time.Second)
		rep, err := Run(attemptCtx, RunnerConfig{
			Mode:                  ModeBQFake,
			Signals:               []string{"traces"},
			Duration:              10 * time.Second,
			maxBatches:            4,
			BatchSize:             64,
			Workers:               2,
			StreamPoolSize:        2,
			ConnectionPoolSize:    2,
			PayloadBytes:          4096,
			Redaction:             true,
			OffloadDir:            t.TempDir(),
			OffloadThresholdBytes: 2048,
			Backpressure:          true,
			SimulateAckDelay:      4 * time.Millisecond,
			SimulateThrottleEvery: 2,
		})
		cancelAttempt()
		if err != nil {
			t.Fatalf("attempt %d: Run() error: %v", attempt, err)
		}
		if len(rep.Results) != 1 {
			t.Fatalf("attempt %d: len(Results) = %d, want 1", attempt, len(rep.Results))
		}
		res := rep.Results[0]
		if res.BatchesSucceeded != 4 || res.BatchesFailed != 0 {
			t.Fatalf("attempt %d: BatchesSucceeded=%d, BatchesFailed=%d, want 4, 0",
				attempt, res.BatchesSucceeded, res.BatchesFailed)
		}
		if res.Telemetry.AcknowledgedRows != 256 {
			t.Fatalf("attempt %d: AcknowledgedRows=%d, want 256", attempt, res.Telemetry.AcknowledgedRows)
		}
		if res.Telemetry.Retries < 2 {
			t.Fatalf("attempt %d: Retries = %d, want >= 2 (no FaultResourceExhausted may be dropped by cross-worker callCtx cancellation)",
				attempt, res.Telemetry.Retries)
		}
		if len(res.Telemetry.BackpressureEvents) == 0 || res.Telemetry.BackpressureLevel <= 0 {
			t.Fatalf("attempt %d: backpressure events=%v level=%f, want recorded backpressure > 0",
				attempt, res.Telemetry.BackpressureEvents, res.Telemetry.BackpressureLevel)
		}
	}
}

func TestRunPerBatchCallTimeoutDoesNotExitWorker(t *testing.T) {
	// Safe in parallel: bounded by maxBatches=4 with 300ms CallTimeout vs 900ms
	// SimulateAckDelay (3x margin) and zero delay on non-faulted batches.
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 35*time.Second)
	defer cancel()

	// 1. Default AllowPartialFailures=false: when per-batch CallTimeout < SimulateAckDelay,
	// worker continues past delayed batches, and Run returns a non-nil error joined
	// with the underlying context.DeadlineExceeded while still returning the report.
	cfgStrict := RunnerConfig{
		Mode:               ModeBQFake,
		Signals:            []string{"traces"},
		Duration:           10 * time.Second,
		maxBatches:         4,
		BatchSize:          10,
		Workers:            1,
		StreamPoolSize:     1,
		ConnectionPoolSize: 1,
		SimulateAckDelay:   900 * time.Millisecond,
		CallTimeout:        300 * time.Millisecond,
	}
	reportStrict, errStrict := Run(ctx, cfgStrict)
	if errStrict == nil {
		t.Fatal("Run(AllowPartialFailures=false) with BatchesFailed > 0 succeeded, want non-nil error")
	}
	if !errors.Is(errStrict, context.DeadlineExceeded) && !strings.Contains(errStrict.Error(), "deadline exceeded") {
		t.Fatalf("Run(AllowPartialFailures=false) error = %v, want underlying deadline exceeded error", errStrict)
	}
	if reportStrict == nil || len(reportStrict.Results) != 1 {
		t.Fatalf("expected 1 result on strict report, got %+v", reportStrict)
	}
	if reportStrict.Results[0].BatchesFailed <= 0 || reportStrict.Results[0].BatchesSucceeded <= 0 {
		t.Fatalf("strict result BatchesFailed=%d, BatchesSucceeded=%d, want both > 0",
			reportStrict.Results[0].BatchesFailed, reportStrict.Results[0].BatchesSucceeded)
	}

	// 2. AllowPartialFailures=true permits non-zero BatchesFailed when BatchesSucceeded > 0.
	cfgAllow := cfgStrict
	cfgAllow.AllowPartialFailures = true
	report, err := Run(ctx, cfgAllow)
	if err != nil {
		t.Fatalf("Run(AllowPartialFailures=true) error: %v", err)
	}
	if len(report.Results) != 1 {
		t.Fatalf("len(report.Results) = %d, want 1", len(report.Results))
	}
	res := report.Results[0]
	if res.BatchesFailed <= 0 {
		t.Fatalf("BatchesFailed = %d, want > 0 when per-batch CallTimeout < SimulateAckDelay", res.BatchesFailed)
	}
	if res.BatchesSucceeded <= 0 {
		t.Fatalf("BatchesSucceeded = %d, want > 0 (worker must continue after per-batch CallTimeout)", res.BatchesSucceeded)
	}
	if res.BatchesAttempted != res.BatchesSucceeded+res.BatchesFailed {
		t.Fatalf("BatchesAttempted = %d, want %d+%d", res.BatchesAttempted, res.BatchesSucceeded, res.BatchesFailed)
	}
}

func TestRunUniquePayloadsAndZeroAckErrors(t *testing.T) {
	// Safe in parallel: bounded by deterministic maxBatches with wide
	// duration/timeout margins and deterministic dedup, rejection, and
	// parent-cancellation outcomes.
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()

	// 1. UniquePayloads=true generates fresh batches beyond 8 batches with 0 dedup hits.
	offloadDir := t.TempDir()
	uniqueCfg := RunnerConfig{
		Mode:                  ModeBQFake,
		Signals:               []string{"traces"},
		Duration:              15 * time.Second,
		maxBatches:            12,
		BatchSize:             4,
		Workers:               2,
		StreamPoolSize:        2,
		ConnectionPoolSize:    2,
		PayloadBytes:          1024,
		UniquePayloads:        true,
		OffloadDir:            offloadDir,
		OffloadThresholdBytes: 512,
	}
	uniqueRep, err := Run(ctx, uniqueCfg)
	if err != nil {
		t.Fatalf("Run(UniquePayloads=true) error: %v", err)
	}
	if uniqueRep.Results[0].BatchesSucceeded != 12 {
		t.Fatalf("BatchesSucceeded = %d, want 12 (> 8)", uniqueRep.Results[0].BatchesSucceeded)
	}
	if uniqueRep.Results[0].Telemetry.OffloadDedupHits != 0 {
		t.Fatalf("OffloadDedupHits = %d, want 0 when UniquePayloads=true", uniqueRep.Results[0].Telemetry.OffloadDedupHits)
	}

	// 2. All-rejected run (payload exceeds 256 KiB limits.max_value_bytes without offload)
	// must report AchievedRowsPerSec == 0 and return a non-nil error.
	rejectCfg := RunnerConfig{
		Mode:               ModeBQFake,
		Signals:            []string{"traces"},
		Duration:           15 * time.Second,
		maxBatches:         1,
		BatchSize:          8,
		Workers:            1,
		StreamPoolSize:     1,
		ConnectionPoolSize: 1,
		PayloadBytes:       2 * 1024 * 1024,
	}
	rejectRep, err := Run(ctx, rejectCfg)
	if err == nil {
		t.Fatal("Run() with 100% rejected rows succeeded, want non-nil error")
	}
	if rejectRep == nil || len(rejectRep.Results) != 1 {
		t.Fatalf("expected 1 result on rejected report, got %+v", rejectRep)
	}
	if rejectRep.Results[0].AchievedRowsPerSec != 0 {
		t.Fatalf("AchievedRowsPerSec = %f, want 0 when AcknowledgedRows == 0", rejectRep.Results[0].AchievedRowsPerSec)
	}
	if rejectRep.Results[0].Telemetry.RejectedRows <= 0 {
		t.Fatalf("RejectedRows = %d, want > 0", rejectRep.Results[0].Telemetry.RejectedRows)
	}

	// 3. Parent context cancellation during run must return a non-nil error.
	shortCtx, cancelShort := context.WithTimeout(ctx, 40*time.Millisecond)
	defer cancelShort()
	if _, err := Run(shortCtx, RunnerConfig{
		Mode:             ModeBQFake,
		Signals:          []string{"traces"},
		Duration:         2 * time.Second,
		BatchSize:        20,
		Workers:          1,
		SimulateAckDelay: 100 * time.Millisecond,
	}); err == nil {
		t.Fatal("Run() with canceled parent context succeeded, want non-nil error")
	}
}

func TestRunStreamPoolSweepAndValidation(t *testing.T) {
	// Safe in parallel: asserts only sweep shape and Normalize() validation,
	// with no wall-clock rate bounds.
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	cfg := RunnerConfig{
		Mode:      ModeBQFake,
		Signals:   []string{"traces"},
		Duration:  150 * time.Millisecond,
		BatchSize: 40,
		Workers:   2,
	}
	report, err := RunStreamPoolSweep(ctx, cfg, []int{1, 2})
	if err != nil {
		t.Fatalf("RunStreamPoolSweep error: %v", err)
	}
	if len(report.Results) != 2 {
		t.Fatalf("len(report.Results) = %d, want 2", len(report.Results))
	}
	if report.Results[0].StreamPoolSize != 1 || report.Results[1].StreamPoolSize != 2 {
		t.Fatalf("unexpected stream pool sizes: %d, %d", report.Results[0].StreamPoolSize, report.Results[1].StreamPoolSize)
	}

	// Verify Normalize auto-generates otel_bench_<timestamp>_<random_hex> when
	// EphemeralDataset=true and DatasetID is empty, produces 1,000 collision-free
	// IDs across 1,000 tight-loop calls in the same millisecond, and allows
	// subsequent Normalize calls on the generated config.
	dsPattern := regexp.MustCompile(`^otel_bench_[0-9]+_[0-9a-f]{16}$`)
	seenDatasetIDs := make(map[string]bool, 1000)
	for i := 0; i < 1000; i++ {
		ephemeralCfg := RunnerConfig{
			Mode:             ModeLive,
			ProjectID:        "test-project",
			EphemeralDataset: true,
		}
		if err := ephemeralCfg.Normalize(); err != nil {
			t.Fatalf("Normalize(ephemeralCfg #%d) unexpected error: %v", i, err)
		}
		if !dsPattern.MatchString(ephemeralCfg.DatasetID) {
			t.Fatalf("ephemeralCfg.DatasetID = %q, want match %s", ephemeralCfg.DatasetID, dsPattern)
		}
		if seenDatasetIDs[ephemeralCfg.DatasetID] {
			t.Fatalf("duplicate ephemeral DatasetID %q at iteration %d", ephemeralCfg.DatasetID, i)
		}
		seenDatasetIDs[ephemeralCfg.DatasetID] = true
		if err := ephemeralCfg.Normalize(); err != nil {
			t.Fatalf("second Normalize(ephemeralCfg #%d) unexpected error: %v", i, err)
		}
	}

	validMaxInflightCfg := RunnerConfig{
		Mode:                ModeBQFake,
		MaxInflightRequests: MaxBenchmarkInflightRequests,
	}
	if err := validMaxInflightCfg.Normalize(); err != nil {
		t.Fatalf("Normalize(MaxInflightRequests=%d) unexpected error: %v", MaxBenchmarkInflightRequests, err)
	}

	invalidCases := []RunnerConfig{
		{Mode: "invalid"},
		{Mode: ModeBQFake, Signals: []string{"profiles"}},
		{Mode: ModeBQFake, StreamPoolSize: 32},
		{Mode: ModeBQFake, ConnectionPoolSize: 32},
		{Mode: ModeLive, ProjectID: ""},
		{Mode: ModeLive, ProjectID: "test-project", DatasetID: ""},
		{Mode: ModeLive, ProjectID: "test-project", DatasetID: "prod_otel", EphemeralDataset: true},
		{Mode: ModeBQFake, DatasetID: "prod_otel", EphemeralDataset: true},
		{Mode: ModeBQFake, OffloadDir: "/tmp/a", OffloadGCSBucket: "bkt"},
		{Mode: ModeBQFake, OffloadGCSBucket: "bkt"},
		{Mode: ModeBQFake, Duration: -time.Second},
		{Mode: ModeBQFake, BatchSize: -1},
		{Mode: ModeBQFake, BatchSize: MaxBenchmarkBatchSize + 1},
		{Mode: ModeBQFake, Workers: -1},
		{Mode: ModeBQFake, Workers: MaxBenchmarkWorkers + 1},
		{Mode: ModeBQFake, StreamPoolSize: -1},
		{Mode: ModeBQFake, ConnectionPoolSize: -1},
		{Mode: ModeBQFake, MaxInflightRequests: -1},
		{Mode: ModeBQFake, MaxInflightRequests: MaxBenchmarkInflightRequests + 1},
		{Mode: ModeBQFake, MaxInflightRequests: math.MaxInt},
		{Mode: ModeBQFake, PayloadBytes: -1},
		{Mode: ModeBQFake, PayloadBytes: math.MaxInt},
		{Mode: ModeBQFake, BatchSize: 1000, PayloadBytes: 512 * 1024},
		{Mode: ModeBQFake, TargetRate: -1},
		{Mode: ModeBQFake, SimulateThrottleEvery: -1},
		{Mode: ModeBQFake, SimulateAckDelay: -time.Millisecond},
		{Mode: ModeBQFake, CallTimeout: -time.Millisecond},
		{Mode: ModeBQFake, maxBatches: -1},
		{Mode: ModeBQFake, warmupMaxBatches: -1},
	}
	for _, tc := range invalidCases {
		if err := tc.Normalize(); err == nil {
			t.Errorf("Normalize(%+v) succeeded, want error", tc)
		}
	}
}

func TestDeleteDatasetWithContentsAndDatasetExistsHTTP(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	var (
		getCalls           atomic.Int32
		postCalls          atomic.Int32
		deleteCalls        atomic.Int32
		postStatus         atomic.Int32
		delStatus          atomic.Int32
		commitOnPostError  atomic.Bool
		postWaitCancel     atomic.Bool
		postCancelRelease  = make(chan struct{})
		getCommittedStatus atomic.Int32
		onAfterErrorGet    atomic.Pointer[context.CancelFunc]
		onAfterPost        atomic.Pointer[context.CancelFunc]
		committedMu        sync.Mutex
		committedLabels    = make(map[string]map[string]string)
	)
	defer close(postCancelRelease)
	postStatus.Store(http.StatusOK)
	delStatus.Store(http.StatusNoContent)
	getCommittedStatus.Store(http.StatusOK)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			getCalls.Add(1)
			switch {
			case strings.HasSuffix(r.URL.Path, "/datasets/existing_ds"):
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"datasetReference":{"projectId":"test-proj","datasetId":"existing_ds"}}`))
				return
			case strings.HasSuffix(r.URL.Path, "/datasets/forbidden_ds"):
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":{"code":403,"message":"Access Denied"}}`))
				return
			case strings.HasSuffix(r.URL.Path, "/datasets/error_ds"):
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = w.Write([]byte(`{"error":{"code":500,"message":"Internal Server Error"}}`))
				if fn := onAfterErrorGet.Load(); fn != nil && *fn != nil {
					(*fn)()
				}
				return
			}
			parts := strings.Split(r.URL.Path, "/datasets/")
			if len(parts) == 2 && parts[1] != "" {
				dsID := parts[1]
				committedMu.Lock()
				labels, ok := committedLabels[dsID]
				committedMu.Unlock()
				if ok {
					status := int(getCommittedStatus.Load())
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(status)
					if status >= 400 {
						_, _ = fmt.Fprintf(w, `{"error":{"code":%d,"message":"Metadata Check Error"}}`, status)
						return
					}
					resp := map[string]any{
						"datasetReference": map[string]string{
							"projectId": "test-proj",
							"datasetId": dsID,
						},
						"labels": labels,
					}
					_ = json.NewEncoder(w).Encode(resp)
					return
				}
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":404,"message":"Not found"}}`))
		case http.MethodPost:
			postCalls.Add(1)
			var body struct {
				DatasetReference struct {
					DatasetID string `json:"datasetId"`
				} `json:"datasetReference"`
				Labels map[string]string `json:"labels"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			dsID := body.DatasetReference.DatasetID
			if dsID == "" {
				dsID = "created_ds"
			}
			code := int(postStatus.Load())
			if code == http.StatusOK || commitOnPostError.Load() || postWaitCancel.Load() {
				committedMu.Lock()
				if _, exists := committedLabels[dsID]; !exists {
					copied := make(map[string]string, len(body.Labels))
					for k, v := range body.Labels {
						copied[k] = v
					}
					if dsID == "post_500_other_owner_ds" {
						copied[ephemeralOwnerLabelKey] = "foreign-owner-token"
					}
					committedLabels[dsID] = copied
				}
				committedMu.Unlock()
			}
			if fn := onAfterPost.Load(); fn != nil && *fn != nil {
				(*fn)()
			}
			if postWaitCancel.Load() {
				select {
				case <-r.Context().Done():
				case <-postCancelRelease:
				}
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			if code == http.StatusConflict {
				_, _ = w.Write([]byte(`{"error":{"code":409,"message":"Already Exists"}}`))
				return
			}
			if code >= 400 {
				_, _ = fmt.Fprintf(w, `{"error":{"code":%d,"message":"Post-Commit Server Error"}}`, code)
				return
			}
			_, _ = fmt.Fprintf(w, `{"datasetReference":{"projectId":"test-proj","datasetId":%q}}`, dsID)
		case http.MethodDelete:
			deleteCalls.Add(1)
			if r.URL.Query().Get("deleteContents") != "true" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			code := int(delStatus.Load())
			if code < 400 {
				parts := strings.Split(r.URL.Path, "/datasets/")
				if len(parts) == 2 {
					committedMu.Lock()
					delete(committedLabels, parts[1])
					committedMu.Unlock()
				}
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			if code >= 400 {
				_, _ = w.Write([]byte(`{"error":{"code":403,"message":"Delete forbidden"}}`))
			}
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	opts := []option.ClientOption{
		option.WithEndpoint(srv.URL),
		option.WithoutAuthentication(),
	}

	exists, err := datasetExists(ctx, "test-proj", "existing_ds", opts...)
	if err != nil {
		t.Fatalf("datasetExists(existing_ds) error: %v", err)
	}
	if !exists {
		t.Fatal("datasetExists(existing_ds) = false, want true")
	}

	exists, err = datasetExists(ctx, "test-proj", "otel_bench_absent", opts...)
	if err != nil {
		t.Fatalf("datasetExists(otel_bench_absent) error: %v", err)
	}
	if exists {
		t.Fatal("datasetExists(otel_bench_absent) = true, want false")
	}

	// Verify datasetExists fails closed on non-404 HTTP errors (403 Forbidden and 500 Internal Server Error).
	if _, err := datasetExists(ctx, "test-proj", "forbidden_ds", opts...); err == nil {
		t.Fatal("datasetExists(forbidden_ds) succeeded, want non-nil error (fail closed)")
	}
	ctx500, cancel500 := context.WithTimeout(ctx, 10*time.Second)
	defer cancel500()
	onAfterErrorGet.Store(&cancel500)
	if _, err := datasetExists(ctx500, "test-proj", "error_ds", opts...); err == nil {
		t.Fatal("datasetExists(error_ds) succeeded, want non-nil error (fail closed)")
	}
	onAfterErrorGet.Store(nil)

	if err := DeleteDatasetWithContents(ctx, "test-proj", "otel_bench_absent", opts...); err != nil {
		t.Fatalf("DeleteDatasetWithContents error: %v", err)
	}
	if deleteCalls.Load() != 1 {
		t.Fatalf("deleteCalls = %d, want 1", deleteCalls.Load())
	}

	// Verify createEphemeralDataset and Run/RunStreamPoolSweep ownership & pre-validation guards:
	// 1. Pre-existing dataset (GET -> 200): 0 POSTs, 0 DELETEs.
	postCalls.Store(0)
	deleteCalls.Store(0)
	if err := createEphemeralDataset(ctx, "test-proj", "existing_ds", "US", opts...); err == nil {
		t.Fatal("createEphemeralDataset(existing_ds) succeeded, want error")
	}
	if postCalls.Load() != 0 || deleteCalls.Load() != 0 {
		t.Fatalf("existing_ds triggered post=%d, delete=%d, want 0, 0", postCalls.Load(), deleteCalls.Load())
	}

	// 2. Concurrent creator race (GET -> 404, POST -> 409 Conflict): Run and RunStreamPoolSweep
	// must abort before setting owned=true and must NEVER call DELETE on the concurrently created dataset.
	postStatus.Store(http.StatusConflict)
	for _, isSweep := range []bool{false, true} {
		getCalls.Store(0)
		postCalls.Store(0)
		deleteCalls.Store(0)
		raceCfg := RunnerConfig{
			Mode:             ModeLive,
			ProjectID:        "test-proj",
			EphemeralDataset: true,
			ClientOptions:    opts,
		}
		var raceErr error
		if isSweep {
			_, raceErr = RunStreamPoolSweep(ctx, raceCfg, []int{1, 2})
		} else {
			_, raceErr = Run(ctx, raceCfg)
		}
		if raceErr == nil || !strings.Contains(raceErr.Error(), "creating ephemeral dataset") {
			t.Fatalf("isSweep=%t concurrent 409 error = %v, want creating ephemeral dataset error", isSweep, raceErr)
		}
		if postCalls.Load() != 1 || deleteCalls.Load() != 0 {
			t.Fatalf("isSweep=%t concurrent 409 post=%d, delete=%d, want 1, 0", isSweep, postCalls.Load(), deleteCalls.Load())
		}
	}

	// 3. Pre-validation failure (invalid streamPoolSizes [1, 99] or pre-canceled ctx)
	// must fail BEFORE any dataset GET/POST/DELETE HTTP request is issued.
	postStatus.Store(http.StatusOK)
	getCalls.Store(0)
	postCalls.Store(0)
	deleteCalls.Store(0)
	if _, err := RunStreamPoolSweep(ctx, RunnerConfig{
		Mode:             ModeLive,
		ProjectID:        "test-proj",
		EphemeralDataset: true,
		ClientOptions:    opts,
	}, []int{1, 99}); err == nil {
		t.Fatal("RunStreamPoolSweep([1, 99]) succeeded, want validation error")
	}
	if getCalls.Load() != 0 || postCalls.Load() != 0 || deleteCalls.Load() != 0 {
		t.Fatalf("invalid sweep pool sizes made HTTP calls get=%d, post=%d, delete=%d, want 0, 0, 0",
			getCalls.Load(), postCalls.Load(), deleteCalls.Load())
	}

	canceledCtx, cancelImmediate := context.WithCancel(ctx)
	cancelImmediate()
	if _, err := Run(canceledCtx, RunnerConfig{
		Mode:             ModeLive,
		ProjectID:        "test-proj",
		EphemeralDataset: true,
		ClientOptions:    opts,
	}); err == nil {
		t.Fatal("Run(canceledCtx) succeeded, want context.Canceled")
	}
	if getCalls.Load() != 0 || postCalls.Load() != 0 || deleteCalls.Load() != 0 {
		t.Fatalf("pre-canceled ctx made HTTP calls get=%d, post=%d, delete=%d, want 0, 0, 0",
			getCalls.Load(), postCalls.Load(), deleteCalls.Load())
	}

	// 4. Owned dataset cleanup failure (GET -> 404, POST -> 200, then exporter Start fails locally on missing ADC file, and DELETE -> 403):
	// Run must execute DELETE because it created the dataset, and must join the DELETE error
	// into the returned error while leaving EphemeralDatasetDeleted == false.
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filepath.Join(t.TempDir(), "missing-adc.json"))
	delStatus.Store(http.StatusForbidden)
	getCalls.Store(0)
	postCalls.Store(0)
	deleteCalls.Store(0)
	delFailRep, delFailErr := Run(ctx, RunnerConfig{
		Mode:             ModeLive,
		ProjectID:        "test-proj",
		EphemeralDataset: true,
		Duration:         10 * time.Millisecond,
		CallTimeout:      10 * time.Millisecond,
		ClientOptions:    opts,
	})
	if delFailErr == nil || !strings.Contains(delFailErr.Error(), "deleting dataset") {
		t.Fatalf("Run() with failing DELETE error = %v, want joined 'deleting dataset' error", delFailErr)
	}
	if postCalls.Load() != 1 || deleteCalls.Load() != 1 {
		t.Fatalf("owned dataset cleanup failure post=%d, delete=%d, want 1, 1", postCalls.Load(), deleteCalls.Load())
	}
	if delFailRep != nil && delFailRep.EphemeralDatasetDeleted {
		t.Fatal("EphemeralDatasetDeleted = true when DELETE returned 403, want false")
	}

	// 5. Ambiguous dataset Create failure cleanup via ownership label verification:
	// 5a. Post-commit 500 where dataset was created with our bq_otel_testbench_owner label:
	// createEphemeralDataset must verify the label via GET and delete the leaked dataset immediately.
	// Trigger caller context cancellation deterministically inside the POST handler after the server
	// records the committed dataset so client init + preflight GET never race wall-clock timers.
	commitOnPostError.Store(true)
	postStatus.Store(http.StatusInternalServerError)
	delStatus.Store(http.StatusNoContent)
	getCommittedStatus.Store(http.StatusOK)
	getCalls.Store(0)
	postCalls.Store(0)
	deleteCalls.Store(0)
	ctxPost500, cancelPost500 := context.WithTimeout(ctx, 10*time.Second)
	defer cancelPost500()
	onAfterPost.Store(&cancelPost500)
	post500Err := createEphemeralDataset(ctxPost500, "test-proj", "post_500_owned_ds", "US", opts...)
	onAfterPost.Store(nil)
	if post500Err == nil || !strings.Contains(post500Err.Error(), "creating ephemeral dataset test-proj.post_500_owned_ds") {
		t.Fatalf("createEphemeralDataset(post_500_owned_ds) error = %v, want creating ephemeral dataset error", post500Err)
	}
	if postCalls.Load() < 1 || deleteCalls.Load() != 1 {
		t.Fatalf("post-commit 500 with matching owner label: post=%d, delete=%d, want >=1, 1",
			postCalls.Load(), deleteCalls.Load())
	}

	// 5b. Post-commit client timeout / context cancellation during POST:
	// createEphemeralDataset must use its bounded background cleanup context to verify the
	// bq_otel_testbench_owner label and delete the dataset even though the caller ctx expired.
	commitOnPostError.Store(false)
	postWaitCancel.Store(true)
	postStatus.Store(http.StatusOK)
	delStatus.Store(http.StatusNoContent)
	getCalls.Store(0)
	postCalls.Store(0)
	deleteCalls.Store(0)
	postTimeoutCtx, cancelPostTimeout := context.WithTimeout(ctx, 10*time.Second)
	defer cancelPostTimeout()
	onAfterPost.Store(&cancelPostTimeout)
	timeoutCreateErr := createEphemeralDataset(postTimeoutCtx, "test-proj", "post_timeout_owned_ds", "US", opts...)
	onAfterPost.Store(nil)
	if timeoutCreateErr == nil {
		t.Fatal("createEphemeralDataset(post_timeout_owned_ds) succeeded on timed-out ctx, want error")
	}
	if postCalls.Load() != 1 || deleteCalls.Load() != 1 {
		t.Fatalf("post-commit timeout with matching owner label: post=%d, delete=%d, want 1, 1",
			postCalls.Load(), deleteCalls.Load())
	}
	postWaitCancel.Store(false)

	// 5c. Ambiguous POST failure where follow-up GET fails (403) or owner label belongs to another creator:
	// createEphemeralDataset must NOT delete the dataset and must report the dataset ID when unverified.
	commitOnPostError.Store(true)
	postStatus.Store(http.StatusInternalServerError)
	getCommittedStatus.Store(http.StatusForbidden)
	getCalls.Store(0)
	postCalls.Store(0)
	deleteCalls.Store(0)
	ctxUnverified, cancelUnverified := context.WithTimeout(ctx, 10*time.Second)
	defer cancelUnverified()
	onAfterPost.Store(&cancelUnverified)
	unverifiedErr := createEphemeralDataset(ctxUnverified, "test-proj", "post_500_unverified_ds", "US", opts...)
	onAfterPost.Store(nil)
	if unverifiedErr == nil || !strings.Contains(unverifiedErr.Error(), "was left behind") {
		t.Fatalf("createEphemeralDataset(post_500_unverified_ds) error = %v, want 'was left behind' notice", unverifiedErr)
	}
	if deleteCalls.Load() != 0 {
		t.Fatalf("unverified metadata DELETE calls = %d, want 0", deleteCalls.Load())
	}

	getCommittedStatus.Store(http.StatusOK)
	commitOnPostError.Store(true)
	postStatus.Store(http.StatusInternalServerError)
	getCalls.Store(0)
	postCalls.Store(0)
	deleteCalls.Store(0)
	ctxOtherOwner, cancelOtherOwner := context.WithTimeout(ctx, 10*time.Second)
	defer cancelOtherOwner()
	onAfterPost.Store(&cancelOtherOwner)
	otherOwnerErr := createEphemeralDataset(ctxOtherOwner, "test-proj", "post_500_other_owner_ds", "US", opts...)
	onAfterPost.Store(nil)
	if otherOwnerErr == nil || !strings.Contains(otherOwnerErr.Error(), "refusing to delete") {
		t.Fatalf("createEphemeralDataset(post_500_other_owner_ds) error = %v, want 'refusing to delete'", otherOwnerErr)
	}
	if deleteCalls.Load() != 0 {
		t.Fatalf("foreign owner label DELETE calls = %d, want 0", deleteCalls.Load())
	}
	commitOnPostError.Store(false)
	postStatus.Store(http.StatusOK)
	delStatus.Store(http.StatusNoContent)
}

func TestRunPartialFailureEmptyWindowInvalidOffloadAndPanicRecovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()

	// 1. Empty measurement window (canceled context → 0 samples / 0 acked rows) must fail.
	canceledCtx, cancelImmediate := context.WithCancel(ctx)
	cancelImmediate()
	if _, err := Run(canceledCtx, RunnerConfig{
		Mode:             ModeBQFake,
		Signals:          []string{"traces"},
		Duration:         100 * time.Millisecond,
		BatchSize:        10,
		Workers:          1,
		TargetRate:       10,
		SimulateAckDelay: 50 * time.Millisecond,
	}); err == nil {
		t.Fatal("Run with canceled context and 0 completed batches succeeded, want non-nil error")
	}

	// 2. Regular file passed as OffloadDir fails pre-validation with "not a directory".
	tmpFile := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(tmpFile, []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile(%s): %v", tmpFile, err)
	}
	if _, err := Run(ctx, RunnerConfig{
		Mode:       ModeBQFake,
		Signals:    []string{"traces"},
		Duration:   100 * time.Millisecond,
		BatchSize:  4,
		Workers:    1,
		OffloadDir: tmpFile,
	}); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("Run(OffloadDir=regular file) error = %v, want 'not a directory'", err)
	}

	// 3. Underlying offload filesystem error during worker execution is preserved via errors.Join.
	offloadRoot := t.TempDir()
	// Create a regular file at "<offloadRoot>/local-offload-bench" so validateRunConfig
	// sees offloadRoot as a valid directory, but WriteObject's MkdirAll("<offloadRoot>/local-offload-bench/...")
	// fails with ENOTDIR ("not a directory") on every batch.
	blockerFile := filepath.Join(offloadRoot, "local-offload-bench")
	if err := os.WriteFile(blockerFile, []byte("blocker"), 0o600); err != nil {
		t.Fatalf("WriteFile(%s): %v", blockerFile, err)
	}
	_, offloadErr := Run(ctx, RunnerConfig{
		Mode:                  ModeBQFake,
		Signals:               []string{"traces"},
		Duration:              120 * time.Millisecond,
		BatchSize:             4,
		Workers:               1,
		PayloadBytes:          1024,
		OffloadDir:            offloadRoot,
		OffloadThresholdBytes: 512,
	})
	if offloadErr == nil || (!strings.Contains(offloadErr.Error(), "not a directory") && !strings.Contains(offloadErr.Error(), "The system cannot find the path specified")) {
		t.Fatalf("Run() with failing offload WriteObject error = %v, want underlying directory error preserved", offloadErr)
	}

	// 4. Worker panic is recovered into a structured error and exporter is shut down cleanly (0 leaked goroutines).
	_, panicErr := Run(ctx, RunnerConfig{
		Mode:      ModeBQFake,
		Signals:   []string{"traces"},
		Duration:  200 * time.Millisecond,
		BatchSize: 8,
		Workers:   2,
		workerHook: func(_, seq int) {
			if seq == 1 {
				panic("simulated worker fault")
			}
		},
	})
	if panicErr == nil || !strings.Contains(panicErr.Error(), "panicked: simulated worker fault") {
		t.Fatalf("Run() with panicking worker error = %v, want recovered panic error", panicErr)
	}

	// 5. Large >4 MiB ProtoRows batch (500 spans x 16 KiB = ~8 MiB request) succeeds against bqfake.
	largeRep, err := Run(ctx, RunnerConfig{
		Mode:               ModeBQFake,
		Signals:            []string{"traces"},
		Duration:           10 * time.Second,
		maxBatches:         2,
		BatchSize:          500,
		Workers:            1,
		StreamPoolSize:     1,
		ConnectionPoolSize: 1,
		PayloadBytes:       16384,
	})
	if err != nil {
		t.Fatalf("Run(500 x 16 KiB >4 MiB batch) error: %v", err)
	}
	if largeRep.Results[0].BatchesFailed != 0 || largeRep.Results[0].Telemetry.AcknowledgedRows < 500 {
		t.Fatalf("large batch result: failed=%d, acked=%d, want failed=0, acked>=500",
			largeRep.Results[0].BatchesFailed, largeRep.Results[0].Telemetry.AcknowledgedRows)
	}
	if largeRep.Results[0].BytesPerRow <= 16384 {
		t.Fatalf("large batch BytesPerRow = %f, want > 16384", largeRep.Results[0].BytesPerRow)
	}

	// 6. Retry-uninflated BytesPerRow vs AttemptedBytesPerAckedRow under SimulateThrottleEvery=2.
	baseRep, err := Run(ctx, RunnerConfig{
		Mode:       ModeBQFake,
		Signals:    []string{"traces"},
		Duration:   10 * time.Second,
		maxBatches: 4,
		BatchSize:  28,
		Workers:    1,
	})
	if err != nil {
		t.Fatalf("Run(baseline) error: %v", err)
	}
	throttleRep, err := Run(ctx, RunnerConfig{
		Mode:                  ModeBQFake,
		Signals:               []string{"traces"},
		Duration:              10 * time.Second,
		maxBatches:            4,
		BatchSize:             28,
		Workers:               1,
		SimulateThrottleEvery: 2,
	})
	if err != nil {
		t.Fatalf("Run(throttled) error: %v", err)
	}
	if throttleRep.Results[0].Telemetry.Retries <= 0 {
		t.Fatalf("throttled Retries = %d, want > 0", throttleRep.Results[0].Telemetry.Retries)
	}
	if math.Abs(throttleRep.Results[0].BytesPerRow-baseRep.Results[0].BytesPerRow) > 5.0 {
		t.Fatalf("throttled BytesPerRow = %.2f vs baseline %.2f, want retry-uninflated match",
			throttleRep.Results[0].BytesPerRow, baseRep.Results[0].BytesPerRow)
	}
	if throttleRep.Results[0].AttemptedBytesPerAckedRow <= throttleRep.Results[0].BytesPerRow {
		t.Fatalf("throttled AttemptedBytesPerAckedRow (%.2f) must exceed single-append BytesPerRow (%.2f)",
			throttleRep.Results[0].AttemptedBytesPerAckedRow, throttleRep.Results[0].BytesPerRow)
	}
	// Verify WireMBPerSec reflects single-attempt BytesPerRow * AchievedRowsPerSec rather than retry-inflated AppendBytesTotal.
	expectedWireMB := (throttleRep.Results[0].BytesPerRow * throttleRep.Results[0].AchievedRowsPerSec) / (1024.0 * 1024.0)
	inflatedWireMB := (throttleRep.Results[0].AttemptedBytesPerAckedRow * throttleRep.Results[0].AchievedRowsPerSec) / (1024.0 * 1024.0)
	if math.Abs(throttleRep.Results[0].WireMBPerSec-expectedWireMB) > math.Max(0.15, expectedWireMB*0.03) {
		t.Fatalf("throttled WireMBPerSec = %.2f, want ~%.2f (inflated would be %.2f)",
			throttleRep.Results[0].WireMBPerSec, expectedWireMB, inflatedWireMB)
	}

	// 6b. Uneven split-batch retry (500 spans x 16 KiB = ~9.13 MiB -> split into 9 uneven
	// AppendRows chunks: eight 57-row chunks and one 44-row tail chunk under 1 MiB max_request_bytes)
	// with SimulateThrottleEvery=1 must preserve exact uninflated BytesPerRow.
	splitThrottleRep, err := Run(ctx, RunnerConfig{
		Mode:                  ModeBQFake,
		Signals:               []string{"traces"},
		Duration:              10 * time.Second,
		maxBatches:            2,
		BatchSize:             500,
		Workers:               1,
		StreamPoolSize:        1,
		ConnectionPoolSize:    1,
		PayloadBytes:          16384,
		SimulateThrottleEvery: 1,
	})
	if err != nil {
		t.Fatalf("Run(split 500 x 16 KiB throttled) error: %v", err)
	}
	if splitThrottleRep.Results[0].Telemetry.Retries <= 0 {
		t.Fatalf("split throttled Retries = %d, want > 0", splitThrottleRep.Results[0].Telemetry.Retries)
	}
	if math.Abs(splitThrottleRep.Results[0].BytesPerRow-largeRep.Results[0].BytesPerRow) > 1.0 {
		t.Fatalf("split throttled BytesPerRow = %.2f vs unthrottled %.2f, want exact match within 1 B",
			splitThrottleRep.Results[0].BytesPerRow, largeRep.Results[0].BytesPerRow)
	}
	if splitThrottleRep.Results[0].AttemptedBytesPerAckedRow <= splitThrottleRep.Results[0].BytesPerRow {
		t.Fatalf("split throttled AttemptedBytesPerAckedRow (%.2f) must exceed BytesPerRow (%.2f)",
			splitThrottleRep.Results[0].AttemptedBytesPerAckedRow, splitThrottleRep.Results[0].BytesPerRow)
	}
	// Also verify measureSingleAttemptBytesPerRow (used in live mode when Retries > 0) matches
	// bqfake AckedBytes()/AcknowledgedRows across all three signals.
	for _, sig := range []string{"traces", "logs", "metrics"} {
		sampleCfg := RunnerConfig{
			Mode:         ModeBQFake,
			Signals:      []string{sig},
			Duration:     100 * time.Millisecond,
			BatchSize:    28,
			Workers:      1,
			PayloadBytes: 16384,
			Redaction:    true,
		}
		if err := sampleCfg.Normalize(); err != nil {
			t.Fatalf("Normalize(%s): %v", sig, err)
		}
		singleBPR, err := measureSingleAttemptBytesPerRow(sampleCfg, sig)
		if err != nil || singleBPR <= 0 {
			t.Fatalf("measureSingleAttemptBytesPerRow(%s) = %f, err = %v, want > 0, nil", sig, singleBPR, err)
		}
	}

	// 7. Pre-append offload failures under AllowPartialFailures=true must not
	// dilute BytesPerRow (since ConsumeTraces was not dispatched for those batches).
	cleanOffloadDir := t.TempDir()
	cleanOffloadRep, err := Run(ctx, RunnerConfig{
		Mode:                  ModeBQFake,
		Signals:               []string{"traces"},
		Duration:              10 * time.Second,
		maxBatches:            4,
		BatchSize:             28,
		Workers:               1,
		PayloadBytes:          1024,
		UniquePayloads:        true,
		OffloadDir:            cleanOffloadDir,
		OffloadThresholdBytes: 512,
	})
	if err != nil {
		t.Fatalf("Run(cleanOffload) error: %v", err)
	}
	flakyOffloadRoot := t.TempDir()
	flakyBucketPath := filepath.Join(flakyOffloadRoot, "local-offload-bench")
	partialOffloadRep, err := Run(ctx, RunnerConfig{
		Mode:                  ModeBQFake,
		Signals:               []string{"traces"},
		Duration:              10 * time.Second,
		maxBatches:            4,
		BatchSize:             28,
		Workers:               1,
		PayloadBytes:          1024,
		UniquePayloads:        true,
		OffloadDir:            flakyOffloadRoot,
		OffloadThresholdBytes: 512,
		AllowPartialFailures:  true,
		workerHook: func(_, seq int) {
			switch seq {
			case 1:
				_ = os.RemoveAll(flakyBucketPath)
				_ = os.WriteFile(flakyBucketPath, []byte("blocker"), 0o600)
			case 2:
				_ = os.Remove(flakyBucketPath)
			}
		},
	})
	if err != nil {
		t.Fatalf("Run(partialOffload, AllowPartialFailures=true) error: %v", err)
	}
	if partialOffloadRep.Results[0].BatchesFailed <= 0 || partialOffloadRep.Results[0].BatchesSucceeded <= 0 {
		t.Fatalf("partialOffload BatchesFailed=%d, BatchesSucceeded=%d, want both > 0",
			partialOffloadRep.Results[0].BatchesFailed, partialOffloadRep.Results[0].BatchesSucceeded)
	}
	if math.Abs(partialOffloadRep.Results[0].BytesPerRow-cleanOffloadRep.Results[0].BytesPerRow) > 5.0 {
		t.Fatalf("partialOffload BytesPerRow = %.2f vs cleanOffload %.2f, want pre-append offload failures excluded from BytesPerRow denominator",
			partialOffloadRep.Results[0].BytesPerRow, cleanOffloadRep.Results[0].BytesPerRow)
	}
}

func TestDocsCostModelOffloadSizesAndBenchmarkReportJSON(t *testing.T) {
	t.Parallel()
	// 1. Verify exact single-row ProtoRows serialized sizes (inline vs ObjectRef offload)
	// and content-addressed GCS object key format (no .json extension) documented in docs/cost-estimation.md.
	gen := NewGenerator(GeneratorConfig{
		PayloadBytes: 16384,
	})
	tdInline := gen.TracesBatch(28)
	ldInline := gen.LogsBatch(28)
	mdInline := gen.MetricsBatch(28)

	tOpts := transform.Options{
		Limits: transform.DefaultLimits(),
	}
	spanEnc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(SpansTableSchema): %v", err)
	}
	logEnc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(LogsTableSchema): %v", err)
	}
	metricEnc, err := protoenc.New(schema.MetricsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(MetricsTableSchema): %v", err)
	}
	encodeSumBytes := func(enc *protoenc.Encoder, rows []transform.Row) int {
		var sum int
		for _, r := range rows {
			b, encErr := enc.Encode(r)
			if encErr != nil {
				t.Fatalf("enc.Encode: %v", encErr)
			}
			sum += len(b)
		}
		return sum
	}

	inlineSpanRows, _ := transform.SpanRows(tdInline, tOpts)
	inlineSpanBytes := encodeSumBytes(spanEnc, inlineSpanRows)
	if math.Abs(float64(inlineSpanBytes)/28.0-17559.0) > 10.0 {
		t.Fatalf("inlineSpanBytes/28 = %.2f (%d B), want ~17559 B/span", float64(inlineSpanBytes)/28.0, inlineSpanBytes)
	}

	inlineLogRows, _ := transform.LogRows(ldInline, tOpts)
	inlineLogBytes := encodeSumBytes(logEnc, inlineLogRows)
	if inlineLogBytes <= 400000 {
		t.Fatalf("inlineLogBytes = %d, want > 400000", inlineLogBytes)
	}

	inlineMetricRows, _ := transform.MetricRows(mdInline, tOpts)
	inlineMetricBytes := encodeSumBytes(metricEnc, inlineMetricRows)
	if int(math.Round(float64(inlineMetricBytes)/28.0)) != 911 {
		t.Fatalf("inlineMetricBytes = %d (%.2f B/point), want 911 B/point", inlineMetricBytes, float64(inlineMetricBytes)/28.0)
	}

	// Offload via internal/offload with MinBytes=4096 and verify exact offloaded row sizes and object keys.
	offloadRoot := t.TempDir()
	store := &localDirBlobStore{rootDir: offloadRoot}
	offloader, err := offload.New(store, offload.Options{
		Bucket:         "local-offload-bench",
		Prefix:         "otel-offload",
		MinBytes:       4096,
		MaxObjectBytes: 64 * 1024 * 1024,
		MaxConcurrency: 8,
		CacheSize:      10000,
		Timeout:        5 * time.Second,
	})
	if err != nil {
		t.Fatalf("offload.New: %v", err)
	}

	genOff := NewGenerator(GeneratorConfig{
		PayloadBytes: 16384,
	})
	tdOff := genOff.TracesBatch(28)
	ldOff := genOff.LogsBatch(28)

	offOpts := transform.Options{
		Limits:           transform.DefaultLimits(),
		PayloadOffloader: offloader,
	}
	offSpanRows, spanOffErrs := transform.SpanRows(tdOff, offOpts)
	if len(spanOffErrs) != 0 {
		t.Fatalf("transform.SpanRows(offOpts) errs: %v", spanOffErrs)
	}
	offSpanBytes := encodeSumBytes(spanEnc, offSpanRows)
	// v0alpha3 drops *_schema sidecars, schema_version, and the 6 outer
	// payload_refs wrapper fields, cutting offloaded span size to ~1,537.36 B/span.
	if math.Abs(float64(offSpanBytes)/28.0-1537.36) > 1.0 {
		t.Fatalf("offSpanBytes = %d (%.2f B/span), want ~1537.36 B/span", offSpanBytes, float64(offSpanBytes)/28.0)
	}

	offLogRows, logOffErrs := transform.LogRows(ldOff, offOpts)
	if len(logOffErrs) != 0 {
		t.Fatalf("transform.LogRows(offOpts) errs: %v", logOffErrs)
	}
	offLogBytes := encodeSumBytes(logEnc, offLogRows)
	if math.Abs(float64(offLogBytes)/28.0-1174.79) > 1.0 {
		t.Fatalf("offLogBytes = %d (%.2f B/log), want ~1174.79 B/log", offLogBytes, float64(offLogBytes)/28.0)
	}

	turnBytesOffload := int(math.Round((float64(offSpanBytes)*4 + float64(offLogBytes)*2 + float64(inlineMetricBytes)*2) / 28.0))
	if math.Abs(float64(turnBytesOffload)-10321.0) > 5.0 {
		t.Fatalf("turnBytesOffload = %d, want ~10321", turnBytesOffload)
	}

	keyPattern := regexp.MustCompile(`^otel-offload/(spans|logs)/\d{4}-\d{2}-\d{2}/[0-9a-f]{64}$`)
	bucketDir := filepath.Join(offloadRoot, "local-offload-bench")
	var objectCount int
	err = filepath.WalkDir(bucketDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		rel, relErr := filepath.Rel(bucketDir, path)
		if relErr != nil {
			return relErr
		}
		rel = filepath.ToSlash(rel)
		if !keyPattern.MatchString(rel) {
			t.Fatalf("offloaded object key %q does not match %s (must not have .json suffix)", rel, keyPattern)
		}
		objectCount++
		return nil
	})
	if err != nil || objectCount == 0 {
		t.Fatalf("walking offloaded objects: count=%d err=%v", objectCount, err)
	}

	// 2. Verify docs/cost-estimation.md contains the exact verified figures and no stale pricing/sizes.
	costDocRaw, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "cost-estimation.md"))
	if err != nil {
		t.Fatalf("ReadFile(docs/cost-estimation.md): %v", err)
	}
	costDoc := strings.ReplaceAll(string(costDocRaw), "\r\n", "\n")
	for _, wantSubstr := range []string{
		"1,537 B",
		"1,175 B",
		"10,321 B / turn",
		"`gs://<bucket>/<prefix>/<signal>/YYYY-MM-DD/<sha256>`",
		"`$0.010` / 1,000 ops",
		"$36.00",
		"$360.00",
		"$3,600.00",
		"$187.14",
		"$1,871.41",
		"$18,714.11",
		"$19.56",
		"$78.26",
		"$313.02",
		"$19.56 / mo",
		"$81.78 / mo",
		"$136.20 / mo",
		"$454.96 / mo",
		"$405.07 / mo",
		"$1,405.39 / mo",
		"$4,104.53 / mo",
		"1,408.49 B",
		"515.49 B",
		"~98.7%",
		"~97.4%",
		"~94.8%",
		"~95.0%",
		"~90.2%",
		"$7,080.63 / mo",
		"99.95%",
		"26.7%",
		"51.1%",
		"63.3%",
		"46.9%",
		"64.6%",
		"73.5%",
		"`10 MiB` per-query minimum",
		"0.137 TiB/mo",
	} {
		if !strings.Contains(costDoc, wantSubstr) {
			t.Errorf("docs/cost-estimation.md missing expected substring %q", wantSubstr)
		}
	}
	for _, forbiddenSubstr := range []string{
		"<sha256>.json",
		"| **GCS Standard Class A Ops (`PUT`)** | `$0.005` / 1,000 ops |",
		"$24 / vCPU-mo",
		"$58.60",
		"$234.40",
		"2,228 B",
		"1,717 B",
		"14,850 B",
		"2,402 B",
		"1,872 B",
		"15,855 B / turn",
		"$19.68 / mo",
		"$83.01 / mo",
		"$141.29 / mo",
		"$456.47 / mo",
		"$455.92 / mo",
		"$1,456.22 / mo",
		"$4,163.40 / mo",
		"$136.91 / mo",
		"$412.17 / mo",
		"$1,412.49 / mo",
		"$4,109.62 / mo",
		"~95.1%",
		"~90.7%",
		"$7,080.52",
		"99.96%",
	} {
		if strings.Contains(costDoc, forbiddenSubstr) {
			t.Errorf("docs/cost-estimation.md contains stale substring %q", forbiddenSubstr)
		}
	}

	// 3. Verify docs/benchmarks/v0.1.0-performance-envelope.md Section 5 JSON snippet
	// unmarshals cleanly into BenchmarkReport with DisallowUnknownFields() and matches Table 5.1.
	benchDocRaw, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "benchmarks", "v0.1.0-performance-envelope.md"))
	if err != nil {
		t.Fatalf("ReadFile(docs/benchmarks/v0.1.0-performance-envelope.md): %v", err)
	}
	benchDoc := strings.ReplaceAll(string(benchDocRaw), "\r\n", "\n")
	for _, wantBenchSubstr := range []string{
		"Encoded-Row MiB/s",
		"**`14 of 18` Go packages with tests**",
		"+48.5%` to `+56.1%",
		"+47.0%` to `+48.3%",
		"+19.8%` to `+28.0%",
	} {
		if !strings.Contains(benchDoc, wantBenchSubstr) {
			t.Errorf("docs/benchmarks/v0.1.0-performance-envelope.md missing %q", wantBenchSubstr)
		}
	}

	jsonStart := strings.Index(benchDoc, "```json\n")
	if jsonStart < 0 {
		t.Fatal("missing ```json block in docs/benchmarks/v0.1.0-performance-envelope.md")
	}
	jsonBody := benchDoc[jsonStart+len("```json\n"):]
	jsonEnd := strings.Index(jsonBody, "\n```")
	if jsonEnd < 0 {
		t.Fatal("unterminated ```json block in docs/benchmarks/v0.1.0-performance-envelope.md")
	}
	jsonSnippet := jsonBody[:jsonEnd]

	dec := json.NewDecoder(strings.NewReader(jsonSnippet))
	dec.DisallowUnknownFields()
	var docReport BenchmarkReport
	if err := dec.Decode(&docReport); err != nil {
		t.Fatalf("BenchmarkReport JSON snippet in docs/benchmarks/v0.1.0-performance-envelope.md failed strict schema decode: %v", err)
	}
	if docReport.Timestamp != "2026-10-25T23:14:06Z" || !docReport.EphemeralDatasetDeleted || docReport.Config.Mode != ModeLive {
		t.Fatalf("unexpected docReport header fields: timestamp=%q deleted=%t mode=%q",
			docReport.Timestamp, docReport.EphemeralDatasetDeleted, docReport.Config.Mode)
	}
	if len(docReport.Results) != 3 {
		t.Fatalf("len(docReport.Results) = %d, want 3", len(docReport.Results))
	}
	wantRates := map[string]float64{
		"traces":  10404.2,
		"logs":    9593.6,
		"metrics": 9185.0,
	}
	for _, r := range docReport.Results {
		if r.AchievedRowsPerSec != wantRates[r.Signal] {
			t.Errorf("docReport signal %s AchievedRowsPerSec = %v, want %v", r.Signal, r.AchievedRowsPerSec, wantRates[r.Signal])
		}
		if r.Telemetry.AcknowledgedRows <= 0 || r.Latency.Samples <= 0 {
			t.Errorf("docReport signal %s has empty telemetry/latency: %+v", r.Signal, r)
		}
	}
}

func TestValidateRunConfigCollectorModeRespectsYAMLWriteLimits(t *testing.T) {
	collectorYAML := `
extensions:
  file_storage/test:
    directory: /var/lib/otelcol/orig
receivers:
  otlp: {}
exporters:
  bigquery:
    sending_queue:
      enabled: true
      storage: file_storage/test
    write:
      max_row_bytes: 262144
      backpressure:
        enabled: true
        min_request_bytes: 131072
service:
  extensions: [file_storage/test]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	cfgPath := filepath.Join(t.TempDir(), "collector-write-limits.yaml")
	if err := os.WriteFile(cfgPath, []byte(collectorYAML), 0o600); err != nil {
		t.Fatalf("write collector YAML: %v", err)
	}

	validCfg := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    os.Args[0],
		CollectorConfig: cfgPath,
		Signals:         []string{"logs"},
		MaxRequestBytes: 524288, // 512 KiB < factory default 1 MiB, >= YAML max_row_bytes 256 KiB
	}
	if err := validateRunConfig(t.Context(), &validCfg, nil); err != nil {
		t.Fatalf("validateRunConfig(MaxRequestBytes=524288) unexpected error: %v", err)
	}
	if _, statErr := os.Stat("preflight"); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("dry-run preflight should not create ./preflight directory on disk, stat err = %v", statErr)
	}

	invalidCfg := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    os.Args[0],
		CollectorConfig: cfgPath,
		Signals:         []string{"logs"},
		MaxRequestBytes: 131072, // 128 KiB < YAML max_row_bytes 256 KiB
	}
	err := validateRunConfig(t.Context(), &invalidCfg, nil)
	if err == nil {
		t.Fatal("expected validateRunConfig(MaxRequestBytes=131072 < max_row_bytes=262144) to fail")
	}
	if !strings.Contains(err.Error(), "max_request_bytes") && !strings.Contains(err.Error(), "max_row_bytes") {
		t.Fatalf("expected error mentioning max_request_bytes/max_row_bytes, got %v", err)
	}
}

func TestFormatMarkdownCollectorLatencyNote(t *testing.T) {
	t.Parallel()
	collectorRep := &BenchmarkReport{
		GoVersion:  "go1.26.0",
		GOOS:       "linux",
		GOARCH:     "amd64",
		NumCPU:     4,
		GOMAXPROCS: 4,
		Config: RunnerConfig{
			Mode:            ModeCollector,
			WorkloadProfile: WorkloadProfileAccessLogs,
		},
		Results: []SignalResult{
			{
				Signal:          "logs",
				StreamPoolSize:  4,
				IncompleteDrain: true,
				DrainWarning:    "timed out waiting for drain",
			},
		},
	}
	collectorMD := FormatMarkdown(collectorRep)
	const wantNote = "> **Collector Latency Note**: `p50`/`p95`/`p99` measure client-to-Collector OTLP gRPC export round-trip latency; Storage Write API append-ack latency is reported in `telemetry.append_result_wait_mean_ms`."
	noteIdx := strings.Index(collectorMD, wantNote)
	if noteIdx < 0 {
		t.Fatalf("FormatMarkdown(ModeCollector) missing Collector Latency Note:\n%s", collectorMD)
	}
	warnIdx := strings.Index(collectorMD, "Incomplete Drain Warning")
	if warnIdx < 0 || noteIdx > warnIdx {
		t.Fatalf("expected Collector Latency Note before Incomplete Drain Warning (noteIdx=%d, warnIdx=%d):\n%s", noteIdx, warnIdx, collectorMD)
	}

	fakeRep := &BenchmarkReport{
		GoVersion:  "go1.26.0",
		GOOS:       "linux",
		GOARCH:     "amd64",
		NumCPU:     4,
		GOMAXPROCS: 4,
		Config: RunnerConfig{
			Mode:            ModeBQFake,
			WorkloadProfile: WorkloadProfileGenAIMixed,
		},
		Results: []SignalResult{
			{
				Signal:         "traces",
				StreamPoolSize: 4,
			},
		},
	}
	fakeMD := FormatMarkdown(fakeRep)
	if strings.Contains(fakeMD, "Collector Latency Note") {
		t.Fatalf("FormatMarkdown(ModeBQFake) should omit Collector Latency Note:\n%s", fakeMD)
	}
}

func TestSubtractTelemetrySnapshotPreservesSub10msWaitPrecision(t *testing.T) {
	t.Parallel()
	makeRM := func(count uint64, sumSec float64) metricdata.ResourceMetrics {
		return metricdata.ResourceMetrics{
			ScopeMetrics: []metricdata.ScopeMetrics{
				{
					Metrics: []metricdata.Metrics{
						{
							Name: "otelcol_exporter_bigquery_append_result_wait",
							Data: metricdata.Histogram[float64]{
								DataPoints: []metricdata.HistogramDataPoint[float64]{
									{Count: count, Sum: sumSec},
								},
							},
						},
					},
				},
			},
		}
	}

	// Both 0.0020s and 0.0044s round to 0.00 under round2; subtracting rounded
	// sums would yield 0ms instead of 1.2ms ((0.0024s * 1000) / 2).
	before := extractTelemetrySnapshot(makeRM(2, 0.0020))
	after := extractTelemetrySnapshot(makeRM(4, 0.0044))
	delta := subtractTelemetrySnapshot(after, before)
	if delta.AppendWaitCount != 2 {
		t.Fatalf("delta.AppendWaitCount = %d, want 2", delta.AppendWaitCount)
	}
	if delta.AppendWaitMeanMs != 1.2 {
		t.Fatalf("delta.AppendWaitMeanMs = %v, want 1.2", delta.AppendWaitMeanMs)
	}

	// 0.0042s rounds to 0.00 while 0.0086s rounds to 0.01; subtracting rounded
	// sums would yield 5.0ms instead of 2.2ms ((0.0044s * 1000) / 2).
	beforeCross := extractTelemetrySnapshot(makeRM(2, 0.0042))
	afterCross := extractTelemetrySnapshot(makeRM(4, 0.0086))
	deltaCross := subtractTelemetrySnapshot(afterCross, beforeCross)
	if deltaCross.AppendWaitMeanMs != 2.2 {
		t.Fatalf("deltaCross.AppendWaitMeanMs = %v, want 2.2", deltaCross.AppendWaitMeanMs)
	}
}

func TestRunModeBQFakeSimulateThrottleEveryNeverFiredFailsClosed(t *testing.T) {
	// Safe in parallel: bounded by maxBatches=1 with generous Duration/timeout
	// headroom so CPU contention under -race does not trip the cutoff early.
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()

	unfiredCfg := RunnerConfig{
		Mode:                  ModeBQFake,
		Signals:               []string{"logs"},
		Duration:              15 * time.Second,
		BatchSize:             10,
		Workers:               1,
		SimulateThrottleEvery: 5,
		maxBatches:            1,
	}
	unfiredRep, err := Run(ctx, unfiredCfg)
	if err == nil || !strings.Contains(err.Error(), "never fired on destination table") {
		t.Fatalf("Run(SimulateThrottleEvery=5, maxBatches=1) err = %v, want error containing 'never fired on destination table'", err)
	}
	if unfiredRep == nil || len(unfiredRep.Results) != 1 || unfiredRep.Results[0].Signal != "logs" ||
		unfiredRep.Results[0].RecordsSubmitted != 10 || unfiredRep.Results[0].DeliveredRows != 10 || unfiredRep.Results[0].Latency.Samples == 0 {
		t.Fatalf("expected populated measured SignalResult when SimulateThrottleEvery missed, got %+v", unfiredRep)
	}

	firedCfg := RunnerConfig{
		Mode:                  ModeBQFake,
		Signals:               []string{"logs"},
		Duration:              15 * time.Second,
		BatchSize:             10,
		Workers:               1,
		SimulateThrottleEvery: 1,
		maxBatches:            1,
	}
	rep, err := Run(ctx, firedCfg)
	if err != nil {
		t.Fatalf("Run(SimulateThrottleEvery=1, maxBatches=1) unexpected error: %v", err)
	}
	if len(rep.Results) != 1 || rep.Results[0].Telemetry.Retries < 1 {
		t.Fatalf("expected >= 1 retry when SimulateThrottleEvery=1 fired, got %+v", rep.Results)
	}
}

func TestValidateCollectorPreflightConfigResolvesWriteEnvRefs(t *testing.T) {
	tmpDir := t.TempDir()
	writeCfg := func(name, writeBlock string) string {
		p := filepath.Join(tmpDir, name)
		content := fmt.Sprintf(`
receivers:
  otlp: {}
exporters:
  bigquery:
    write:
%s
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`, writeBlock)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
		return p
	}

	envMRBPath := writeCfg("env-mrb.yaml", `      max_row_bytes: "${env:TEST_PREFLIGHT_MAX_ROW_BYTES}"`)

	t.Run("valid_env_int", func(t *testing.T) {
		t.Setenv("TEST_PREFLIGHT_MAX_ROW_BYTES", "262144")
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    os.Args[0],
			CollectorConfig: envMRBPath,
			Signals:         []string{"logs"},
			MaxRequestBytes: 524288,
		}
		if err := validateRunConfig(t.Context(), &cfg, nil); err != nil {
			t.Fatalf("validateRunConfig(262144) unexpected error: %v", err)
		}
		cfgTooSmallReq := cfg
		cfgTooSmallReq.MaxRequestBytes = 131072
		if err := validateRunConfig(t.Context(), &cfgTooSmallReq, nil); err == nil {
			t.Fatal("expected validateRunConfig error when MaxRequestBytes (131072) < env max_row_bytes (262144)")
		}
	})

	for _, badVal := range []string{"0", "", "notanint"} {
		t.Run("bad_env_mrb_"+badVal, func(t *testing.T) {
			t.Setenv("TEST_PREFLIGHT_MAX_ROW_BYTES", badVal)
			cfg := RunnerConfig{
				Mode:            ModeCollector,
				CollectorBin:    os.Args[0],
				CollectorConfig: envMRBPath,
				Signals:         []string{"logs"},
			}
			if err := validateRunConfig(t.Context(), &cfg, nil); err == nil {
				t.Fatalf("expected validateRunConfig error for TEST_PREFLIGHT_MAX_ROW_BYTES=%q", badVal)
			}
		})
	}

	t.Run("unset_env_mrb_with_default", func(t *testing.T) {
		defPath := writeCfg("def-mrb.yaml", `      max_row_bytes: "${env:TEST_UNSET_PREFLIGHT_MRB_XYZ:-262144}"`)
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    os.Args[0],
			CollectorConfig: defPath,
			Signals:         []string{"logs"},
			MaxRequestBytes: 524288,
		}
		if err := validateRunConfig(t.Context(), &cfg, nil); err != nil {
			t.Fatalf("validateRunConfig(default 262144) unexpected error: %v", err)
		}
	})

	t.Run("file_ref_mrb_fails_closed", func(t *testing.T) {
		filePath := writeCfg("file-mrb.yaml", `      max_row_bytes: "${file:mrb}"`)
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    os.Args[0],
			CollectorConfig: filePath,
			Signals:         []string{"logs"},
		}
		if err := validateRunConfig(t.Context(), &cfg, nil); err == nil {
			t.Fatal("expected validateRunConfig error for ${file:mrb}")
		}
	})

	t.Run("backpressure_enabled_env_unset_empty_and_yes", func(t *testing.T) {
		bpPath := writeCfg("env-bp.yaml", "      backpressure:\n        enabled: \"${env:TEST_PREFLIGHT_BP_ENABLED}\"")
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    os.Args[0],
			CollectorConfig: bpPath,
			Signals:         []string{"logs"},
		}
		// Unset expands to empty YAML nil -> false (matches live otelcol-bq validate).
		if err := validateRunConfig(t.Context(), &cfg, nil); err != nil {
			t.Fatalf("validateRunConfig(unset BP enabled) unexpected error: %v", err)
		}
		t.Setenv("TEST_PREFLIGHT_BP_ENABLED", "")
		if err := validateRunConfig(t.Context(), &cfg, nil); err != nil {
			t.Fatalf("validateRunConfig(empty BP enabled) unexpected error: %v", err)
		}
		t.Setenv("TEST_PREFLIGHT_BP_ENABLED", "yes")
		if err := validateRunConfig(t.Context(), &cfg, nil); err == nil {
			t.Fatal("expected validateRunConfig error for TEST_PREFLIGHT_BP_ENABLED=yes")
		}
	})
}

func TestNormalizeDefaultCollectorLogsConfigAbsolutePath(t *testing.T) {
	absCfg, err := filepath.Abs(resolveCollectorConfigPath("example/otel-collector-high-volume-logs.yaml"))
	if err != nil {
		t.Fatalf("filepath.Abs: %v", err)
	}
	cfg := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    os.Args[0],
		CollectorConfig: absCfg,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("cfg.Normalize() unexpected error: %v", err)
	}
	if cfg.WorkloadProfile != WorkloadProfileAccessLogs {
		t.Fatalf("WorkloadProfile = %q, want %q", cfg.WorkloadProfile, WorkloadProfileAccessLogs)
	}
	if !slices.Equal(cfg.Signals, []string{"logs"}) {
		t.Fatalf("Signals = %v, want [logs]", cfg.Signals)
	}
}

func TestRunBQFakeUpstreamInsertIDUniqueIdentities(t *testing.T) {
	// Safe in parallel: bounded by maxBatches=10 with generous Duration/timeout
	// headroom so CPU contention under -race does not trip the cutoff early.
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	fakeSrv, err := bqfake.New()
	if err != nil {
		t.Fatalf("bqfake.New: %v", err)
	}
	defer func() { _ = fakeSrv.Close() }()

	cfg := RunnerConfig{
		Mode:             ModeBQFake,
		WorkloadProfile:  WorkloadProfileAccessLogs,
		UpstreamInsertID: true,
		Signals:          []string{"logs"},
		Workers:          2,
		BatchSize:        2,
		maxBatches:       10,
		Duration:         15 * time.Second,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("cfg.Normalize: %v", err)
	}

	res, softErr, hardErr := runSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
	if hardErr != nil {
		t.Fatalf("runSingleSignalWithFake hardErr = %v, want nil", hardErr)
	}
	if softErr != nil {
		t.Fatalf("runSingleSignalWithFake softErr = %v, want nil", softErr)
	}
	if res.RecordsSubmitted != 20 {
		t.Fatalf("RecordsSubmitted = %d, want 20", res.RecordsSubmitted)
	}
	if res.Telemetry.AcknowledgedRows != 20 {
		t.Fatalf("Telemetry.AcknowledgedRows = %d, want 20", res.Telemetry.AcknowledgedRows)
	}

	rows := fakeSrv.Rows("otel_logs")
	if len(rows) != 20 {
		t.Fatalf("len(fakeSrv.Rows(otel_logs)) = %d, want 20", len(rows))
	}
	seenInsertIDs := make(map[string]struct{}, 20)
	seenTuples := make(map[string]struct{}, 20)
	for i, r := range rows {
		insertID, _ := r["insert_id"].(string)
		if !strings.HasPrefix(insertID, "edge-") {
			t.Fatalf("row[%d] insert_id = %q, want prefix \"edge-\"", i, insertID)
		}
		seenInsertIDs[insertID] = struct{}{}
		tuple := fmt.Sprintf("%v|%v|%s", r["log_name"], r["timestamp"], insertID)
		seenTuples[tuple] = struct{}{}
	}
	if len(seenInsertIDs) != 20 {
		t.Fatalf("distinct insert_id count = %d, want 20", len(seenInsertIDs))
	}
	if len(seenTuples) != 20 {
		t.Fatalf("distinct (log_name, timestamp, insert_id) tuple count = %d, want 20", len(seenTuples))
	}
}

func TestRunZeroAckedReportsZeroWireMBPerSec(t *testing.T) {
	// Safe in parallel: bounded by maxBatches=1 with generous Duration/timeout
	// headroom so CPU contention under -race does not trip the cutoff early.
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	fakeSrv, err := bqfake.New()
	if err != nil {
		t.Fatalf("bqfake.New: %v", err)
	}
	defer func() { _ = fakeSrv.Close() }()

	fakeSrv.EnqueueFault(bqfake.Fault{
		Mode:  bqfake.FaultPermissionDenied,
		Table: "otel_logs",
	})

	cfg := RunnerConfig{
		Mode:                 ModeBQFake,
		Signals:              []string{"logs"},
		Workers:              1,
		BatchSize:            4,
		maxBatches:           1,
		Duration:             15 * time.Second,
		AllowPartialFailures: true,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("cfg.Normalize: %v", err)
	}

	res, _, hardErr := runSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
	if hardErr != nil {
		t.Fatalf("runSingleSignalWithFake hardErr = %v, want nil", hardErr)
	}
	if res.Telemetry.AppendBytesTotal <= 0 {
		t.Fatalf("Telemetry.AppendBytesTotal = %d, want > 0", res.Telemetry.AppendBytesTotal)
	}
	if res.Telemetry.AcknowledgedRows != 0 {
		t.Fatalf("Telemetry.AcknowledgedRows = %d, want 0", res.Telemetry.AcknowledgedRows)
	}
	if res.WireMBPerSec != 0 {
		t.Fatalf("WireMBPerSec = %v, want 0", res.WireMBPerSec)
	}
	if res.BytesPerRow != 0 {
		t.Fatalf("BytesPerRow = %v, want 0", res.BytesPerRow)
	}
}

func TestRunCollectorLiveRoutesParentRESTThroughAdminURL(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	fakeSrv, err := bqfake.New()
	if err != nil {
		t.Fatalf("bqfake.New: %v", err)
	}
	defer func() { _ = fakeSrv.Close() }()

	var (
		postCalls   atomic.Int32
		deleteCalls atomic.Int32
		queryCalls  atomic.Int32
		dsMu        sync.Mutex
		datasets    = make(map[string]map[string]string)
	)

	storageSchema := &bigqueryapi.TableSchema{
		Fields: []*bigqueryapi.TableFieldSchema{
			{Name: "total_rows", Type: "INTEGER"},
			{Name: "total_logical_bytes", Type: "INTEGER"},
			{Name: "active_physical_bytes", Type: "INTEGER"},
			{Name: "long_term_physical_bytes", Type: "INTEGER"},
			{Name: "time_travel_physical_bytes", Type: "INTEGER"},
			{Name: "fail_safe_physical_bytes", Type: "INTEGER"},
		},
	}
	storageRows := []*bigqueryapi.TableRow{
		{
			F: []*bigqueryapi.TableCell{
				{V: "4"},
				{V: "2048"},
				{V: "1024"},
				{V: "0"},
				{V: "256"},
				{V: "64"},
			},
		},
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/queries"):
			queryCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			resp := bigqueryapi.QueryResponse{
				JobReference: &bigqueryapi.JobReference{ProjectId: "test-proj", JobId: "j1", Location: "US"},
				JobComplete:  true,
				TotalRows:    1,
				Schema:       storageSchema,
				Rows:         storageRows,
			}
			_ = json.NewEncoder(w).Encode(resp)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/jobs"):
			queryCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			resp := bigqueryapi.Job{
				JobReference: &bigqueryapi.JobReference{ProjectId: "test-proj", JobId: "j1", Location: "US"},
				Status:       &bigqueryapi.JobStatus{State: "DONE"},
				Configuration: &bigqueryapi.JobConfiguration{
					Query: &bigqueryapi.JobConfigurationQuery{Query: "SELECT 1"},
				},
				Statistics: &bigqueryapi.JobStatistics{
					Query: &bigqueryapi.JobStatistics2{},
				},
			}
			_ = json.NewEncoder(w).Encode(resp)
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/queries/"):
			w.Header().Set("Content-Type", "application/json")
			resp := bigqueryapi.GetQueryResultsResponse{
				JobComplete: true,
				TotalRows:   1,
				Schema:      storageSchema,
				Rows:        storageRows,
			}
			_ = json.NewEncoder(w).Encode(resp)
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/datasets/"):
			parts := strings.Split(r.URL.Path, "/datasets/")
			if len(parts) == 2 && parts[1] != "" && !strings.Contains(parts[1], "/") {
				dsID := parts[1]
				dsMu.Lock()
				stored, ok := datasets[dsID]
				var labelsCopy map[string]string
				if ok {
					labelsCopy = make(map[string]string, len(stored))
					for k, v := range stored {
						labelsCopy[k] = v
					}
				}
				dsMu.Unlock()
				if ok {
					w.Header().Set("Content-Type", "application/json")
					resp := map[string]any{
						"datasetReference": map[string]string{
							"projectId": "test-proj",
							"datasetId": dsID,
						},
						"labels": labelsCopy,
					}
					_ = json.NewEncoder(w).Encode(resp)
					return
				}
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":404,"message":"Not found"}}`))
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/datasets"):
			var body struct {
				DatasetReference struct {
					DatasetID string `json:"datasetId"`
				} `json:"datasetReference"`
				Labels map[string]string `json:"labels"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			dsID := body.DatasetReference.DatasetID
			copied := make(map[string]string, len(body.Labels))
			for k, v := range body.Labels {
				copied[k] = v
			}
			dsMu.Lock()
			datasets[dsID] = copied
			dsMu.Unlock()
			postCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"datasetReference": map[string]string{
					"projectId": "test-proj",
					"datasetId": dsID,
				},
			})
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/datasets/"):
			if r.URL.Query().Get("deleteContents") != "true" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			parts := strings.Split(r.URL.Path, "/datasets/")
			if len(parts) == 2 {
				dsMu.Lock()
				delete(datasets, parts[1])
				dsMu.Unlock()
			}
			deleteCalls.Add(1)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "unexpected request: "+r.Method+" "+r.URL.Path, http.StatusNotFound)
		}
	}))
	defer srv.Close()

	collectorYAML := fmt.Sprintf(`extensions:
  health_check:
    endpoint: 127.0.0.1:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: test-proj
    dataset: orig_ds
    location: US
    endpoint:
      url: %s
      admin_url: %s
      insecure: true
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`, fakeSrv.Addr(), srv.URL)

	cfgPath := filepath.Join(t.TempDir(), "collector-live-admin.yaml")
	if err := os.WriteFile(cfgPath, []byte(collectorYAML), 0o600); err != nil {
		t.Fatalf("write collector config: %v", err)
	}

	cfg := RunnerConfig{
		Mode:               ModeCollector,
		CollectorAllowLive: true,
		EphemeralDataset:   true,
		ProjectID:          "test-proj",
		Location:           "US",
		Signals:            []string{"logs"},
		CollectorBin:       configureCollectorHelperEnv(t, "default"),
		CollectorConfig:    cfgPath,
		Workers:            1,
		BatchSize:          4,
		maxBatches:         1,
		Duration:           200 * time.Millisecond,
		WarmupDuration:     0,
		ClientOptions: []option.ClientOption{
			option.WithoutAuthentication(),
		},
	}

	rep, runErr := Run(ctx, cfg)
	if runErr != nil {
		t.Fatalf("Run() unexpected error: %v", runErr)
	}
	if got := postCalls.Load(); got != 1 {
		t.Fatalf("dataset POST calls = %d, want 1", got)
	}
	if got := deleteCalls.Load(); got != 1 {
		t.Fatalf("dataset DELETE calls = %d, want 1", got)
	}
	if got := queryCalls.Load(); got < 1 {
		t.Fatalf("query calls = %d, want >= 1", got)
	}
	if rep == nil || !rep.EphemeralDatasetDeleted {
		t.Fatalf("rep.EphemeralDatasetDeleted = %v (rep=%v), want true", rep != nil && rep.EphemeralDatasetDeleted, rep)
	}
	if len(rep.Results) != 1 || rep.Results[0].ByteLayers == nil || rep.Results[0].ByteLayers.BQTotalRows != 4 {
		t.Fatalf("unexpected Results/ByteLayers: %+v", rep.Results)
	}
}

func TestRunBQFakeLostAckDetectsReplayAndDoesNotDoubleBytes(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	paceHook := func(_, seq int) {
		if seq == 1 {
			waitTestbenchDelay(ctx, 200*time.Millisecond)
		}
	}

	cleanFake, err := bqfake.New()
	if err != nil {
		t.Fatalf("bqfake.New clean: %v", err)
	}
	defer func() { _ = cleanFake.Close() }()

	cfgClean := RunnerConfig{
		Mode:             ModeBQFake,
		Signals:          []string{"logs"},
		Workers:          1,
		BatchSize:        2,
		PayloadBytes:     32768,
		maxBatches:       1,
		Duration:         5 * time.Second,
		WarmupDuration:   0,
		UpstreamInsertID: false,
		workerHook:       paceHook,
	}
	if err := cfgClean.Normalize(); err != nil {
		t.Fatalf("cfgClean.Normalize: %v", err)
	}

	resClean, softCleanErr, hardCleanErr := runSingleSignalWithFake(ctx, cfgClean, "logs", cleanFake)
	if hardCleanErr != nil {
		t.Fatalf("clean runSingleSignalWithFake hard error: %v", hardCleanErr)
	}
	if softCleanErr != nil {
		t.Fatalf("clean runSingleSignalWithFake soft error: %v", softCleanErr)
	}
	if resClean.RecordsSubmitted != 2 || resClean.DeliveredRows != 2 || resClean.Telemetry.ReplayedRows != 0 {
		t.Fatalf("clean run counts = (submitted=%d, delivered=%d, replayed=%d), want (2, 2, 0)",
			resClean.RecordsSubmitted, resClean.DeliveredRows, resClean.Telemetry.ReplayedRows)
	}
	cleanBytesPerRow := resClean.BytesPerRow
	if cleanBytesPerRow <= 0 {
		t.Fatalf("cleanBytesPerRow = %v, want > 0", cleanBytesPerRow)
	}

	fakeSrv, err := bqfake.New()
	if err != nil {
		t.Fatalf("bqfake.New fault: %v", err)
	}
	defer func() { _ = fakeSrv.Close() }()
	fakeSrv.EnqueueFault(bqfake.Fault{
		Mode:  bqfake.FaultCommitThenStreamClosed,
		Table: "otel_logs",
	})

	cfgStrict := RunnerConfig{
		Mode:                 ModeBQFake,
		Signals:              []string{"logs"},
		Workers:              1,
		BatchSize:            2,
		PayloadBytes:         32768,
		maxBatches:           1,
		Duration:             5 * time.Second,
		WarmupDuration:       0,
		UpstreamInsertID:     false,
		AllowPartialFailures: false,
		workerHook:           paceHook,
	}
	if err := cfgStrict.Normalize(); err != nil {
		t.Fatalf("cfgStrict.Normalize: %v", err)
	}

	res, softErr, hardErr := runSingleSignalWithFake(ctx, cfgStrict, "logs", fakeSrv)
	if hardErr != nil {
		t.Fatalf("fault runSingleSignalWithFake hard error: %v", hardErr)
	}
	if got := fakeSrv.AckedRowsForTable("otel_logs"); got != 4 {
		t.Fatalf("fakeSrv.AckedRowsForTable(otel_logs) = %d, want 4", got)
	}
	if res.RecordsSubmitted != 2 || res.Telemetry.AcknowledgedRows != 2 || res.DeliveredRows != 2 || res.Telemetry.ReplayedRows != 2 {
		t.Fatalf("fault run counts = (submitted=%d, acked=%d, delivered=%d, replayed=%d), want (2, 2, 2, 2)",
			res.RecordsSubmitted, res.Telemetry.AcknowledgedRows, res.DeliveredRows, res.Telemetry.ReplayedRows)
	}

	ackedBytes := fakeSrv.AckedBytesForTable("otel_logs")
	bytesPerRowExact := float64(ackedBytes) / 4.0
	if res.BytesPerRow != cleanBytesPerRow {
		t.Fatalf("res.BytesPerRow = %v, want clean single-attempt %v (not doubled %v)",
			res.BytesPerRow, cleanBytesPerRow, round2(2*cleanBytesPerRow))
	}
	if wantBPR := round2(bytesPerRowExact); res.BytesPerRow != wantBPR {
		t.Fatalf("res.BytesPerRow = %v, want round2(ackedBytes/4) = %v (ackedBytes=%d)",
			res.BytesPerRow, wantBPR, ackedBytes)
	}

	if res.ElapsedSeconds <= 0 {
		t.Fatalf("res.ElapsedSeconds = %v, want > 0", res.ElapsedSeconds)
	}
	wantWire := round2((bytesPerRowExact * 2.0) / (1024.0 * 1024.0) / res.ElapsedSeconds)
	inflatedWire := round2((bytesPerRowExact * 4.0) / (1024.0 * 1024.0) / res.ElapsedSeconds)
	if math.Abs(res.WireMBPerSec-wantWire) > 0.02 {
		t.Fatalf("res.WireMBPerSec = %v, want %v (+/-0.02) for 2 delivered rows (4-row inflated=%v)",
			res.WireMBPerSec, wantWire, inflatedWire)
	}
	if res.WireMBPerSec >= inflatedWire || math.Abs(res.WireMBPerSec-inflatedWire) <= 0.05 {
		t.Fatalf("res.WireMBPerSec = %v is indistinguishable from 4-row inflated rate %v",
			res.WireMBPerSec, inflatedWire)
	}
	cleanDeliveredMB := resClean.WireMBPerSec * resClean.ElapsedSeconds
	faultDeliveredMB := res.WireMBPerSec * res.ElapsedSeconds
	if math.Abs(faultDeliveredMB-cleanDeliveredMB) > 0.02 {
		t.Fatalf("delivered wire volume = %v MiB, want proportional match with clean 2-row run %v MiB (4-row inflated=%v MiB)",
			faultDeliveredMB, cleanDeliveredMB, 2*cleanDeliveredMB)
	}

	strictErr := checkSignalResultLossless(cfgStrict, "logs", res, softErr)
	if strictErr == nil {
		t.Fatal("checkSignalResultLossless(strict) = nil, want non-nil replay failure")
	}
	if !strings.Contains(strictErr.Error(), "replayed_rows=2") && !strings.Contains(strictErr.Error(), "replayed=2") && !strings.Contains(strictErr.Error(), "replay") {
		t.Fatalf("checkSignalResultLossless(strict) error = %q, want mention of replay", strictErr.Error())
	}

	cfgPartial := cfgStrict
	cfgPartial.AllowPartialFailures = true
	if partialErr := checkSignalResultLossless(cfgPartial, "logs", res, softErr); partialErr != nil {
		t.Fatalf("checkSignalResultLossless(AllowPartialFailures=true) = %v, want nil when DeliveredRows == RecordsSubmitted", partialErr)
	}
}

func TestRunCollectorMultiSignalCredentialsConsistency(t *testing.T) {
	dir := t.TempDir()
	credsFileA := filepath.Join(dir, "creds-a.json")
	credsFileB := filepath.Join(dir, "creds-b.json")
	if err := os.WriteFile(credsFileA, []byte(`{"type":"service_account"}`), 0o600); err != nil {
		t.Fatalf("write credsFileA: %v", err)
	}
	if err := os.WriteFile(credsFileB, []byte(`{"type":"service_account"}`), 0o600); err != nil {
		t.Fatalf("write credsFileB: %v", err)
	}

	mismatchYAML := fmt.Sprintf(`extensions:
  health_check:
    endpoint: 127.0.0.1:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: test-proj
    dataset: bench_ds
    location: US
    credentials:
      file: %q
      quota_project: proj-alpha
  bigquery/traces:
    project: test-proj
    dataset: bench_ds
    location: US
    credentials:
      file: %q
      quota_project: proj-alpha
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
    traces:
      receivers: [otlp]
      exporters: [bigquery/traces]
`, credsFileA, credsFileB)

	mismatchPath := filepath.Join(dir, "collector-creds-mismatch.yaml")
	if err := os.WriteFile(mismatchPath, []byte(mismatchYAML), 0o600); err != nil {
		t.Fatalf("write mismatch YAML: %v", err)
	}

	cfgMismatch := RunnerConfig{
		Mode:               ModeCollector,
		CollectorAllowLive: true,
		ProjectID:          "test-proj",
		DatasetID:          "bench_ds",
		Location:           "US",
		CollectorBin:       os.Args[0],
		CollectorConfig:    mismatchPath,
		Signals:            []string{"logs", "traces"},
	}
	if err := cfgMismatch.Normalize(); err != nil {
		t.Fatalf("cfgMismatch.Normalize: %v", err)
	}
	err := validateRunConfig(t.Context(), &cfgMismatch, nil)
	if err == nil {
		t.Fatal("validateRunConfig(cfgMismatch) = nil, want cross-signal credentials mismatch error")
	}
	if !strings.Contains(err.Error(), "credentials") || !strings.Contains(err.Error(), "across signals") {
		t.Fatalf("validateRunConfig(cfgMismatch) error = %q, want cross-signal credentials error", err.Error())
	}

	quotaMismatchYAML := fmt.Sprintf(`extensions:
  health_check:
    endpoint: 127.0.0.1:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: test-proj
    dataset: bench_ds
    location: US
    credentials:
      file: %q
      quota_project: proj-alpha
  bigquery/traces:
    project: test-proj
    dataset: bench_ds
    location: US
    credentials:
      file: %q
      quota_project: proj-bravo
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
    traces:
      receivers: [otlp]
      exporters: [bigquery/traces]
`, credsFileA, credsFileA)

	quotaMismatchPath := filepath.Join(dir, "collector-quota-mismatch.yaml")
	if err := os.WriteFile(quotaMismatchPath, []byte(quotaMismatchYAML), 0o600); err != nil {
		t.Fatalf("write quota mismatch YAML: %v", err)
	}
	cfgQuotaMismatch := cfgMismatch
	cfgQuotaMismatch.CollectorConfig = quotaMismatchPath
	if qErr := validateRunConfig(t.Context(), &cfgQuotaMismatch, nil); qErr == nil || !strings.Contains(qErr.Error(), "credentials") || !strings.Contains(qErr.Error(), "across signals") {
		t.Fatalf("validateRunConfig(cfgQuotaMismatch) error = %v, want cross-signal credentials error", qErr)
	}

	t.Setenv("TEST_COLLECTOR_CREDS_FILE", credsFileA)
	t.Setenv("TEST_COLLECTOR_QUOTA_PROJ", "proj-alpha")

	sameYAML := fmt.Sprintf(`extensions:
  health_check:
    endpoint: 127.0.0.1:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: test-proj
    dataset: bench_ds
    location: US
    credentials:
      file: ${env:TEST_COLLECTOR_CREDS_FILE}
      quota_project: ${env:TEST_COLLECTOR_QUOTA_PROJ}
  bigquery/traces:
    project: test-proj
    dataset: bench_ds
    location: US
    credentials:
      file: %q
      quota_project: proj-alpha
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
    traces:
      receivers: [otlp]
      exporters: [bigquery/traces]
`, credsFileA)

	samePath := filepath.Join(dir, "collector-creds-same.yaml")
	if err := os.WriteFile(samePath, []byte(sameYAML), 0o600); err != nil {
		t.Fatalf("write same YAML: %v", err)
	}

	cfgSame := RunnerConfig{
		Mode:               ModeCollector,
		CollectorAllowLive: true,
		ProjectID:          "test-proj",
		DatasetID:          "bench_ds",
		Location:           "US",
		CollectorBin:       os.Args[0],
		CollectorConfig:    samePath,
		Signals:            []string{"logs", "traces"},
	}
	if err := cfgSame.Normalize(); err != nil {
		t.Fatalf("cfgSame.Normalize: %v", err)
	}
	if err := validateRunConfig(t.Context(), &cfgSame, nil); err != nil {
		t.Fatalf("validateRunConfig(cfgSame) unexpected error: %v", err)
	}
}

func TestRunCollectorLiveForwardsCredentialsAndQuotaProjectToParentREST(t *testing.T) {
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		t.Fatalf("x509.MarshalPKCS8PrivateKey: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: pkcs8DER,
	})

	const wantSAEmail = "testbench-sa@test-proj.iam.gserviceaccount.com"
	const wantQuotaProject = "billing-proj-123"

	saJSONBytes, err := json.Marshal(map[string]string{
		"type":           "service_account",
		"project_id":     "test-proj",
		"private_key_id": "test-key-1",
		"private_key":    string(pemBytes),
		"client_email":   wantSAEmail,
		"token_uri":      "https://127.0.0.1:1/never-called",
	})
	if err != nil {
		t.Fatalf("json.Marshal service_account: %v", err)
	}

	saFilePath := filepath.Join(t.TempDir(), "service-account.json")
	if err := os.WriteFile(saFilePath, saJSONBytes, 0o600); err != nil {
		t.Fatalf("write service-account.json: %v", err)
	}
	t.Setenv("TEST_LIVE_SA_JSON", string(saJSONBytes))

	cases := []struct {
		name            string
		credentialsYAML string
	}{
		{
			name: "credentials_json_env",
			credentialsYAML: fmt.Sprintf("    credentials:\n      json: ${env:TEST_LIVE_SA_JSON}\n      quota_project: %s",
				wantQuotaProject),
		},
		{
			name: "credentials_file",
			credentialsYAML: fmt.Sprintf("    credentials:\n      file: %q\n      quota_project: %s",
				saFilePath, wantQuotaProject),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()

			fakeSrv, err := bqfake.New()
			if err != nil {
				t.Fatalf("bqfake.New: %v", err)
			}
			defer func() { _ = fakeSrv.Close() }()

			type observedHeader struct {
				method      string
				path        string
				auth        string
				userProject string
			}

			var (
				postCalls   atomic.Int32
				deleteCalls atomic.Int32
				queryCalls  atomic.Int32
				hdrMu       sync.Mutex
				observed    []observedHeader
				dsMu        sync.Mutex
				datasets    = make(map[string]map[string]string)
			)

			storageSchema := &bigqueryapi.TableSchema{
				Fields: []*bigqueryapi.TableFieldSchema{
					{Name: "total_rows", Type: "INTEGER"},
					{Name: "total_logical_bytes", Type: "INTEGER"},
					{Name: "active_physical_bytes", Type: "INTEGER"},
					{Name: "long_term_physical_bytes", Type: "INTEGER"},
					{Name: "time_travel_physical_bytes", Type: "INTEGER"},
					{Name: "fail_safe_physical_bytes", Type: "INTEGER"},
				},
			}
			storageRows := []*bigqueryapi.TableRow{
				{
					F: []*bigqueryapi.TableCell{
						{V: "4"},
						{V: "2048"},
						{V: "1024"},
						{V: "0"},
						{V: "256"},
						{V: "64"},
					},
				},
			}

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hdrMu.Lock()
				observed = append(observed, observedHeader{
					method:      r.Method,
					path:        r.URL.Path,
					auth:        r.Header.Get("Authorization"),
					userProject: r.Header.Get("X-Goog-User-Project"),
				})
				hdrMu.Unlock()

				switch {
				case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/queries"):
					queryCalls.Add(1)
					w.Header().Set("Content-Type", "application/json")
					resp := bigqueryapi.QueryResponse{
						JobReference: &bigqueryapi.JobReference{ProjectId: "test-proj", JobId: "j1", Location: "US"},
						JobComplete:  true,
						TotalRows:    1,
						Schema:       storageSchema,
						Rows:         storageRows,
					}
					_ = json.NewEncoder(w).Encode(resp)
				case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/jobs"):
					queryCalls.Add(1)
					w.Header().Set("Content-Type", "application/json")
					resp := bigqueryapi.Job{
						JobReference: &bigqueryapi.JobReference{ProjectId: "test-proj", JobId: "j1", Location: "US"},
						Status:       &bigqueryapi.JobStatus{State: "DONE"},
					}
					_ = json.NewEncoder(w).Encode(resp)
				case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/queries/"):
					w.Header().Set("Content-Type", "application/json")
					resp := bigqueryapi.GetQueryResultsResponse{
						JobReference: &bigqueryapi.JobReference{ProjectId: "test-proj", JobId: "j1", Location: "US"},
						JobComplete:  true,
						TotalRows:    1,
						Schema:       storageSchema,
						Rows:         storageRows,
					}
					_ = json.NewEncoder(w).Encode(resp)
				case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/datasets/"):
					parts := strings.Split(r.URL.Path, "/datasets/")
					if len(parts) == 2 && parts[1] != "" && !strings.Contains(parts[1], "/") {
						dsID := parts[1]
						dsMu.Lock()
						stored, ok := datasets[dsID]
						var labelsCopy map[string]string
						if ok {
							labelsCopy = make(map[string]string, len(stored))
							for k, v := range stored {
								labelsCopy[k] = v
							}
						}
						dsMu.Unlock()
						if ok {
							w.Header().Set("Content-Type", "application/json")
							resp := map[string]any{
								"datasetReference": map[string]string{
									"projectId": "test-proj",
									"datasetId": dsID,
								},
								"labels": labelsCopy,
							}
							_ = json.NewEncoder(w).Encode(resp)
							return
						}
					}
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusNotFound)
					_, _ = w.Write([]byte(`{"error":{"code":404,"message":"Not found"}}`))
				case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/datasets"):
					var body struct {
						DatasetReference struct {
							DatasetID string `json:"datasetId"`
						} `json:"datasetReference"`
						Labels map[string]string `json:"labels"`
					}
					_ = json.NewDecoder(r.Body).Decode(&body)
					dsID := body.DatasetReference.DatasetID
					copied := make(map[string]string, len(body.Labels))
					for k, v := range body.Labels {
						copied[k] = v
					}
					dsMu.Lock()
					datasets[dsID] = copied
					dsMu.Unlock()
					postCalls.Add(1)
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusOK)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"datasetReference": map[string]string{
							"projectId": "test-proj",
							"datasetId": dsID,
						},
						"labels": copied,
					})
				case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/datasets/"):
					if r.URL.Query().Get("deleteContents") != "true" {
						http.Error(w, "missing deleteContents=true", http.StatusBadRequest)
						return
					}
					parts := strings.Split(r.URL.Path, "/datasets/")
					if len(parts) == 2 {
						dsMu.Lock()
						delete(datasets, parts[1])
						dsMu.Unlock()
					}
					deleteCalls.Add(1)
					w.WriteHeader(http.StatusNoContent)
				default:
					http.Error(w, "unexpected request: "+r.Method+" "+r.URL.Path, http.StatusNotFound)
				}
			}))
			defer srv.Close()

			collectorYAML := fmt.Sprintf(`extensions:
  health_check:
    endpoint: 127.0.0.1:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: test-proj
    dataset: orig_ds
    location: US
%s
    endpoint:
      url: %s
      admin_url: %s
      insecure: true
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`, tc.credentialsYAML, fakeSrv.Addr(), srv.URL)

			cfgPath := filepath.Join(t.TempDir(), "collector-live-creds.yaml")
			if err := os.WriteFile(cfgPath, []byte(collectorYAML), 0o600); err != nil {
				t.Fatalf("write collector config: %v", err)
			}

			cfg := RunnerConfig{
				Mode:               ModeCollector,
				CollectorAllowLive: true,
				EphemeralDataset:   true,
				ProjectID:          "test-proj",
				Location:           "US",
				Signals:            []string{"logs"},
				CollectorBin:       configureCollectorHelperEnv(t, "default"),
				CollectorConfig:    cfgPath,
				Workers:            1,
				BatchSize:          4,
				maxBatches:         1,
				Duration:           200 * time.Millisecond,
				WarmupDuration:     0,
				ClientOptions:      nil,
			}

			rep, runErr := Run(ctx, cfg)
			if runErr != nil {
				t.Fatalf("Run() unexpected error: %v", runErr)
			}
			if got := postCalls.Load(); got != 1 {
				t.Fatalf("dataset POST calls = %d, want 1", got)
			}
			if got := queryCalls.Load(); got < 1 {
				t.Fatalf("query calls = %d, want >= 1", got)
			}
			if got := deleteCalls.Load(); got != 1 {
				t.Fatalf("dataset DELETE calls = %d, want 1", got)
			}
			if rep == nil || !rep.EphemeralDatasetDeleted {
				t.Fatalf("rep.EphemeralDatasetDeleted = %v (rep=%v), want true", rep != nil && rep.EphemeralDatasetDeleted, rep)
			}
			if len(rep.Results) != 1 || rep.Results[0].ByteLayers == nil || rep.Results[0].ByteLayers.BQTotalRows != 4 {
				t.Fatalf("unexpected Results/ByteLayers: %+v", rep.Results)
			}

			hdrMu.Lock()
			calls := slices.Clone(observed)
			hdrMu.Unlock()

			if len(calls) < 4 {
				t.Fatalf("observed %d REST calls, want >= 4 (GET existence + POST dataset + POST query + DELETE dataset)", len(calls))
			}
			for idx, c := range calls {
				if c.userProject != wantQuotaProject {
					t.Fatalf("call[%d] (%s %s) X-Goog-User-Project = %q, want %q",
						idx, c.method, c.path, c.userProject, wantQuotaProject)
				}
				if !strings.HasPrefix(c.auth, "Bearer ") {
					t.Fatalf("call[%d] (%s %s) Authorization = %q, want Bearer JWT",
						idx, c.method, c.path, c.auth)
				}
				jwtToken := strings.TrimPrefix(c.auth, "Bearer ")
				segParts := strings.Split(jwtToken, ".")
				if len(segParts) != 3 {
					t.Fatalf("call[%d] (%s %s) Bearer token has %d segments, want 3-part JWT",
						idx, c.method, c.path, len(segParts))
				}
				payloadBytes, decErr := base64.RawURLEncoding.DecodeString(segParts[1])
				if decErr != nil {
					t.Fatalf("call[%d] (%s %s) decode JWT payload: %v",
						idx, c.method, c.path, decErr)
				}
				var claims map[string]any
				if err := json.Unmarshal(payloadBytes, &claims); err != nil {
					t.Fatalf("call[%d] (%s %s) unmarshal JWT claims: %v",
						idx, c.method, c.path, err)
				}
				if gotIss, _ := claims["iss"].(string); gotIss != wantSAEmail {
					t.Fatalf("call[%d] (%s %s) JWT iss = %q, want %q",
						idx, c.method, c.path, gotIss, wantSAEmail)
				}
			}
		})
	}
}

func TestRunStrictDrainTimeoutEmitsCutoffSignalResult(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()

	origMinDrain := collectorMinDrainTimeout
	collectorMinDrainTimeout = 200 * time.Millisecond
	t.Cleanup(func() {
		collectorMinDrainTimeout = origMinDrain
	})

	collectorYAML := `extensions:
  health_check:
    endpoint: 127.0.0.1:13133
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: bench-project
    dataset: bench_dataset
    location: US
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
	cfgPath := filepath.Join(t.TempDir(), "collector-drain-stall.yaml")
	if err := os.WriteFile(cfgPath, []byte(collectorYAML), 0o600); err != nil {
		t.Fatalf("write collector config: %v", err)
	}

	bin := configureCollectorHelperEnv(t, "drain_stall")
	cfgStrict := RunnerConfig{
		Mode:                 ModeCollector,
		CollectorBin:         bin,
		CollectorConfig:      cfgPath,
		Signals:              []string{"logs"},
		Workers:              1,
		BatchSize:            10,
		Duration:             150 * time.Millisecond,
		CallTimeout:          200 * time.Millisecond,
		AllowPartialFailures: false,
		maxBatches:           1,
	}
	if err := cfgStrict.Normalize(); err != nil {
		t.Fatalf("cfgStrict.Normalize: %v", err)
	}

	report, runErr := Run(ctx, cfgStrict)
	if runErr == nil || !strings.Contains(runErr.Error(), "timed out") {
		t.Fatalf("Run(cfgStrict) error = %v, want drain timeout error", runErr)
	}
	if report == nil || len(report.Results) != 1 {
		t.Fatalf("report = %+v, want non-nil report with 1 cutoff SignalResult", report)
	}

	res := report.Results[0]
	if res.Signal != "logs" {
		t.Fatalf("res.Signal = %q, want %q", res.Signal, "logs")
	}
	if !res.IncompleteDrain {
		t.Fatal("res.IncompleteDrain = false, want true")
	}
	if res.DrainWarning == "" || !strings.Contains(res.DrainWarning, "timed out") {
		t.Fatalf("res.DrainWarning = %q, want non-empty drain timeout warning", res.DrainWarning)
	}
	if res.BatchesFailed < 1 {
		t.Fatalf("res.BatchesFailed = %d, want >= 1", res.BatchesFailed)
	}
	if res.Telemetry.AcknowledgedRows != 5 || res.DeliveredRows != 5 {
		t.Fatalf("cutoff delivery = (acked=%d, delivered=%d), want (5, 5)",
			res.Telemetry.AcknowledgedRows, res.DeliveredRows)
	}

	losslessErr := checkSignalResultLossless(cfgStrict, "logs", res, nil)
	if losslessErr == nil || !strings.Contains(losslessErr.Error(), "failed lossless delivery check") {
		t.Fatalf("checkSignalResultLossless(cfgStrict) = %v, want strict lossless failure on incomplete drain/shortfall", losslessErr)
	}
}

func TestRunBQFakeDefaultWorkloadDistinctSignalIdentities(t *testing.T) {
	// Safe in parallel: bounded by maxBatches=12 with generous Duration/timeout
	// headroom so CPU contention under -race does not trip the cutoff early.
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()

	runDefaultSignal := func(t *testing.T, signal, table string) []map[string]any {
		t.Helper()
		fakeSrv, err := bqfake.New()
		if err != nil {
			t.Fatalf("bqfake.New(%s): %v", signal, err)
		}
		defer func() { _ = fakeSrv.Close() }()
		fakeSrv.SetDiscardRows(false)

		cfg := RunnerConfig{
			Mode:             ModeBQFake,
			Signals:          []string{signal},
			UniquePayloads:   false,
			UpstreamInsertID: false,
			Workers:          2,
			BatchSize:        2,
			maxBatches:       12,
			Duration:         15 * time.Second,
			WarmupDuration:   0,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("cfg.Normalize(%s): %v", signal, err)
		}

		res, softErr, hardErr := runSingleSignalWithFake(ctx, cfg, signal, fakeSrv)
		if hardErr != nil {
			t.Fatalf("runSingleSignalWithFake(%s) hard error: %v", signal, hardErr)
		}
		if softErr != nil {
			t.Fatalf("runSingleSignalWithFake(%s) soft error: %v", signal, softErr)
		}
		if res.RecordsSubmitted != 24 || res.DeliveredRows != 24 {
			t.Fatalf("signal %s counts = (submitted=%d, delivered=%d), want (24, 24)",
				signal, res.RecordsSubmitted, res.DeliveredRows)
		}

		rows := fakeSrv.Rows(table)
		if len(rows) != 24 {
			t.Fatalf("len(fakeSrv.Rows(%q)) = %d, want 24", table, len(rows))
		}
		return rows
	}

	t.Run("logs", func(t *testing.T) {
		rows := runDefaultSignal(t, "logs", "otel_logs")
		seenNanos := make(map[any]struct{}, len(rows))
		seenComposite := make(map[string]struct{}, len(rows))
		seenInsertIDs := make(map[string]struct{}, len(rows))
		nonEmptyInsertIDs := 0

		for idx, r := range rows {
			nano := r["time_unix_nano"]
			if nano == nil || nano == int64(0) {
				t.Fatalf("row[%d] time_unix_nano = %v, want non-zero", idx, nano)
			}
			seenNanos[nano] = struct{}{}
			key := fmt.Sprintf("%v|%v|%v", r["log_name"], r["timestamp"], r["time_unix_nano"])
			seenComposite[key] = struct{}{}
			if id, ok := r["insert_id"].(string); ok && id != "" {
				nonEmptyInsertIDs++
				seenInsertIDs[id] = struct{}{}
			}
		}

		if len(seenNanos) != 24 {
			t.Fatalf("distinct logs time_unix_nano = %d, want 24", len(seenNanos))
		}
		if len(seenComposite) != 24 {
			t.Fatalf("distinct logs (log_name|timestamp|time_unix_nano) keys = %d, want 24", len(seenComposite))
		}
		if nonEmptyInsertIDs > 0 && len(seenInsertIDs) != nonEmptyInsertIDs {
			t.Fatalf("distinct non-empty logs insert_id = %d, want %d", len(seenInsertIDs), nonEmptyInsertIDs)
		}
	})

	t.Run("traces", func(t *testing.T) {
		rows := runDefaultSignal(t, "traces", "otel_spans")
		seenSpanIDs := make(map[string]struct{}, len(rows))
		seenStartNanos := make(map[any]struct{}, len(rows))

		for idx, r := range rows {
			spanID, _ := r["span_id"].(string)
			if spanID == "" {
				t.Fatalf("row[%d] span_id is empty", idx)
			}
			seenSpanIDs[spanID] = struct{}{}

			startNano := r["start_time_unix_nano"]
			if startNano == nil || startNano == int64(0) {
				t.Fatalf("row[%d] start_time_unix_nano = %v, want non-zero", idx, startNano)
			}
			seenStartNanos[startNano] = struct{}{}
		}

		if len(seenSpanIDs) != 24 {
			t.Fatalf("distinct span_ids = %d, want 24", len(seenSpanIDs))
		}
		if len(seenStartNanos) != 24 {
			t.Fatalf("distinct start_time_unix_nanos = %d, want 24", len(seenStartNanos))
		}
	})

	t.Run("metrics", func(t *testing.T) {
		rows := runDefaultSignal(t, "metrics", "otel_metrics")
		seenNanos := make(map[any]struct{}, len(rows))
		seenMetricTimeKeys := make(map[string]struct{}, len(rows))

		for idx, r := range rows {
			nano := r["time_unix_nano"]
			if nano == nil || nano == int64(0) {
				t.Fatalf("row[%d] time_unix_nano = %v, want non-zero", idx, nano)
			}
			seenNanos[nano] = struct{}{}
			key := fmt.Sprintf("%v|%v", r["metric_name"], r["time_unix_nano"])
			seenMetricTimeKeys[key] = struct{}{}
		}

		if len(seenNanos) != 24 {
			t.Fatalf("distinct metrics time_unix_nano = %d, want 24", len(seenNanos))
		}
		if len(seenMetricTimeKeys) != 24 {
			t.Fatalf("distinct metrics (metric_name|time_unix_nano) keys = %d, want 24", len(seenMetricTimeKeys))
		}
	})
}

func TestRunInProcessPrebuiltMemoryBoundedAndPreallocatedBeforeBaseline(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	// Compare Workers=1 vs Workers=16 dispatching the exact same maxBatches=16
	// (200 records x 4 KiB payload, ~900 KiB per batch).
	// If each worker cloned an 8-batch ring inside runWorkers (after memBefore),
	// Workers=16 would allocate 120 extra batch clones (~108 MiB) over Workers=1
	// inside TotalAllocDeltaMB. Pre-allocating slots before memBefore keeps the
	// steady-state allocation delta independent of worker template cloning.
	runWithWorkers := func(workers int) SignalResult {
		t.Helper()
		cfg := RunnerConfig{
			Mode:           ModeBQFake,
			Signals:        []string{"logs"},
			UniquePayloads: false,
			Workers:        workers,
			BatchSize:      200,
			PayloadBytes:   4096,
			maxBatches:     16,
			WarmupDuration: 50 * time.Millisecond,
			Duration:       10 * time.Second,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("cfg.Normalize(workers=%d): %v", workers, err)
		}
		res, softErr, hardErr := runSingleSignal(ctx, cfg, "logs")
		if hardErr != nil || softErr != nil {
			t.Fatalf("runSingleSignal(workers=%d) hardErr=%v softErr=%v", workers, hardErr, softErr)
		}
		if res.RecordsSubmitted != 3200 || res.DeliveredRows != 3200 {
			t.Fatalf("workers=%d counts = (submitted=%d, delivered=%d), want (3200, 3200)",
				workers, res.RecordsSubmitted, res.DeliveredRows)
		}
		return res
	}

	res1 := runWithWorkers(1)
	res16 := runWithWorkers(16)
	workerCloneOverheadMB := res16.Memory.TotalAllocDeltaMB - res1.Memory.TotalAllocDeltaMB
	if workerCloneOverheadMB > 35.0 {
		t.Fatalf("TotalAllocDeltaMB jumped from %.2f MiB (1 worker) to %.2f MiB (16 workers), delta=%.2f MiB > 35.0 MiB; worker batch templates leaked into measured window",
			res1.Memory.TotalAllocDeltaMB, res16.Memory.TotalAllocDeltaMB, workerCloneOverheadMB)
	}

	// Verify O(workers) single-slot live heap footprint and race-free isolation across 32 workers.
	genUnique := NewGenerator(GeneratorConfig{UniquePayloads: true})
	if got := buildWorkerBatchSlots(RunnerConfig{Workers: 8, BatchSize: 4, UniquePayloads: true}, "logs", genUnique); got != nil {
		t.Fatalf("buildWorkerBatchSlots(UniquePayloads=true) = %v, want nil", got)
	}

	runtime.GC()
	var heapBefore, heapAfter runtime.MemStats
	runtime.ReadMemStats(&heapBefore)
	gen32 := NewGenerator(GeneratorConfig{PayloadBytes: 4096, UpstreamInsertID: true})
	slots32 := buildWorkerBatchSlots(RunnerConfig{Workers: 32, BatchSize: 200, PayloadBytes: 4096, UpstreamInsertID: true}, "logs", gen32)
	runtime.GC()
	runtime.ReadMemStats(&heapAfter)
	var liveSlotsMB float64
	if heapAfter.HeapAlloc > heapBefore.HeapAlloc {
		liveSlotsMB = float64(heapAfter.HeapAlloc-heapBefore.HeapAlloc) / (1024.0 * 1024.0)
	}
	// 32 single-slot batches x ~0.9 MiB is ~29 MiB; 32 x 8 batches would exceed 200 MiB.
	if liveSlotsMB > 65.0 {
		t.Fatalf("32-worker live slot heap = %.2f MiB, want <= 65.0 MiB (must be O(workers), not workers * 8)", liveSlotsMB)
	}
	if len(slots32) != 32 {
		t.Fatalf("len(slots32) = %d, want 32", len(slots32))
	}
	totalAllocated := 0
	for w, ws := range slots32 {
		if len(ws) != 1 {
			t.Fatalf("worker %d slot count = %d, want 1 (single-slot per worker when Workers >= 8)", w, len(ws))
		}
		totalAllocated += len(ws)
	}
	if totalAllocated != 32 {
		t.Fatalf("totalAllocated = %d, want 32 (never workers * 8 = 256)", totalAllocated)
	}

	var (
		seq       atomic.Uint64
		wg        sync.WaitGroup
		perWorker = make([][]string, 32)
	)
	for w := range 32 {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			slot := slots32[workerID][0]
			ids := make([]string, 0, 400)
			for range 2 {
				startSeq := seq.Add(uint64(slot.recordCount)) - uint64(slot.recordCount) + 1
				stampFreshLogsIdentity(slot.logs, DefaultBaseTime, startSeq, true)
				_, gotIDs := collectLogIdentities(slot.logs)
				ids = append(ids, gotIDs...)
			}
			perWorker[workerID] = ids
		}(w)
	}
	awaitTestbenchWaitGroup(t, &wg, 10*time.Second, "32 concurrent log-stamping workers")
	runtime.KeepAlive(slots32)

	seenAll := make(map[string]struct{}, 32*400)
	for w, ids := range perWorker {
		if len(ids) != 400 {
			t.Fatalf("worker %d stamped %d ids, want 400", w, len(ids))
		}
		for _, id := range ids {
			seenAll[id] = struct{}{}
		}
	}
	if len(seenAll) != 32*400 {
		t.Fatalf("distinct stamped insertIds across 32 concurrent workers = %d, want %d", len(seenAll), 32*400)
	}
}

func TestCheckSignalResultLosslessBQFakeShortfallAndIncompleteDrain(t *testing.T) {
	t.Parallel()
	t.Run("ModeBQFakeDeliveryShortfall", func(t *testing.T) {
		strictCfg := RunnerConfig{
			Mode:                 ModeBQFake,
			AllowPartialFailures: false,
		}
		shortfallRes := SignalResult{
			Signal:                 "logs",
			Mode:                   ModeBQFake,
			BatchesAttempted:       1,
			BatchesSucceeded:       1,
			BatchesFailed:          0,
			RecordsSubmitted:       10,
			DeliveredRows:          8,
			UniqueDeliveryVerified: false,
			IncompleteDrain:        false,
			Latency:                LatencySummary{Samples: 1},
			Telemetry: TelemetrySnapshot{
				AcknowledgedRows: 10,
				ReplayedRows:     0,
			},
		}
		err := checkSignalResultLossless(strictCfg, "logs", shortfallRes, nil)
		if err == nil || !strings.Contains(err.Error(), "failed lossless delivery check") {
			t.Fatalf("checkSignalResultLossless(ModeBQFake shortfall) = %v, want lossless delivery error", err)
		}

		completeRes := shortfallRes
		completeRes.DeliveredRows = 10
		if err := checkSignalResultLossless(strictCfg, "logs", completeRes, nil); err != nil {
			t.Fatalf("checkSignalResultLossless(ModeBQFake complete) unexpected error: %v", err)
		}

		partialCfg := strictCfg
		partialCfg.AllowPartialFailures = true
		if err := checkSignalResultLossless(partialCfg, "logs", shortfallRes, nil); err != nil {
			t.Fatalf("checkSignalResultLossless(ModeBQFake shortfall, AllowPartialFailures=true) unexpected error: %v", err)
		}
	})

	t.Run("IncompleteDrainIsolated", func(t *testing.T) {
		strictCfg := RunnerConfig{
			Mode:                 ModeCollector,
			AllowPartialFailures: false,
		}
		incompleteRes := SignalResult{
			Signal:                 "logs",
			Mode:                   ModeCollector,
			BatchesAttempted:       1,
			BatchesSucceeded:       1,
			BatchesFailed:          0,
			RecordsSubmitted:       10,
			DeliveredRows:          10,
			UniqueDeliveryVerified: false,
			IncompleteDrain:        true,
			DrainWarning:           "timed out waiting for drain",
			Latency:                LatencySummary{Samples: 1},
			Telemetry: TelemetrySnapshot{
				AcknowledgedRows: 10,
				ReplayedRows:     0,
			},
		}
		err := checkSignalResultLossless(strictCfg, "logs", incompleteRes, nil)
		if err == nil || !strings.Contains(err.Error(), "failed lossless delivery check") {
			t.Fatalf("checkSignalResultLossless(IncompleteDrain=true) = %v, want lossless delivery error", err)
		}

		cleanRes := incompleteRes
		cleanRes.IncompleteDrain = false
		cleanRes.DrainWarning = ""
		if err := checkSignalResultLossless(strictCfg, "logs", cleanRes, nil); err != nil {
			t.Fatalf("checkSignalResultLossless(IncompleteDrain=false) unexpected error: %v", err)
		}

		partialCfg := strictCfg
		partialCfg.AllowPartialFailures = true
		if err := checkSignalResultLossless(partialCfg, "logs", incompleteRes, nil); err != nil {
			t.Fatalf("checkSignalResultLossless(IncompleteDrain=true, AllowPartialFailures=true) unexpected error: %v", err)
		}
	})
}

func TestParseGeneratedTraceAndSpanIDRoundTrip(t *testing.T) {
	t.Parallel()
	for _, treeID := range []uint64{0, 1, 6, 7, 125, 999_999, 700_000_000, 1 << 40} {
		tid := traceIDFromTree(treeID)
		gotTree, ok := parseGeneratedTraceID(tid)
		if !ok || gotTree != treeID {
			t.Fatalf("parseGeneratedTraceID(traceIDFromTree(%d)) = (%d, %v), want (%d, true)", treeID, gotTree, ok, treeID)
		}
		for step := range uint64(4) {
			sid := spanIDFromPair(treeID, step)
			sTree, sStep, sOK := parseGeneratedSpanID(sid)
			if !sOK || sTree != treeID || sStep != step {
				t.Fatalf("parseGeneratedSpanID(spanIDFromPair(%d, %d)) = (%d, %d, %v), want (%d, %d, true)",
					treeID, step, sTree, sStep, sOK, treeID, step)
			}
			jTree, jStep, jOK := parseGeneratedTreeAndStep(tid, sid)
			if !jOK || jTree != treeID || jStep != step {
				t.Fatalf("parseGeneratedTreeAndStep(%d, %d) = (%d, %d, %v)", treeID, step, jTree, jStep, jOK)
			}
		}
	}

	if _, ok := parseGeneratedTraceID(pcommon.TraceID{}); ok {
		t.Fatal("parseGeneratedTraceID(empty) = true, want false")
	}
	badTID := traceIDFromTree(5)
	badTID[0] ^= 0xff
	if _, ok := parseGeneratedTraceID(badTID); ok {
		t.Fatal("parseGeneratedTraceID(corrupted high64) = true, want false")
	}
	if _, _, ok := parseGeneratedSpanID(spanIDFromPair(5, 4)); ok {
		t.Fatal("parseGeneratedSpanID(step=4) = true, want false")
	}
}

func TestInProcessBQFakeDropPlusReplayFailsStrictLossless(t *testing.T) {
	fakeSrv := bqfake.NewServer(t)
	fakeSrv.SetDiscardRows(true)
	// Simulate silent drop of the 4th record paired with duplicate commit of the 1st
	// record (fault simulation disabled: 4 submitted, 4 raw commits, 3 unique, 1 replay).
	fakeSrv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
		if table == "otel_logs" && len(serialized) == 4 {
			mut := slices.Clone(serialized)
			mut[3] = mut[0]
			return mut
		}
		return serialized
	})

	cfg := RunnerConfig{
		Mode:                 ModeBQFake,
		Signals:              []string{"logs"},
		Workers:              1,
		BatchSize:            4,
		maxBatches:           1,
		Duration:             5 * time.Second,
		UpstreamInsertID:     true,
		AllowPartialFailures: false,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize: %v", err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	res, softErr, hardErr := runSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
	if hardErr != nil {
		t.Fatalf("runSingleSignalWithFake hardErr = %v, want nil", hardErr)
	}
	if res.RecordsSubmitted != 4 || res.Telemetry.AcknowledgedRows != 4 {
		t.Fatalf("submitted=%d acked=%d, want 4/4", res.RecordsSubmitted, res.Telemetry.AcknowledgedRows)
	}
	if !res.UniqueDeliveryVerified || res.DeliveredRows != 3 || res.Telemetry.ReplayedRows != 1 {
		t.Fatalf("verified=%v delivered=%d replayed=%d, want true/3/1",
			res.UniqueDeliveryVerified, res.DeliveredRows, res.Telemetry.ReplayedRows)
	}

	lossErr := checkSignalResultLossless(cfg, "logs", res, softErr)
	if lossErr == nil || !strings.Contains(lossErr.Error(), "delivered=3") || !strings.Contains(lossErr.Error(), "replayed=1") {
		t.Fatalf("checkSignalResultLossless = %v, want error containing delivered=3 and replayed=1", lossErr)
	}
}

// Kept serial: 235 KB prebuilt pool parity checks need uncontended CPU headroom
// under -race so batch-count assertions do not hit the Duration cutoff early.
func TestPrebuiltMultiSignalCrossJoinParity(t *testing.T) {
	verifyJoin := func(t *testing.T, workers, batchSize, maxBatches int, warmup time.Duration) {
		t.Helper()
		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(false)

		ctx, cancel := context.WithTimeout(t.Context(), 80*time.Second)
		defer cancel()

		for _, sig := range []string{"traces", "logs", "metrics"} {
			cfg := RunnerConfig{
				Mode:             ModeBQFake,
				Signals:          []string{"traces", "logs", "metrics"},
				Workers:          workers,
				BatchSize:        batchSize,
				maxBatches:       maxBatches,
				Duration:         20 * time.Second,
				WarmupDuration:   warmup,
				UniquePayloads:   false,
				UpstreamInsertID: true,
			}
			if err := cfg.Normalize(); err != nil {
				t.Fatalf("Normalize(%s): %v", sig, err)
			}
			// When warmup > 0, retain stored warmup rows so filtering below
			// warmupTreeBaseOffset also proves warmup rows used disjoint tree IDs.
			res, softErr, hardErr := runSingleSignalWithFake(ctx, cfg, sig, fakeSrv)
			if hardErr != nil || softErr != nil {
				t.Fatalf("runSingleSignalWithFake(%s) hard=%v soft=%v", sig, hardErr, softErr)
			}
			wantRows := int64(batchSize * maxBatches)
			if res.DeliveredRows != wantRows || !res.UniqueDeliveryVerified {
				t.Fatalf("%s DeliveredRows=%d UniqueDeliveryVerified=%v, want %d/true",
					sig, res.DeliveredRows, res.UniqueDeliveryVerified, wantRows)
			}
		}

		maxWarmupNano := DefaultBaseTime.Add(time.Minute).UnixNano()
		wantSteady := batchSize * maxBatches

		type spanKey struct {
			traceID     string
			spanID      string
			serviceName string
		}
		steadySpans := make(map[spanKey]int64, wantSteady)
		spanByTraceAndSpan := make(map[[2]string]string, wantSteady)
		var steadySpanRows []map[string]any
		for _, r := range fakeSrv.Rows("otel_spans") {
			stNano, _ := r["start_time_unix_nano"].(int64)
			if isWarmupEventTime(DefaultBaseTime, stNano) {
				if stNano >= maxWarmupNano {
					t.Fatalf("warmup span start_time_unix_nano=%d jumped outside phase-local window (>= %d)", stNano, maxWarmupNano)
				}
				continue
			}
			steadySpanRows = append(steadySpanRows, r)
			tid, _ := r["trace_id"].(string)
			sid, _ := r["span_id"].(string)
			svc, _ := r["service_name"].(string)
			k := spanKey{traceID: tid, spanID: sid, serviceName: svc}
			if prev, dup := steadySpans[k]; dup {
				t.Fatalf("duplicate steady-state span key %+v (prev start=%d, cur=%d)", k, prev, stNano)
			}
			steadySpans[k] = stNano
			spanByTraceAndSpan[[2]string{tid, sid}] = svc
		}
		if len(steadySpans) != wantSteady {
			t.Fatalf("distinct steady-state spans = %d, want %d", len(steadySpans), wantSteady)
		}

		// Verify intra-trace parent_span_id links resolve to emitted spans in the same trace & service.
		for _, r := range steadySpanRows {
			parentSID, _ := r["parent_span_id"].(string)
			if parentSID == "" {
				continue
			}
			tid, _ := r["trace_id"].(string)
			svc, _ := r["service_name"].(string)
			if _, ok := steadySpans[spanKey{traceID: tid, spanID: parentSID, serviceName: svc}]; !ok {
				t.Fatalf("span (%s, %s, %s) has unresolved parent_span_id %q", tid, r["span_id"], svc, parentSID)
			}
		}

		joinedLogs := 0
		seenLogDedupKeys := make(map[string]struct{}, wantSteady)
		for _, r := range fakeSrv.Rows("otel_logs") {
			tNano, _ := r["time_unix_nano"].(int64)
			if isWarmupEventTime(DefaultBaseTime, tNano) {
				if tNano >= maxWarmupNano {
					t.Fatalf("warmup log time_unix_nano=%d jumped outside phase-local window (>= %d)", tNano, maxWarmupNano)
				}
				continue
			}
			tid, _ := r["trace_id"].(string)
			sid, _ := r["span_id"].(string)
			svc, _ := r["service_name"].(string)
			insID, _ := r["insert_id"].(string)
			dedupKey := fmt.Sprintf("%s|%s|%d|%s", tid, sid, tNano, insID)
			if _, dup := seenLogDedupKeys[dedupKey]; dup {
				t.Fatalf("duplicate steady-state log dedup key %q", dedupKey)
			}
			seenLogDedupKeys[dedupKey] = struct{}{}
			if _, ok := steadySpans[spanKey{traceID: tid, spanID: sid, serviceName: svc}]; ok {
				joinedLogs++
			} else {
				t.Fatalf("log (%s, %s, %s) did not join any steady-state span (trace+span svc=%q)",
					tid, sid, svc, spanByTraceAndSpan[[2]string{tid, sid}])
			}
		}
		if joinedLogs != wantSteady {
			t.Fatalf("joined steady-state logs = %d/%d, want %d/%d (100%%)", joinedLogs, wantSteady, wantSteady, wantSteady)
		}

		joinedExemplars := 0
		seenMetricTS := make(map[int64]struct{}, wantSteady)
		for _, r := range fakeSrv.Rows("otel_metrics") {
			tNano, _ := r["time_unix_nano"].(int64)
			if isWarmupEventTime(DefaultBaseTime, tNano) {
				if tNano >= maxWarmupNano {
					t.Fatalf("warmup metric time_unix_nano=%d jumped outside phase-local window (>= %d)", tNano, maxWarmupNano)
				}
				continue
			}
			if _, dup := seenMetricTS[tNano]; dup {
				t.Fatalf("duplicate steady-state metric timestamp %d", tNano)
			}
			seenMetricTS[tNano] = struct{}{}
			svc, _ := r["service_name"].(string)
			exs, _ := r["exemplars"].([]map[string]any)
			if len(exs) != 1 {
				t.Fatalf("metric row exemplars len = %d, want 1", len(exs))
			}
			exTID, _ := exs[0]["trace_id"].(string)
			exSID, _ := exs[0]["span_id"].(string)
			if _, ok := steadySpans[spanKey{traceID: exTID, spanID: exSID, serviceName: svc}]; ok {
				joinedExemplars++
			} else {
				t.Fatalf("metric exemplar (%s, %s, %s) did not join any steady-state span", exTID, exSID, svc)
			}
		}
		if joinedExemplars != wantSteady {
			t.Fatalf("joined steady-state metric exemplars = %d/%d, want %d/%d (100%%)", joinedExemplars, wantSteady, wantSteady, wantSteady)
		}
	}

	t.Run("SingleWorkerFourRowBatch", func(t *testing.T) {
		verifyJoin(t, 1, 4, 1, 0)
	})
	t.Run("SingleWorkerLargeBatchRecycleJoin", func(t *testing.T) {
		verifyJoin(t, 1, 28, 18, 0)
	})
	t.Run("SingleWorkerSharedPoolBudgetAlignmentAcrossPayloads", func(t *testing.T) {
		for _, pb := range []int{1024, 512_000, 1_500_000, 2_000_000, 3_000_000} {
			sharedCfg := RunnerConfig{
				Mode:            ModeBQFake,
				Signals:         []string{"traces", "logs", "metrics"},
				Workers:         1,
				BatchSize:       28,
				PayloadBytes:    pb,
				WorkloadProfile: WorkloadProfileGenAIMixed,
			}
			gTraces := computeWorkerSlotGeometry(sharedCfg, "traces")
			gMetrics := computeWorkerSlotGeometry(sharedCfg, "metrics")
			gLogs := computeWorkerSlotGeometry(sharedCfg, "logs")
			if gTraces != gMetrics || gTraces != gLogs {
				t.Fatalf("payloadBytes=%d geometry mismatch: traces=%+v metrics=%+v logs=%+v", pb, gTraces, gMetrics, gLogs)
			}
			sTraces := computePrebuiltTreeStride(gTraces.seedBatchCount, sharedCfg.BatchSize)
			sMetrics := computePrebuiltTreeStride(gMetrics.seedBatchCount, sharedCfg.BatchSize)
			if sTraces != sMetrics {
				t.Fatalf("payloadBytes=%d treeStride mismatch: traces=%d metrics=%d", pb, sTraces, sMetrics)
			}
		}

		// End-to-end 1-worker traces+metrics run with asymmetric PayloadBytes
		// (where unaligned traces vs metrics budgetGroups differ: 37-row batches
		// x 4 slots/group at 235 KB/row < 256 KiB DefaultLimits.MaxValueBytes) across
		// multiple pool recycles must preserve 100% exemplar join.
		asymCfg := RunnerConfig{
			Mode:           ModeBQFake,
			Signals:        []string{"traces", "metrics"},
			Workers:        1,
			BatchSize:      37,
			maxBatches:     30,
			PayloadBytes:   235_000,
			Duration:       45 * time.Second,
			UniquePayloads: false,
		}
		if err := asymCfg.Normalize(); err != nil {
			t.Fatalf("Normalize(asymCfg): %v", err)
		}
		if gT, gM := computeWorkerSlotGeometry(asymCfg, "traces"), computeWorkerSlotGeometry(asymCfg, "metrics"); gT != gM {
			t.Fatalf("asymCfg geometry mismatch: traces=%+v metrics=%+v", gT, gM)
		}
		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(false)
		runCtx, cancelRun := context.WithTimeout(t.Context(), 120*time.Second)
		defer cancelRun()
		wantRows := int64(asymCfg.BatchSize * asymCfg.maxBatches)
		for _, sig := range asymCfg.Signals {
			res, softErr, hardErr := runSingleSignalWithFake(runCtx, asymCfg, sig, fakeSrv)
			if hardErr != nil || softErr != nil {
				t.Fatalf("runSingleSignalWithFake(%s) hard=%v soft=%v", sig, hardErr, softErr)
			}
			if res.DeliveredRows != wantRows || !res.UniqueDeliveryVerified {
				t.Fatalf("%s DeliveredRows=%d Verified=%v, want %d/true", sig, res.DeliveredRows, res.UniqueDeliveryVerified, wantRows)
			}
		}
		type spanKey struct{ traceID, spanID, svc string }
		spans := make(map[spanKey]struct{}, wantRows)
		for _, r := range fakeSrv.Rows("otel_spans") {
			tid, _ := r["trace_id"].(string)
			sid, _ := r["span_id"].(string)
			svc, _ := r["service_name"].(string)
			spans[spanKey{tid, sid, svc}] = struct{}{}
		}
		for _, r := range fakeSrv.Rows("otel_metrics") {
			svc, _ := r["service_name"].(string)
			exs, _ := r["exemplars"].([]map[string]any)
			if len(exs) != 1 {
				t.Fatalf("metric exemplars len = %d, want 1", len(exs))
			}
			tid, _ := exs[0]["trace_id"].(string)
			sid, _ := exs[0]["span_id"].(string)
			if _, ok := spans[spanKey{tid, sid, svc}]; !ok {
				t.Fatalf("metric exemplar (%s, %s, %s) failed to join emitted span across recycle", tid, sid, svc)
			}
		}
	})
	t.Run("MultiWorkerMultiBatchWithWarmup", func(t *testing.T) {
		verifyJoin(t, 4, 4, 6, 50*time.Millisecond)
	})
}

func TestAggregatePrebuiltBatchBudgetFailsClosed(t *testing.T) {
	// Extreme Workers=256, BatchSize=100,000 (25.6M prebuilt records > 2M) must fail closed
	// upfront in both ModeBQFake and ModeCollector without allocating batches.
	extremeBQFake := RunnerConfig{
		Mode:           ModeBQFake,
		Workers:        256,
		BatchSize:      100_000,
		PayloadBytes:   128,
		UniquePayloads: false,
	}
	if err := extremeBQFake.Normalize(); err == nil || !strings.Contains(err.Error(), "exceeds maximum 2000000 records") {
		t.Fatalf("Normalize(ModeBQFake 256x100000) = %v, want >2000000 records error", err)
	}

	extremeCollector := RunnerConfig{
		Mode:            ModeCollector,
		CollectorBin:    os.Args[0],
		CollectorConfig: "example/otel-collector-high-volume-logs.yaml",
		Workers:         256,
		BatchSize:       100_000,
		PayloadBytes:    128,
		UniquePayloads:  false,
	}
	if err := extremeCollector.Normalize(); err == nil || !strings.Contains(err.Error(), "exceeds maximum 2000000 records") {
		t.Fatalf("Normalize(ModeCollector 256x100000) = %v, want >2000000 records error", err)
	}

	// Aggregate byte cap: 32 workers * 2000 batch * 8192 B = 512 MiB > 256 MiB.
	extremeBytePool := RunnerConfig{
		Mode:           ModeBQFake,
		Workers:        32,
		BatchSize:      2000,
		PayloadBytes:   8192,
		UniquePayloads: false,
	}
	if err := extremeBytePool.Normalize(); err == nil || !strings.Contains(err.Error(), "prebuilt worker batch pool budget") {
		t.Fatalf("Normalize(32x2000x8192B) = %v, want prebuilt worker batch pool budget error", err)
	}

	// Standard 32 workers * 500 batch * 1024 B (16 MiB, 16k records) and UniquePayloads=true pass.
	stdCfg := RunnerConfig{
		Mode:           ModeBQFake,
		Workers:        32,
		BatchSize:      500,
		PayloadBytes:   1024,
		UniquePayloads: false,
	}
	if err := stdCfg.Normalize(); err != nil {
		t.Fatalf("Normalize(standard 32x500) unexpected error: %v", err)
	}
	uniqueCfg := extremeBQFake
	uniqueCfg.UniquePayloads = true
	if err := uniqueCfg.Normalize(); err != nil {
		t.Fatalf("Normalize(UniquePayloads=true 256x100000) unexpected error: %v", err)
	}
}

func TestModeBQFakeTier1TracksRealSignalsWithWarmupAndZeroTier2Hashes(t *testing.T) {
	// Safe in parallel: 13 small subtests (12 4-batch cases plus 1 single-batch
	// non-divisor tree-stride case) bounded by warmupMaxBatches and maxBatches
	// with generous Duration/WarmupDuration/timeout headroom under -race.
	t.Parallel()

	maxWarmupNano := DefaultBaseTime.Add(time.Minute).UnixNano()

	type caseSpec struct {
		name             string
		signal           string
		table            string
		profile          string
		uniquePayloads   bool
		upstreamInsertID bool
		batchSize        int
		maxBatches       int
		warmupMaxBatches int
		warmup           time.Duration
	}

	cases := []caseSpec{
		{name: "traces_prebuilt_warmup", signal: "traces", table: "otel_spans", uniquePayloads: false, batchSize: 4, maxBatches: 4, warmupMaxBatches: 2, warmup: 15 * time.Second},
		{name: "traces_unique_warmup", signal: "traces", table: "otel_spans", uniquePayloads: true, batchSize: 4, maxBatches: 4, warmupMaxBatches: 2, warmup: 15 * time.Second},
		{name: "logs_tracestep_prebuilt_warmup", signal: "logs", table: "otel_logs", profile: WorkloadProfileGenAIMixed, uniquePayloads: false, batchSize: 4, maxBatches: 4, warmupMaxBatches: 2, warmup: 15 * time.Second},
		{name: "logs_tracestep_unique_warmup", signal: "logs", table: "otel_logs", profile: WorkloadProfileGenAIMixed, uniquePayloads: true, batchSize: 4, maxBatches: 4, warmupMaxBatches: 2, warmup: 15 * time.Second},
		{name: "logs_tracestep_prebuilt_warmup_upstream_id", signal: "logs", table: "otel_logs", profile: WorkloadProfileGenAIMixed, uniquePayloads: false, upstreamInsertID: true, batchSize: 4, maxBatches: 4, warmupMaxBatches: 2, warmup: 15 * time.Second},
		{name: "logs_tracestep_unique_warmup_upstream_id", signal: "logs", table: "otel_logs", profile: WorkloadProfileGenAIMixed, uniquePayloads: true, upstreamInsertID: true, batchSize: 4, maxBatches: 4, warmupMaxBatches: 2, warmup: 15 * time.Second},
		{name: "logs_access_prebuilt_warmup", signal: "logs", table: "otel_logs", profile: WorkloadProfileAccessLogs, uniquePayloads: false, batchSize: 4, maxBatches: 4, warmupMaxBatches: 2, warmup: 15 * time.Second},
		{name: "logs_access_unique_warmup", signal: "logs", table: "otel_logs", profile: WorkloadProfileAccessLogs, uniquePayloads: true, batchSize: 4, maxBatches: 4, warmupMaxBatches: 2, warmup: 15 * time.Second},
		{name: "logs_access_prebuilt_warmup_upstream_id", signal: "logs", table: "otel_logs", profile: WorkloadProfileAccessLogs, uniquePayloads: false, upstreamInsertID: true, batchSize: 4, maxBatches: 4, warmupMaxBatches: 2, warmup: 15 * time.Second},
		{name: "logs_access_unique_warmup_upstream_id", signal: "logs", table: "otel_logs", profile: WorkloadProfileAccessLogs, uniquePayloads: true, upstreamInsertID: true, batchSize: 4, maxBatches: 4, warmupMaxBatches: 2, warmup: 15 * time.Second},
		{name: "metrics_prebuilt_warmup", signal: "metrics", table: "otel_metrics", uniquePayloads: false, batchSize: 4, maxBatches: 4, warmupMaxBatches: 2, warmup: 15 * time.Second},
		{name: "metrics_unique_warmup", signal: "metrics", table: "otel_metrics", uniquePayloads: true, batchSize: 4, maxBatches: 4, warmupMaxBatches: 2, warmup: 15 * time.Second},
	}

	rowTimeNano := func(sig string, r map[string]any) int64 {
		if sig == "traces" {
			v, _ := r["start_time_unix_nano"].(int64)
			return v
		}
		v, _ := r["time_unix_nano"].(int64)
		return v
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
			defer cancel()

			fakeSrv, err := bqfake.New()
			if err != nil {
				t.Fatalf("bqfake.New: %v", err)
			}
			defer func() { _ = fakeSrv.Close() }()
			fakeSrv.SetDiscardRows(false)

			cfg := RunnerConfig{
				Mode:             ModeBQFake,
				Signals:          []string{tc.signal},
				WorkloadProfile:  tc.profile,
				UniquePayloads:   tc.uniquePayloads,
				UpstreamInsertID: tc.upstreamInsertID,
				Workers:          2,
				BatchSize:        tc.batchSize,
				maxBatches:       tc.maxBatches,
				warmupMaxBatches: tc.warmupMaxBatches,
				Duration:         15 * time.Second,
				WarmupDuration:   tc.warmup,
			}
			if normErr := cfg.Normalize(); normErr != nil {
				t.Fatalf("Normalize: %v", normErr)
			}

			res, softErr, hardErr := runSingleSignalWithFake(ctx, cfg, tc.signal, fakeSrv)
			if hardErr != nil || softErr != nil {
				t.Fatalf("runSingleSignalWithFake hard=%v soft=%v", hardErr, softErr)
			}
			wantSteady := int64(tc.batchSize * tc.maxBatches)
			if !res.UniqueDeliveryVerified || res.DeliveredRows != wantSteady {
				t.Fatalf("UniqueDeliveryVerified=%v DeliveredRows=%d, want true/%d",
					res.UniqueDeliveryVerified, res.DeliveredRows, wantSteady)
			}
			if lossErr := checkSignalResultLossless(cfg, tc.signal, res, softErr); lossErr != nil {
				t.Fatalf("checkSignalResultLossless unexpected error: %v", lossErr)
			}

			tier1Chunks, tier2Hashes := fakeSrv.UniqueAckedTierCountsForTable(tc.table)
			if tier1Chunks < 1 || tier2Hashes != 0 {
				t.Fatalf("Tier counts = (tier1Chunks=%d, tier2Hashes=%d), want (>0, 0)", tier1Chunks, tier2Hashes)
			}

			rows := fakeSrv.Rows(tc.table)
			if gotUnique := fakeSrv.UniqueAckedRowsForTable(tc.table); gotUnique != int64(len(rows)) {
				t.Fatalf("UniqueAckedRowsForTable(%s) = %d, want %d total (warmup+steady) without phase-transition reset", tc.table, gotUnique, len(rows))
			}
			var warmupCount, steadyCount int
			for _, r := range rows {
				tsNano := rowTimeNano(tc.signal, r)
				if isWarmupEventTime(DefaultBaseTime, tsNano) {
					if tsNano >= maxWarmupNano {
						t.Fatalf("warmup row timestamp %d jumped outside phase-local window (>= %d)", tsNano, maxWarmupNano)
					}
					warmupCount++
				} else {
					steadyCount++
				}
			}
			wantWarmup := tc.batchSize * tc.warmupMaxBatches
			if warmupCount != wantWarmup {
				t.Fatalf("warmup rows with phase-local +%dus substep = %d, want %d (total rows=%d)", warmupTimeSubstepNano/1000, warmupCount, wantWarmup, len(rows))
			}
			if int64(steadyCount) != wantSteady {
				t.Fatalf("steady rows = %d, want %d (warmup collides with steady range!)", steadyCount, wantSteady)
			}
		})
	}

	t.Run("WarmupEpochOffsetCeilCoversNonDivisorTreeStride", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
		defer cancel()

		treeStride := computePrebuiltTreeStride(1, 80)
		if treeStride != 21 {
			t.Fatalf("computePrebuiltTreeStride(1, 80) = %d, want 21", treeStride)
		}

		fakeSrv, err := bqfake.New()
		if err != nil {
			t.Fatalf("bqfake.New: %v", err)
		}
		defer func() { _ = fakeSrv.Close() }()
		fakeSrv.SetDiscardRows(false)

		cfg := RunnerConfig{
			Mode:             ModeBQFake,
			Signals:          []string{"traces"},
			UniquePayloads:   false,
			UpstreamInsertID: false,
			Workers:          1,
			BatchSize:        80,
			maxBatches:       1,
			warmupMaxBatches: 2,
			Duration:         15 * time.Second,
			WarmupDuration:   15 * time.Second,
		}
		if normErr := cfg.Normalize(); normErr != nil {
			t.Fatalf("Normalize: %v", normErr)
		}

		res, softErr, hardErr := runSingleSignalWithFake(ctx, cfg, "traces", fakeSrv)
		if hardErr != nil || softErr != nil {
			t.Fatalf("runSingleSignalWithFake(treeStride=21) hard=%v soft=%v", hardErr, softErr)
		}
		if res.DeliveredRows != 80 {
			t.Fatalf("DeliveredRows = %d, want 80", res.DeliveredRows)
		}
		tier1Chunks, tier2Hashes := fakeSrv.UniqueAckedTierCountsForTable("otel_spans")
		if tier1Chunks < 1 || tier2Hashes != 0 {
			t.Fatalf("Tier counts = (tier1Chunks=%d, tier2Hashes=%d), want (>0, 0)", tier1Chunks, tier2Hashes)
		}
		var warmupCount, steadyCount int
		for _, r := range fakeSrv.Rows("otel_spans") {
			tsNano := rowTimeNano("traces", r)
			if isWarmupEventTime(DefaultBaseTime, tsNano) {
				if tsNano >= maxWarmupNano {
					t.Fatalf("warmup span timestamp %d jumped outside phase-local window (>= %d)", tsNano, maxWarmupNano)
				}
				warmupCount++
			} else {
				steadyCount++
			}
		}
		if warmupCount != 160 || steadyCount != 80 {
			t.Fatalf("warmup/steady counts with treeStride=21 = (%d, %d), want (160, 80)", warmupCount, steadyCount)
		}
	})
}

func TestCheckSignalResultLosslessRejectsSurplusDistinctRows(t *testing.T) {
	t.Parallel()
	strictCfg := RunnerConfig{
		Mode:                 ModeBQFake,
		AllowPartialFailures: false,
	}
	for _, tc := range []struct {
		name string
		cfg  RunnerConfig
		res  SignalResult
	}{
		{
			name: "BQFakeExtraDistinctRow",
			cfg:  strictCfg,
			res: SignalResult{
				Signal:                 "logs",
				Mode:                   ModeBQFake,
				BatchesAttempted:       1,
				BatchesSucceeded:       1,
				RecordsSubmitted:       4,
				DeliveredRows:          5,
				UniqueDeliveryVerified: true,
				Latency:                LatencySummary{Samples: 1},
				Telemetry:              TelemetrySnapshot{AcknowledgedRows: 5, ReplayedRows: 0},
			},
		},
		{
			name: "BQFakeSingleRecordExtraRow",
			cfg:  strictCfg,
			res: SignalResult{
				Signal:                 "logs",
				Mode:                   ModeBQFake,
				BatchesAttempted:       1,
				BatchesSucceeded:       1,
				RecordsSubmitted:       1,
				DeliveredRows:          2,
				UniqueDeliveryVerified: true,
				Latency:                LatencySummary{Samples: 1},
				Telemetry:              TelemetrySnapshot{AcknowledgedRows: 2, ReplayedRows: 0},
			},
		},
		{
			name: "FaultSimSurplusDistinctRow",
			cfg: RunnerConfig{
				Mode:                  ModeCollector,
				AllowPartialFailures:  false,
				SimulateThrottleEvery: 5,
			},
			res: SignalResult{
				Signal:                 "logs",
				Mode:                   ModeCollector,
				BatchesAttempted:       1,
				BatchesSucceeded:       1,
				RecordsSubmitted:       4,
				DeliveredRows:          5,
				UniqueDeliveryVerified: true,
				Latency:                LatencySummary{Samples: 1},
				Telemetry:              TelemetrySnapshot{AcknowledgedRows: 5, ReplayedRows: 0},
			},
		},
		{
			name: "LiveExtraAckedRow",
			cfg: RunnerConfig{
				Mode:                 ModeLive,
				AllowPartialFailures: false,
			},
			res: SignalResult{
				Signal:                 "logs",
				Mode:                   ModeLive,
				BatchesAttempted:       1,
				BatchesSucceeded:       1,
				RecordsSubmitted:       4,
				DeliveredRows:          4,
				UniqueDeliveryVerified: false,
				Latency:                LatencySummary{Samples: 1},
				Telemetry:              TelemetrySnapshot{AcknowledgedRows: 5, ReplayedRows: 1},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := checkSignalResultLossless(tc.cfg, "logs", tc.res, nil); err == nil {
				t.Fatalf("checkSignalResultLossless(%s) = nil, want failure when delivered/acked (%d/%d) != submitted (%d)",
					tc.name, tc.res.DeliveredRows, tc.res.Telemetry.AcknowledgedRows, tc.res.RecordsSubmitted)
			}
		})
	}

	faultSimCfg := RunnerConfig{
		Mode:                  ModeBQFake,
		AllowPartialFailures:  false,
		SimulateThrottleEvery: 5,
	}
	faultSimUnobservedReplay := SignalResult{
		Signal:                 "logs",
		Mode:                   ModeBQFake,
		BatchesAttempted:       4,
		BatchesSucceeded:       4,
		RecordsSubmitted:       4,
		DeliveredRows:          4,
		UniqueDeliveryVerified: true,
		Latency:                LatencySummary{Samples: 4},
		Telemetry:              TelemetrySnapshot{AcknowledgedRows: 5, ReplayedRows: 1},
	}
	if err := checkSignalResultLossless(faultSimCfg, "logs", faultSimUnobservedReplay, nil); err == nil {
		t.Fatal("checkSignalResultLossless(unobserved replay with SimulateThrottleEvery=5) = nil, want failure")
	}
	faultSimValidReplay := faultSimUnobservedReplay
	faultSimValidReplay.ObservedUncertainCommitFaults = 1
	faultSimValidReplay.ObservedUncertainCommitRows = 1
	faultSimValidReplay.Telemetry.Retries = 1
	if err := checkSignalResultLossless(faultSimCfg, "logs", faultSimValidReplay, nil); err != nil {
		t.Fatalf("checkSignalResultLossless(valid fault-injected replay with exact distinct count) unexpected error: %v", err)
	}
}

func TestModeBQFakeEndToEndSurplusDistinctRowsRejected(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	enc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatalf("protoenc.New(LogsTableSchema): %v", err)
	}
	baseTS := time.Date(2026, 8, 12, 14, 35, 10, 0, time.UTC)

	encodeRow := func(insertID string, ts time.Time) []byte {
		t.Helper()
		raw, eErr := enc.Encode(transform.Row{
			"timestamp":               ts.UnixMicro(),
			"timestamp_source":        "observed",
			"time_unix_nano":          ts.UnixNano(),
			"observed_time_unix_nano": ts.UnixNano(),
			"receive_time":            ts.UnixMicro(),
			"receive_time_unix_nano":  ts.UnixNano(),
			"log_name":                "projects/test-project/logs/extra",
			"insert_id":               insertID,
			"body":                    `"extra"`,
		})
		if eErr != nil {
			t.Fatalf("Encode(%s): %v", insertID, eErr)
		}
		return raw
	}

	t.Run("FourSubmittedPlusFifthDistinctInsertID", func(t *testing.T) {
		fakeSrv, err := bqfake.New()
		if err != nil {
			t.Fatalf("bqfake.New: %v", err)
		}
		defer func() { _ = fakeSrv.Close() }()
		extra := encodeRow("surplus-insert-id-5", baseTS)
		fakeSrv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
			if table == "otel_logs" && len(serialized) == 4 {
				return append(slices.Clone(serialized), extra)
			}
			return serialized
		})

		cfg := RunnerConfig{
			Mode:             ModeBQFake,
			Signals:          []string{"logs"},
			Workers:          1,
			BatchSize:        4,
			maxBatches:       1,
			Duration:         5 * time.Second,
			UpstreamInsertID: true,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		res, softErr, hardErr := runSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil {
			t.Fatalf("runSingleSignalWithFake unexpected hardErr: %v", hardErr)
		}
		if res.DeliveredRows != 5 || res.RecordsSubmitted != 4 {
			t.Fatalf("DeliveredRows=%d RecordsSubmitted=%d, want 5/4", res.DeliveredRows, res.RecordsSubmitted)
		}
		if err := checkSignalResultLossless(cfg, "logs", res, softErr); err == nil {
			t.Fatal("checkSignalResultLossless passed with 5 distinct delivered rows for 4 submitted rows")
		}
	})

	t.Run("OneSubmittedPlusSecondDifferingOnlyInTimeUnixNano", func(t *testing.T) {
		fakeSrv, err := bqfake.New()
		if err != nil {
			t.Fatalf("bqfake.New: %v", err)
		}
		defer func() { _ = fakeSrv.Close() }()
		extraTime := encodeRow("same-fallback-base", baseTS.Add(50*time.Millisecond))
		fakeSrv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
			if table == "otel_logs" && len(serialized) == 1 {
				return append(slices.Clone(serialized), extraTime)
			}
			return serialized
		})

		cfg := RunnerConfig{
			Mode:             ModeBQFake,
			Signals:          []string{"logs"},
			Workers:          1,
			BatchSize:        1,
			maxBatches:       1,
			Duration:         5 * time.Second,
			UpstreamInsertID: true,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		res, softErr, hardErr := runSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil {
			t.Fatalf("runSingleSignalWithFake unexpected hardErr: %v", hardErr)
		}
		if res.DeliveredRows != 2 || res.RecordsSubmitted != 1 {
			t.Fatalf("DeliveredRows=%d RecordsSubmitted=%d, want 2/1", res.DeliveredRows, res.RecordsSubmitted)
		}
		if err := checkSignalResultLossless(cfg, "logs", res, softErr); err == nil {
			t.Fatal("checkSignalResultLossless passed with 2 distinct delivered rows for 1 submitted row")
		}
	})
}

func TestModeBQFakeBatchSizeOneCoversAllFrameworksAndValidParentTrees(t *testing.T) {
	// Safe in parallel: bounded by maxBatches=28 single-row batches with
	// generous Duration/timeout headroom under -race.
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()

	for _, workers := range []int{1, 4} {
		t.Run(fmt.Sprintf("workers=%d", workers), func(t *testing.T) {
			fakeSrv, err := bqfake.New()
			if err != nil {
				t.Fatalf("bqfake.New: %v", err)
			}
			defer func() { _ = fakeSrv.Close() }()
			fakeSrv.SetDiscardRows(false)

			cfg := RunnerConfig{
				Mode:           ModeBQFake,
				Signals:        []string{"traces"},
				Workers:        workers,
				BatchSize:      1,
				maxBatches:     28,
				Duration:       15 * time.Second,
				UniquePayloads: false,
			}
			if err := cfg.Normalize(); err != nil {
				t.Fatalf("Normalize: %v", err)
			}

			res, softErr, hardErr := runSingleSignalWithFake(ctx, cfg, "traces", fakeSrv)
			if hardErr != nil || softErr != nil {
				t.Fatalf("runSingleSignalWithFake(workers=%d) hard=%v soft=%v", workers, hardErr, softErr)
			}
			if res.DeliveredRows != 28 {
				t.Fatalf("DeliveredRows = %d, want 28", res.DeliveredRows)
			}

			rows := fakeSrv.Rows("otel_spans")
			if len(rows) != 28 {
				t.Fatalf("len(otel_spans) = %d, want 28", len(rows))
			}

			services := make(map[string]struct{})
			spansByTrace := make(map[string]map[string]struct{})
			type spanRef struct {
				traceID string
				spanID  string
				parent  string
			}
			var refs []spanRef
			for _, r := range rows {
				svc, _ := r["service_name"].(string)
				services[svc] = struct{}{}
				tid, _ := r["trace_id"].(string)
				sid, _ := r["span_id"].(string)
				pid, _ := r["parent_span_id"].(string)
				if spansByTrace[tid] == nil {
					spansByTrace[tid] = make(map[string]struct{})
				}
				spansByTrace[tid][sid] = struct{}{}
				refs = append(refs, spanRef{traceID: tid, spanID: sid, parent: pid})
			}
			wantFrameworks := DefaultFrameworks()
			if len(services) != len(wantFrameworks) {
				t.Fatalf("distinct frameworks = %d (%v), want all %d frameworks", len(services), services, len(wantFrameworks))
			}
			for _, fw := range wantFrameworks {
				if _, ok := services[fw.ServiceName]; !ok {
					t.Fatalf("missing framework service %q in %v", fw.ServiceName, services)
				}
			}
			var missingParents int
			for _, ref := range refs {
				if ref.parent == "" {
					continue
				}
				if _, ok := spansByTrace[ref.traceID][ref.parent]; !ok {
					missingParents++
				}
			}
			if missingParents > 0 {
				t.Fatalf("found %d spans pointing to absent parent_span_id across %d traces", missingParents, len(spansByTrace))
			}
		})
	}
}

func TestCollectorWarmupMaxBatchesPacingAndPrebuiltBudget(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name              string
		mode              string
		targetRate        int
		batchSize         int
		workers           int
		maxBatches        int
		warmupDuration    time.Duration
		warmupMaxBatches  int
		wantPacedCap      int
		wantDynamicPacing bool
		wantPrebuiltZero  bool
	}{
		{
			name:              "collector_paced_steady_capped_warmup_uncapped_uses_dynamic_pacing",
			mode:              ModeCollector,
			targetRate:        8,
			batchSize:         100,
			workers:           1,
			maxBatches:        5,
			warmupDuration:    5 * time.Second,
			warmupMaxBatches:  0,
			wantPacedCap:      2,
			wantDynamicPacing: true,
			wantPrebuiltZero:  true,
		},
		{
			name:              "collector_paced_both_phases_capped_uses_static_prebuilt_pool",
			mode:              ModeCollector,
			targetRate:        8,
			batchSize:         100,
			workers:           1,
			maxBatches:        5,
			warmupDuration:    5 * time.Second,
			warmupMaxBatches:  2,
			wantPacedCap:      100,
			wantDynamicPacing: false,
			wantPrebuiltZero:  false,
		},
		{
			name:              "collector_paced_steady_uncapped_warmup_capped_uses_dynamic_pacing",
			mode:              ModeCollector,
			targetRate:        8,
			batchSize:         100,
			workers:           1,
			maxBatches:        0,
			warmupDuration:    5 * time.Second,
			warmupMaxBatches:  2,
			wantPacedCap:      2,
			wantDynamicPacing: true,
			wantPrebuiltZero:  true,
		},
		{
			name:              "collector_unpaced_warmup_uncapped_uses_static_prebuilt_pool",
			mode:              ModeCollector,
			targetRate:        0,
			batchSize:         100,
			workers:           1,
			maxBatches:        5,
			warmupDuration:    5 * time.Second,
			warmupMaxBatches:  0,
			wantPacedCap:      100,
			wantDynamicPacing: false,
			wantPrebuiltZero:  false,
		},
		{
			name:              "bq_fake_paced_warmup_uncapped_keeps_static_pool",
			mode:              ModeBQFake,
			targetRate:        8,
			batchSize:         100,
			workers:           1,
			maxBatches:        5,
			warmupDuration:    5 * time.Second,
			warmupMaxBatches:  0,
			wantPacedCap:      2,
			wantDynamicPacing: false,
			wantPrebuiltZero:  false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := RunnerConfig{
				Mode:             tc.mode,
				Signals:          []string{"logs"},
				Workers:          tc.workers,
				BatchSize:        tc.batchSize,
				TargetRate:       tc.targetRate,
				Duration:         5 * time.Second,
				WarmupDuration:   tc.warmupDuration,
				maxBatches:       tc.maxBatches,
				warmupMaxBatches: tc.warmupMaxBatches,
			}
			if got := collectorPacedBatchCap(cfg); got != tc.wantPacedCap {
				t.Fatalf("collectorPacedBatchCap() = %d, want %d", got, tc.wantPacedCap)
			}
			if got := collectorUsesDynamicPacing(cfg); got != tc.wantDynamicPacing {
				t.Fatalf("collectorUsesDynamicPacing() = %v, want %v", got, tc.wantDynamicPacing)
			}
			slots := prebuiltSlotCount(cfg)
			if tc.wantPrebuiltZero && slots != 0 {
				t.Fatalf("prebuiltSlotCount() = %d, want 0", slots)
			}
			if !tc.wantPrebuiltZero && slots <= 0 {
				t.Fatalf("prebuiltSlotCount() = %d, want > 0", slots)
			}
		})
	}

	t.Run("normalize_prebuilt_budget_depends_on_warmup_cap", func(t *testing.T) {
		t.Parallel()
		baseCfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    "/bin/true",
			CollectorConfig: "/tmp/nonexistent-collector.yaml",
			Signals:         []string{"logs"},
			Workers:         64,
			BatchSize:       50000,
			TargetRate:      8,
			Duration:        5 * time.Second,
			WarmupDuration:  5 * time.Second,
			maxBatches:      5,
		}

		uncappedWarmup := baseCfg
		uncappedWarmup.warmupMaxBatches = 0
		if err := uncappedWarmup.Normalize(); err != nil {
			t.Fatalf("Normalize(warmupMaxBatches=0) unexpected error: %v", err)
		}
		if got := prebuiltSlotCount(uncappedWarmup); got != 0 {
			t.Fatalf("prebuiltSlotCount(warmupMaxBatches=0) = %d, want 0", got)
		}

		cappedBoth := baseCfg
		cappedBoth.warmupMaxBatches = 2
		err := cappedBoth.Normalize()
		if err == nil || !strings.Contains(err.Error(), "prebuilt worker batch pool") {
			t.Fatalf("Normalize(warmupMaxBatches=2) err = %v, want prebuilt worker batch pool budget error", err)
		}
	})
}

func TestNewBigQueryClientForwardsUniverseDomainAndAdminURLPrecedence(t *testing.T) {
	t.Parallel()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("MarshalPKCS8PrivateKey: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})

	makeSAJSON := func(universe string) string {
		payload := map[string]any{
			"type":         "service_account",
			"project_id":   "test-proj",
			"private_key":  string(pemBytes),
			"client_email": "sa@test-proj.iam.gserviceaccount.com",
			"token_uri":    "https://oauth2.example.invalid/token",
		}
		if universe != "" {
			payload["universe_domain"] = universe
		}
		b, mErr := json.Marshal(payload)
		if mErr != nil {
			t.Fatalf("Marshal SA JSON: %v", mErr)
		}
		return string(b)
	}

	captureDialHosts := func(t *testing.T, opts []option.ClientOption) ([]string, error) {
		t.Helper()
		var (
			mu    sync.Mutex
			hosts []string
		)
		reqCtx, reqCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer reqCancel()
		tracedCtx := httptrace.WithClientTrace(reqCtx, &httptrace.ClientTrace{
			GetConn: func(hostPort string) {
				mu.Lock()
				hosts = append(hosts, hostPort)
				mu.Unlock()
				reqCancel()
			},
		})
		_, gotErr := datasetExists(tracedCtx, "test-proj", "test_ds", opts...)
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(hosts), gotErr
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	t.Run("CustomUniverseDomainRoutesWithoutAdminURL", func(t *testing.T) {
		cfg := RunnerConfig{
			Mode: ModeLive,
		}
		creds := &bigqueryexporter.CredentialsConfig{
			JSON:           configopaque.String(makeSAJSON("example.invalid")),
			UniverseDomain: "example.invalid",
		}
		opts, closeOpts, oErr := buildLiveRESTClientOptions(ctx, cfg, "", creds)
		if oErr != nil {
			t.Fatalf("buildLiveRESTClientOptions: %v", oErr)
		}
		defer closeOpts()

		gotHosts, dErr := captureDialHosts(t, opts)
		if len(gotHosts) == 0 {
			t.Fatalf("expected httptrace.GetConn to observe outbound BigQuery host, got 0 calls (err=%v)", dErr)
		}
		for _, h := range gotHosts {
			if h != "bigquery.example.invalid:443" {
				t.Fatalf("BigQuery REST host = %q, want bigquery.example.invalid:443 (got %v)", h, gotHosts)
			}
		}
	})

	t.Run("ClientOptionsUniverseDomainRoutesWithoutCredentialsField", func(t *testing.T) {
		cfg := RunnerConfig{
			Mode: ModeLive,
			ClientOptions: []option.ClientOption{
				option.WithoutAuthentication(),
				option.WithUniverseDomain("clientopt.invalid"),
			},
		}
		opts, closeOpts, oErr := buildLiveRESTClientOptions(ctx, cfg, "", nil)
		if oErr != nil {
			t.Fatalf("buildLiveRESTClientOptions: %v", oErr)
		}
		defer closeOpts()

		gotHosts, dErr := captureDialHosts(t, opts)
		if len(gotHosts) == 0 {
			t.Fatalf("expected httptrace.GetConn to observe outbound BigQuery host, got 0 calls (err=%v)", dErr)
		}
		for _, h := range gotHosts {
			if h != "bigquery.clientopt.invalid:443" {
				t.Fatalf("BigQuery REST host = %q, want bigquery.clientopt.invalid:443 (got %v)", h, gotHosts)
			}
		}
	})

	t.Run("ExplicitAdminURLTakesPrecedenceOverUniverseDomain", func(t *testing.T) {
		var adminHits atomic.Int64
		adminSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			adminHits.Add(1)
			w.WriteHeader(http.StatusNotFound)
		}))
		defer adminSrv.Close()

		cfg := RunnerConfig{
			Mode: ModeLive,
		}
		creds := &bigqueryexporter.CredentialsConfig{
			JSON:           configopaque.String(makeSAJSON("example.invalid")),
			UniverseDomain: "example.invalid",
		}
		opts, closeOpts, oErr := buildLiveRESTClientOptions(ctx, cfg, adminSrv.URL, creds)
		if oErr != nil {
			t.Fatalf("buildLiveRESTClientOptions: %v", oErr)
		}
		defer closeOpts()

		exists, dErr := datasetExists(ctx, "test-proj", "test_ds", opts...)
		if dErr != nil {
			t.Fatalf("datasetExists against explicit admin_url: %v", dErr)
		}
		if exists {
			t.Fatal("expected exists=false on 404 from adminSrv")
		}
		if adminHits.Load() == 0 {
			t.Fatal("expected explicit AdminURL server to receive metadata request")
		}
	})
}

func TestRunnerConfigNormalizeSkipsPrebuiltBudgetWhenCollectorUsesDynamicPacing(t *testing.T) {
	pacedCfg := RunnerConfig{
		Mode:         ModeCollector,
		CollectorBin: os.Args[0],
		Signals:      []string{"logs"},
		Workers:      2,
		BatchSize:    16384,
		PayloadBytes: 16384,
		TargetRate:   20,
		Duration:     2 * time.Second,
	}
	if err := pacedCfg.Normalize(); err != nil {
		t.Fatalf("expected dynamically paced collector config to bypass prebuilt pool budget, got: %v", err)
	}
	if slots := prebuiltSlotCount(pacedCfg); slots != 0 {
		t.Fatalf("prebuiltSlotCount(dynamically paced collector) = %d, want 0", slots)
	}

	unpacedCfg := pacedCfg
	unpacedCfg.TargetRate = 0
	if err := unpacedCfg.Normalize(); err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
		t.Fatalf("expected unpaced 512 MiB collector config to fail prebuilt budget check, got: %v", err)
	}
}

func TestAccessLogsCanonicalCycleAndSingleChunkReuse(t *testing.T) {
	t.Run("SlotGeometryUsesTwelveRecordPodStatusCycle", func(t *testing.T) {
		for _, tc := range []struct {
			batchSize     int
			workers       int
			wantSeedCount int
			wantSeqStride uint64
		}{
			{batchSize: 1, workers: 1, wantSeedCount: 12, wantSeqStride: 12},
			{batchSize: 1, workers: 4, wantSeedCount: 12, wantSeqStride: 12},
			{batchSize: 4, workers: 2, wantSeedCount: 3, wantSeqStride: 12},
			{batchSize: 5, workers: 2, wantSeedCount: 12, wantSeqStride: 60},
			{batchSize: 12, workers: 4, wantSeedCount: 1, wantSeqStride: 12},
			{batchSize: 500, workers: 4, wantSeedCount: 1, wantSeqStride: 504},
		} {
			cfg := RunnerConfig{
				Mode:            ModeCollector,
				CollectorBin:    os.Args[0],
				Signals:         []string{"logs"},
				WorkloadProfile: WorkloadProfileAccessLogs,
				Workers:         tc.workers,
				BatchSize:       tc.batchSize,
			}
			geom := computeWorkerSlotGeometry(cfg, "logs")
			if geom.seedBatchCount != tc.wantSeedCount {
				t.Fatalf("batch=%d workers=%d seedBatchCount=%d, want %d",
					tc.batchSize, tc.workers, geom.seedBatchCount, tc.wantSeedCount)
			}
			if gotStride := computePrebuiltAccessLogSeqStride(geom.seedBatchCount, tc.batchSize); gotStride != tc.wantSeqStride {
				t.Fatalf("batch=%d workers=%d accessStride=%d, want %d",
					tc.batchSize, tc.workers, gotStride, tc.wantSeqStride)
			}
		}
	})

	t.Run("BatchSizeOneCoversAllPodsAnd503ErrorOnSingleChunk", func(t *testing.T) {
		fakeSrv, err := bqfake.New()
		if err != nil {
			t.Fatalf("bqfake.New: %v", err)
		}
		defer func() { _ = fakeSrv.Close() }()
		fakeSrv.SetDiscardRows(false)

		cfg := RunnerConfig{
			Mode:             ModeBQFake,
			Signals:          []string{"logs"},
			WorkloadProfile:  WorkloadProfileAccessLogs,
			UniquePayloads:   false,
			UpstreamInsertID: true,
			Workers:          2,
			BatchSize:        1,
			maxBatches:       12,
			Duration:         10 * time.Second,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		res, softErr, hardErr := runSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil || softErr != nil {
			t.Fatalf("runSingleSignalWithFake hard=%v soft=%v", hardErr, softErr)
		}
		if res.DeliveredRows != 12 {
			t.Fatalf("DeliveredRows = %d, want 12", res.DeliveredRows)
		}
		tier1Chunks, tier2Hashes := fakeSrv.UniqueAckedTierCountsForTable("otel_logs")
		if tier1Chunks != 1 || tier2Hashes != 0 {
			t.Fatalf("Tier counts = (tier1=%d, tier2=%d), want (1, 0)", tier1Chunks, tier2Hashes)
		}
		services := make(map[string]struct{})
		severities := make(map[int64]int)
		var saw503Error bool
		for _, r := range fakeSrv.Rows("otel_logs") {
			svc, _ := r["service_name"].(string)
			services[svc] = struct{}{}
			sev, _ := r["severity_number"].(int64)
			severities[sev]++
			if sev == int64(plog.SeverityNumberError) {
				body, _ := r["body"].(string)
				attrsStr, _ := r["attributes"].(string)
				var attrs map[string]any
				if attrsStr != "" {
					if uErr := json.Unmarshal([]byte(attrsStr), &attrs); uErr != nil {
						t.Fatalf("invalid attributes JSON %q: %v", attrsStr, uErr)
					}
				}
				if attrs["http.response.status_code"] == "503" && strings.Contains(body, " 503 ") {
					saw503Error = true
				}
			}
		}
		for _, wantSvc := range []string{"edge-ingress-gateway", "vpc-flow-proxy", "api-edge-envoy"} {
			if _, ok := services[wantSvc]; !ok {
				t.Fatalf("missing service %q in BatchSize=1 access-logs run: %v", wantSvc, services)
			}
		}
		if severities[int64(plog.SeverityNumberError)] < 2 || severities[int64(plog.SeverityNumberWarn)] < 4 || severities[int64(plog.SeverityNumberInfo)] < 6 || !saw503Error {
			t.Fatalf("unexpected severity/503 distribution in 12-record cycle: sevs=%v saw503=%v", severities, saw503Error)
		}
	})

	t.Run("BatchSize500ReusedAcrossEpochsAndWarmupUsesZeroChunkFanout", func(t *testing.T) {
		fakeSrv, err := bqfake.New()
		if err != nil {
			t.Fatalf("bqfake.New: %v", err)
		}
		defer func() { _ = fakeSrv.Close() }()
		fakeSrv.SetDiscardRows(false)

		cfg := RunnerConfig{
			Mode:             ModeBQFake,
			Signals:          []string{"logs"},
			WorkloadProfile:  WorkloadProfileAccessLogs,
			UniquePayloads:   false,
			Workers:          4,
			BatchSize:        500,
			maxBatches:       12,
			warmupMaxBatches: 2,
			Duration:         10 * time.Second,
			WarmupDuration:   10 * time.Second,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		res, softErr, hardErr := runSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		if hardErr != nil || softErr != nil {
			t.Fatalf("runSingleSignalWithFake hard=%v soft=%v", hardErr, softErr)
		}
		if res.DeliveredRows != 6000 || !res.UniqueDeliveryVerified {
			t.Fatalf("DeliveredRows=%d UniqueDeliveryVerified=%v, want 6000/true",
				res.DeliveredRows, res.UniqueDeliveryVerified)
		}
		tier1Chunks, tier2Hashes := fakeSrv.UniqueAckedTierCountsForTable("otel_logs")
		if tier1Chunks > 2 || tier2Hashes != 0 {
			t.Fatalf("Tier counts = (tier1=%d, tier2=%d), want (<=2, 0) without 9x access-log chunk fanout",
				tier1Chunks, tier2Hashes)
		}
		baseNano := DefaultBaseTime.UnixNano()
		maxWarmupNano := DefaultBaseTime.Add(time.Minute).UnixNano()
		var warmupCount, steadyCount int
		for _, r := range fakeSrv.Rows("otel_logs") {
			tNano, _ := r["time_unix_nano"].(int64)
			if tNano < baseNano {
				t.Fatalf("unexpected row timestamp %d relative to %d", tNano, baseNano)
			}
			diff := tNano - baseNano
			var (
				seq      uint64
				isWarmup bool
			)
			switch diff % 100_000 {
			case 0:
				seq = uint64(diff / 100_000)
			case warmupTimeSubstepNano:
				isWarmup = true
				if tNano >= maxWarmupNano {
					t.Fatalf("warmup access-log timestamp %d jumped outside phase-local window (>= %d)", tNano, maxWarmupNano)
				}
				seq = warmupSeqOffset + uint64((diff-warmupTimeSubstepNano)/100_000)
			default:
				t.Fatalf("unexpected row timestamp %d relative to %d (mod 100us = %d)", tNano, baseNano, diff%100_000)
			}
			svc, _ := r["service_name"].(string)
			wantSvc := accessLogPods[seq%uint64(len(accessLogPods))].serviceName
			if svc != wantSvc {
				t.Fatalf("seq=%d service_name=%q, want %q (canonical alignment broken)", seq, svc, wantSvc)
			}
			sev, _ := r["severity_number"].(int64)
			status := accessLogStatuses[seq%uint64(len(accessLogStatuses))]
			wantSev := int64(plog.SeverityNumberInfo)
			if status >= 500 {
				wantSev = int64(plog.SeverityNumberError)
			} else if status >= 400 {
				wantSev = int64(plog.SeverityNumberWarn)
			}
			if sev != wantSev {
				t.Fatalf("seq=%d severity_number=%d, want %d (status=%d)", seq, sev, wantSev, status)
			}
			if isWarmup {
				warmupCount++
			} else {
				steadyCount++
			}
		}
		if warmupCount != 1000 || steadyCount != 6000 {
			t.Fatalf("warmup/steady counts = (%d, %d), want (1000, 6000)", warmupCount, steadyCount)
		}
	})
}

// TestBuildBenchRedactorForwardsPseudonymization checks that the testbench's
// own Redactor receives hmac_key, hmac_key_id, and pseudonymize_keys, so the
// rows it predicts carry the pseudonyms the exporter writes.
func TestBuildBenchRedactorForwardsPseudonymization(t *testing.T) {
	// Test data, not a credential.
	const key = "testbench-bench-hmac-key-01"
	rd, ok := buildBenchRedactor(bigqueryexporter.RedactionConfig{
		Enabled:          true,
		HMACKey:          key,
		HMACKeyID:        "kid",
		PseudonymizeKeys: []string{"user.id"},
	}, 0)
	if !ok || rd == nil {
		t.Fatal("buildBenchRedactor rejected a valid pseudonymization config")
	}
	if !rd.KeyPseudonymized("user.id") {
		t.Fatal("buildBenchRedactor did not forward pseudonymize_keys")
	}
	m := pcommon.NewMap()
	m.PutStr("user.id", "alice")
	rd.RedactMap(m)
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte("alice"))
	want := "hmac-sha256:kid:" + hex.EncodeToString(mac.Sum(nil))
	if got, _ := m.Get("user.id"); got.Str() != want {
		t.Fatalf("user.id = %q, want %q", got.Str(), want)
	}
}

func TestBuildBenchRedactorForwardsJSONScrubSettings(t *testing.T) {
	t.Parallel()

	rd, ok := buildBenchRedactor(bigqueryexporter.RedactionConfig{
		Enabled:              true,
		BlockedValuePatterns: []string{`Bearer [A-Za-z0-9._-]+`},
		HMACKey:              configopaque.String("0123456789abcdef0123456789abcdef"),
		HMACKeyID:            "tb1",
		PseudonymizeKeys:     []string{"user.id"},
		ParseJSONStrings:     true,
		MaxJSONParseBytes:    64,
		MaxJSONParseDepth:    2,
	}, 0)
	if !ok || rd == nil {
		t.Fatalf("buildBenchRedactor() = (%v, %v), want non-nil, true", rd, ok)
	}

	m := pcommon.NewMap()
	m.PutStr("ok", `{"a":{"password":"pw-ok","user.id":"alice"}}`)
	m.PutStr("deep", `{"a":{"b":{"password":"pw-deep","t":"Bearer tok-deep"}}}`)
	m.PutStr("big", `{"password":"pw-big","pad":"123456789012345678901234567890","t":"Bearer tok-big"}`)
	rd.RedactMap(m)

	okVal, _ := m.Get("ok")
	if strings.Contains(okVal.Str(), "pw-ok") || strings.Contains(okVal.Str(), "alice") || !strings.Contains(okVal.Str(), "hmac-sha256:tb1:") {
		t.Fatalf("ok attr = %q, want masked password and pseudonymized user.id", okVal.Str())
	}
	deepVal, _ := m.Get("deep")
	if strings.Contains(deepVal.Str(), "tok-deep") || !strings.Contains(deepVal.Str(), "pw-deep") {
		t.Fatalf("deep attr = %q, want depth=2 cap enforced with regex fallback", deepVal.Str())
	}
	bigVal, _ := m.Get("big")
	if strings.Contains(bigVal.Str(), "tok-big") || !strings.Contains(bigVal.Str(), "pw-big") {
		t.Fatalf("big attr = %q, want bytes=64 cap enforced with regex fallback", bigVal.Str())
	}

	if bad, badOK := buildBenchRedactor(bigqueryexporter.RedactionConfig{
		Enabled:           true,
		ParseJSONStrings:  true,
		MaxJSONParseDepth: 65,
	}, 0); badOK || bad != nil {
		t.Fatalf("buildBenchRedactor(depth=65) = (%v, %v), want (nil, false)", bad, badOK)
	}
}

func TestBuildBenchRedactorForwardsMaxNestingDepth(t *testing.T) {
	t.Parallel()

	makeNested := func() pcommon.Map {
		m := pcommon.NewMap()
		l1 := m.PutEmptyMap("l1")
		l2 := l1.PutEmptyMap("l2")
		l2.PutStr("leaf", "plain-value")
		return m
	}

	rdTight, ok := buildBenchRedactor(bigqueryexporter.RedactionConfig{Enabled: true}, 2)
	if !ok || rdTight == nil {
		t.Fatalf("buildBenchRedactor(maxNestingDepth=2) = (%v, %v), want non-nil, true", rdTight, ok)
	}
	tightMap := makeNested()
	rdTight.RedactMap(tightMap)
	l1, _ := tightMap.Get("l1")
	l2, _ := l1.Map().Get("l2")
	tightLeaf, _ := l2.Map().Get("leaf")
	if tightLeaf.Type() != pcommon.ValueTypeStr || tightLeaf.Str() != redact.DefaultMaskReplacement {
		t.Fatalf("depth=3 leaf under maxNestingDepth=2 = (%v, %q), want masked string %q",
			tightLeaf.Type(), tightLeaf.AsString(), redact.DefaultMaskReplacement)
	}
	if !strings.Contains(rdTight.String(), "max_nesting_depth:2") {
		t.Fatalf("rdTight.String() = %q, want max_nesting_depth:2", rdTight.String())
	}

	rdWide, ok := buildBenchRedactor(bigqueryexporter.RedactionConfig{Enabled: true}, 4)
	if !ok || rdWide == nil {
		t.Fatalf("buildBenchRedactor(maxNestingDepth=4) = (%v, %v), want non-nil, true", rdWide, ok)
	}
	wideMap := makeNested()
	rdWide.RedactMap(wideMap)
	wl1, _ := wideMap.Get("l1")
	wl2, _ := wl1.Map().Get("l2")
	if wl2.Type() != pcommon.ValueTypeMap {
		t.Fatalf("depth=3 map under maxNestingDepth=4 = %v, want Map", wl2.Type())
	}
	leaf, _ := wl2.Map().Get("leaf")
	if leaf.Str() != "plain-value" {
		t.Fatalf("leaf under maxNestingDepth=4 = %q, want %q", leaf.Str(), "plain-value")
	}
}

func TestRunnerForwardsMaxNestingDepthToBenchRedactor(t *testing.T) {
	fakeSrv := bqfake.NewServer(t)
	fakeSrv.SetDiscardRows(true)

	var (
		mu          sync.Mutex
		calls       int
		gotDepth    int
		gotOK       bool
		gotRedactor *redact.Redactor
	)
	hook := func(_ bigqueryexporter.RedactionConfig, maxNestingDepth int, rd *redact.Redactor, ok bool) {
		mu.Lock()
		calls++
		gotDepth = maxNestingDepth
		gotOK = ok
		gotRedactor = rd
		mu.Unlock()
	}
	buildBenchRedactorHook.Store(&hook)
	t.Cleanup(func() { buildBenchRedactorHook.Store(nil) })

	cfg := RunnerConfig{
		Mode:        ModeBQFake,
		Signals:     []string{"logs"},
		Redaction:   true,
		Workers:     1,
		BatchSize:   2,
		maxBatches:  1,
		Duration:    2 * time.Second,
		CallTimeout: 5 * time.Second,
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("cfg.Normalize(): %v", err)
	}
	wantExpCfg, err := buildExporterConfig(cfg, "logs", fakeSrv.Addr())
	if err != nil {
		t.Fatalf("buildExporterConfig(): %v", err)
	}
	wantDepth := wantExpCfg.Limits.MaxNestingDepth
	if wantDepth <= 0 {
		t.Fatalf("expected positive default Limits.MaxNestingDepth, got %d", wantDepth)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	_, softErr, hardErr := runSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
	if hardErr != nil || softErr != nil {
		t.Fatalf("runSingleSignalWithFake hardErr=%v softErr=%v", hardErr, softErr)
	}

	mu.Lock()
	defer mu.Unlock()
	if calls != 1 {
		t.Fatalf("buildBenchRedactor calls = %d, want 1", calls)
	}
	if !gotOK || gotRedactor == nil {
		t.Fatalf("buildBenchRedactor returned (%v, %v), want non-nil, true", gotRedactor, gotOK)
	}
	if gotDepth != wantDepth {
		t.Fatalf("runner passed maxNestingDepth = %d to buildBenchRedactor, want %d", gotDepth, wantDepth)
	}
	if gotRedactor.MaxNestingDepth() != wantDepth {
		t.Fatalf("redactor.MaxNestingDepth() = %d, want %d", gotRedactor.MaxNestingDepth(), wantDepth)
	}
}

func currentGoroutineID() string {
	var buf [64]byte
	n := runtime.Stack(buf[:], false)
	line := string(buf[:n])
	const prefix = "goroutine "
	if !strings.HasPrefix(line, prefix) {
		return ""
	}
	rest := line[len(prefix):]
	space := strings.IndexByte(rest, ' ')
	if space <= 0 {
		return ""
	}
	return rest[:space]
}

// isGoroutineParkedInRunSingleSignal reports whether the worker goroutine
// identified by gid is currently parked directly inside runSingleSignalWithFake
// on its pacing timer select (or channel receive). Matching the exact gid and
// top frame isolates this test from parallel tests and waits through arbitrary
// loopback ACK delays without any fixed sleep.
func isGoroutineParkedInRunSingleSignal(gid string) bool {
	if gid == "" {
		return false
	}
	buf := make([]byte, 64*1024)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, len(buf)*2)
	}
	wantPrefix := "goroutine " + gid + " ["
	stacks := string(buf)
	idx := -1
	if strings.HasPrefix(stacks, wantPrefix) {
		idx = 0
	} else if pos := strings.Index(stacks, "\n"+wantPrefix); pos >= 0 {
		idx = pos + 1
	}
	if idx < 0 {
		return false
	}
	block := stacks[idx:]
	nl := strings.IndexByte(block, '\n')
	if nl < 0 {
		return false
	}
	header := block[:nl]
	if !strings.HasPrefix(header, wantPrefix+"select") && !strings.HasPrefix(header, wantPrefix+"chan receive") {
		return false
	}
	rest := block[nl+1:]
	if nextNL := strings.IndexByte(rest, '\n'); nextNL >= 0 {
		rest = rest[:nextNL]
	}
	return strings.Contains(rest, "runSingleSignalWithFake")
}

func TestRunnerPacingTimerReuseAndCancellation(t *testing.T) {
	t.Parallel()

	t.Run("reuses_pacing_timer_across_ticks", func(t *testing.T) {
		t.Parallel()
		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(true)

		var (
			dispatchMu    sync.Mutex
			dispatchTimes []time.Time
			perWorker     = make(map[int][]time.Time, 2)
		)

		cfg := RunnerConfig{
			Mode:        ModeBQFake,
			Signals:     []string{"logs"},
			Workers:     2,
			BatchSize:   1,
			TargetRate:  20, // 10 batches/s per worker => 100ms perWorkerInterval
			maxBatches:  6,
			Duration:    5 * time.Second,
			CallTimeout: 5 * time.Second,
			workerHook: func(workerID int, _ int) {
				now := time.Now()
				dispatchMu.Lock()
				dispatchTimes = append(dispatchTimes, now)
				perWorker[workerID] = append(perWorker[workerID], now)
				dispatchMu.Unlock()
			},
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("cfg.Normalize(): %v", err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()

		start := time.Now()
		res, softErr, hardErr := runSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		elapsed := time.Since(start)
		if hardErr != nil || softErr != nil {
			t.Fatalf("runSingleSignalWithFake hardErr=%v softErr=%v", hardErr, softErr)
		}
		if res.BatchesAttempted != 6 {
			t.Fatalf("BatchesAttempted = %d, want 6", res.BatchesAttempted)
		}
		// 6 batches across 2 workers at 100ms/worker require at least 2 paced
		// intervals (~200ms) on one worker (NewTimer for tick 2 + Reset for tick 3).
		if elapsed < 150*time.Millisecond {
			t.Fatalf("paced run completed in %v, want >= 150ms", elapsed)
		}

		dispatchMu.Lock()
		gotDispatches := append([]time.Time(nil), dispatchTimes...)
		gotPerWorker := make(map[int][]time.Time, len(perWorker))
		for id, times := range perWorker {
			gotPerWorker[id] = append([]time.Time(nil), times...)
		}
		dispatchMu.Unlock()

		if len(gotDispatches) != 6 {
			t.Fatalf("recorded dispatches = %d, want 6", len(gotDispatches))
		}
		// Bound the paced dispatch phase rather than total runSingleSignalWithFake
		// wall time so contended setup/teardown does not false-fail while still
		// catching a stalled timer reset well before the 5s Duration fallback.
		dispatchSpan := gotDispatches[len(gotDispatches)-1].Sub(gotDispatches[0])
		if dispatchSpan < 150*time.Millisecond {
			t.Fatalf("dispatch span across 6 batches = %v, want >= 150ms (paceTimer.Reset must enforce interval)", dispatchSpan)
		}
		if dispatchSpan >= 2*time.Second {
			t.Fatalf("dispatch span across 6 batches = %v, want < 2s (pacing timer reset may have stalled)", dispatchSpan)
		}
		sawThirdTick := false
		for id, times := range gotPerWorker {
			if len(times) < 3 {
				continue
			}
			sawThirdTick = true
			workerSpan := times[2].Sub(times[0])
			if workerSpan < 150*time.Millisecond {
				t.Fatalf("worker %d 3-tick dispatch span = %v, want >= 150ms", id, workerSpan)
			}
		}
		if !sawThirdTick {
			t.Fatalf("no worker dispatched >= 3 batches (perWorker=%v); cannot verify paceTimer.Reset", gotPerWorker)
		}
	})

	t.Run("cancels_promptly_on_duration_while_waiting_on_pacing_timer", func(t *testing.T) {
		t.Parallel()
		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(true)

		var firstDispatchNS atomic.Int64
		cfg := RunnerConfig{
			Mode:        ModeBQFake,
			Signals:     []string{"logs"},
			Workers:     1,
			BatchSize:   10,
			TargetRate:  1, // 0.1 batches/s => 10s perWorkerInterval
			Duration:    200 * time.Millisecond,
			CallTimeout: 10 * time.Second,
			workerHook: func(_ int, seq int) {
				if seq == 1 {
					firstDispatchNS.CompareAndSwap(0, time.Now().UnixNano())
				}
			},
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("cfg.Normalize(): %v", err)
		}

		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()

		start := time.Now()
		res, softErr, hardErr := runSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		doneAt := time.Now()
		elapsed := doneAt.Sub(start)
		if hardErr != nil || softErr != nil {
			t.Fatalf("runSingleSignalWithFake hardErr=%v softErr=%v", hardErr, softErr)
		}
		if res.BatchesAttempted != 1 {
			t.Fatalf("BatchesAttempted = %d, want 1", res.BatchesAttempted)
		}
		fd := firstDispatchNS.Load()
		if fd == 0 {
			t.Fatal("first batch dispatch timestamp was not recorded")
		}
		sinceDispatch := doneAt.Sub(time.Unix(0, fd))
		if sinceDispatch >= 5*time.Second {
			t.Fatalf("duration-bounded paced run took %v after first dispatch, want prompt exit well before 10s pacing tick", sinceDispatch)
		}
		minRunnerElapsedSec := (cfg.Duration / 2).Seconds()
		if res.ElapsedSeconds < minRunnerElapsedSec {
			t.Fatalf(
				"duration-bounded paced run returned too early: "+
					"runner ElapsedSeconds=%.2fs (total=%v, sinceDispatch=%v), want >= %.2fs",
				res.ElapsedSeconds, elapsed, sinceDispatch, minRunnerElapsedSec,
			)
		}
		if elapsed >= 8*time.Second {
			t.Fatalf("duration-bounded paced run took %v total, want exit before 10s pacing tick", elapsed)
		}
	})

	t.Run("cancels_promptly_while_waiting_on_pacing_timer", func(t *testing.T) {
		t.Parallel()
		fakeSrv := bqfake.NewServer(t)
		fakeSrv.SetDiscardRows(true)

		const batchSize = 10
		var (
			workerGID             atomic.Value
			secondBatchDispatched = make(chan struct{})
			secondBatchOnce       sync.Once
			secondDispatched      atomic.Bool
		)
		cfg := RunnerConfig{
			Mode:        ModeBQFake,
			Signals:     []string{"logs"},
			Workers:     1,
			BatchSize:   batchSize,
			TargetRate:  1, // 0.1 batches/s => 10s perWorkerInterval
			Duration:    30 * time.Second,
			CallTimeout: 10 * time.Second,
			workerHook: func(_ int, seq int) {
				if seq == 1 {
					workerGID.Store(currentGoroutineID())
				} else {
					secondDispatched.Store(true)
					secondBatchOnce.Do(func() { close(secondBatchDispatched) })
				}
			},
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("cfg.Normalize(): %v", err)
		}
		wantTable := bqfake.CanonicalTableKey(cfg.ProjectID, cfg.DatasetID, "otel_logs")

		var committedRows atomic.Int64
		firstBatchCommitted := make(chan struct{})
		var firstOnce sync.Once
		fakeSrv.SetOnRowCommitted(func(table string, _ protoreflect.Message) {
			if (table == wantTable || table == "otel_logs") && committedRows.Add(1) >= batchSize {
				firstOnce.Do(func() { close(firstBatchCommitted) })
			}
		})

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()

		var (
			cancelWg     sync.WaitGroup
			cancelAt     atomic.Int64
			parkTimedOut atomic.Bool
		)
		cancelStop := make(chan struct{})
		cancelStopOnce := sync.OnceFunc(func() { close(cancelStop) })
		t.Cleanup(func() {
			cancelStopOnce()
			drainTestbenchWaitGroup(t, &cancelWg, 5*time.Second, "pacing cancellation trigger")
		})
		cancelWg.Add(1)
		go func() {
			defer cancelWg.Done()
			select {
			case <-firstBatchCommitted:
				gid, _ := workerGID.Load().(string)
				const parkPollTimeout = 5 * time.Second
				parked := isGoroutineParkedInRunSingleSignal(gid)
				if !parked {
					deadline := time.NewTimer(parkPollTimeout)
					defer deadline.Stop()
					ticker := time.NewTicker(5 * time.Millisecond)
					defer ticker.Stop()
				pollLoop:
					for {
						select {
						case <-secondBatchDispatched:
							secondDispatched.Store(true)
							break pollLoop
						case <-cancelStop:
							return
						case <-ctx.Done():
							return
						case <-deadline.C:
							break pollLoop
						case <-ticker.C:
							if isGoroutineParkedInRunSingleSignal(gid) {
								parked = true
								break pollLoop
							}
						}
					}
				}
				if !parked && !secondDispatched.Load() {
					parkTimedOut.Store(true)
				}
				cancelAt.Store(time.Now().UnixNano())
				cancel()
			case <-cancelStop:
			}
		}()

		res, softErr, hardErr := runSingleSignalWithFake(ctx, cfg, "logs", fakeSrv)
		doneAt := time.Now()
		cancelStopOnce()

		if hardErr != nil {
			t.Fatalf("runSingleSignalWithFake hardErr=%v softErr=%v", hardErr, softErr)
		}
		if softErr != nil && !errors.Is(softErr, context.Canceled) {
			t.Fatalf("runSingleSignalWithFake unexpected softErr=%v (hardErr=%v)", softErr, hardErr)
		}
		if secondDispatched.Load() {
			t.Fatalf("second batch was dispatched before cancellation while worker should have been parked on 10s pacing timer (BatchesAttempted=%d softErr=%v hardErr=%v)", res.BatchesAttempted, softErr, hardErr)
		}
		if parkTimedOut.Load() {
			t.Fatalf("worker goroutine did not park on pacing timer within 5s after first batch committed (BatchesAttempted=%d softErr=%v hardErr=%v)", res.BatchesAttempted, softErr, hardErr)
		}
		cancelNS := cancelAt.Load()
		if cancelNS == 0 {
			t.Fatalf("cancel trigger did not fire after first committed batch (softErr=%v hardErr=%v)", softErr, hardErr)
		}
		postCancel := doneAt.Sub(time.Unix(0, cancelNS))
		if res.BatchesAttempted != 1 {
			t.Fatalf("BatchesAttempted = %d, want 1 (softErr=%v hardErr=%v)", res.BatchesAttempted, softErr, hardErr)
		}
		if postCancel >= 5*time.Second {
			t.Fatalf("canceled paced run took %v after cancel, want prompt exit well before 10s pacing tick (softErr=%v hardErr=%v)", postCancel, softErr, hardErr)
		}
	})
}
