// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/testbench/diagredact"
	"go.opentelemetry.io/collector/config/configopaque"
	"go.opentelemetry.io/collector/config/configtls"
	bigqueryapi "google.golang.org/api/bigquery/v2"
	"google.golang.org/api/option"
	"gopkg.in/yaml.v3"
)

func TestNormalizePreservesEmptyLocationForDiscovery(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		cfg  RunnerConfig
		want string
	}{
		{
			name: "bqfake_empty",
			cfg:  RunnerConfig{Mode: ModeBQFake},
			want: "",
		},
		{
			name: "live_existing_dataset_empty",
			cfg:  RunnerConfig{Mode: ModeLive, ProjectID: "proj-1", DatasetID: "regional_ds"},
			want: "",
		},
		{
			name: "live_ephemeral_dataset_empty",
			cfg:  RunnerConfig{Mode: ModeLive, ProjectID: "proj-1", EphemeralDataset: true},
			want: "",
		},
		{
			name: "collector_bqfake_empty",
			cfg:  RunnerConfig{Mode: ModeCollector, CollectorBin: "/bin/true"},
			want: "",
		},
		{
			name: "collector_live_empty",
			cfg: RunnerConfig{
				Mode:               ModeCollector,
				CollectorBin:       "/bin/true",
				CollectorAllowLive: true,
				ProjectID:          "proj-1",
				DatasetID:          "regional_ds",
			},
			want: "",
		},
		{
			name: "explicit_location_preserved",
			cfg: RunnerConfig{
				Mode:      ModeLive,
				ProjectID: "proj-1",
				DatasetID: "regional_ds",
				Location:  "europe-west1",
			},
			want: "europe-west1",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := tc.cfg
			if err := cfg.Normalize(); err != nil {
				t.Fatalf("Normalize() error = %v", err)
			}
			if cfg.Location != tc.want {
				t.Fatalf("Normalize() Location = %q, want %q", cfg.Location, tc.want)
			}
		})
	}
}

func TestCollectorRewritePreservesYAMLLocationAndAllowsCLIOverride(t *testing.T) {
	baseYAML := func(locLine string) []byte {
		return []byte(`receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: orig-proj
    dataset: orig_ds
` + locLine + `service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`)
	}

	t.Run("preserves_yaml_literal_location", func(t *testing.T) {
		cfg := RunnerConfig{
			Mode:               ModeCollector,
			CollectorBin:       "/bin/true",
			CollectorAllowLive: true,
			ProjectID:          "live-proj",
			DatasetID:          "eu_ds",
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize() error = %v", err)
		}
		rewritten, meta, err := rewriteCollectorLoopbackConfig(
			baseYAML("    location: europe-west1\n"),
			cfg, "logs", collectorEndpointOverride{useBQFake: false},
		)
		if err != nil {
			t.Fatalf("rewriteCollectorLoopbackConfig() error = %v", err)
		}
		if meta.effectiveLocation != "europe-west1" {
			t.Fatalf("meta.effectiveLocation = %q, want %q", meta.effectiveLocation, "europe-west1")
		}
		var doc map[string]any
		if err := yaml.Unmarshal(rewritten, &doc); err != nil {
			t.Fatalf("unmarshal rewritten YAML: %v", err)
		}
		bq := doc["exporters"].(map[string]any)["bigquery"].(map[string]any)
		if got, _ := bq["location"].(string); got != "europe-west1" {
			t.Fatalf("rewritten exporters.bigquery.location = %v, want europe-west1", bq["location"])
		}
	})

	t.Run("preserves_yaml_env_location", func(t *testing.T) {
		t.Setenv("TEST_BQ_COLLECTOR_REGION", "asia-northeast1")
		cfgPath := filepath.Join(t.TempDir(), "collector.yaml")
		if err := os.WriteFile(cfgPath, baseYAML("    location: ${env:TEST_BQ_COLLECTOR_REGION}\n"), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		cfg := RunnerConfig{
			Mode:               ModeCollector,
			CollectorBin:       "/bin/true",
			CollectorConfig:    cfgPath,
			CollectorAllowLive: true,
			ProjectID:          "live-proj",
			DatasetID:          "jp_ds",
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize() error = %v", err)
		}
		meta, err := validateCollectorPreflightConfigWithMeta(cfg, "logs")
		if err != nil {
			t.Fatalf("validateCollectorPreflightConfigWithMeta() error = %v", err)
		}
		if meta.effectiveLocation != "asia-northeast1" {
			t.Fatalf("meta.effectiveLocation = %q, want asia-northeast1", meta.effectiveLocation)
		}
	})

	t.Run("omits_location_when_both_empty", func(t *testing.T) {
		cfg := RunnerConfig{
			Mode:               ModeCollector,
			CollectorBin:       "/bin/true",
			CollectorAllowLive: true,
			ProjectID:          "live-proj",
			DatasetID:          "eu_ds",
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize() error = %v", err)
		}
		rewritten, meta, err := rewriteCollectorLoopbackConfig(
			baseYAML(""),
			cfg, "logs", collectorEndpointOverride{useBQFake: false},
		)
		if err != nil {
			t.Fatalf("rewriteCollectorLoopbackConfig() error = %v", err)
		}
		if meta.effectiveLocation != "" {
			t.Fatalf("meta.effectiveLocation = %q, want empty", meta.effectiveLocation)
		}
		var doc map[string]any
		if err := yaml.Unmarshal(rewritten, &doc); err != nil {
			t.Fatalf("unmarshal rewritten YAML: %v", err)
		}
		bq := doc["exporters"].(map[string]any)["bigquery"].(map[string]any)
		if rawLoc, exists := bq["location"]; exists {
			t.Fatalf("rewritten exporters.bigquery.location unexpectedly set to %v", rawLoc)
		}
	})

	t.Run("explicit_cli_location_overrides_yaml", func(t *testing.T) {
		cfg := RunnerConfig{
			Mode:               ModeCollector,
			CollectorBin:       "/bin/true",
			CollectorAllowLive: true,
			ProjectID:          "live-proj",
			DatasetID:          "us_ds",
			Location:           "us-central1",
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize() error = %v", err)
		}
		rewritten, meta, err := rewriteCollectorLoopbackConfig(
			baseYAML("    location: europe-west1\n"),
			cfg, "logs", collectorEndpointOverride{useBQFake: false},
		)
		if err != nil {
			t.Fatalf("rewriteCollectorLoopbackConfig() error = %v", err)
		}
		if meta.effectiveLocation != "us-central1" {
			t.Fatalf("meta.effectiveLocation = %q, want us-central1", meta.effectiveLocation)
		}
		var doc map[string]any
		if err := yaml.Unmarshal(rewritten, &doc); err != nil {
			t.Fatalf("unmarshal rewritten YAML: %v", err)
		}
		bq := doc["exporters"].(map[string]any)["bigquery"].(map[string]any)
		if got, _ := bq["location"].(string); got != "us-central1" {
			t.Fatalf("rewritten exporters.bigquery.location = %v, want us-central1", bq["location"])
		}
	})
}

func TestValidateRunConfigCollectorLocationPropagationAndConflict(t *testing.T) {
	t.Parallel()

	t.Run("captures_yaml_location_for_ephemeral_creation", func(t *testing.T) {
		t.Parallel()
		cfgPath := filepath.Join(t.TempDir(), "collector.yaml")
		yamlBody := `receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: orig-proj
    dataset: orig_ds
    location: europe-west1
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		if err := os.WriteFile(cfgPath, []byte(yamlBody), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		cfg := RunnerConfig{
			Mode:               ModeCollector,
			CollectorBin:       "/bin/true",
			CollectorConfig:    cfgPath,
			CollectorAllowLive: true,
			Signals:            []string{"logs"},
			ProjectID:          "live-proj",
			EphemeralDataset:   true,
		}
		if err := validateRunConfig(context.Background(), &cfg, nil); err != nil {
			t.Fatalf("validateRunConfig() error = %v", err)
		}
		if cfg.collectorLocation != "europe-west1" {
			t.Fatalf("cfg.collectorLocation = %q, want europe-west1", cfg.collectorLocation)
		}
		if got := effectiveEphemeralDatasetLocation(cfg); got != "europe-west1" {
			t.Fatalf("effectiveEphemeralDatasetLocation() = %q, want europe-west1", got)
		}
	})

	t.Run("ephemeral_defaults_to_us_when_both_cli_and_yaml_omit_location", func(t *testing.T) {
		t.Parallel()
		var createdLocation string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/datasets/ephemeral_default_ds"):
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(`{"error":{"code":404,"message":"not found"}}`))
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/datasets"):
				body, _ := io.ReadAll(r.Body)
				var req struct {
					Location string `json:"location"`
				}
				_ = json.Unmarshal(body, &req)
				createdLocation = req.Location
				_, _ = w.Write([]byte(`{"datasetReference":{"projectId":"live-proj","datasetId":"ephemeral_default_ds"},"location":"US"}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		if got := effectiveEphemeralDatasetLocation(RunnerConfig{Mode: ModeLive, EphemeralDataset: true}); got != "US" {
			t.Fatalf("effectiveEphemeralDatasetLocation(empty) = %q, want US", got)
		}
		err := createEphemeralDatasetWithMetadata(
			context.Background(), "live-proj", "ephemeral_default_ds", "", "", nil,
			option.WithEndpoint(srv.URL+"/bigquery/v2/"),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("createEphemeralDatasetWithMetadata() error = %v", err)
		}
		if createdLocation != "US" {
			t.Fatalf("created ephemeral dataset location = %q, want US", createdLocation)
		}
	})

	t.Run("rejects_conflicting_locations_across_signals", func(t *testing.T) {
		t.Parallel()
		cfgPath := filepath.Join(t.TempDir(), "collector-conflict.yaml")
		yamlBody := `receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery/traces:
    project: orig-proj
    dataset: orig_ds
    location: europe-west1
  bigquery/logs:
    project: orig-proj
    dataset: orig_ds
    location: asia-northeast1
service:
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [bigquery/traces]
    logs:
      receivers: [otlp]
      exporters: [bigquery/logs]
`
		if err := os.WriteFile(cfgPath, []byte(yamlBody), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		cfg := RunnerConfig{
			Mode:               ModeCollector,
			CollectorBin:       "/bin/true",
			CollectorConfig:    cfgPath,
			CollectorAllowLive: true,
			Signals:            []string{"traces", "logs"},
			ProjectID:          "live-proj",
			DatasetID:          "shared_ds",
		}
		err := validateRunConfig(context.Background(), &cfg, nil)
		if err == nil || !strings.Contains(err.Error(), "conflicting collector location") {
			t.Fatalf("validateRunConfig() error = %v, want conflicting collector location", err)
		}
	})

	t.Run("allows_case_insensitive_or_single_signal_location", func(t *testing.T) {
		t.Parallel()
		cfgPath := filepath.Join(t.TempDir(), "collector-match.yaml")
		yamlBody := `receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery/traces:
    project: orig-proj
    dataset: orig_ds
    location: europe-west1
  bigquery/logs:
    project: orig-proj
    dataset: orig_ds
    location: EUROPE-WEST1
service:
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [bigquery/traces]
    logs:
      receivers: [otlp]
      exporters: [bigquery/logs]
`
		if err := os.WriteFile(cfgPath, []byte(yamlBody), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		cfg := RunnerConfig{
			Mode:               ModeCollector,
			CollectorBin:       "/bin/true",
			CollectorConfig:    cfgPath,
			CollectorAllowLive: true,
			Signals:            []string{"traces", "logs"},
			ProjectID:          "live-proj",
			DatasetID:          "shared_ds",
		}
		if err := validateRunConfig(context.Background(), &cfg, nil); err != nil {
			t.Fatalf("validateRunConfig() error = %v", err)
		}
		if cfg.collectorLocation != "europe-west1" {
			t.Fatalf("cfg.collectorLocation = %q, want europe-west1", cfg.collectorLocation)
		}
	})
}

type mockRegionalBQHandler struct {
	mu                sync.Mutex
	region            string
	forbidMetadataGet bool
	seenJobLocations  []string
	seenQueries       []string
	metadataGets      int
	sampleKey         string
	sampleChecksum    string
}

func (m *mockRegionalBQHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/datasets/"):
		m.mu.Lock()
		m.metadataGets++
		forbid := m.forbidMetadataGet
		region := m.region
		m.mu.Unlock()
		if forbid {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"code":403,"message":"datasets.get denied"}}`))
			return
		}
		_, _ = w.Write([]byte(`{"datasetReference":{"projectId":"test-proj","datasetId":"regional_ds"},"location":"` + region + `"}`))
		return

	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/queries"):
		var req bigqueryapi.QueryRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		m.mu.Lock()
		m.seenJobLocations = append(m.seenJobLocations, req.Location)
		m.seenQueries = append(m.seenQueries, req.Query)
		region := m.region
		m.mu.Unlock()
		if req.Location != region {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":404,"message":"Not found: Dataset test-proj:regional_ds was not found in location ` + req.Location + `"}}`))
			return
		}
		_ = json.NewEncoder(w).Encode(bigqueryapi.QueryResponse{
			JobReference: &bigqueryapi.JobReference{ProjectId: "test-proj", JobId: "job-storage", Location: region},
			JobComplete:  true,
			TotalRows:    1,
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
			Rows: []*bigqueryapi.TableRow{
				{F: []*bigqueryapi.TableCell{{V: "42"}, {V: "4200"}, {V: "2100"}, {V: "0"}, {V: "100"}, {V: "0"}}},
			},
		})
		return

	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/jobs"):
		body, _ := io.ReadAll(r.Body)
		var req struct {
			JobReference struct {
				Location string `json:"location"`
			} `json:"jobReference"`
			Configuration struct {
				Query struct {
					Query string `json:"query"`
				} `json:"query"`
			} `json:"configuration"`
		}
		_ = json.Unmarshal(body, &req)
		m.mu.Lock()
		m.seenJobLocations = append(m.seenJobLocations, req.JobReference.Location)
		m.seenQueries = append(m.seenQueries, req.Configuration.Query.Query)
		region := m.region
		m.mu.Unlock()

		if req.JobReference.Location != region {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":404,"message":"Not found: Dataset test-proj:regional_ds was not found in location ` + req.JobReference.Location + `"}}`))
			return
		}
		jobID := "job-count"
		switch {
		case strings.Contains(req.Configuration.Query.Query, "INFORMATION_SCHEMA.TABLE_STORAGE"):
			jobID = "job-storage"
		case strings.Contains(req.Configuration.Query.Query, "payload_checksum"):
			jobID = "job-checksum"
		case strings.Contains(req.Configuration.Query.Query, "otel_quarantine"):
			jobID = "job-quarantine"
		}
		_ = json.NewEncoder(w).Encode(bigqueryapi.Job{
			JobReference: &bigqueryapi.JobReference{ProjectId: "test-proj", JobId: jobID, Location: region},
			Status:       &bigqueryapi.JobStatus{State: "DONE"},
			Configuration: &bigqueryapi.JobConfiguration{
				Query: &bigqueryapi.JobConfigurationQuery{Query: req.Configuration.Query.Query},
			},
			Statistics: &bigqueryapi.JobStatistics{
				Query: &bigqueryapi.JobStatistics2{},
			},
		})
		return

	case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/queries/"):
		switch {
		case strings.Contains(r.URL.Path, "/queries/job-storage"):
			_, _ = w.Write([]byte(`{"jobComplete":true,"totalRows":"1","schema":{"fields":[{"name":"total_rows","type":"INTEGER"},{"name":"total_logical_bytes","type":"INTEGER"},{"name":"active_physical_bytes","type":"INTEGER"},{"name":"long_term_physical_bytes","type":"INTEGER"},{"name":"time_travel_physical_bytes","type":"INTEGER"},{"name":"fail_safe_physical_bytes","type":"INTEGER"}]},"rows":[{"f":[{"v":"42"},{"v":"4200"},{"v":"2100"},{"v":"0"},{"v":"100"},{"v":"0"}]}]}`))
		case strings.Contains(r.URL.Path, "/queries/job-count"):
			_, _ = w.Write([]byte(`{"jobComplete":true,"totalRows":"1","schema":{"fields":[{"name":"row_count","type":"INTEGER"}]},"rows":[{"f":[{"v":"10"}]}]}`))
		case strings.Contains(r.URL.Path, "/queries/job-checksum"):
			_, _ = w.Write([]byte(`{"jobComplete":true,"totalRows":"1","schema":{"fields":[{"name":"sample_key","type":"STRING"},{"name":"payload_checksum","type":"STRING"}]},"rows":[{"f":[{"v":"` + m.sampleKey + `"},{"v":"` + m.sampleChecksum + `"}]}]}`))
		case strings.Contains(r.URL.Path, "/queries/job-quarantine"):
			_, _ = w.Write([]byte(`{"jobComplete":true,"totalRows":"1","schema":{"fields":[{"name":"row_count","type":"INTEGER"}]},"rows":[{"f":[{"v":"0"}]}]}`))
		default:
			http.NotFound(w, r)
		}
		return

	case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/jobs/"):
		_, _ = w.Write([]byte(`{"jobReference":{"projectId":"test-proj","jobId":"job-done","location":"` + m.region + `"},"status":{"state":"DONE"}}`))
		return

	default:
		http.NotFound(w, r)
	}
}

func TestRegionalLocationDiscoveryInBytesAndReconcile(t *testing.T) {
	t.Run("bytes_discovers_regional_location_after_normalize", func(t *testing.T) {
		handler := &mockRegionalBQHandler{region: "europe-west1"}
		srv := httptest.NewServer(handler)
		defer srv.Close()

		cfg := RunnerConfig{
			Mode:          ModeLive,
			ProjectID:     "test-proj",
			DatasetID:     "regional_ds",
			ClientOptions: []option.ClientOption{option.WithoutAuthentication()},
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize() error = %v", err)
		}
		if cfg.Location != "" {
			t.Fatalf("Normalize() Location = %q, want empty", cfg.Location)
		}

		layers := &ByteLayersSummary{}
		populateLiveTableStorageWithAdminURL(context.Background(), cfg, "otel_logs", srv.URL+"/bigquery/v2/", layers)
		if layers.BQStorageQueryNote != "" {
			t.Fatalf("BQStorageQueryNote = %q, want empty", layers.BQStorageQueryNote)
		}
		if layers.BQTotalRows != 42 {
			t.Fatalf("BQTotalRows = %d, want 42", layers.BQTotalRows)
		}
		if handler.metadataGets == 0 {
			t.Fatal("expected dataset metadata lookup to discover europe-west1")
		}
		if len(handler.seenQueries) == 0 || !strings.Contains(handler.seenQueries[0], "region-europe-west1.INFORMATION_SCHEMA.TABLE_STORAGE") {
			t.Fatalf("seenQueries = %v, want region-europe-west1.INFORMATION_SCHEMA.TABLE_STORAGE", handler.seenQueries)
		}
		if len(handler.seenJobLocations) == 0 || handler.seenJobLocations[0] != "europe-west1" {
			t.Fatalf("seenJobLocations = %v, want [europe-west1]", handler.seenJobLocations)
		}
	})

	t.Run("reconcile_discovers_regional_location_from_dataset_metadata", func(t *testing.T) {
		handler := &mockRegionalBQHandler{
			region:         "europe-west1",
			sampleKey:      "insert-key-1",
			sampleChecksum: "abc123",
		}
		srv := httptest.NewServer(handler)
		defer srv.Close()

		cfg := RunnerConfig{
			Mode:          ModeLive,
			ProjectID:     "test-proj",
			DatasetID:     "regional_ds",
			ClientOptions: []option.ClientOption{option.WithEndpoint(srv.URL + "/bigquery/v2/"), option.WithoutAuthentication()},
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize() error = %v", err)
		}
		now := time.Now().UTC()
		sum, err := reconcileBigQueryREST(context.Background(), cfg, []bqReconcileSignalInput{
			{
				Signal:               "logs",
				Table:                "otel_logs",
				ExpectedAdmittedRows: 10,
				Samples:              []reconcileSample{{Key: "insert-key-1", Checksum: "abc123"}},
				WindowStart:          now.Add(-time.Minute),
				WindowEnd:            now.Add(time.Minute),
			},
		}, now.Add(-time.Minute), now.Add(time.Minute))
		if err != nil {
			t.Fatalf("reconcileBigQueryREST() error = %v", err)
		}
		if !sum.Passed {
			t.Fatalf("reconcile summary failed: %v", sum.Failures)
		}
		if handler.metadataGets != 1 {
			t.Fatalf("metadataGets = %d, want 1", handler.metadataGets)
		}
		if len(handler.seenJobLocations) != 3 {
			t.Fatalf("seenJobLocations = %v, want 3 queries", handler.seenJobLocations)
		}
		for i, loc := range handler.seenJobLocations {
			if loc != "europe-west1" {
				t.Fatalf("query %d location = %q, want europe-west1", i, loc)
			}
		}
	})

	t.Run("reconcile_uses_collector_yaml_location_without_metadata_call", func(t *testing.T) {
		handler := &mockRegionalBQHandler{
			region:            "europe-west1",
			forbidMetadataGet: true,
			sampleKey:         "insert-key-2",
			sampleChecksum:    "def456",
		}
		srv := httptest.NewServer(handler)
		defer srv.Close()

		cfg := RunnerConfig{
			Mode:               ModeCollector,
			CollectorBin:       "/bin/true",
			CollectorAllowLive: true,
			ProjectID:          "test-proj",
			DatasetID:          "regional_ds",
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize() error = %v", err)
		}
		now := time.Now().UTC()
		sum, err := reconcileBigQueryREST(context.Background(), cfg, []bqReconcileSignalInput{
			{
				Signal:               "logs",
				Table:                "otel_logs",
				ExpectedAdmittedRows: 10,
				Samples:              []reconcileSample{{Key: "insert-key-2", Checksum: "def456"}},
				WindowStart:          now.Add(-time.Minute),
				WindowEnd:            now.Add(time.Minute),
				CollectorLocation:    "europe-west1",
				CollectorEndpoint: &bigqueryexporter.EndpointConfig{
					AdminURL:              srv.URL + "/bigquery/v2/",
					WithoutAuthentication: true,
				},
			},
		}, now.Add(-time.Minute), now.Add(time.Minute))
		if err != nil {
			t.Fatalf("reconcileBigQueryREST() error = %v", err)
		}
		if !sum.Passed {
			t.Fatalf("reconcile summary failed: %v", sum.Failures)
		}
		if handler.metadataGets != 0 {
			t.Fatalf("metadataGets = %d, want 0 when CollectorLocation is provided", handler.metadataGets)
		}
	})
}

func TestCollectorEndpointTLSDecodeAndEnvStringPreservation(t *testing.T) {
	t.Run("env_tls_versions_and_fields_preserved_as_strings", func(t *testing.T) {
		t.Setenv("TEST_EP_TLS_MIN", "1.2")
		t.Setenv("TEST_EP_TLS_MAX", "1.3")
		t.Setenv("TEST_EP_TLS_CA_FILE", "/etc/ssl/custom-ca.pem")
		t.Setenv("TEST_EP_TLS_CIPHER", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
		t.Setenv("TEST_EP_TLS_RELOAD", "5m")

		cfgPath := filepath.Join(t.TempDir(), "collector-tls.yaml")
		yamlBody := `receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: orig-proj
    dataset: orig_ds
    endpoint:
      tls:
        ca_file: ${env:TEST_EP_TLS_CA_FILE}
        include_system_ca_certs_pool: true
        min_version: ${env:TEST_EP_TLS_MIN}
        max_version: ${env:TEST_EP_TLS_MAX}
        reload_interval: ${env:TEST_EP_TLS_RELOAD}
        cipher_suites:
          - ${env:TEST_EP_TLS_CIPHER}
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		if err := os.WriteFile(cfgPath, []byte(yamlBody), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		cfg := RunnerConfig{
			Mode:               ModeCollector,
			CollectorBin:       "/bin/true",
			CollectorConfig:    cfgPath,
			CollectorAllowLive: true,
			ProjectID:          "live-proj",
			DatasetID:          "tls_ds",
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize() error = %v", err)
		}
		meta, err := validateCollectorPreflightConfigWithMeta(cfg, "logs")
		if err != nil {
			t.Fatalf("validateCollectorPreflightConfigWithMeta() error = %v", err)
		}
		gotTLS := meta.effectiveEndpoint.TLS
		if gotTLS.MinVersion != "1.2" {
			t.Fatalf("MinVersion = %q, want 1.2", gotTLS.MinVersion)
		}
		if gotTLS.MaxVersion != "1.3" {
			t.Fatalf("MaxVersion = %q, want 1.3", gotTLS.MaxVersion)
		}
		if gotTLS.CAFile != "/etc/ssl/custom-ca.pem" {
			t.Fatalf("CAFile = %q, want /etc/ssl/custom-ca.pem", gotTLS.CAFile)
		}
		if !gotTLS.IncludeSystemCACertsPool {
			t.Fatal("IncludeSystemCACertsPool = false, want true")
		}
		if gotTLS.ReloadInterval != 5*time.Minute {
			t.Fatalf("ReloadInterval = %v, want 5m", gotTLS.ReloadInterval)
		}
		if !slices.Equal(gotTLS.CipherSuites, []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}) {
			t.Fatalf("CipherSuites = %v, want [TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256]", gotTLS.CipherSuites)
		}
	})

	t.Run("rejects_unknown_tls_and_tpm_keys_and_bad_types", func(t *testing.T) {
		var dst bigqueryexporter.EndpointConfig
		rawBogusTLS := map[string]any{
			"tls": map[string]any{"bogus_tls_field": true},
		}
		if err := decodeCollectorEndpointMap("bigquery", "exporters.bigquery", rawBogusTLS, rawBogusTLS, &dst, false); err == nil || !strings.Contains(err.Error(), `unsupported key "bogus_tls_field"`) {
			t.Fatalf("unknown tls key error = %v, want unsupported key", err)
		}

		rawSecretTLS := map[string]any{
			"tls": map[string]any{"secret_key_name": true},
		}
		if err := decodeCollectorEndpointMap("bigquery", "exporters.bigquery", rawSecretTLS, rawSecretTLS, &dst, true); err == nil || strings.Contains(err.Error(), "secret_key_name") {
			t.Fatalf("forceRedactKeys tls error = %v, want redacted unsupported key error", err)
		}

		rawBogusTPM := map[string]any{
			"tls": map[string]any{"tpm": map[string]any{"bogus_tpm": "x"}},
		}
		if err := decodeCollectorEndpointMap("bigquery", "exporters.bigquery", rawBogusTPM, rawBogusTPM, &dst, false); err == nil || !strings.Contains(err.Error(), `unsupported key "bogus_tpm"`) {
			t.Fatalf("unknown tpm key error = %v, want unsupported key", err)
		}

		rawFloatMin := map[string]any{
			"tls": map[string]any{"min_version": 1.2},
		}
		if err := decodeCollectorEndpointMap("bigquery", "exporters.bigquery", rawFloatMin, rawFloatMin, &dst, false); err == nil || !strings.Contains(err.Error(), "must be a string") {
			t.Fatalf("float min_version error = %v, want must be a string", err)
		}

		rawStrSkip := map[string]any{
			"tls": map[string]any{"insecure_skip_verify": "true"},
		}
		if err := decodeCollectorEndpointMap("bigquery", "exporters.bigquery", rawStrSkip, rawStrSkip, &dst, false); err == nil || !strings.Contains(err.Error(), "must be a boolean") {
			t.Fatalf("string insecure_skip_verify error = %v, want must be a boolean", err)
		}

		// Exporter-level validation still enforces TLS 1.2 floor via preflight.
		cfgPath := filepath.Join(t.TempDir(), "collector-tls-floor.yaml")
		badYAML := `receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: orig-proj
    dataset: orig_ds
    endpoint:
      tls:
        max_version: "1.1"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		if err := os.WriteFile(cfgPath, []byte(badYAML), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		cfg := RunnerConfig{
			Mode:               ModeCollector,
			CollectorBin:       "/bin/true",
			CollectorConfig:    cfgPath,
			CollectorAllowLive: true,
			ProjectID:          "live-proj",
			DatasetID:          "tls_ds",
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize() error = %v", err)
		}
		if _, err := validateCollectorPreflightConfigWithMeta(cfg, "logs"); err == nil || !strings.Contains(err.Error(), "1.2") {
			t.Fatalf("preflight with max_version 1.1 error = %v, want TLS 1.2 floor error", err)
		}
	})

	t.Run("validate_run_config_rejects_conflicting_endpoint_tls", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "collector-tls-conflict.yaml")
		yamlBody := `receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery/traces:
    project: orig-proj
    dataset: orig_ds
    endpoint:
      tls:
        min_version: "1.2"
  bigquery/logs:
    project: orig-proj
    dataset: orig_ds
    endpoint:
      tls:
        min_version: "1.3"
service:
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [bigquery/traces]
    logs:
      receivers: [otlp]
      exporters: [bigquery/logs]
`
		if err := os.WriteFile(cfgPath, []byte(yamlBody), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		cfg := RunnerConfig{
			Mode:               ModeCollector,
			CollectorBin:       "/bin/true",
			CollectorConfig:    cfgPath,
			CollectorAllowLive: true,
			Signals:            []string{"traces", "logs"},
			ProjectID:          "live-proj",
			DatasetID:          "tls_ds",
		}
		err := validateRunConfig(context.Background(), &cfg, nil)
		if err == nil || !strings.Contains(err.Error(), "conflicting collector endpoint.tls") {
			t.Fatalf("validateRunConfig() error = %v, want conflicting collector endpoint.tls", err)
		}
	})
}

func TestCollectorEndpointTLSKeyPemAndTPMSecretRedaction(t *testing.T) {
	inlineKeySecret := "TESTBENCH_SUPER_SECRET_INLINE_KEY_PEM_TOKEN_987654"
	envKeySecret := "TESTBENCH_ENV_RESOLVED_KEY_PEM_TOKEN_123456"
	tpmAuthSecret := "TESTBENCH_TPM_AUTH_SECRET_VALUE_55555"
	tpmOwnerSecret := "TESTBENCH_TPM_OWNER_SECRET_VALUE_66666"
	t.Setenv("TEST_ENV_KEY_PEM", envKeySecret)

	cfg := RunnerConfig{
		Mode:               ModeCollector,
		CollectorBin:       "/bin/true",
		CollectorAllowLive: true,
		ProjectID:          "live-proj",
		DatasetID:          "tls_ds",
	}
	if err := cfg.Normalize(); err != nil {
		t.Fatalf("Normalize() error = %v", err)
	}

	t.Run("raw_and_resolved_key_pem_and_tpm_secrets_tracked_and_redacted", func(t *testing.T) {
		rawYAML := []byte(`receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: orig-proj
    dataset: orig_ds
    endpoint:
      tls:
        key_pem: "` + inlineKeySecret + `"
        tpm:
          auth: "` + tpmAuthSecret + `"
          owner_auth: "` + tpmOwnerSecret + `"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`)
		_, meta, err := rewriteCollectorLoopbackConfig(rawYAML, cfg, "logs", collectorEndpointOverride{useBQFake: false})
		if err != nil {
			t.Fatalf("rewriteCollectorLoopbackConfig() error = %v", err)
		}
		for _, want := range []string{inlineKeySecret, tpmAuthSecret, tpmOwnerSecret} {
			if !slices.Contains(meta.rawCredentialSecrets, want) {
				t.Fatalf("meta.rawCredentialSecrets missing %q: %v", want, meta.rawCredentialSecrets)
			}
		}

		stdoutDiag, _ := diagredact.NewCollectorDiagBuffers()
		configureCollectorDiagRedactions(stdoutDiag, meta, true)
		_, _ = stdoutDiag.Write([]byte("failed loading key=" + inlineKeySecret + " tpm_auth=" + tpmAuthSecret + " owner=" + tpmOwnerSecret + "\n"))
		sanitized := stdoutDiag.String()
		for _, secret := range []string{inlineKeySecret, tpmAuthSecret, tpmOwnerSecret} {
			if strings.Contains(sanitized, secret) {
				t.Fatalf("sanitized diagnostics leaked secret %q: %s", secret, sanitized)
			}
		}
	})

	t.Run("env_resolved_key_pem_tracked", func(t *testing.T) {
		rawYAML := []byte(`receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: orig-proj
    dataset: orig_ds
    endpoint:
      tls:
        key_pem: ${env:TEST_ENV_KEY_PEM}
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`)
		_, meta, err := rewriteCollectorLoopbackConfig(rawYAML, cfg, "logs", collectorEndpointOverride{useBQFake: false})
		if err != nil {
			t.Fatalf("rewriteCollectorLoopbackConfig() error = %v", err)
		}
		if !slices.Contains(meta.rawCredentialSecrets, envKeySecret) {
			t.Fatalf("meta.rawCredentialSecrets missing env-resolved key_pem %q: %v", envKeySecret, meta.rawCredentialSecrets)
		}
	})

	t.Run("load_tls_config_errors_do_not_leak_key_pem_or_key_file", func(t *testing.T) {
		secretPath := filepath.Join(t.TempDir(), "super-secret-private-key.pem")
		_, _, err := buildLiveRESTClientOptionsWithEndpoint(context.Background(), cfg, &bigqueryexporter.EndpointConfig{
			WithoutAuthentication: true,
			TLS: configtls.ClientConfig{
				Config: configtls.Config{
					CertPem: configopaque.String("not-a-valid-cert"),
					KeyPem:  configopaque.String(inlineKeySecret),
				},
			},
		}, nil)
		if err == nil {
			t.Fatal("expected error for invalid cert/key PEM")
		}
		if strings.Contains(err.Error(), inlineKeySecret) {
			t.Fatalf("error leaked inline key_pem: %v", err)
		}

		_, _, fileErr := buildLiveRESTClientOptionsWithEndpoint(context.Background(), cfg, &bigqueryexporter.EndpointConfig{
			WithoutAuthentication: true,
			TLS: configtls.ClientConfig{
				Config: configtls.Config{
					CAFile: secretPath,
				},
			},
		}, nil)
		if fileErr == nil {
			t.Fatal("expected error for missing ca_file")
		}
		if strings.Contains(fileErr.Error(), "super-secret-private-key.pem") {
			t.Fatalf("error leaked file path: %v", fileErr)
		}
	})
}

type testMTLSMaterial struct {
	caPEM         string
	caPool        *x509.CertPool
	serverCert    tls.Certificate
	clientCertPEM string
	clientKeyPEM  string
}

func generateTestMTLSMaterial(t *testing.T) testMTLSMaterial {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	now := time.Now().Add(-time.Hour)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "testbench-private-ca"},
		NotBefore:             now,
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	signLeaf := func(serial int64, cn string, extUsage x509.ExtKeyUsage, ips []net.IP) (string, string) {
		leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate leaf key: %v", err)
		}
		leafTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    now,
			NotAfter:     now.Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{extUsage},
			IPAddresses:  ips,
			DNSNames:     []string{"localhost"},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
		if err != nil {
			t.Fatalf("create leaf cert: %v", err)
		}
		keyDER, err := x509.MarshalECPrivateKey(leafKey)
		if err != nil {
			t.Fatalf("marshal leaf key: %v", err)
		}
		certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}))
		keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
		return certPEM, keyPEM
	}

	srvCertPEM, srvKeyPEM := signLeaf(2, "127.0.0.1", x509.ExtKeyUsageServerAuth, []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")})
	srvCert, err := tls.X509KeyPair([]byte(srvCertPEM), []byte(srvKeyPEM))
	if err != nil {
		t.Fatalf("load server keypair: %v", err)
	}
	cliCertPEM, cliKeyPEM := signLeaf(3, "testbench-mtls-client", x509.ExtKeyUsageClientAuth, nil)
	return testMTLSMaterial{
		caPEM:         caPEM,
		caPool:        caPool,
		serverCert:    srvCert,
		clientCertPEM: cliCertPEM,
		clientKeyPEM:  cliKeyPEM,
	}
}

func TestLiveRESTClientsPropagateEndpointTLSAndWithoutAuth(t *testing.T) {
	// Ensure no ambient ADC exists so WithoutAuthentication propagation is proven live.
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filepath.Join(t.TempDir(), "nonexistent-adc.json"))

	mat := generateTestMTLSMaterial(t)
	handler := &mockRegionalBQHandler{
		region:         "europe-west1",
		sampleKey:      "mtls-key-1",
		sampleChecksum: "deadbeef",
	}

	var (
		mu              sync.Mutex
		createdDatasets []string
		deletedDatasets []string
		sawClientCerts  int
	)
	mux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			mu.Lock()
			sawClientCerts++
			mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/datasets/ephemeral_tls_ds"):
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":404,"message":"not found"}}`))
			return
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/datasets"):
			mu.Lock()
			createdDatasets = append(createdDatasets, r.URL.Path)
			mu.Unlock()
			_, _ = w.Write([]byte(`{"datasetReference":{"projectId":"test-proj","datasetId":"ephemeral_tls_ds"},"location":"europe-west1"}`))
			return
		case r.Method == http.MethodDelete && strings.Contains(r.URL.Path, "/datasets/ephemeral_tls_ds"):
			mu.Lock()
			deletedDatasets = append(deletedDatasets, r.URL.Path)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		default:
			handler.ServeHTTP(w, r)
		}
	})

	tlsSrv := httptest.NewUnstartedServer(mux)
	tlsSrv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{mat.serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    mat.caPool,
	}
	tlsSrv.StartTLS()
	defer tlsSrv.Close()

	adminURL := tlsSrv.URL + "/bigquery/v2/"
	mtlsEP := bigqueryexporter.EndpointConfig{
		URL:                   "127.0.0.1:1443",
		AdminURL:              adminURL,
		WithoutAuthentication: true,
		TLS: configtls.ClientConfig{
			Config: configtls.Config{
				CAPem:      configopaque.String(mat.caPEM),
				CertPem:    configopaque.String(mat.clientCertPEM),
				KeyPem:     configopaque.String(mat.clientKeyPEM),
				MinVersion: "1.2",
			},
		},
	}

	t.Run("fails_without_endpoint_tls_against_private_ca_server", func(t *testing.T) {
		cfg := RunnerConfig{
			Mode:               ModeCollector,
			CollectorBin:       "/bin/true",
			CollectorAllowLive: true,
			ProjectID:          "test-proj",
			DatasetID:          "regional_ds",
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize() error = %v", err)
		}
		noTLSEP := bigqueryexporter.EndpointConfig{
			AdminURL:              adminURL,
			WithoutAuthentication: true,
		}
		layers := &ByteLayersSummary{}
		populateLiveTableStorageWithCollectorOptions(context.Background(), cfg, "otel_logs", &noTLSEP, nil, layers)
		if layers.BQStorageQueryNote == "" {
			t.Fatal("expected bytes.go query to fail without endpoint.tls CA against private-CA TLS server")
		}

		now := time.Now().UTC()
		_, err := reconcileBigQueryREST(context.Background(), cfg, []bqReconcileSignalInput{
			{
				Signal:               "logs",
				Table:                "otel_logs",
				ExpectedAdmittedRows: 10,
				Samples:              []reconcileSample{{Key: "mtls-key-1", Checksum: "deadbeef"}},
				WindowStart:          now.Add(-time.Minute),
				WindowEnd:            now.Add(time.Minute),
				CollectorEndpoint:    &noTLSEP,
			},
		}, now.Add(-time.Minute), now.Add(time.Minute))
		if err == nil {
			t.Fatal("expected reconcileBigQueryREST to fail without endpoint.tls CA against private-CA TLS server")
		}
	})

	t.Run("bytes_reconcile_and_ephemeral_succeed_with_mtls_and_without_auth", func(t *testing.T) {
		dir := t.TempDir()
		caFile := filepath.Join(dir, "ca.pem")
		certFile := filepath.Join(dir, "client-cert.pem")
		keyFile := filepath.Join(dir, "client-key.pem")
		for path, content := range map[string]string{
			caFile:   mat.caPEM,
			certFile: mat.clientCertPEM,
			keyFile:  mat.clientKeyPEM,
		} {
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatalf("write %s: %v", path, err)
			}
		}

		cfgPath := filepath.Join(dir, "collector-mtls.yaml")
		yamlBody := `receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: orig-proj
    dataset: orig_ds
    location: europe-west1
    endpoint:
      url: 127.0.0.1:1443
      admin_url: ` + adminURL + `
      without_authentication: true
      tls:
        ca_file: ` + caFile + `
        cert_file: ` + certFile + `
        key_file: ` + keyFile + `
        min_version: "1.2"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		if err := os.WriteFile(cfgPath, []byte(yamlBody), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}

		cfg := RunnerConfig{
			Mode:               ModeCollector,
			CollectorBin:       "/bin/true",
			CollectorConfig:    cfgPath,
			CollectorAllowLive: true,
			Signals:            []string{"logs"},
			ProjectID:          "test-proj",
			DatasetID:          "regional_ds",
		}
		if err := validateRunConfig(context.Background(), &cfg, nil); err != nil {
			t.Fatalf("validateRunConfig() error = %v", err)
		}
		if !cfg.collectorEndpoint.HasTLSConfig() || !cfg.collectorEndpoint.WithoutAuthentication {
			t.Fatalf("validateRunConfig() did not capture endpoint.tls/without_authentication: %+v", cfg.collectorEndpoint)
		}

		// 1. Ephemeral create + delete using buildLiveRESTClientOptions from validateRunConfig.
		opts, closeOpts, err := buildLiveRESTClientOptions(context.Background(), cfg, "", nil)
		if err != nil {
			t.Fatalf("buildLiveRESTClientOptions() error = %v", err)
		}
		defer closeOpts()
		if err := createEphemeralDatasetWithMetadata(context.Background(), "test-proj", "ephemeral_tls_ds", effectiveEphemeralDatasetLocation(cfg), "", nil, opts...); err != nil {
			t.Fatalf("createEphemeralDatasetWithMetadata() over mTLS error = %v", err)
		}
		if err := DeleteDatasetWithContents(context.Background(), "test-proj", "ephemeral_tls_ds", opts...); err != nil {
			t.Fatalf("DeleteDatasetWithContents() over mTLS error = %v", err)
		}

		// 2. bytes.go storage lookup using explicit endpointOverride (including inline PEM mTLS + WithoutAuthentication).
		layers := &ByteLayersSummary{}
		populateLiveTableStorageWithCollectorOptions(context.Background(), cfg, "otel_logs", &mtlsEP, nil, layers)
		if layers.BQStorageQueryNote != "" {
			t.Fatalf("bytes.go over mTLS BQStorageQueryNote = %q, want empty", layers.BQStorageQueryNote)
		}
		if layers.BQTotalRows != 42 {
			t.Fatalf("bytes.go over mTLS BQTotalRows = %d, want 42", layers.BQTotalRows)
		}

		// 3. reconcileBigQueryREST using explicit CollectorEndpoint (with WithoutAuthentication + mTLS)
		//    even on a fresh RunnerConfig that does NOT have cfg.collectorWithoutAuth/cfg.collectorEndpoint populated!
		freshCfg := RunnerConfig{
			Mode:               ModeCollector,
			CollectorBin:       "/bin/true",
			CollectorAllowLive: true,
			ProjectID:          "test-proj",
			DatasetID:          "regional_ds",
		}
		if err := freshCfg.Normalize(); err != nil {
			t.Fatalf("Normalize() error = %v", err)
		}
		now := time.Now().UTC()
		sum, err := reconcileBigQueryREST(context.Background(), freshCfg, []bqReconcileSignalInput{
			{
				Signal:               "logs",
				Table:                "otel_logs",
				ExpectedAdmittedRows: 10,
				Samples:              []reconcileSample{{Key: "mtls-key-1", Checksum: "deadbeef"}},
				WindowStart:          now.Add(-time.Minute),
				WindowEnd:            now.Add(time.Minute),
				CollectorEndpoint:    &mtlsEP,
			},
		}, now.Add(-time.Minute), now.Add(time.Minute))
		if err != nil {
			t.Fatalf("reconcileBigQueryREST() over mTLS + without_authentication error = %v", err)
		}
		if !sum.Passed {
			t.Fatalf("reconcileBigQueryREST() summary failed: %v", sum.Failures)
		}

		mu.Lock()
		gotCreated := len(createdDatasets)
		gotDeleted := len(deletedDatasets)
		gotClientCerts := sawClientCerts
		mu.Unlock()
		if gotCreated != 1 || gotDeleted != 1 {
			t.Fatalf("ephemeral dataset calls = (created=%d, deleted=%d), want (1, 1)", gotCreated, gotDeleted)
		}
		if gotClientCerts == 0 {
			t.Fatal("expected mTLS server to verify client certificates from endpoint.tls")
		}
	})
}

func TestCollectorEndpointTLSEnvInterpolatedSecretRedaction(t *testing.T) {
	runPreflight := func(t *testing.T, yamlBody string) error {
		t.Helper()
		cfgPath := filepath.Join(t.TempDir(), "collector-redact.yaml")
		if err := os.WriteFile(cfgPath, []byte(yamlBody), 0o600); err != nil {
			t.Fatalf("WriteFile() error = %v", err)
		}
		cfg := RunnerConfig{
			Mode:               ModeCollector,
			CollectorBin:       "/bin/true",
			CollectorConfig:    cfgPath,
			CollectorAllowLive: true,
			Signals:            []string{"logs"},
			ProjectID:          "live-proj",
			DatasetID:          "live_ds",
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize() error = %v", err)
		}
		_, err := validateCollectorPreflightConfigWithMeta(cfg, "logs")
		return err
	}

	t.Run("inline_exporter_env_min_version_redacted", func(t *testing.T) {
		const secret = "SEC_ENV_TLS_MIN_TOKEN_9911"
		t.Setenv("TESTBENCH_ENV_TLS_MIN_SECRET", secret)
		err := runPreflight(t, `receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: orig-proj
    dataset: orig_ds
    endpoint:
      tls:
        min_version: ${env:TESTBENCH_ENV_TLS_MIN_SECRET}
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`)
		if err == nil {
			t.Fatal("expected preflight validation error for invalid env min_version")
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("leaked env min_version secret %q in error: %v", secret, err)
		}
		if !strings.Contains(err.Error(), "[REDACTED]") {
			t.Fatalf("expected [REDACTED] placeholder in error: %v", err)
		}
	})

	t.Run("inline_exporter_env_max_version_below_floor_redacted", func(t *testing.T) {
		t.Setenv("TESTBENCH_ENV_TLS_MAX_LOW", "1.1")
		err := runPreflight(t, `receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: orig-proj
    dataset: orig_ds
    endpoint:
      tls:
        max_version: ${env:TESTBENCH_ENV_TLS_MAX_LOW}
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`)
		if err == nil {
			t.Fatal("expected preflight validation error for env max_version below TLS 1.2")
		}
		if strings.Contains(err.Error(), `"1.1"`) {
			t.Fatalf("leaked env max_version value in error: %v", err)
		}
		if !strings.Contains(err.Error(), "[REDACTED]") {
			t.Fatalf("expected [REDACTED] placeholder in error: %v", err)
		}
	})

	t.Run("env_exporter_body_min_version_redacted", func(t *testing.T) {
		const secret = "SEC_BODY_TLS_MIN_TOKEN_8822"
		t.Setenv("TESTBENCH_ENV_EXPORTER_BODY", fmt.Sprintf("project: orig-proj\ndataset: orig_ds\nendpoint:\n  tls:\n    min_version: %q\n", secret))
		err := runPreflight(t, `receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery: ${env:TESTBENCH_ENV_EXPORTER_BODY}
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`)
		if err == nil {
			t.Fatal("expected preflight validation error for env-sourced exporter body with invalid min_version")
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("leaked env exporter-body min_version secret %q in error: %v", secret, err)
		}
		if !strings.Contains(err.Error(), "[REDACTED]") {
			t.Fatalf("expected [REDACTED] placeholder in error: %v", err)
		}
	})

	t.Run("inline_exporter_env_tls_map_invalid_min_version_redacted", func(t *testing.T) {
		const secret = "SEC_TLS_SUBMAP_MIN_5544"
		t.Setenv("TESTBENCH_ENV_TLS_SUBMAP_MIN", fmt.Sprintf("min_version: %q", secret))
		err := runPreflight(t, `receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: orig-proj
    dataset: orig_ds
    endpoint:
      tls: ${env:TESTBENCH_ENV_TLS_SUBMAP_MIN}
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`)
		if err == nil {
			t.Fatal("expected preflight validation error for env-sourced tls map with invalid min_version")
		}
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("leaked env tls-submap min_version secret %q in error: %v", secret, err)
		}
	})

	t.Run("inline_exporter_env_tls_map_unknown_key_redacted", func(t *testing.T) {
		const secretKey = "SEC_TLS_MAP_KEY_7733"
		t.Setenv("TESTBENCH_ENV_TLS_MAP_KEY", fmt.Sprintf("%s: true", secretKey))
		err := runPreflight(t, `receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: orig-proj
    dataset: orig_ds
    endpoint:
      tls: ${env:TESTBENCH_ENV_TLS_MAP_KEY}
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`)
		if err == nil {
			t.Fatal("expected decode error for unknown key in env-sourced tls map")
		}
		if strings.Contains(err.Error(), secretKey) {
			t.Fatalf("leaked env tls map key secret %q in error: %v", secretKey, err)
		}
		if !strings.Contains(err.Error(), "unsupported key in exporters.bigquery.endpoint.tls") {
			t.Fatalf("unexpected error for env tls map unknown key: %v", err)
		}
	})

	t.Run("inline_exporter_env_tpm_map_unknown_key_redacted", func(t *testing.T) {
		const secretKey = "SEC_TPM_MAP_KEY_6644"
		t.Setenv("TESTBENCH_ENV_TPM_MAP_KEY", fmt.Sprintf("%s: true", secretKey))
		err := runPreflight(t, `receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: orig-proj
    dataset: orig_ds
    endpoint:
      tls:
        tpm: ${env:TESTBENCH_ENV_TPM_MAP_KEY}
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`)
		if err == nil {
			t.Fatal("expected decode error for unknown key in env-sourced tpm map")
		}
		if strings.Contains(err.Error(), secretKey) {
			t.Fatalf("leaked env tpm map key secret %q in error: %v", secretKey, err)
		}
		if !strings.Contains(err.Error(), "unsupported key in exporters.bigquery.endpoint.tls.tpm") {
			t.Fatalf("unexpected error for env tpm map unknown key: %v", err)
		}
	})

	t.Run("inline_exporter_env_interpolated_key_names_redacted", func(t *testing.T) {
		const epKey = "SEC_EP_INTERP_KEY_1111"
		const tlsKey = "SEC_TLS_INTERP_KEY_2222"
		const tpmKey = "SEC_TPM_INTERP_KEY_3333"
		t.Setenv("TESTBENCH_EP_KEY", epKey)
		t.Setenv("TESTBENCH_TLS_KEY", tlsKey)
		t.Setenv("TESTBENCH_TPM_KEY", tpmKey)

		errEP := runPreflight(t, `receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: orig-proj
    dataset: orig_ds
    endpoint:
      ${env:TESTBENCH_EP_KEY}: true
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`)
		if errEP == nil || strings.Contains(errEP.Error(), epKey) || !strings.Contains(errEP.Error(), "unsupported key in exporters.bigquery.endpoint") {
			t.Fatalf("env-interpolated endpoint key error = %v, want redacted unsupported key", errEP)
		}

		errTLS := runPreflight(t, `receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: orig-proj
    dataset: orig_ds
    endpoint:
      tls:
        ${env:TESTBENCH_TLS_KEY}: true
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`)
		if errTLS == nil || strings.Contains(errTLS.Error(), tlsKey) || !strings.Contains(errTLS.Error(), "unsupported key in exporters.bigquery.endpoint.tls") {
			t.Fatalf("env-interpolated tls key error = %v, want redacted unsupported key", errTLS)
		}

		errTPM := runPreflight(t, `receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
exporters:
  bigquery:
    project: orig-proj
    dataset: orig_ds
    endpoint:
      tls:
        tpm:
          ${env:TESTBENCH_TPM_KEY}: true
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`)
		if errTPM == nil || strings.Contains(errTPM.Error(), tpmKey) || !strings.Contains(errTPM.Error(), "unsupported key in exporters.bigquery.endpoint.tls.tpm") {
			t.Fatalf("env-interpolated tpm key error = %v, want redacted unsupported key", errTPM)
		}
	})
}

func TestRunStreamPoolSweepPreservesEphemeralDatasetLocation(t *testing.T) {
	t.Run("keep_ephemeral_dataset_preserves_cached_location_across_validateRunConfig", func(t *testing.T) {
		cfg := RunnerConfig{
			Mode:                      ModeLive,
			Signals:                   []string{"logs"},
			ProjectID:                 "test-proj",
			DatasetID:                 "ephemeral_sweep_ds",
			EphemeralDataset:          true,
			ephemeralDatasetGenerated: true,
			KeepEphemeralDataset:      true,
			ephemeralDatasetLocation:  "US",
		}
		if err := validateRunConfig(context.Background(), &cfg, nil); err != nil {
			t.Fatalf("validateRunConfig() error = %v", err)
		}
		if cfg.ephemeralDatasetLocation != "US" {
			t.Fatalf("cfg.ephemeralDatasetLocation = %q, want US", cfg.ephemeralDatasetLocation)
		}
		if got := effectiveLiveDatasetLocation(cfg); got != "US" {
			t.Fatalf("effectiveLiveDatasetLocation() = %q, want US", got)
		}

		// Verify bytes.go and reconcileBigQueryREST consume the cached sweep
		// location without issuing redundant dataset metadata RPCs.
		handler := &mockRegionalBQHandler{
			region:            "US",
			forbidMetadataGet: true,
			sampleKey:         "sweep-key-1",
			sampleChecksum:    "deadbeef",
		}
		srv := httptest.NewServer(handler)
		defer srv.Close()

		cfg.ClientOptions = []option.ClientOption{
			option.WithEndpoint(srv.URL + "/bigquery/v2/"),
			option.WithoutAuthentication(),
			option.WithHTTPClient(srv.Client()),
		}
		layers := &ByteLayersSummary{}
		populateLiveTableStorageWithAdminURL(context.Background(), cfg, "otel_logs", srv.URL+"/bigquery/v2/", layers)
		if layers.BQStorageQueryNote != "" {
			t.Fatalf("BQStorageQueryNote = %q, want empty", layers.BQStorageQueryNote)
		}
		if layers.BQTotalRows != 42 {
			t.Fatalf("BQTotalRows = %d, want 42", layers.BQTotalRows)
		}

		now := time.Now().UTC()
		sum, err := reconcileBigQueryREST(context.Background(), cfg, []bqReconcileSignalInput{
			{
				Signal:               "logs",
				Table:                "otel_logs",
				ExpectedAdmittedRows: 10,
				Samples:              []reconcileSample{{Key: "sweep-key-1", Checksum: "deadbeef"}},
				WindowStart:          now.Add(-time.Minute),
				WindowEnd:            now.Add(time.Minute),
			},
		}, now.Add(-time.Minute), now.Add(time.Minute))
		if err != nil {
			t.Fatalf("reconcileBigQueryREST() error = %v", err)
		}
		if !sum.Passed {
			t.Fatalf("reconcileBigQueryREST() failed: %v", sum.Failures)
		}
		handler.mu.Lock()
		gotMeta := handler.metadataGets
		handler.mu.Unlock()
		if gotMeta != 0 {
			t.Fatalf("expected 0 dataset metadata calls when sweep cached ephemeralDatasetLocation, got %d", gotMeta)
		}
	})

	t.Run("non_sweep_validateRunConfig_clears_stale_ephemeralDatasetLocation", func(t *testing.T) {
		cfg := RunnerConfig{
			Mode:                     ModeLive,
			Signals:                  []string{"logs"},
			ProjectID:                "test-proj",
			DatasetID:                "existing_regional_ds",
			EphemeralDataset:         false,
			ephemeralDatasetLocation: "US",
		}
		if err := validateRunConfig(context.Background(), &cfg, nil); err != nil {
			t.Fatalf("validateRunConfig() error = %v", err)
		}
		if cfg.ephemeralDatasetLocation != "" {
			t.Fatalf("cfg.ephemeralDatasetLocation = %q, want empty for non-ephemeral run", cfg.ephemeralDatasetLocation)
		}
		if got := effectiveLiveDatasetLocation(cfg); got != "" {
			t.Fatalf("effectiveLiveDatasetLocation() = %q, want empty for metadata discovery", got)
		}
	})
}
