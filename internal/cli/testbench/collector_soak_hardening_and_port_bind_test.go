// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/testbench/diagredact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
)

var raceDetectorEnabled = func() bool {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return false
	}
	for _, s := range bi.Settings {
		if s.Key == "-race" && s.Value == "true" {
			return true
		}
	}
	return false
}()

func TestCollectorIssue164FollowUpHardening(t *testing.T) {
	ep := collectorEndpointOverride{
		otlpAddr:    "127.0.0.1:4317",
		healthAddr:  "127.0.0.1:13133",
		storageRoot: t.TempDir(),
		useBQFake:   true,
		fakeGRPCURL: "127.0.0.1:50051",
		fakeRESTURL: "http://127.0.0.1:8080",
		dryRun:      true,
	}
	baseCfg := func(tb *testing.T, cfgPath string) RunnerConfig {
		tb.Helper()
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    os.Args[0],
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			WorkloadProfile: WorkloadProfileAccessLogs,
			Workers:         1,
			BatchSize:       2,
			Duration:        5 * time.Second,
		}
		if err := cfg.Normalize(); err != nil {
			tb.Fatalf("Normalize: %v", err)
		}
		return cfg
	}

	t.Run("item2_clustering_csv_env_string_to_slice_redaction", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			yml      string
			env      map[string]string
			wantSubs []string
			secrets  []string
		}{
			{
				name: "direct_traces_csv_over_4",
				yml: `receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    traces:
      clustering: '${env:I164_CLUST}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				env:      map[string]string{"I164_CLUST": "sec_c1,sec_c2,sec_c3,sec_c4,sec_c5"},
				wantSubs: []string{"traces.clustering supports at most 4 columns, got 5 ([REDACTED])"},
				secrets:  []string{"sec_c1", "sec_c2", "sec_c3", "sec_c4", "sec_c5"},
			},
			{
				name: "direct_logs_csv_unknown_col",
				yml: `receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      clustering: '${env:I164_CLUST_UNK}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				env:      map[string]string{"I164_CLUST_UNK": "sec_unk_a,sec_unk_a"},
				wantSubs: []string{"logs.clustering column [REDACTED]"},
				secrets:  []string{"sec_unk_a"},
			},
			{
				name: "direct_logs_csv_duplicate_valid_col",
				yml: `receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      clustering: '${env:I164_CLUST_DUP_VALID}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				env:      map[string]string{"I164_CLUST_DUP_VALID": "trace_id,trace_id"},
				wantSubs: []string{"logs.duplicate clustering column [REDACTED]"},
				secrets:  []string{`"trace_id"`},
			},
			{
				name: "direct_metrics_csv_with_spaces",
				yml: `receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    metrics:
      clustering: '${env:I164_CLUST_SP}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				env:      map[string]string{"I164_CLUST_SP": "sec_s1, sec_s2, sec_s3, sec_s4, sec_s5"},
				wantSubs: []string{"metrics.clustering supports at most 4 columns, got 5 ([REDACTED])"},
				secrets:  []string{"sec_s1", "sec_s2", "sec_s3", "sec_s4", "sec_s5"},
			},
			{
				name: "direct_traces_csv_preserving_sibling_literal_clustering",
				yml: `receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    traces:
      clustering: '${env:I164_TR_CSV}'
    logs:
      clustering: [lit_l1, lit_l2, lit_l3, lit_l4, lit_l5]
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				env: map[string]string{
					"I164_TR_CSV": "sec_w1,sec_w2,sec_w3,sec_w4,sec_w5",
				},
				wantSubs: []string{
					"traces.clustering supports at most 4 columns, got 5 ([REDACTED])",
					"logs.clustering supports at most 4 columns, got 5 ([lit_l1 lit_l2 lit_l3 lit_l4 lit_l5])",
				},
				secrets: []string{"sec_w1", "sec_w2", "sec_w3", "sec_w4", "sec_w5"},
			},
			{
				name: "sibling_csv_search_index_columns_and_literal_logs_preserved",
				yml: `receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    traces:
      search_index:
        columns: '${env:I164_SI_COLS}'
    logs:
      search_index:
        columns: [lit_si_col1, lit_si_col2]
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				env: map[string]string{
					"I164_SI_COLS": "sec_si_col1,sec_si_col2",
				},
				wantSubs: []string{
					"traces.search_index column [REDACTED] is not an indexable column",
					`logs.search_index column "lit_si_col1" is not an indexable column`,
				},
				secrets: []string{"sec_si_col1", "sec_si_col2"},
			},
			{
				name: "sibling_csv_sending_queue_partition_metadata_keys",
				yml: `receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      batch:
        partition:
          metadata_keys: '${env:I164_MK}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				env: map[string]string{
					"I164_MK": "sec_meta_dup,SEC_META_DUP",
				},
				wantSubs: []string{
					"duplicate entry in metadata_keys: [REDACTED] (case-insensitive)",
				},
				secrets: []string{"sec_meta_dup", "SEC_META_DUP"},
			},
			{
				name: "whole_body_active_traces_csv_over_4",
				yml: `receivers:
  otlp: {}
exporters:
  bigquery: '${env:I164_WB_CLUST_BODY}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				env: map[string]string{
					"I164_WB_CLUST_BODY": "project: bench-project\ndataset: otel_bench\nlocation: US\ntraces:\n  clustering: '${env:I164_WB_CLUST}'",
					"I164_WB_CLUST":      " sec_wb1 , sec_wb2 , sec_wb3 , sec_wb4 , sec_wb5 ",
				},
				wantSubs: []string{
					"traces.clustering supports at most 4 columns, got 5 ([REDACTED])",
				},
				secrets: []string{"sec_wb1", "sec_wb2", "sec_wb3", "sec_wb4", "sec_wb5"},
			},
			{
				name: "sibling_csv_redaction_blocked_keys",
				yml: `receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      insert_id_attribute: sec_blocked_id
    redaction:
      enabled: true
      blocked_keys: '${env:I164_BK_CSV}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				env: map[string]string{
					"I164_BK_CSV": "other_bk,sec_blocked_id",
				},
				wantSubs: []string{
					"logs.insert_id_attribute [REDACTED] matches a blocked redaction key",
				},
				secrets: []string{"sec_blocked_id"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				for k, v := range tc.env {
					t.Setenv(k, v)
				}
				p := filepath.Join(t.TempDir(), tc.name+".yaml")
				if err := os.WriteFile(p, []byte(tc.yml), 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
				err := validateRunConfig(t.Context(), new(baseCfg(t, p)), nil)
				if err == nil {
					t.Fatalf("validateRunConfig(%s) succeeded unexpectedly", tc.name)
				}
				msg := err.Error()
				for _, wantSub := range tc.wantSubs {
					if !strings.Contains(msg, wantSub) {
						t.Fatalf("validateRunConfig(%s) = %q, want substring %q", tc.name, msg, wantSub)
					}
				}
				for _, sec := range tc.secrets {
					if strings.Contains(msg, sec) {
						t.Fatalf("validateRunConfig(%s) leaked %q in %q", tc.name, sec, msg)
					}
				}
			})
		}

		for _, pathParts := range [][]string{
			{"redaction", "blocked_keys"},
			{"redaction", "blocked_key_patterns"},
			{"redaction", "blocked_value_patterns"},
		} {
			if !isCSVStringToSlicePath(pathParts) {
				t.Fatalf("isCSVStringToSlicePath(%v) = false, want true", pathParts)
			}
		}
		var csvPairs []string
		appendCSVStringToSliceRedactions(" ok_a , sec_trimmed ", newPairAdder(&csvPairs, make(map[string]struct{})))
		if !slices.Contains(csvPairs, `"sec_trimmed"`) || !slices.Contains(csvPairs, `" sec_trimmed "`) {
			t.Fatalf("appendCSVStringToSliceRedactions missing trimmed/untrimmed quoted forms in %v", csvPairs)
		}
	})

	t.Run("item3_adjacent_unbulleted_decoder_error_terminates_invalid_key_span", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			env      map[string]string
			yml      string
			wantSubs []string
			secrets  []string
		}{
			{
				name: "multiline_and_trailing_invalid_key_before_unbulleted_format_int",
				env:  map[string]string{"I164_ROT": "\"sec_k1\\nsec_k2\": 1\nsec_z_private: 2"},
				yml: `receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  file/archive:
    path: /tmp/archive.json
    format: 7
    rotation: '${env:I164_ROT}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantSubs: []string{
					"'rotation' has invalid keys: [REDACTED], [REDACTED]",
					"'format' expected type 'string', got unconvertible type 'int'",
				},
				secrets: []string{"sec_k1", "sec_k2", "sec_z_private"},
			},
			{
				name: "spoofed_expected_type_inside_genuine_multiline_key_still_bridged",
				env:  map[string]string{"I164_ROT": "\"sec_p1\\n'format' expected type 'string', got unconvertible type 'int'\\nsec_p2\": 1\nsec_after_spoof: 2"},
				yml: `receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  file/archive:
    path: /tmp/archive.json
    format: 7
    rotation: '${env:I164_ROT}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantSubs: []string{
					"'rotation' has invalid keys: [REDACTED], [REDACTED]",
					"'format' expected type 'string', got unconvertible type 'int'",
				},
				secrets: []string{"sec_p1", "sec_p2", "sec_after_spoof"},
			},
			{
				name: "file_rotation_adjacent_to_unbulleted_flush_interval_time_duration",
				env:  map[string]string{"I164_ROT": "\"sec_d1\\nsec_d2\": 1\nsec_d_tail: 2"},
				yml: `receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  file/archive:
    path: /tmp/archive.json
    flush_interval: bad_duration
    rotation: '${env:I164_ROT}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantSubs: []string{
					"'rotation' has invalid keys: [REDACTED], [REDACTED]",
					"'flush_interval' time: invalid duration",
				},
				secrets: []string{"sec_d1", "sec_d2", "sec_d_tail"},
			},
			{
				name: "file_rotation_adjacent_to_unbulleted_encoding_component_id_in",
				env:  map[string]string{"I164_ROT": "\"sec_e1\\nsec_e2\": 1\nsec_e_tail: 2"},
				yml: `receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  file/archive:
    path: /tmp/archive.json
    encoding: "bad id!"
    rotation: '${env:I164_ROT}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantSubs: []string{
					"'rotation' has invalid keys: [REDACTED], [REDACTED]",
					`'encoding' in "bad id!" id:`,
				},
				secrets: []string{"sec_e1", "sec_e2", "sec_e_tail"},
			},
			{
				name: "bigquery_traces_adjacent_to_unbulleted_timeout_time_duration",
				env:  map[string]string{"I164_TR": "\"sec_t1\\nsec_t2\": 1\nsec_t_tail: 2"},
				yml: `receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    timeout: not_a_dur
    traces: '${env:I164_TR}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantSubs: []string{
					"'traces' has invalid keys: [REDACTED], [REDACTED]",
					"'timeout' time: invalid duration",
				},
				secrets: []string{"sec_t1", "sec_t2", "sec_t_tail"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				for k, v := range tc.env {
					t.Setenv(k, v)
				}
				p := filepath.Join(t.TempDir(), tc.name+".yaml")
				if err := os.WriteFile(p, []byte(tc.yml), 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
				err := validateRunConfig(t.Context(), new(baseCfg(t, p)), nil)
				if err == nil {
					t.Fatalf("validateRunConfig(%s) succeeded unexpectedly", tc.name)
				}
				msg := err.Error()
				for _, wantSub := range tc.wantSubs {
					if !strings.Contains(msg, wantSub) {
						t.Fatalf("validateRunConfig(%s) = %q, want %q", tc.name, msg, wantSub)
					}
				}
				for _, sec := range tc.secrets {
					if strings.Contains(msg, sec) {
						t.Fatalf("validateRunConfig(%s) leaked %q in %q", tc.name, sec, msg)
					}
				}
			})
		}
	})

	t.Run("item5_whole_body_nested_env_string_fields_null_seq_map", func(t *testing.T) {
		wholeBodyYAML := `receivers:
  otlp: {}
exporters:
  bigquery: '${env:I164_BQ_BODY}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		// 1. TBL=null becomes literal valid table string "null" and is preserved through loopback rewrite.
		t.Setenv("I164_BQ_BODY", "project: bench-project\ndataset: otel_bench\nlocation: US\nlogs:\n  table: '${env:I164_TBL}'")
		t.Setenv("I164_TBL", "null")
		pNull := filepath.Join(t.TempDir(), "whole_body_tbl_null.yaml")
		if err := os.WriteFile(pNull, []byte(wholeBodyYAML), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if err := validateRunConfig(t.Context(), new(baseCfg(t, pNull)), nil); err != nil {
			t.Fatalf("validateRunConfig(TBL=null) = %v, want nil", err)
		}
		rwOut, _, rwErr := rewriteCollectorLoopbackConfig([]byte(wholeBodyYAML), baseCfg(t, pNull), "logs", ep)
		if rwErr != nil {
			t.Fatalf("rewriteCollectorLoopbackConfig(TBL=null) = %v, want nil", rwErr)
		}
		var rwDoc map[string]any
		if err := yaml.Unmarshal(rwOut, &rwDoc); err != nil {
			t.Fatalf("unmarshal rwOut: %v", err)
		}
		exps, _ := rwDoc["exporters"].(map[string]any)
		bqMap, _ := exps["bigquery"].(map[string]any)
		logsMap, _ := bqMap["logs"].(map[string]any)
		if logsMap["table"] != "null" {
			t.Fatalf("rewritten logs.table = %#v, want %q", logsMap["table"], "null")
		}

		// 2. TBL=[a, b] and TBL={a: b} decode as strings and fail table name check cleanly without type mismatch or leak.
		for _, tc := range []struct {
			name string
			val  string
		}{
			{name: "seq", val: "[sec_a, sec_b]"},
			{name: "map", val: "{sec_a: sec_b}"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("I164_TBL", tc.val)
				p := filepath.Join(t.TempDir(), "whole_body_tbl_"+tc.name+".yaml")
				if err := os.WriteFile(p, []byte(wholeBodyYAML), 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
				err := validateRunConfig(t.Context(), new(baseCfg(t, p)), nil)
				if err == nil {
					t.Fatalf("validateRunConfig(%s) succeeded unexpectedly", tc.name)
				}
				msg := err.Error()
				if !strings.Contains(msg, "collector exporter logs.table must contain only letters, numbers and underscores") {
					t.Fatalf("validateRunConfig(%s) = %q, want logs.table name validation error", tc.name, msg)
				}
				for _, sec := range []string{"sec_a", "sec_b", tc.val} {
					if strings.Contains(msg, sec) {
						t.Fatalf("validateRunConfig(%s) leaked %q in %q", tc.name, sec, msg)
					}
				}
			})
		}

		// Also verify non-active signal preflight Validate() decodes nested seq/map/null as strings and redacts cleanly.
		for _, tc := range []struct {
			name string
			val  string
		}{
			{name: "traces_seq", val: "[sec_ta, sec_tb]"},
			{name: "traces_map", val: "{sec_ta: sec_tb}"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("I164_BQ_BODY", "project: bench-project\ndataset: otel_bench\nlocation: US\ntraces:\n  table: '${env:I164_TBL}'")
				t.Setenv("I164_TBL", tc.val)
				p := filepath.Join(t.TempDir(), "whole_body_"+tc.name+".yaml")
				if err := os.WriteFile(p, []byte(wholeBodyYAML), 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
				err := validateRunConfig(t.Context(), new(baseCfg(t, p)), nil)
				if err == nil {
					t.Fatalf("validateRunConfig(%s) succeeded unexpectedly", tc.name)
				}
				msg := err.Error()
				if !strings.Contains(msg, "traces.table [REDACTED] must contain only letters, numbers and underscores") {
					t.Fatalf("validateRunConfig(%s) = %q, want redacted traces.table validation error", tc.name, msg)
				}
				for _, sec := range []string{"sec_ta", "sec_tb", tc.val} {
					if strings.Contains(msg, sec) {
						t.Fatalf("validateRunConfig(%s) leaked %q in %q", tc.name, sec, msg)
					}
				}
			})
		}

		// 3. Nested endpoint env map must not be coerced to string after suffix audit (Item 6).
		t.Setenv("I164_BQ_BODY", "project: bench-project\ndataset: otel_bench\nlocation: US\nendpoint: '${env:I164_EP}'")
		t.Setenv("I164_EP", "url: http://127.0.0.1:8080\nwithout_authentication: true\ninsecure: true")
		pEP := filepath.Join(t.TempDir(), "whole_body_endpoint_map.yaml")
		if err := os.WriteFile(pEP, []byte(wholeBodyYAML), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if err := validateRunConfig(t.Context(), new(baseCfg(t, pEP)), nil); err != nil {
			t.Fatalf("validateRunConfig(endpoint map from env) = %v, want nil", err)
		}
	})

	t.Run("item6_inactive_file_compression_params_level_int", func(t *testing.T) {
		yml := `receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  file/archive:
    path: /tmp/archive.json
    compression: zstd
    compression_params:
      level: '${env:I164_LEVEL}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		t.Setenv("I164_LEVEL", "3")
		pOK := filepath.Join(t.TempDir(), "file_level_int.yaml")
		if err := os.WriteFile(pOK, []byte(yml), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if err := validateRunConfig(t.Context(), new(baseCfg(t, pOK)), nil); err != nil {
			t.Fatalf("validateRunConfig(level=3) = %v, want nil", err)
		}

		t.Setenv("I164_LEVEL", "sec_bad_level")
		err := validateRunConfig(t.Context(), new(baseCfg(t, pOK)), nil)
		if err == nil {
			t.Fatalf("validateRunConfig(level=sec_bad_level) succeeded unexpectedly")
		}
		if strings.Contains(err.Error(), "sec_bad_level") || !strings.Contains(err.Error(), "'compression_params.level' expected type 'int'") {
			t.Fatalf("validateRunConfig(level=bad) = %q, want int type check error without secret leak", err.Error())
		}
	})

	t.Run("item7_comma_heavy_invalid_key_list_linear_alloc_scaling", func(t *testing.T) {
		buildScenario := func(numKeys int) (any, any, []string, error) {
			rawMap := make(map[string]any, numKeys)
			resMap := make(map[string]any, numKeys)
			invalidParts := make([]string, 0, numKeys)
			secrets := make([]string, 0, numKeys)
			for i := range numKeys {
				k := fmt.Sprintf("sec_key_%03d", i)
				if i%15 == 0 {
					k = fmt.Sprintf("sec_key_%03d, sec_sub_%03d", i, i)
				}
				rawMap[fmt.Sprintf("${env:I164_K_%d}", i)] = "v"
				resMap[k] = "v"
				invalidParts = append(invalidParts, k)
				secrets = append(secrets, k)
			}
			// Keep one literal key to verify non-interpolated invalid keys stay intact.
			resMap["lit_kept_key"] = "v"
			rawMap["lit_kept_key"] = "v"
			invalidParts = append(invalidParts, "lit_kept_key")
			err := fmt.Errorf("'labels' has invalid keys: %s", strings.Join(invalidParts, ", "))
			return rawMap, resMap, secrets, err
		}

		raw30, res30, sec30, err30 := buildScenario(30)
		raw120, res120, sec120, err120 := buildScenario(120)

		for _, check := range []struct {
			raw, res any
			err      error
			secs     []string
		}{
			{raw30, res30, err30, sec30},
			{raw120, res120, err120, sec120},
		} {
			scrubbed := scrubInterpolatedErrorWithScope([]string{"labels"}, check.raw, check.res, check.err)
			if scrubbed == nil {
				t.Fatal("scrubInterpolatedErrorWithScope returned nil")
			}
			msg := scrubbed.Error()
			if !strings.Contains(msg, "lit_kept_key") {
				t.Fatalf("literal key missing in %q", msg)
			}
			for _, sec := range check.secs {
				if strings.Contains(msg, sec) {
					t.Fatalf("scrubbed error leaked %q", sec)
				}
			}
		}

		measureBench := func(raw, res any, err error) float64 {
			resBench := testing.Benchmark(func(b *testing.B) {
				b.ReportAllocs()
				for range b.N {
					if out := scrubInterpolatedErrorWithScope([]string{"labels"}, raw, res, err); out == nil {
						b.Fatal("nil output")
					}
				}
			})
			return float64(resBench.MemBytes) / float64(max(1, resBench.N))
		}
		bytes30 := measureBench(raw30, res30, err30)
		bytes120 := measureBench(raw120, res120, err120)
		t.Logf("invalid-key list alloc scaling: 30_keys=%.0f B/op, 120_keys=%.0f B/op (ratio=%.2fx)", bytes30, bytes120, bytes120/max(1.0, bytes30))
		if !(bytes30 > 0) {
			t.Fatalf("unexpected non-positive invalid-key list alloc baseline: %.0f B/op", bytes30)
		}
		// 4x larger input must scale roughly linearly (nowhere near 64x cubic).
		if !(bytes120 <= bytes30*6.0) {
			t.Fatalf("non-linear alloc scaling on invalid-key lists: 30 keys=%.0f B/op, 120 keys=%.0f B/op (ratio=%.2fx)", bytes30, bytes120, bytes120/max(1.0, bytes30))
		}

		buildNearMissSegments := func(count int, tail string) string {
			segs := make([]string, count)
			for i := range segs {
				segs[i] = "a"
			}
			segs[count-1] = tail
			return strings.Join(segs, ", ")
		}

		splitInvalidKeySegOffsets := func(listStr string) []invalidKeySegOffset {
			segOffsets := make([]invalidKeySegOffset, 0, strings.Count(listStr, ", ")+1)
			for pos, hasSeg := 0, true; hasSeg; {
				if rel := strings.Index(listStr[pos:], ", "); rel < 0 {
					segOffsets = append(segOffsets, invalidKeySegOffset{start: pos, end: len(listStr)})
					hasSeg = false
				} else {
					segOffsets = append(segOffsets, invalidKeySegOffset{start: pos, end: pos + rel})
					pos = pos + rel + 2
				}
			}
			return segOffsets
		}

		buildNearMissKey := func(n int) string {
			return buildNearMissSegments(n, "z")
		}

		buildNearMissList := func(n int) (string, []invalidKeySegOffset) {
			listStr := buildNearMissSegments(4*n, "b")
			return listStr, splitInvalidKeySegOffsets(listStr)
		}

		assertNearMissLinearScaling := func(t *testing.T, label string, nSmall, nLarge int, expectZeroAlloc bool, runSmall, runLarge func() int) {
			t.Helper()
			if nSmall <= 0 || nLarge != 16*nSmall {
				t.Fatalf("%s requires nSmall > 0 and nLarge == 16*nSmall (got %d -> %d)", label, nSmall, nLarge)
			}
			var sink int
			measureAllocMin := func(run func() int, iters int) float64 {
				const trials = 3
				bestBytes := math.MaxFloat64
				for range trials {
					b := func() float64 {
						defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
						runtime.GC()
						var before, after runtime.MemStats
						runtime.ReadMemStats(&before)
						for range iters {
							sink += run()
						}
						runtime.ReadMemStats(&after)
						return float64(after.TotalAlloc-before.TotalAlloc) / float64(iters)
					}()
					if b < bestBytes {
						bestBytes = b
					}
				}
				return bestBytes
			}

			const allocIters = 4
			bSmall := measureAllocMin(runSmall, allocIters)
			bLarge := measureAllocMin(runLarge, allocIters)
			if expectZeroAlloc {
				t.Logf("%s alloc scaling (%d -> %d, 16x): %.0f -> %.0f B/op (want 0 B/op)",
					label, nSmall, nLarge, bSmall, bLarge)
				if bSmall != 0 || bLarge != 0 {
					t.Fatalf("unexpected %s heap allocation on unmatched near-miss: %d=%.0f B/op, %d=%.0f B/op (want 0 B/op)",
						label, nSmall, bSmall, nLarge, bLarge)
				}
			} else {
				if bSmall <= 0 {
					t.Fatalf("unexpected non-positive %s alloc baseline: %.0f B/op", label, bSmall)
				}
				allocRatio := bLarge / bSmall
				t.Logf("%s alloc scaling (%d -> %d, 16x): %.0f -> %.0f B/op (ratio=%.2fx)",
					label, nSmall, nLarge, bSmall, bLarge, allocRatio)
				// 16x input growth scales ~16x linearly (up to ~19x with slice append
				// growth) vs ~256x quadratically; enforce the 24x alloc cap ahead of
				// CPU timing so coarse-timer skips cannot bypass it.
				const maxAllocRatio = 24.0
				if !(allocRatio <= maxAllocRatio) {
					t.Fatalf("non-linear %s alloc scaling: %d=%.0f B/op, %d=%.0f B/op (ratio=%.2fx, want <= %.1fx)",
						label, nSmall, bSmall, nLarge, bLarge, allocRatio, maxAllocRatio)
				}
			}

			measureOnce := func(run func() int, iters int) time.Duration {
				// Run GC outside the timed window so carryover heap garbage from
				// prior calibration or measurement rounds does not trigger uneven
				// mark-assist pauses inside a sample.
				runtime.GC()
				start := time.Now()
				for range iters {
					sink += run()
				}
				return time.Since(start)
			}

			// Calibrate iterations by doubling until two consecutive probes both reach
			// targetWindow so coarse clocks (e.g. 15.625ms Windows InterruptTime ticks)
			// span multiple full ticks and a single transient stall cannot stop early.
			calibrate := func(run func() int, target time.Duration, maxIters int) int {
				iters := 1
				for iters < maxIters {
					d1 := measureOnce(run, iters)
					d2 := measureOnce(run, iters)
					if min(d1, d2) >= target {
						return iters
					}
					iters = min(iters*2, maxIters)
				}
				return maxIters
			}

			// Keep targetWindow 4x above minReliableSample so fast non-race runs
			// stay comfortably above the 20ms reliability floor even when
			// calibration runs under transient load.
			targetWindow := 80 * time.Millisecond
			minReliableSample := 20 * time.Millisecond
			rounds := 7
			maxSmallIters := 8192
			maxLargeIters := 512
			if raceDetectorEnabled {
				// Keep >= 80ms target / 20ms floor on Windows so samples still span
				// multiple 15.625ms InterruptTime ticks when -race is enabled.
				if runtime.GOOS != "windows" {
					targetWindow = 16 * time.Millisecond
					minReliableSample = time.Millisecond
				}
				rounds = 5
				maxSmallIters = 512
				maxLargeIters = 32
			}

			smallIters := calibrate(runSmall, targetWindow, maxSmallIters)
			largeIters := calibrate(runLarge, targetWindow, maxLargeIters)

			bestSmall := time.Duration(math.MaxInt64)
			bestLarge := time.Duration(math.MaxInt64)
			smallSamples := make([]time.Duration, 0, rounds)
			largeSamples := make([]time.Duration, 0, rounds)
			for r := range rounds {
				var dSmall, dLarge time.Duration
				if r%2 == 0 {
					dSmall = measureOnce(runSmall, smallIters)
					dLarge = measureOnce(runLarge, largeIters)
				} else {
					dLarge = measureOnce(runLarge, largeIters)
					dSmall = measureOnce(runSmall, smallIters)
				}
				if dSmall < bestSmall {
					bestSmall = dSmall
				}
				if dLarge < bestLarge {
					bestLarge = dLarge
				}
				smallSamples = append(smallSamples, dSmall)
				largeSamples = append(largeSamples, dLarge)
			}
			if sink <= 0 {
				t.Fatalf("unexpected sink value: %d", sink)
			}
			if bestSmall < minReliableSample || bestLarge < minReliableSample {
				t.Skipf(
					"%s timing sample below reliable clock resolution "+
						"(bestSmall=%v, bestLarge=%v, min=%v, smallIters=%d, largeIters=%d)",
					label, bestSmall, bestLarge, minReliableSample, smallIters, largeIters,
				)
			}

			roundRatios := make([]float64, 0, len(smallSamples))
			for i := range smallSamples {
				perSmallRound := float64(smallSamples[i]) / float64(smallIters)
				perLargeRound := float64(largeSamples[i]) / float64(largeIters)
				roundRatios = append(roundRatios, perLargeRound/perSmallRound)
			}
			sortedRatios := slices.Clone(roundRatios)
			slices.Sort(sortedRatios)
			medianRoundRatio := sortedRatios[len(sortedRatios)/2]

			perSmallBest := float64(bestSmall) / float64(smallIters)
			perLargeBest := float64(bestLarge) / float64(largeIters)
			bestRatio := perLargeBest / perSmallBest
			// Paired alternating rounds cancel out cross-round host load shifts
			// (such as concurrent go test packages on CI runners), while the
			// best-of-rounds ratio resists asymmetric single-sample stalls.
			cpuRatio := min(bestRatio, medianRoundRatio)
			t.Logf("%s CPU scaling (%d -> %d, 16x): iters=%d best=%v %.0f ns/op -> iters=%d best=%v %.0f ns/op (best_ratio=%.2fx, median_ratio=%.2fx, round_ratios=%.2f)",
				label, nSmall, nLarge, smallIters, bestSmall, perSmallBest, largeIters, bestLarge, perLargeBest, bestRatio, medianRoundRatio, roundRatios)
			// 16x input growth scales ~16x linearly vs ~256x quadratically (and up to
			// ~412x for a full failure-chain walk); the 64x cap gives 4x headroom
			// over linear growth for noisy CI runners and coarse Windows timer ticks,
			// while the dedicated matcher-only and construction probes remove
			// unrelated O(N) setup from the denominator.
			const maxCPURatio = 64.0
			if !(cpuRatio <= maxCPURatio) {
				t.Fatalf("non-linear %s CPU scaling: %d=%.0f ns/op, %d=%.0f ns/op (ratio=%.2fx, best_ratio=%.2fx, median_ratio=%.2fx, rounds=%.2f, want <= %.1fx)",
					label, nSmall, perSmallBest, nLarge, perLargeBest, cpuRatio, bestRatio, medianRoundRatio, roundRatios, maxCPURatio)
			}
		}

		t.Run("near_miss_repeated_prefix_linear_time_and_alloc", func(t *testing.T) {
			// Keep the near-miss key at n segments and extend the invalid-key list to
			// 4*n segments so 3*n+1 sliding start positions remain at least n segments
			// long, keeping trie construction O(n) while making both dropped dictFail
			// walks and trie-walk prefix rescans O(n^2).
			buildNearMiss := func(n int) (any, any, error) {
				longKey := buildNearMissKey(n)
				listStr, _ := buildNearMissList(n)
				rawMap := map[string]any{"${env:I164_NM}": "v"}
				resMap := map[string]any{longKey: "v"}
				err := fmt.Errorf("'labels' has invalid keys: %s", listStr)
				return rawMap, resMap, err
			}

			const (
				// Large enough that O(N^2) fail-chain walks and trie-walk prefix
				// rescans outweigh O(N) setup at both sizes; smaller inputs can let
				// lightweight quadratic loops slip under 64x.
				nSmall = 400
				nLarge = 6400 // 16x input size.
			)
			rawSmall, resSmall, errSmall := buildNearMiss(nSmall)
			rawLarge, resLarge, errLarge := buildNearMiss(nLarge)

			// Validate functional behavior and warm up both inputs before timing.
			for _, tc := range []struct {
				n        int
				raw, res any
				err      error
			}{
				{n: nSmall, raw: rawSmall, res: resSmall, err: errSmall},
				{n: nLarge, raw: rawLarge, res: resLarge, err: errLarge},
			} {
				out := scrubInterpolatedErrorWithScope([]string{"labels"}, tc.raw, tc.res, tc.err)
				if out == nil {
					t.Fatalf("near-miss n=%d: scrubInterpolatedErrorWithScope returned nil", tc.n)
				}
				if out.Error() != tc.err.Error() {
					t.Fatalf("near-miss n=%d: expected unmatched near-miss error to stay intact, got %q", tc.n, out.Error())
				}
			}

			runScrub := func(raw, res any, err error) func() int {
				return func() int {
					out := scrubInterpolatedErrorWithScope([]string{"labels"}, raw, res, err)
					if out == nil {
						t.Fatal("nil output")
					}
					return len(out.Error())
				}
			}
			assertNearMissLinearScaling(t, "near-miss", nSmall, nLarge, false,
				runScrub(rawSmall, resSmall, errSmall),
				runScrub(rawLarge, resLarge, errLarge),
			)
		})

		t.Run("near_miss_repeated_prefix_ac_matcher_linear_time_and_alloc", func(t *testing.T) {
			// Measure collectMultiCommaKeyMatchStarts directly on pre-built groups
			// and segment offsets without O(N) scrub or trie setup in the
			// denominator, so lightweight quadratic matcher regressions fail
			// decisively and any unexpected heap allocation on unmatched near-misses
			// fails immediately.
			const (
				nSmall = 400
				nLarge = 6400 // 16x input size.
			)
			scope := []string{"labels"}
			buildMatcherInput := func(n int) (string, []invalidKeySegOffset, []interpolatedInvalidKeyGroup) {
				var groups []interpolatedInvalidKeyGroup
				appendInvalidKeyGroup(scope, []string{buildNearMissKey(n)}, &groups)
				listStr, segOffsets := buildNearMissList(n)
				return listStr, segOffsets, groups
			}
			listSmall, segsSmall, groupsSmall := buildMatcherInput(nSmall)
			listLarge, segsLarge, groupsLarge := buildMatcherInput(nLarge)

			// Validate unmatched near-miss behavior, positive match detection, and
			// warm up both inputs before timing.
			for _, tc := range []struct {
				n          int
				listStr    string
				segOffsets []invalidKeySegOffset
				groups     []interpolatedInvalidKeyGroup
			}{
				{n: nSmall, listStr: listSmall, segOffsets: segsSmall, groups: groupsSmall},
				{n: nLarge, listStr: listLarge, segOffsets: segsLarge, groups: groupsLarge},
			} {
				if len(tc.groups) != 1 || tc.groups[0].multiAC == nil || tc.groups[0].maxCommaSpan != tc.n {
					t.Fatalf("near-miss matcher n=%d: unexpected groups setup (len=%d)", tc.n, len(tc.groups))
				}
				if len(tc.segOffsets) != 4*tc.n {
					t.Fatalf("near-miss matcher n=%d: got %d segments, want %d", tc.n, len(tc.segOffsets), 4*tc.n)
				}
				if matches := collectMultiCommaKeyMatchStarts(tc.listStr, tc.segOffsets, tc.groups); matches != nil {
					t.Fatalf("near-miss matcher n=%d: expected nil matches on unmatched input, got len=%d", tc.n, len(matches))
				}
				// Positive control: replacing the trailing "b" with "z" must match
				// the final n-segment window starting at segment 3*n (1-indexed 3*n+1).
				matchList := tc.listStr[:len(tc.listStr)-1] + "z"
				matches := collectMultiCommaKeyMatchStarts(matchList, tc.segOffsets, tc.groups)
				wantStartPlus1 := 3*tc.n + 1
				if len(matches) != len(tc.segOffsets) || matches[len(tc.segOffsets)-1] != wantStartPlus1 {
					t.Fatalf("near-miss matcher n=%d: positive control got len=%d last=%v, want len=%d last=%d",
						tc.n, len(matches), func() int {
							if len(matches) == 0 {
								return 0
							}
							return matches[len(matches)-1]
						}(), len(tc.segOffsets), wantStartPlus1)
				}
				for i, got := range matches[:len(matches)-1] {
					if got != 0 {
						t.Fatalf("near-miss matcher n=%d: positive control unexpected earlier match at segment %d = %d, want 0", tc.n, i, got)
					}
				}
			}

			runMatch := func(listStr string, segOffsets []invalidKeySegOffset, groups []interpolatedInvalidKeyGroup) func() int {
				return func() int {
					if matches := collectMultiCommaKeyMatchStarts(listStr, segOffsets, groups); matches != nil {
						t.Fatalf("expected nil matches on near-miss input, got len=%d", len(matches))
					}
					return len(segOffsets)
				}
			}
			assertNearMissLinearScaling(t, "near-miss AC matcher", nSmall, nLarge, true,
				runMatch(listSmall, segsSmall, groupsSmall),
				runMatch(listLarge, segsLarge, groupsLarge),
			)
		})

		t.Run("near_miss_repeated_prefix_ac_construction_linear_time_and_alloc", func(t *testing.T) {
			// Measure trie and fail-link construction directly without the 4*n list
			// scan denominator so O(N^2) buildInvalidKeyACFailLinks regressions fail
			// decisively across non-race, -race, and -race -cover runs. Using 800 ->
			// 12800 (still a 16x step) keeps linear per-node trie allocation small
			// relative to a quadratic fail-chain walk even without race
			// instrumentation.
			const (
				nSmall = 800
				nLarge = 12800 // 16x input size.
			)
			keySmall := []string{buildNearMissKey(nSmall)}
			keyLarge := []string{buildNearMissKey(nLarge)}
			scope := []string{"labels"}

			// Validate constructed automaton structure and warm up both inputs.
			for _, tc := range []struct {
				n    int
				keys []string
			}{
				{n: nSmall, keys: keySmall},
				{n: nLarge, keys: keyLarge},
			} {
				var groups []interpolatedInvalidKeyGroup
				appendInvalidKeyGroup(scope, tc.keys, &groups)
				if len(groups) != 1 || groups[0].multiAC == nil || groups[0].maxCommaSpan != tc.n {
					t.Fatalf("near-miss construction n=%d: got %d groups (maxCommaSpan=%d), want 1 group with non-nil multiAC and maxCommaSpan=%d",
						tc.n, len(groups), func() int {
							if len(groups) == 0 {
								return 0
							}
							return groups[0].maxCommaSpan
						}(), tc.n)
				}
				cur := groups[0].multiAC
				for i := range tc.n - 1 {
					prev := cur
					cur = cur.children["a"]
					if cur == nil || cur.termSegs != 0 || cur.fail != prev || cur.dictFail != nil {
						t.Fatalf("near-miss construction n=%d: invalid prefix node at depth %d (node=%+v, want fail=%p)", tc.n, i+1, cur, prev)
					}
				}
				leaf := cur.children["z"]
				if leaf == nil || leaf.termSegs != tc.n || leaf.fail != groups[0].multiAC || leaf.dictFail != nil {
					t.Fatalf("near-miss construction n=%d: invalid terminal node %+v", tc.n, leaf)
				}
			}

			runBuild := func(keys []string) func() int {
				return func() int {
					var groups []interpolatedInvalidKeyGroup
					appendInvalidKeyGroup(scope, keys, &groups)
					if len(groups) != 1 || groups[0].multiAC == nil {
						t.Fatal("empty multiAC")
					}
					return groups[0].maxCommaSpan
				}
			}
			assertNearMissLinearScaling(t, "near-miss AC construction", nSmall, nLarge, false,
				runBuild(keySmall),
				runBuild(keyLarge),
			)
		})
	})

	t.Run("item8_unmatched_bracket_lookup_linear_time", func(t *testing.T) {
		type bracketScaleProbe struct {
			name        string
			expectAlloc bool
			build       func(n int) (check func(*testing.T), run func() int)
		}
		newSets := func() *lineTokenMatchSets {
			return &lineTokenMatchSets{
				quotedUnq:    make(map[string]struct{}),
				brackets:     make(map[string]struct{}),
				singleQuotes: make(map[string]struct{}),
				exactRuns:    make(map[string]struct{}),
				ancestorsOK:  make(map[string]bool),
			}
		}
		for _, probe := range []bracketScaleProbe{
			{
				name: "visitQuotedTokenBodyWithSets_unmatched",
				build: func(n int) (func(*testing.T), func() int) {
					in := strings.Repeat("[", n)
					run := func() int {
						visitQuotedTokenBodyWithSets(in, nil, false, func(string) {})
						return 0
					}
					return func(*testing.T) { _ = run() }, run
				},
			},
			{
				name: "extractLineLookupTokens_unmatched",
				build: func(n int) (func(*testing.T), func() int) {
					in := strings.Repeat("[", n)
					run := func() int {
						extractLineLookupTokens(in, func(string) {})
						return 0
					}
					return func(*testing.T) { _ = run() }, run
				},
			},
			{
				name: "extractLineLookupTokens_quoted_unmatched",
				build: func(n int) (func(*testing.T), func() int) {
					in := `"` + strings.Repeat("[", n) + `"`
					run := func() int {
						extractLineLookupTokens(in, func(string) {})
						return 0
					}
					return func(*testing.T) { _ = run() }, run
				},
			},
			{
				name: "findUnquotedInvalidKeysMarker_unmatched",
				build: func(n int) (func(*testing.T), func() int) {
					in := `'` + strings.Repeat("[", n) + ` has invalid keys: a`
					want := n + 2
					check := func(t *testing.T) {
						t.Helper()
						if got := findUnquotedInvalidKeysMarker(in); got != want {
							t.Fatalf("unexpected marker index %d, want %d", got, want)
						}
					}
					run := func() int {
						return findUnquotedInvalidKeysMarker(in)
					}
					return check, run
				},
			},
			{
				name:        "extractLineLookupTokensWithSets_closedManyBrackets",
				expectAlloc: true,
				build: func(n int) (func(*testing.T), func() int) {
					in := strings.Repeat("[", n) + "]"
					check := func(t *testing.T) {
						t.Helper()
						sets := newSets()
						extractLineLookupTokensWithSets(in, sets, func(string) {})
						if len(sets.brackets) > 130 {
							t.Fatalf("unexpected quadratic bracket map growth: %d", len(sets.brackets))
						}
					}
					run := func() int {
						sets := newSets()
						extractLineLookupTokensWithSets(in, sets, func(string) {})
						return len(sets.brackets)
					}
					return check, run
				},
			},
			{
				name:        "extractLineLookupTokensWithSets_closedMixedBrackets",
				expectAlloc: true,
				build: func(n int) (func(*testing.T), func() int) {
					in := strings.Repeat("[a", n/2) + "]"
					check := func(t *testing.T) {
						t.Helper()
						sets := newSets()
						extractLineLookupTokensWithSets(in, sets, func(string) {})
						if _, ok := sets.exactRuns["a"]; !ok {
							t.Fatalf("missing exact run token a")
						}
					}
					run := func() int {
						sets := newSets()
						extractLineLookupTokensWithSets(in, sets, func(string) {})
						return len(sets.exactRuns)
					}
					return check, run
				},
			},
		} {
			t.Run(probe.name, func(t *testing.T) {
				check5k, run5k := probe.build(5000)
				check40k, run40k := probe.build(40000)

				// Validate functional invariants and warm up before timing so mismatches
				// fail only this subtest instead of panicking inside timed closures.
				check5k(t)
				warmStart := time.Now()
				check40k(t)
				warm40k := time.Since(warmStart)

				// Measure heap allocation across multiple trials (taking min) and deterministic
				// AllocsPerRun so GC/timer noise does not perturb results; keep it separate from
				// CPU rounds and immune to -benchtime.
				allocIters := 4
				if warm40k > 25*time.Millisecond {
					allocIters = 2
				} else if warm40k < 2*time.Millisecond {
					allocIters = 8
				}
				var acc int
				measureAllocOnce := func(run func() int, iters int) (float64, time.Duration) {
					defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
					runtime.GC()
					var before, after runtime.MemStats
					runtime.ReadMemStats(&before)
					start := time.Now()
					for range iters {
						acc += run()
					}
					elapsed := time.Since(start)
					runtime.ReadMemStats(&after)
					return float64(after.TotalAlloc-before.TotalAlloc) / float64(iters), elapsed / time.Duration(iters)
				}
				measureAllocMin := func(run func() int, iters int) (float64, time.Duration) {
					const trials = 3
					bestBytes := math.MaxFloat64
					bestDur := time.Duration(math.MaxInt64)
					for range trials {
						b, d := measureAllocOnce(run, iters)
						if b < bestBytes {
							bestBytes = b
						}
						if d < bestDur {
							bestDur = d
						}
					}
					return bestBytes, bestDur
				}
				b5k, perOp5k := measureAllocMin(run5k, allocIters)
				b40k, perOp40k := measureAllocMin(run40k, allocIters)
				allocs5k := testing.AllocsPerRun(allocIters, func() { acc += run5k() })
				allocs40k := testing.AllocsPerRun(allocIters, func() { acc += run40k() })

				// Use an equal target timing window (16ms) for both 5k and 40k so small
				// inputs are not measured over shorter, noisier bursts than large inputs.
				const targetWindow = 16 * time.Millisecond
				calibrateIters := func(perOp time.Duration, maxIters int) int {
					if perOp >= targetWindow {
						return 1
					}
					iters := int(targetWindow / max(perOp, 5*time.Microsecond))
					return min(max(iters, 1), maxIters)
				}
				iters40k := calibrateIters(perOp40k, 512)
				iters5k := calibrateIters(perOp5k, max(512, iters40k*8))

				rounds := 5
				if raceDetectorEnabled {
					rounds = 3
				}
				roundRatios := make([]float64, 0, rounds)
				ns5kSamples := make([]float64, 0, rounds)
				ns40kSamples := make([]float64, 0, rounds)
				measureCPU := func(run func() int, iters int) float64 {
					start := time.Now()
					for range iters {
						acc += run()
					}
					return float64(time.Since(start).Nanoseconds()) / float64(iters)
				}
				for r := range rounds {
					var ns5k, ns40k float64
					if r%2 == 0 {
						ns5k = measureCPU(run5k, iters5k)
						ns40k = measureCPU(run40k, iters40k)
					} else {
						ns40k = measureCPU(run40k, iters40k)
						ns5k = measureCPU(run5k, iters5k)
					}
					ns5kSamples = append(ns5kSamples, ns5k)
					ns40kSamples = append(ns40kSamples, ns40k)
					roundRatios = append(roundRatios, ns40k/max(1.0, ns5k))
				}
				if acc == -0x7fffffff {
					t.Fatalf("unexpected sink value: %d", acc)
				}

				sortedRatios := slices.Clone(roundRatios)
				slices.Sort(sortedRatios)
				medianRoundRatio := sortedRatios[len(sortedRatios)/2]

				min5k := slices.Min(ns5kSamples)
				min40k := slices.Min(ns40kSamples)
				slices.Sort(ns5kSamples)
				slices.Sort(ns40kSamples)
				bestRatio := min40k / max(1.0, min5k)
				// Paired alternating rounds cancel out cross-round host load shifts
				// (such as concurrent CI jobs on shared runners), while the
				// best-of-rounds ratio resists asymmetric single-sample stalls.
				cpuRatio := min(bestRatio, medianRoundRatio)
				med5k := ns5kSamples[len(ns5kSamples)/2]
				med40k := ns40kSamples[len(ns40kSamples)/2]
				allocRatio := b40k / max(1.0, b5k)

				t.Logf("%s scaling (5k -> 40k, 8x): B/op=(%.0f -> %.0f, %.2fx), allocs/op=(%.1f -> %.1f), min ns/op=(%.0f -> %.0f, best_ratio=%.2fx, median_ratio=%.2fx), med ns/op=(%.0f -> %.0f), round_ratios=%.2f",
					probe.name, b5k, b40k, allocRatio, allocs5k, allocs40k, min5k, min40k, bestRatio, medianRoundRatio, med5k, med40k, roundRatios)
				// 8x larger input scales ~8x for O(N) vs ~64x for O(N^2); 24x over
				// min(bestRatio, medianRoundRatio) gives 3x headroom for -race -cover
				// and noisy CI runners while catching O(N^2).
				const maxCPURatio = 24.0
				if !(cpuRatio <= maxCPURatio) {
					t.Fatalf("non-linear CPU scaling in %s: ratio=%.2fx > %.1fx (best_ratio=%.2fx, median_ratio=%.2fx, 5k_min=%.0f ns/op, 40k_min=%.0f ns/op, 5k_med=%.0f, 40k_med=%.0f, rounds=%.2f)",
						probe.name, cpuRatio, maxCPURatio, bestRatio, medianRoundRatio, min5k, min40k, med5k, med40k, roundRatios)
				}
				if probe.expectAlloc {
					if allocRatio > 16.0 || (allocs5k > 0 && allocs40k > allocs5k*16.0) {
						t.Fatalf("non-linear alloc scaling in %s: B/op=(%.0f -> %.0f, %.2fx), allocs/op=(%.1f -> %.1f)",
							probe.name, b5k, b40k, allocRatio, allocs5k, allocs40k)
					}
				} else if (b40k > 256 && b40k > b5k*16.0) || allocs40k > max(2.0, allocs5k*4.0) {
					t.Fatalf("unexpected heap allocation growth in %s: B/op=(%.0f -> %.0f), allocs/op=(%.1f -> %.1f)",
						probe.name, b5k, b40k, allocs5k, allocs40k)
				}
			})
		}

		// Sanity check legitimate bracket extraction (including short nested brackets) remains intact.
		for _, tc := range []struct {
			in   string
			want string
		}{
			{in: `'traces.labels[alpha_beta]'`, want: "alpha_beta"},
			{in: `'traces.labels[[nested_key]]'`, want: "nested_key"},
			{in: `traces.labels[outer[inner_k]`, want: "outer[inner_k"},
		} {
			var toks []string
			extractLineLookupTokens(tc.in, func(tok string) {
				toks = append(toks, tok)
			})
			if !slices.Contains(toks, tc.want) {
				t.Fatalf("extractLineLookupTokens(%q) missed %q in %v", tc.in, tc.want, toks)
			}
		}

		// Unclosed quotes containing brackets must not corrupt outer nextCloseBracket.
		for _, tc := range []struct {
			in   string
			want int
		}{
			{in: `'[a] has invalid keys: [b]`, want: 5},
			{in: `'[has invalid keys:] [unclosed has invalid keys: sec_key`, want: 31},
		} {
			if got := findUnquotedInvalidKeysMarker(tc.in); got != tc.want {
				t.Fatalf("findUnquotedInvalidKeysMarker(%q) = %d, want %d", tc.in, got, tc.want)
			}
		}
		var unclosedToks []string
		unclosedLine := `'[has invalid keys:] [unclosed has invalid keys: sec_key`
		extractLineLookupTokens(unclosedLine, func(tok string) {
			unclosedToks = append(unclosedToks, tok)
		})
		if !slices.Contains(unclosedToks, "sec_key") {
			t.Fatalf("extractLineLookupTokens(%q) missed sec_key in %v", unclosedLine, unclosedToks)
		}
		var invalidGroups []interpolatedInvalidKeyGroup
		appendInvalidKeyGroup([]string{"traces", "labels"}, []string{"sec_key"}, &invalidGroups)
		redLine, _, hit := redactInvalidKeyListSpan([]string{unclosedLine}, 0, invalidGroups)
		if !hit || strings.Contains(redLine, "sec_key") || redLine != `'[has invalid keys:] [unclosed has invalid keys: [REDACTED]` {
			t.Fatalf("redactInvalidKeyListSpan(%q) = (%q, hit=%v), want redacted suffix", unclosedLine, redLine, hit)
		}
	})

	if os.Getenv("BQ_TEST_COLLECTOR_INTEGRATION") == "1" {
		t.Run("otelcol_binary_validate_parity_issue164", func(t *testing.T) {
			collectorBin := findCollectorDistBinary(t)
			for _, ptc := range []struct {
				name   string
				yml    string
				env    map[string]string
				wantOK bool
			}{
				{
					name:   "whole_body_nested_logs_table_null_ok",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: '${env:I164_P_BODY}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_BODY": "project: bench-project\ndataset: otel_bench\nlocation: US\nlogs:\n  table: '${env:I164_P_TBL}'", "I164_P_TBL": "null"},
					wantOK: true,
				},
				{
					name:   "whole_body_nested_logs_table_empty_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: '${env:I164_P_BODY}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_BODY": "project: bench-project\ndataset: otel_bench\nlocation: US\nlogs:\n  table: '${env:I164_P_TBL}'", "I164_P_TBL": ""},
					wantOK: false,
				},
				{
					name:   "whole_body_nested_logs_table_spaces_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: '${env:I164_P_BODY}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_BODY": "project: bench-project\ndataset: otel_bench\nlocation: US\nlogs:\n  table: '${env:I164_P_TBL}'", "I164_P_TBL": "   "},
					wantOK: false,
				},
				{
					name:   "direct_logs_table_empty_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    logs:\n      table: \"\"\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					wantOK: false,
				},
				{
					name:   "direct_logs_table_null_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    logs:\n      table: null\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					wantOK: false,
				},
				{
					name:   "whole_body_literal_logs_table_null_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: '${env:I164_P_BODY}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_BODY": "project: bench-project\ndataset: otel_bench\nlocation: US\nlogs:\n  table: null"},
					wantOK: false,
				},
				{
					name:   "whole_body_nested_logs_table_seq_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: '${env:I164_P_BODY}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_BODY": "project: bench-project\ndataset: otel_bench\nlocation: US\nlogs:\n  table: '${env:I164_P_TBL}'", "I164_P_TBL": "[a, b]"},
					wantOK: false,
				},
				{
					name:   "whole_body_nested_logs_table_map_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: '${env:I164_P_BODY}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_BODY": "project: bench-project\ndataset: otel_bench\nlocation: US\nlogs:\n  table: '${env:I164_P_TBL}'", "I164_P_TBL": "{a: b}"},
					wantOK: false,
				},
				{
					name:   "file_archive_compression_params_level_env_int_ok",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: {project: bench-project, dataset: otel_bench, location: US}\n  file/archive:\n    path: /tmp/archive.json\n    compression: zstd\n    compression_params:\n      level: '${env:I164_P_LVL}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_LVL": "3"},
					wantOK: true,
				},
				{
					name:   "file_archive_encoding_bool_true_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: {project: bench-project, dataset: otel_bench, location: US}\n  file/archive:\n    path: /tmp/archive.json\n    encoding: '${env:I164_P_ENC}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_ENC": "true"},
					wantOK: false,
				},
				{
					name:   "file_archive_encoding_int_123_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: {project: bench-project, dataset: otel_bench, location: US}\n  file/archive:\n    path: /tmp/archive.json\n    encoding: '${env:I164_P_ENC}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_ENC": "123"},
					wantOK: false,
				},
				{
					name:   "file_archive_encoding_null_ok",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: {project: bench-project, dataset: otel_bench, location: US}\n  file/archive:\n    path: /tmp/archive.json\n    encoding: '${env:I164_P_ENC}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_ENC": "null"},
					wantOK: true,
				},
				{
					name:   "sending_queue_sizer_null_inline_ok",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      sizer: '${env:I164_P_SQ}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_SQ": "null"},
					wantOK: true,
				},
				{
					name:   "sending_queue_sizer_null_whole_body_ok",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: '${env:I164_P_BODY}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_BODY": "project: bench-project\ndataset: otel_bench\nlocation: US\nsending_queue:\n  sizer: '${env:I164_P_SQ}'", "I164_P_SQ": "null"},
					wantOK: true,
				},
				{
					name:   "sending_queue_batch_sizer_null_whole_body_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: '${env:I164_P_BODY}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_BODY": "project: bench-project\ndataset: otel_bench\nlocation: US\nsending_queue:\n  sizer: '${env:I164_P_SQ}'\n  batch:\n    sizer: '${env:I164_P_SQ}'", "I164_P_SQ": "null"},
					wantOK: false,
				},
				{
					name:   "sending_queue_batch_sizer_null_inline_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      batch:\n        sizer: '${env:I164_P_SQ}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_SQ": "null"},
					wantOK: false,
				},
				{
					name:   "sending_queue_batch_sizer_literal_null_ok",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      batch:\n        sizer: null\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					wantOK: true,
				},
				{
					name:   "sending_queue_batch_sizer_literal_null_whole_body_ok",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: '${env:I164_P_BODY}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_BODY": "project: bench-project\ndataset: otel_bench\nlocation: US\nsending_queue:\n  batch:\n    sizer: null"},
					wantOK: true,
				},
				{
					name:   "sending_queue_sizer_env_null_batch_empty_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      sizer: '${env:I164_P_SQ}'\n      batch: {}\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_SQ": "null"},
					wantOK: false,
				},
				{
					name:   "sending_queue_sizer_env_null_batch_items_ok",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      sizer: '${env:I164_P_SQ}'\n      batch:\n        sizer: items\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_SQ": "null"},
					wantOK: true,
				},
				{
					name:   "sending_queue_batch_sizer_empty_default_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      batch:\n        sizer: '${env:I164_P_UNSET:-}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					wantOK: false,
				},
				{
					name:   "debug_unused_sending_queue_batch_sizer_null_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n  debug/unused:\n    sending_queue:\n      batch:\n        sizer: '${env:I164_P_SQ}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_SQ": "null"},
					wantOK: false,
				},
				{
					name:   "sending_queue_storage_null_whole_body_ok",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: '${env:I164_P_BODY}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_BODY": "project: bench-project\ndataset: otel_bench\nlocation: US\nsending_queue:\n  storage: '${env:I164_P_SQ}'", "I164_P_SQ": "null"},
					wantOK: true,
				},
				{
					name:   "sending_queue_storage_literal_null_ok",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      storage: null\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					wantOK: true,
				},
				{
					name:   "sending_queue_storage_literal_empty_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      storage: \"\"\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					wantOK: false,
				},
				{
					name:   "sending_queue_storage_literal_spaces_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      storage: \"   \"\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					wantOK: false,
				},
				{
					name:   "sending_queue_storage_inline_env_null_ok",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      storage: '${env:I164_P_SQ}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_SQ": "null"},
					wantOK: true,
				},
				{
					name:   "sending_queue_storage_inline_env_empty_ok",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      storage: '${env:I164_P_SQ}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_SQ": ""},
					wantOK: true,
				},
				{
					name:   "sending_queue_storage_inline_env_spaces_ok",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      storage: '${env:I164_P_SQ}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_SQ": "   "},
					wantOK: true,
				},
				{
					name:   "sending_queue_storage_inline_env_unset_ok",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      storage: '${env:I164_P_UNSET}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					wantOK: true,
				},
				{
					name:   "sending_queue_storage_inline_multi_expr_empty_ok",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      storage: '${env:I164_P_A}${env:I164_P_B}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_A": "", "I164_P_B": ""},
					wantOK: true,
				},
				{
					name:   "sending_queue_storage_inline_padded_empty_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      storage: '  ${env:I164_P_A}  '\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_A": ""},
					wantOK: false,
				},
				{
					name:   "sending_queue_storage_inline_env_empty_default_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      storage: '${env:I164_P_UNSET:-}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					wantOK: false,
				},
				{
					name:   "sending_queue_storage_inline_env_true_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      storage: '${env:I164_P_SQ}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_SQ": "true"},
					wantOK: false,
				},
				{
					name:   "sending_queue_storage_inline_env_quoted_null_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      storage: '${env:I164_P_SQ}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_SQ": `"null"`},
					wantOK: false,
				},
				{
					name:   "sending_queue_storage_empty_whole_body_ok",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: '${env:I164_P_BODY}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_BODY": "project: bench-project\ndataset: otel_bench\nlocation: US\nsending_queue:\n  storage: '${env:I164_P_SQ}'", "I164_P_SQ": ""},
					wantOK: true,
				},
				{
					name:   "sending_queue_storage_spaces_whole_body_ok",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: '${env:I164_P_BODY}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_BODY": "project: bench-project\ndataset: otel_bench\nlocation: US\nsending_queue:\n  storage: '${env:I164_P_SQ}'", "I164_P_SQ": "   "},
					wantOK: true,
				},
				{
					name:   "sending_queue_storage_literal_empty_whole_body_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: '${env:I164_P_BODY}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_BODY": "project: bench-project\ndataset: otel_bench\nlocation: US\nsending_queue:\n  storage: \"\""},
					wantOK: false,
				},
				{
					name:   "sending_queue_storage_env_quoted_null_whole_body_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: '${env:I164_P_BODY}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_BODY": "project: bench-project\ndataset: otel_bench\nlocation: US\nsending_queue:\n  storage: '${env:I164_P_SQ}'", "I164_P_SQ": `"null"`},
					wantOK: false,
				},
				{
					name:   "debug_unused_sending_queue_storage_env_empty_ok",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: {project: bench-project, dataset: otel_bench, location: US}\n  debug/unused:\n    sending_queue:\n      storage: '${env:I164_P_SQ}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_SQ": ""},
					wantOK: true,
				},
				{
					name:   "debug_unused_sending_queue_storage_env_true_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: {project: bench-project, dataset: otel_bench, location: US}\n  debug/unused:\n    sending_queue:\n      storage: '${env:I164_P_SQ}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_SQ": "true"},
					wantOK: false,
				},
				{
					name:   "sending_queue_metadata_keys_elem_123_ok",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      batch:\n        partition:\n          metadata_keys: ['${env:I164_P_MK}']\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_MK": "123"},
					wantOK: true,
				},
				{
					name:   "clustering_csv_over_4_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    traces:\n      clustering: '${env:I164_P_CSV}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_CSV": "c1,c2,c3,c4,c5"},
					wantOK: false,
				},
				{
					name:   "whole_body_endpoint_env_map_ok",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: '${env:I164_P_BODY}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I164_P_BODY": "project: bench-project\ndataset: otel_bench\nlocation: US\nendpoint: '${env:I164_P_EP}'", "I164_P_EP": "url: http://127.0.0.1:8080\nwithout_authentication: true\ninsecure: true"},
					wantOK: true,
				},
			} {
				t.Run(ptc.name, func(t *testing.T) {
					for k, v := range ptc.env {
						t.Setenv(k, v)
					}
					p := filepath.Join(t.TempDir(), ptc.name+".yaml")
					if err := os.WriteFile(p, []byte(ptc.yml), 0o600); err != nil {
						t.Fatalf("write: %v", err)
					}
					out, otelErr := exec.CommandContext(t.Context(), collectorBin, "validate", "--config="+p).CombinedOutput()
					tbErr := validateRunConfig(t.Context(), new(baseCfg(t, p)), nil)
					if ptc.wantOK {
						if otelErr != nil {
							t.Fatalf("otelcol-bq validate failed unexpectedly: %v (%s)", otelErr, out)
						}
						if tbErr != nil {
							t.Fatalf("validateRunConfig failed unexpectedly: %v", tbErr)
						}
					} else {
						if otelErr == nil {
							t.Fatalf("otelcol-bq validate succeeded unexpectedly")
						}
						if tbErr == nil {
							t.Fatalf("validateRunConfig succeeded unexpectedly")
						}
					}
				})
			}

			// Verify literal non-file_storage IDs (including quoted "null") and
			// unenabled file_storage IDs fail otelcol-bq startup even though
			// `otelcol validate` skips extension-registry lookup.
			for _, rt := range []struct {
				name      string
				yml       string
				env       map[string]string
				wantTBSub string
			}{
				{
					name:      "literal_quoted_null_fails_startup_and_preflight",
					yml:       "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:0}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    endpoint: {without_authentication: true, url: http://127.0.0.1:1}\n    sending_queue: {storage: \"null\"}\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					wantTBSub: "only file_storage* extensions are supported",
				},
				{
					name:      "whole_body_literal_quoted_null_fails_startup_and_preflight",
					yml:       "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:0}}}\nexporters:\n  bigquery: '${env:I164_RT_BODY}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:       map[string]string{"I164_RT_BODY": "project: bench-project\ndataset: otel_bench\nlocation: US\nendpoint:\n  without_authentication: true\n  url: http://127.0.0.1:1\nsending_queue:\n  storage: \"null\""},
					wantTBSub: "only file_storage* extensions are supported",
				},
				{
					name:      "literal_missing_file_storage_fails_startup_and_preflight",
					yml:       "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:0}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    endpoint: {without_authentication: true, url: http://127.0.0.1:1}\n    sending_queue: {storage: file_storage/missing}\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					wantTBSub: "not enabled in service.extensions",
				},
			} {
				t.Run("runtime_"+rt.name, func(t *testing.T) {
					for k, v := range rt.env {
						t.Setenv(k, v)
					}
					p := filepath.Join(t.TempDir(), rt.name+".yaml")
					if err := os.WriteFile(p, []byte(rt.yml), 0o600); err != nil {
						t.Fatalf("write: %v", err)
					}
					runCtx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
					defer cancel()
					out, runErr := exec.CommandContext(runCtx, collectorBin, "--config="+p).CombinedOutput()
					if runErr == nil || !strings.Contains(string(out), "no storage client extension found") {
						t.Fatalf("otelcol-bq startup = (%v, %s), want no storage client extension found", runErr, out)
					}
					c := baseCfg(t, p)
					tbErr := validateRunConfig(t.Context(), &c, nil)
					if tbErr == nil || !strings.Contains(tbErr.Error(), rt.wantTBSub) {
						t.Fatalf("validateRunConfig = %v, want substring %q", tbErr, rt.wantTBSub)
					}
				})
			}
		})
	}
}

func TestCollectorIssue168FollowUpHardening(t *testing.T) {
	ep := collectorEndpointOverride{
		otlpAddr:    "127.0.0.1:4317",
		healthAddr:  "127.0.0.1:13133",
		storageRoot: t.TempDir(),
		useBQFake:   true,
		fakeGRPCURL: "127.0.0.1:50051",
		fakeRESTURL: "http://127.0.0.1:8080",
		dryRun:      true,
	}
	baseCfg := func(tb *testing.T, cfgPath string) RunnerConfig {
		tb.Helper()
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    os.Args[0],
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			WorkloadProfile: WorkloadProfileAccessLogs,
			Workers:         1,
			BatchSize:       2,
			Duration:        5 * time.Second,
		}
		if err := cfg.Normalize(); err != nil {
			tb.Fatalf("Normalize: %v", err)
		}
		return cfg
	}

	t.Run("item5_csv_literal_siblings_and_numeric_error_count_preservation", func(t *testing.T) {
		lookup := func(k string) (string, bool) {
			switch k {
			case "I168_CL":
				return "secret_col", true
			case "I168_CL5":
				return "a,b,c,d,5", true
			case "I168_COL5":
				return "5", true
			default:
				return "", false
			}
		}

		cols, envMask, maskedStr := splitCSVElementsWithEnvMask("literal_bad,${env:I168_CL}", "literal_bad,secret_col", false, lookup)
		if !reflect.DeepEqual(cols, []string{"literal_bad", "secret_col"}) || !reflect.DeepEqual(envMask, []bool{false, true}) || maskedStr != "literal_bad,[REDACTED]" {
			t.Fatalf("splitCSVElementsWithEnvMask unexpected: cols=%v mask=%v masked=%q", cols, envMask, maskedStr)
		}

		rawNode := map[string]any{
			"traces": map[string]any{
				"clustering": "literal_bad,${env:I168_CL}",
			},
		}
		resNode := map[string]any{
			"traces": map[string]any{
				"clustering": "literal_bad,secret_col",
			},
		}
		scrubbed := scrubInterpolatedErrorWithScopeAndForceLookup(
			nil,
			rawNode,
			resNode,
			errors.New(`traces.clustering column "literal_bad" and "secret_col" in [literal_bad secret_col] are invalid`),
			false,
			lookup,
		)
		msg := scrubbed.Error()
		if !strings.Contains(msg, `"literal_bad"`) || strings.Contains(msg, "secret_col") || !strings.Contains(msg, "[literal_bad [REDACTED]]") {
			t.Fatalf("CSV sibling redaction unexpected: %q", msg)
		}

		// Sub-section scope prefix matches preflight section-unwrapped calls (such as traces/logs/sending_queue).
		secScrubbed := scrubInterpolatedErrorWithScopeAndForceLookup(
			[]string{"traces"},
			map[string]any{"clustering": "literal_bad,${env:I168_CL}"},
			map[string]any{"clustering": "literal_bad,secret_col"},
			errors.New(`traces.clustering column "literal_bad" and "secret_col" in [literal_bad secret_col] are invalid`),
			false,
			lookup,
		)
		if !strings.Contains(secScrubbed.Error(), `"literal_bad"`) || strings.Contains(secScrubbed.Error(), "secret_col") || !strings.Contains(secScrubbed.Error(), "[literal_bad [REDACTED]]") {
			t.Fatalf("section-scoped CSV sibling redaction unexpected: %q", secScrubbed.Error())
		}

		// Numeric CSV element "5" must mask inside [...] while leaving "got 5" unmasked.
		raw5 := map[string]any{"traces": map[string]any{"clustering": "${env:I168_CL5}"}}
		res5 := map[string]any{"traces": map[string]any{"clustering": "a,b,c,d,5"}}
		err5 := scrubInterpolatedErrorWithScopeAndForceLookup(
			nil,
			raw5,
			res5,
			errors.New(`traces.clustering supports at most 4 columns, got 5 ([a b c d 5])`),
			false,
			lookup,
		)
		if !strings.Contains(err5.Error(), "got 5") || !strings.Contains(err5.Error(), "([REDACTED])") || strings.Contains(err5.Error(), "[a b c d 5]") {
			t.Fatalf("CSV numeric count redaction corrupted got 5: %q", err5.Error())
		}

		rawMixed5 := map[string]any{"traces": map[string]any{"clustering": "a,b,c,d,${env:I168_COL5}"}}
		resMixed5 := map[string]any{"traces": map[string]any{"clustering": "a,b,c,d,5"}}
		errMixed5 := scrubInterpolatedErrorWithScopeAndForceLookup(
			nil,
			rawMixed5,
			resMixed5,
			errors.New(`traces.clustering supports at most 4 columns, got 5 ([a b c d 5])`),
			false,
			lookup,
		)
		if !strings.Contains(errMixed5.Error(), "got 5") || !strings.Contains(errMixed5.Error(), "([a b c d [REDACTED]])") {
			t.Fatalf("CSV mixed numeric element redaction corrupted got 5: %q", errMixed5.Error())
		}

		rawSlice := map[string]any{"traces": map[string]any{"clustering": []any{"a", "b", "c", "d", "${env:I168_COL5}"}}}
		resSlice := map[string]any{"traces": map[string]any{"clustering": []any{"a", "b", "c", "d", "5"}}}
		errSlice := scrubInterpolatedErrorWithScopeAndForceLookup(
			nil,
			rawSlice,
			resSlice,
			errors.New(`traces.clustering supports at most 4 columns, got 5 ([a b c d 5])`),
			false,
			lookup,
		)
		if !strings.Contains(errSlice.Error(), "got 5") {
			t.Fatalf("YAML slice numeric element corrupted got 5: %q", errSlice.Error())
		}

		// Full preflight integration check on literal_bad,${env:I168_CL}.
		t.Setenv("I168_CL", "sec_cluster_col")
		yml := "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    traces:\n      clustering: 'literal_bad,${env:I168_CL}'\nservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [bigquery]\n"
		p := filepath.Join(t.TempDir(), "clust-lit-env.yaml")
		if err := os.WriteFile(p, []byte(yml), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		c := baseCfg(t, p)
		err := validateRunConfig(t.Context(), &c, nil)
		if err == nil {
			t.Fatalf("expected clustering validation failure")
		}
		if !strings.Contains(err.Error(), "literal_bad") {
			t.Fatalf("expected literal_bad to remain visible in %q", err.Error())
		}
		if strings.Contains(err.Error(), "sec_cluster_col") {
			t.Fatalf("clustering error leaked env column in %q", err.Error())
		}
	})

	t.Run("item6_item7_item8_and_storage_friendly_errors", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			yml       string
			env       map[string]string
			wantOK    bool
			wantSub   string
			forbidden []string
		}{
			{
				name:    "item6_padded_compression_level_env_fails",
				yml:     "receivers:\n  otlp: {}\nexporters:\n  bigquery: {project: bench-project, dataset: otel_bench, location: US}\n  file/archive:\n    path: /tmp/a.json\n    compression: zstd\n    compression_params:\n      level: '  ${env:I168_LVL}  '\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
				env:     map[string]string{"I168_LVL": "3"},
				wantOK:  false,
				wantSub: "'compression_params.level' expected type 'int', got unconvertible type 'string'",
			},
			{
				name:   "item6_unpadded_level_env_with_spaces_ok",
				yml:    "receivers:\n  otlp: {}\nexporters:\n  bigquery: {project: bench-project, dataset: otel_bench, location: US}\n  file/archive:\n    path: /tmp/a.json\n    compression: zstd\n    compression_params:\n      level: '${env:I168_LVL}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
				env:    map[string]string{"I168_LVL": "  3  "},
				wantOK: true,
			},
			{
				name:      "item6_padded_sending_queue_sizer_env_fails",
				yml:       "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      sizer: '  ${env:I168_SZ}  '\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
				env:       map[string]string{"I168_SZ": "items"},
				wantOK:    false,
				forbidden: []string{"items"},
			},
			{
				name:      "item6_unpadded_sizer_env_with_spaces_fails",
				yml:       "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      sizer: '${env:I168_SZ}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
				env:       map[string]string{"I168_SZ": "  items  "},
				wantOK:    false,
				forbidden: []string{"items"},
			},
			{
				name:   "item6_unpadded_sizer_env_spaced_null_ok",
				yml:    "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      sizer: '${env:I168_SZ}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
				env:    map[string]string{"I168_SZ": "  null  "},
				wantOK: true,
			},
			{
				name:      "item6_padded_sending_queue_batch_sizer_fails",
				yml:       "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      batch:\n        sizer: '  ${env:I168_SZ}  '\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
				env:       map[string]string{"I168_SZ": "bytes"},
				wantOK:    false,
				forbidden: []string{"bytes"},
			},
			{
				name:      "item6_padded_sending_queue_enabled_bool_fails",
				yml:       "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      enabled: '  ${env:I168_EN}  '\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
				env:       map[string]string{"I168_EN": "true"},
				wantOK:    false,
				wantSub:   "unexpected type string for 'enabled'",
				forbidden: []string{"I168_EN"},
			},
			{
				name:    "item7_literal_logs_table_null_fails",
				yml:     "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    logs:\n      table: null\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
				wantOK:  false,
				wantSub: "table",
			},
			{
				name:      "item8_inactive_file_blank_encoding_plus_multiline_env_rotation",
				yml:       "receivers:\n  otlp: {}\nexporters:\n  bigquery: {project: bench-project, dataset: otel_bench, location: US}\n  file/inactive:\n    path: /tmp/out.json\n    encoding: \"   \"\n    rotation: '${env:I168_ROT}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
				env:       map[string]string{"I168_ROT": "\"bad_rot_sec1\nbad_rot_sec2\": 1"},
				wantOK:    false,
				forbidden: []string{"bad_rot_sec1", "bad_rot_sec2"},
			},
			{
				name:      "storage_friendly_int",
				yml:       "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      storage: 123\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
				wantOK:    false,
				wantSub:   "sending_queue.storage must be a string extension ID",
				forbidden: []string{"has invalid keys"},
			},
			{
				name:      "storage_friendly_bool",
				yml:       "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      storage: true\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
				wantOK:    false,
				wantSub:   "sending_queue.storage must be a string extension ID",
				forbidden: []string{"has invalid keys"},
			},
			{
				name:      "storage_friendly_map_no_raw_dump",
				yml:       "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      storage: {bad_lit: 1}\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
				wantOK:    false,
				wantSub:   "sending_queue.storage must be a string extension ID",
				forbidden: []string{"has invalid keys", "bad_lit"},
			},
			{
				name:      "storage_friendly_seq",
				yml:       "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      storage: [a]\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
				wantOK:    false,
				wantSub:   "sending_queue.storage must be a string extension ID",
				forbidden: []string{"has invalid keys"},
			},
			{
				name:      "storage_friendly_env_true_suppresses_value",
				yml:       "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      storage: '${env:I168_ST}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
				env:       map[string]string{"I168_ST": "true"},
				wantOK:    false,
				wantSub:   "sending_queue.storage must be a string extension ID",
				forbidden: []string{"has invalid keys", "I168_ST"},
			},
			{
				name:      "storage_friendly_env_bad_id_suppresses_secret",
				yml:       "receivers:\n  otlp: {}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      storage: '${env:I168_ST}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
				env:       map[string]string{"I168_ST": `"bad secret!"`},
				wantOK:    false,
				wantSub:   "is not a valid extension ID",
				forbidden: []string{"bad secret!", "I168_ST"},
			},
			{
				name:      "storage_friendly_whole_body_env_map_suppresses_secret",
				yml:       "receivers:\n  otlp: {}\nexporters:\n  bigquery: '${env:I168_BODY}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
				env:       map[string]string{"I168_BODY": "project: bench-project\ndataset: otel_bench\nlocation: US\nsending_queue:\n  storage: {sec_k: 1}"},
				wantOK:    false,
				wantSub:   "sending_queue.storage must be a string extension ID",
				forbidden: []string{"sec_k", "has invalid keys"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				for k, v := range tc.env {
					t.Setenv(k, v)
				}
				p := filepath.Join(t.TempDir(), tc.name+".yaml")
				if err := os.WriteFile(p, []byte(tc.yml), 0o600); err != nil {
					t.Fatalf("write: %v", err)
				}
				c := baseCfg(t, p)
				err := validateRunConfig(t.Context(), &c, nil)
				if tc.wantOK {
					if err != nil {
						t.Fatalf("validateRunConfig unexpected err: %v", err)
					}
					return
				}
				if err == nil {
					t.Fatalf("expected validation error, got nil")
				}
				if tc.wantSub != "" && !strings.Contains(err.Error(), tc.wantSub) {
					t.Fatalf("err = %q, want substring %q", err.Error(), tc.wantSub)
				}
				for _, bad := range tc.forbidden {
					if strings.Contains(err.Error(), bad) {
						t.Fatalf("err %q leaked %q", err.Error(), bad)
					}
				}
			})
		}

		if _, _, err := rewriteCollectorLoopbackConfig([]byte(`
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      storage: {bad: 1}
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`), baseCfg(t, filepath.Join(t.TempDir(), "unused.yaml")), "logs", ep); err == nil || !strings.Contains(err.Error(), "sending_queue.storage must be a string extension ID") {
			t.Fatalf("rewriteCollectorLoopbackConfig(map storage) = %v, want friendly message", err)
		}
	})

	t.Run("smaller_bullets_bounds_headers_intervals_quotes_and_folds", func(t *testing.T) {
		t.Run("bullet1_strict_confmap_header_boundaries", func(t *testing.T) {
			t.Parallel()
			if isStrictConfmapErrorHeaderLine("'encoding'foo") {
				t.Fatalf("'encoding'foo must not be treated as header")
			}
			if !isStrictConfmapErrorHeaderLine("'encoding' id must not be empty") {
				t.Fatalf("'encoding' id must not be empty should be header")
			}
			if !isStrictConfmapErrorHeaderLine("'encoding': invalid value") {
				t.Fatalf("'encoding': invalid value should be header")
			}
			if isStrictConfmapErrorHeaderLine("foo'encoding' id must not be empty") {
				t.Fatalf("unanchored header should return false")
			}
		})

		t.Run("bullet3_overlapping_comma_keys_interval_union", func(t *testing.T) {
			t.Parallel()
			for _, tc := range []struct {
				name string
				line string
				keys []string
				want string
			}{
				{
					name: "overlap_2_of_3",
					line: "traces.labels has invalid keys: a, b, c",
					keys: []string{"a, b", "b, c"},
					want: "traces.labels has invalid keys: [REDACTED]",
				},
				{
					name: "overlap_3_of_4",
					line: "traces.labels has invalid keys: a, b, c, d",
					keys: []string{"a, b, c", "b, c, d"},
					want: "traces.labels has invalid keys: [REDACTED]",
				},
				{
					name: "disjoint_intervals_preserve_middle",
					line: "traces.labels has invalid keys: a, b, lit_ok, c, d",
					keys: []string{"a, b", "c, d"},
					want: "traces.labels has invalid keys: [REDACTED], lit_ok, [REDACTED]",
				},
			} {
				var groups []interpolatedInvalidKeyGroup
				appendInvalidKeyGroup([]string{"traces", "labels"}, tc.keys, &groups)
				got, consumed, matched := redactInvalidKeyListSpan([]string{tc.line}, 0, groups)
				if !matched || consumed != 0 || got != tc.want {
					t.Fatalf("%s: got (%q, %d, %v), want (%q, 0, true)", tc.name, got, consumed, matched, tc.want)
				}
			}
		})

		t.Run("bullet5_escaped_double_quotes_in_marker_search", func(t *testing.T) {
			t.Parallel()
			in := `"foo \" has invalid keys: sec_inside" has invalid keys: real_tail`
			idx := findUnquotedInvalidKeysMarker(in)
			if idx <= 0 || in[idx:] != "has invalid keys: real_tail" {
				t.Fatalf("findUnquotedInvalidKeysMarker(%q) = %d (%q)", in, idx, in[max(0, idx):])
			}
		})

		t.Run("bullets_linear_time_probes", func(t *testing.T) {
			for _, probe := range []struct {
				name        string
				expectAlloc bool
				build       func(n int) (func() int, bool)
			}{
				{
					name:        "double_quote_escaped_rescan",
					expectAlloc: false,
					build: func(n int) (func() int, bool) {
						in := `"` + strings.Repeat(`\"`, n) + " has invalid keys: a"
						return func() int {
							return findUnquotedInvalidKeysMarker(in)
						}, true
					},
				},

				{
					name:        "short_closed_quoted_fields_no_escapes_marker",
					expectAlloc: true,
					build: func(n int) (func() int, bool) {
						var markerSB strings.Builder
						for i := range n {
							fmt.Fprintf(&markerSB, `k%04d="val_%014d" `, i, i)
						}
						markerSB.WriteString("has invalid keys: a")
						markerLine := markerSB.String()
						wantMarker := len(markerLine) - len("has invalid keys: a")
						return func() int {
							if idx := findUnquotedInvalidKeysMarker(markerLine); idx != wantMarker {
								return 0
							}
							return n
						}, true
					},
				},
				{
					name:        "distinct_multiline_invalid_keys_index",
					expectAlloc: true,
					build: func(n int) (func() int, bool) {
						// Scale from 1,000 -> 8,000 (covering >2,800 distinct two-line keys).
						lines := make([]string, 0, n*2+2)
						lines = append(lines, "exporters.bigquery.logs.has invalid keys: ml_k0_a")
						for i := range n {
							lines = append(lines, fmt.Sprintf("prefix ml_key_%05d_top", i), fmt.Sprintf("ml_key_%05d_bot", i))
						}
						var groups []interpolatedInvalidKeyGroup
						for i := range n {
							appendInvalidKeyGroup([]string{"exporters", "bigquery", "logs"}, []string{
								fmt.Sprintf("ml_key_%05d_top\nml_key_%05d_bot", i, i),
							}, &groups)
						}
						return func() int {
							idx := buildInvalidKeyLineIndex(lines, 0, groups)
							if idx == nil || len(idx.matchesAt(1)) == 0 {
								return 0
							}
							return n
						}, true
					},
				},

				{
					name:        "nested_comma_suffix_dp",
					expectAlloc: true,
					build: func(n int) (func() int, bool) {
						parts := make([]string, 0, n)
						parts = append(parts, "a")
						const midKeepIdx = 210
						for i := 1; i < n-1; i++ {
							if i == midKeepIdx {
								parts = append(parts, "keep_mid")
								continue
							}
							parts = append(parts, "x")
						}
						parts = append(parts, "keep_tail")
						line := "traces.labels has invalid keys: " + strings.Join(parts, ", ")
						var groups []interpolatedInvalidKeyGroup
						k199 := make([]string, 199)
						k200 := make([]string, 200)
						for i := range k200 {
							k200[i] = "x"
							if i < len(k199) {
								k199[i] = "x"
							}
						}
						k199Str := strings.Join(k199, ", ")
						k200Str := strings.Join(k200, ", ")
						appendInvalidKeyGroup([]string{"traces", "labels"}, []string{
							"x, x",
							"x, x, x",
							k199Str,
							"a, " + k200Str,
							"a, " + k200Str + ", never",
						}, &groups)
						const wantExact = "traces.labels has invalid keys: [REDACTED], keep_mid, [REDACTED], keep_tail"
						return func() int {
							out, consumedExtra, hit := redactInvalidKeyListSpan([]string{line}, 0, groups)
							if hit && consumedExtra == 0 && out == wantExact {
								return 1
							}
							return 0
						}, true
					},
				},

				{
					name:        "multiline_header_bridging_zero_join",
					expectAlloc: true,
					build: func(n int) (func() int, bool) {
						lines := make([]string, 0, n+2)
						lines = append(lines, "traces.labels has invalid keys: k1")
						for range n {
							lines = append(lines, `'encoding' id must not be empty`)
						}
						lines = append(lines, "k2")
						var groups []interpolatedInvalidKeyGroup
						appendInvalidKeyGroup([]string{"traces", "labels"}, []string{"k1\n" + strings.Join(lines[1:len(lines)-1], "\n") + "\nk2"}, &groups)
						return func() int {
							newLine, consumedExtra, hit := redactInvalidKeyListSpan(lines, 0, groups)
							if hit && consumedExtra == n+1 && newLine == "traces.labels has invalid keys: [REDACTED]" {
								return 1
							}
							return 0
						}, true
					},
				},

				{
					name:        "multi_header_non_bridging_invalid_keys",
					expectAlloc: true,
					build: func(n int) (func() int, bool) {
						rawNode := map[string]any{
							"traces": map[string]any{
								"labels": map[string]any{
									"${env:I168_MH_SINGLE}": "v",
									"${env:I168_MH_ML}":     "v",
								},
							},
						}
						resolvedNode := map[string]any{
							"traces": map[string]any{
								"labels": map[string]any{
									"secret_hdr_k":             "v",
									"ml_head\nml_mid\nml_tail": "v",
								},
							},
						}
						lines := make([]string, n)
						for i := range n {
							lines[i] = `'traces.labels' has invalid keys: secret_hdr_k`
						}
						err := errors.New(strings.Join(lines, "\n"))
						return func() int {
							out := scrubInterpolatedErrorWithScope(nil, rawNode, resolvedNode, err).Error()
							if strings.Contains(out, "secret_hdr_k") || !strings.HasPrefix(out, "'traces.labels' has invalid keys: [REDACTED]") {
								return 0
							}
							return n
						}, true
					},
				},

				{
					name:        "repeated_multiline_invalid_keys",
					expectAlloc: true,
					build: func(n int) (func() int, bool) {
						blocks := max(1, n/3)
						rawNode := map[string]any{
							"traces": map[string]any{
								"labels": map[string]any{
									"${env:I168_RML}": "v",
								},
							},
						}
						resolvedNode := map[string]any{
							"traces": map[string]any{
								"labels": map[string]any{
									"ml_a\n'encoding' id must not be empty\nml_b": "v",
								},
							},
						}
						lines := make([]string, 0, blocks*3)
						for range blocks {
							lines = append(lines,
								"'traces.labels' has invalid keys: ml_a",
								"'encoding' id must not be empty",
								"ml_b",
							)
						}
						err := errors.New(strings.Join(lines, "\n"))
						return func() int {
							out := scrubInterpolatedErrorWithScope(nil, rawNode, resolvedNode, err).Error()
							if strings.Contains(out, "ml_a") || strings.Contains(out, "ml_b") || strings.Contains(out, "'encoding' id must not be empty") {
								return 0
							}
							if strings.Count(out, "[REDACTED]") != blocks {
								return 0
							}
							return blocks
						}, true
					},
				},

				{
					name:        "multi_pair_split_with_invalid_keys",
					expectAlloc: true,
					build: func(n int) (func() int, bool) {
						blocks := max(1, n/7)
						rawNode := map[string]any{
							"traces": map[string]any{
								"labels": map[string]any{
									"${env:I168_MPS_ML}": "v",
								},
							},
							"batch": map[string]any{
								"p1": "${env:I168_MPS_P1}",
								"p2": "${env:I168_MPS_P2}",
							},
						}
						resolvedNode := map[string]any{
							"traces": map[string]any{
								"labels": map[string]any{
									"ml_a\n'encoding' id must not be empty\nml_b": "v",
								},
							},
							"batch": map[string]any{
								"p1": "s1_a\ns1_b",
								"p2": "s2_a\ns2_b\ns2_c",
							},
						}
						lines := make([]string, 0, blocks*7)
						for range blocks {
							lines = append(lines,
								"* 'traces.labels' has invalid keys: ml_a",
								"'encoding' id must not be empty",
								"ml_b",
								"* 'batch' decoding failed due to the following error(s):",
								"* error decoding 'p1': note='p2 s2_a' val='s1_a",
								"s1_b'",
								"normal_line_after_split",
							)
						}
						err := errors.New(strings.Join(lines, "\n"))
						return func() int {
							out := scrubInterpolatedErrorWithScope(nil, rawNode, resolvedNode, err).Error()
							if strings.Contains(out, "ml_a") || strings.Contains(out, "s1_a") || strings.Contains(out, "s1_b") {
								return 0
							}
							if strings.Count(out, "normal_line_after_split") != blocks {
								return 0
							}
							return blocks
						}, true
					},
				},
			} {
				t.Run(probe.name, func(t *testing.T) {
					runSmall, expectPositive := probe.build(1000)
					runLarge, _ := probe.build(8000)
					var acc int

					// Warm up, verify non-zero matches, and capture deterministic heap allocation scaling
					// before CPU timing so GC heap growth stabilizes and cache-warmth cliffs cannot
					// trigger false failures while O(N^2) allocations fail deterministically.
					gotSmall := runSmall()
					tStartLarge := time.Now()
					gotLarge := runLarge()
					warmLarge := time.Since(tStartLarge)
					if expectPositive && (gotSmall <= 0 || gotLarge <= 0) {
						t.Fatalf("%s returned non-positive matches: gotSmall=%d gotLarge=%d", probe.name, gotSmall, gotLarge)
					}
					acc += gotSmall + gotLarge

					allocIters := 4
					trials := 3
					maxSingleAllocsTrials := 8
					rounds := 4
					targetWindow := 32 * time.Millisecond
					if raceDetectorEnabled {
						trials = 2
						maxSingleAllocsTrials = 3
						rounds = 2
						targetWindow = 10 * time.Millisecond
					}
					switch {
					case warmLarge > 80*time.Millisecond || (raceDetectorEnabled && warmLarge > 15*time.Millisecond):
						allocIters = 1
					case warmLarge > 20*time.Millisecond || raceDetectorEnabled:
						allocIters = 2
					case warmLarge < 2*time.Millisecond:
						allocIters = 8
					}
					measureAllocOnce := func(run func() int, iters int) (float64, float64, time.Duration) {
						defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
						runtime.GC()
						var before, after runtime.MemStats
						runtime.ReadMemStats(&before)
						start := time.Now()
						for range iters {
							acc += run()
						}
						elapsed := time.Since(start)
						runtime.ReadMemStats(&after)
						return float64(after.TotalAlloc-before.TotalAlloc) / float64(iters),
							float64(after.Mallocs-before.Mallocs) / float64(iters),
							elapsed / time.Duration(iters)
					}
					measureAllocMin := func(run func() int, iters int, earlyOK float64) (float64, float64, time.Duration) {
						bestBytes := math.MaxFloat64
						bestAllocs := math.MaxFloat64
						bestDur := time.Duration(math.MaxInt64)
						maxTrials := trials
						if iters == 1 {
							maxTrials = maxSingleAllocsTrials
						}
						for i := range maxTrials {
							b, a, d := measureAllocOnce(run, iters)
							if b < bestBytes {
								bestBytes = b
							}
							if a < bestAllocs {
								bestAllocs = a
							}
							if d < bestDur {
								bestDur = d
							}
							if i+1 >= trials && earlyOK > 0 && bestAllocs <= earlyOK {
								break
							}
						}
						return bestBytes, bestAllocs, bestDur
					}
					bSmall, allocsSmall, perSmall := measureAllocMin(runSmall, allocIters, 32.0)
					largeEarlyOK := max(2.0, allocsSmall*4.0)
					if probe.expectAlloc && allocsSmall > 0 {
						largeEarlyOK = allocsSmall * 16.0
					}
					bLarge, allocsLarge, perLarge := measureAllocMin(runLarge, allocIters, largeEarlyOK)

					cal := func(d time.Duration, maxI int) int {
						if d >= targetWindow {
							return 1
						}
						return min(max(int(targetWindow/max(d, 5*time.Microsecond)), 1), maxI)
					}
					itLarge := cal(perLarge, 512)
					itSmall := cal(perSmall, max(512, itLarge*8))

					sSmall := make([]float64, 0, rounds)
					sLarge := make([]float64, 0, rounds)
					ratios := make([]float64, 0, rounds)
					meas := func(fn func() int, iters int) float64 {
						s := time.Now()
						for range iters {
							acc += fn()
						}
						return float64(time.Since(s).Nanoseconds()) / float64(iters)
					}
					for r := range rounds {
						runtime.GC()
						var nsSmall, nsLarge float64
						if r%2 == 0 {
							nsSmall = meas(runSmall, itSmall)
							nsLarge = meas(runLarge, itLarge)
						} else {
							nsLarge = meas(runLarge, itLarge)
							nsSmall = meas(runSmall, itSmall)
						}
						sSmall = append(sSmall, nsSmall)
						sLarge = append(sLarge, nsLarge)
						ratios = append(ratios, nsLarge/max(1.0, nsSmall))
					}
					if acc == -0x7fffffff {
						t.Fatalf("unexpected acc")
					}
					slices.Sort(ratios)
					slices.Sort(sSmall)
					slices.Sort(sLarge)
					minSmall := sSmall[0]
					minLarge := sLarge[0]
					medSmall := sSmall[len(sSmall)/2]
					medLarge := sLarge[len(sLarge)/2]
					cpuRatio := minLarge / max(1.0, minSmall)
					allocRatio := bLarge / max(1.0, bSmall)
					t.Logf("%s scaling (1k -> 8k, best-of-%d min samples): B/op=(%.0f -> %.0f, %.2fx), allocs/op=(%.1f -> %.1f), min ns/op=(%.0f -> %.0f, ratio=%.2fx), med ns/op=(%.0f -> %.0f), ratios=%.2f",
						probe.name, rounds, bSmall, bLarge, allocRatio, allocsSmall, allocsLarge, minSmall, minLarge, cpuRatio, medSmall, medLarge, ratios)
					// 8x larger input scales ~8x for O(N) vs ~64x for O(N^2); 32x over
					// best-of-N min samples tolerates shared-CI cache-cliff jitter while catching O(N^2),
					// and deterministic byte/alloc ratios catch quadratic growth at 16x.
					if cpuRatio > 32.0 {
						t.Fatalf("non-linear CPU scaling in %s: min_ratio=%.2fx > 32.0x (minSmall=%.0f, minLarge=%.0f, medSmall=%.0f, medLarge=%.0f, rounds=%.2f)",
							probe.name, cpuRatio, minSmall, minLarge, medSmall, medLarge, ratios)
					}
					if probe.expectAlloc {
						if allocRatio > 16.0 || (allocsSmall > 0 && allocsLarge > allocsSmall*16.0) {
							t.Fatalf("non-linear alloc scaling in %s: B/op=(%.0f -> %.0f, %.2fx), allocs/op=(%.1f -> %.1f)",
								probe.name, bSmall, bLarge, allocRatio, allocsSmall, allocsLarge)
						}
					} else if (bLarge > 256 && bLarge > bSmall*16.0) || allocsLarge > max(2.0, allocsSmall*4.0) {
						t.Fatalf("unexpected heap allocation growth in %s: B/op=(%.0f -> %.0f), allocs/op=(%.1f -> %.1f)",
							probe.name, bSmall, bLarge, allocsSmall, allocsLarge)
					}
				})
			}
		})

	})

	t.Run("s2_review_followups", func(t *testing.T) {
		t.Run("fix1_sending_queue_whole_block_and_interpolated_key", func(t *testing.T) {
			runBoth := func(t *testing.T, yml string, env map[string]string) (string, string) {
				t.Helper()
				for k, v := range env {
					t.Setenv(k, v)
				}
				fp := filepath.Join(t.TempDir(), "cfg.yaml")
				if err := os.WriteFile(fp, []byte(yml), 0o600); err != nil {
					t.Fatalf("write config: %v", err)
				}
				c := baseCfg(t, fp)
				_, _, rwErr := rewriteCollectorLoopbackConfig([]byte(yml), c, "logs", ep)
				if rwErr == nil {
					t.Fatalf("expected rewriteCollectorLoopbackConfig error")
				}
				valErr := validateRunConfig(t.Context(), &c, nil)
				if valErr == nil {
					t.Fatalf("expected validateRunConfig error")
				}
				return rwErr.Error(), valErr.Error()
			}

			wholeBlockYML := `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue: '${env:SQ_BODY}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
			rwWhole, valWhole := runBoth(t, wholeBlockYML, map[string]string{"SQ_BODY": `{storage: "secret/bad/id"}`})
			if !strings.Contains(rwWhole, "must be an inline YAML map") || strings.Contains(rwWhole, "secret") || strings.Contains(rwWhole, "bad/id") {
				t.Fatalf("whole-block rewrite error unexpected or leaked: %q", rwWhole)
			}
			if !strings.Contains(valWhole, "must be an inline YAML map") || strings.Contains(valWhole, "secret") || strings.Contains(valWhole, "bad/id") {
				t.Fatalf("whole-block validateRunConfig unexpected or leaked: %q", valWhole)
			}

			inactiveWholeBlockYML := `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  debug/inactive:
    sending_queue: '${env:SQ_BODY}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
			rwInactWhole, valInactWhole := runBoth(t, inactiveWholeBlockYML, map[string]string{"SQ_BODY": `{storage: "secret bad id"}`})
			for _, msg := range []string{rwInactWhole, valInactWhole} {
				if strings.Contains(msg, "secret") || strings.Contains(msg, "bad") || !strings.Contains(msg, "not a valid extension ID") {
					t.Fatalf("inactive whole-block sending_queue leaked or missed suppression: %q", msg)
				}
			}

			inactiveLitYML := `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  debug/inactive:
    sending_queue:
      storage: "lit bad id"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
			rwInactLit, valInactLit := runBoth(t, inactiveLitYML, nil)
			for _, msg := range []string{rwInactLit, valInactLit} {
				if !strings.Contains(msg, "lit bad id") {
					t.Fatalf("inactive literal sending_queue expected unredacted ID, got: %q", msg)
				}
			}

			// Direct unit coverage for normalizeSendingQueueStorageWithConfmap (string rawSQNode, interpolated map key, missing literal storage).
			for _, stc := range []struct {
				name string
				raw  any
				res  any
			}{
				{
					name: "raw_string_env_body",
					raw:  "${env:SQ_BODY}",
					res:  map[string]any{"storage": "secret bad id"},
				},
				{
					name: "raw_interpolated_map_key",
					raw:  map[string]any{"${env:SQ_K}": "secret bad id"},
					res:  map[string]any{"storage": "secret bad id"},
				},
				{
					name: "raw_map_any_interpolated_key",
					raw:  map[any]any{"${env:SQ_K}": "secret bad id"},
					res:  map[string]any{"storage": "secret bad id"},
				},
				{
					name: "raw_missing_storage_key_with_resolved_storage",
					raw:  map[string]any{"enabled": true},
					res:  map[string]any{"storage": "secret bad id"},
				},
			} {
				interp, err := normalizeSendingQueueStorageWithConfmap(stc.raw, stc.res, "bigquery", false, nil)
				if !interp || err == nil || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "bad") || !strings.Contains(err.Error(), "not a valid extension ID") {
					t.Fatalf("%s: interp=%v err=%v", stc.name, interp, err)
				}
			}
			// Valid component ID still flags interpolated=true so caller scrubs resolved extension IDs.
			if interp, err := normalizeSendingQueueStorageWithConfmap("${env:SQ_BODY}", map[string]any{"storage": "secret/bad/id"}, "bigquery", false, nil); !interp || err != nil {
				t.Fatalf("valid component ID string rawSQNode: interp=%v err=%v, want (true, nil)", interp, err)
			}

			interpKeyYML := `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      '${env:SQ_K}': "secret/bad/id"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
			rwKey, valKey := runBoth(t, interpKeyYML, map[string]string{"SQ_K": "storage"})
			for _, msg := range []string{rwKey, valKey} {
				if strings.Contains(msg, "secret") || strings.Contains(msg, "bad/id") || !strings.Contains(msg, "[REDACTED]") {
					t.Fatalf("interpolated-key sending_queue leaked or missed redaction: %q", msg)
				}
			}

			litYML := `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      storage: "lit/bad/id"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
			rwLit, valLit := runBoth(t, litYML, nil)
			for _, msg := range []string{rwLit, valLit} {
				if !strings.Contains(msg, "lit/bad/id") || strings.Contains(msg, "[REDACTED]") {
					t.Fatalf("literal sending_queue.storage was over-redacted or unexpected: %q", msg)
				}
			}
		})

		t.Run("fix6_literal_multiline_sibling_key_quoted_prefix_bridging", func(t *testing.T) {
			t.Parallel()
			lookup := func(k string) (string, bool) {
				switch k {
				case "K_SIBLING":
					return "SECRET_SIBLING_KEY", true
				case "K_MULTI":
					return "secret_m1\nsecret_m2", true
				default:
					return "", false
				}
			}

			rawLit := map[string]any{
				"rotation": map[string]any{
					"lit_outer\n'quoted_prefix' cont": 1,
					"${env:K_SIBLING}":                2,
					"${env:K_MULTI}":                  3,
				},
			}
			resLit := map[string]any{
				"rotation": map[string]any{
					"lit_outer\n'quoted_prefix' cont": 1,
					"SECRET_SIBLING_KEY":              2,
					"secret_m1\nsecret_m2":            3,
				},
			}
			errLit := errors.New("'rotation' has invalid keys: lit_outer\n'quoted_prefix' cont, SECRET_SIBLING_KEY, secret_m1\nsecret_m2\n'encoding' id must not be empty")
			gotLit := scrubInterpolatedErrorWithScopeAndForceLookup(nil, rawLit, resLit, errLit, false, lookup).Error()
			if !strings.Contains(gotLit, "lit_outer\n'quoted_prefix' cont") ||
				strings.Contains(gotLit, "SECRET_SIBLING_KEY") ||
				strings.Contains(gotLit, "secret_m1") ||
				strings.Contains(gotLit, "secret_m2") ||
				!strings.Contains(gotLit, "[REDACTED], [REDACTED]") ||
				!strings.Contains(gotLit, "'encoding' id must not be empty") {
				t.Fatalf("rawLit bridging unexpected: %q", gotLit)
			}

			rawSingleEnv := map[string]any{
				"rotation": map[string]any{
					"lit_outer\n'quoted_prefix' cont": 1,
					"${env:K_SIBLING}":                2,
				},
			}
			resSingleEnv := map[string]any{
				"rotation": map[string]any{
					"lit_outer\n'quoted_prefix' cont": 1,
					"SECRET_SIBLING_KEY":              2,
				},
			}
			errSingle := errors.New("'rotation' has invalid keys: lit_outer\n'quoted_prefix' cont, SECRET_SIBLING_KEY\n'encoding' id must not be empty")
			gotSingle := scrubInterpolatedErrorWithScopeAndForceLookup(nil, rawSingleEnv, resSingleEnv, errSingle, false, lookup).Error()
			if !strings.Contains(gotSingle, "lit_outer\n'quoted_prefix' cont") ||
				strings.Contains(gotSingle, "SECRET_SIBLING_KEY") ||
				!strings.Contains(gotSingle, "'quoted_prefix' cont, [REDACTED]\n") ||
				!strings.Contains(gotSingle, "'encoding' id must not be empty") {
				t.Fatalf("rawSingleEnv bridging unexpected: %q", gotSingle)
			}

			// Real confmap header sharing a prefix before its quote/space must NOT bridge.
			var groups []interpolatedInvalidKeyGroup
			appendInvalidKeyGroupWithBridgeKeys(
				[]string{"rotation"},
				[]string{"SECRET_SIBLING_KEY"},
				[]string{"lit_outer\n'quoted_prefix' cont"},
				&groups,
			)
			spoofHeaderLines := []string{
				"'rotation' has invalid keys: lit_outer",
				"'quoted_prefix' expected type 'int'",
			}
			if isNewlineInvalidKeyBridging(spoofHeaderLines, 0, 0, groups) {
				t.Fatalf("unexpectedly bridged into confmap-style header line")
			}
		})

	})

	t.Run("s5_review_followups", func(t *testing.T) {
		t.Parallel()
		t.Run("item6_linear_invalid_key_bridging_correctness", func(t *testing.T) {
			buildBridged := func(n int) ([]string, []interpolatedInvalidKeyGroup) {
				lines := make([]string, 0, n+2)
				lines = append(lines, "traces.labels has invalid keys: k1")
				for range n {
					lines = append(lines, `'encoding' id must not be empty`)
				}
				lines = append(lines, "k2")
				var groups []interpolatedInvalidKeyGroup
				appendInvalidKeyGroup([]string{"traces", "labels"}, []string{"k1\n" + strings.Join(lines[1:len(lines)-1], "\n") + "\nk2"}, &groups)
				return lines, groups
			}
			for _, n := range []int{2000, 4000} {
				lines, groups := buildBridged(n)
				newLine, consumedExtra, hit := redactInvalidKeyListSpan(lines, 0, groups)
				if !hit || consumedExtra != n+1 || newLine != "traces.labels has invalid keys: [REDACTED]" {
					t.Fatalf("n=%d: hit=%v consumed=%d newLine=%q", n, hit, consumedExtra, newLine)
				}
			}

			// Blank interior lines also bridge cleanly in linear time via right-to-left boundary scan.
			blankLines := make([]string, 0, 2002)
			blankLines = append(blankLines, "traces.labels has invalid keys: k1")
			for range 2000 {
				blankLines = append(blankLines, "")
			}
			blankLines = append(blankLines, "k2")
			var blankGroups []interpolatedInvalidKeyGroup
			appendInvalidKeyGroup([]string{"traces", "labels"}, []string{"k1\n" + strings.Join(blankLines[1:len(blankLines)-1], "\n") + "\nk2"}, &blankGroups)
			newBlank, blankConsumed, blankHit := redactInvalidKeyListSpan(blankLines, 0, blankGroups)
			if !blankHit || blankConsumed != 2001 || newBlank != "traces.labels has invalid keys: [REDACTED]" {
				t.Fatalf("blankLines: hit=%v consumed=%d newLine=%q", blankHit, blankConsumed, newBlank)
			}
		})

		t.Run("item7_unrelated_interpolated_sending_queue_key_preserves_literal_storage", func(t *testing.T) {
			lookup := func(k string) (string, bool) {
				switch k {
				case "EXTRA_KEY":
					return "queue_size", true
				case "STORAGE_KEY":
					return "storage", true
				default:
					return "", false
				}
			}

			interpUnrel, errUnrel := normalizeSendingQueueStorageWithConfmap(
				map[string]any{"${env:EXTRA_KEY}": 10, "storage": "lit bad id"},
				map[string]any{"queue_size": 10, "storage": "lit bad id"},
				"bigquery", false, lookup,
			)
			if interpUnrel || errUnrel == nil || !strings.Contains(errUnrel.Error(), "lit bad id") {
				t.Fatalf("unrelated interpolated key hid literal storage ID: interp=%v err=%v", interpUnrel, errUnrel)
			}

			for _, tc := range []struct {
				name string
				raw  map[string]any
			}{
				{
					name: "interpolated_storage_key_alongside_literal",
					raw:  map[string]any{"${env:STORAGE_KEY}": "secret bad id", "storage": "lit bad id"},
				},
				{
					name: "interpolated_storage_key_only",
					raw:  map[string]any{"${env:STORAGE_KEY}": "secret bad id"},
				},
				{
					name: "unresolvable_interpolated_key_alongside_literal",
					raw:  map[string]any{"${file:/unregistered}": 10, "storage": "secret bad id"},
				},
			} {
				interp, err := normalizeSendingQueueStorageWithConfmap(
					tc.raw,
					map[string]any{"storage": "secret bad id"},
					"bigquery", false, lookup,
				)
				if !interp || err == nil || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "bad") || !strings.Contains(err.Error(), "not a valid extension ID") {
					t.Fatalf("%s: interp=%v err=%v", tc.name, interp, err)
				}
			}
		})

	})

	t.Run("s6_review_followups", func(t *testing.T) {
		t.Parallel()
		t.Run("item3_multiple_non_bridging_invalid_key_headers_and_scoping", func(t *testing.T) {
			rawNode := map[string]any{
				"traces": map[string]any{
					"labels": map[string]any{
						"${env:T1}": "v",
						"${env:TM}": "v",
					},
				},
				"metrics": map[string]any{
					"labels": map[string]any{
						"${env:M1}": "v",
					},
				},
			}
			resolvedNode := map[string]any{
				"traces": map[string]any{
					"labels": map[string]any{
						"sec_t1": "v",
						"ml_a\n'encoding' id must not be empty\nml_b": "v",
					},
				},
				"metrics": map[string]any{
					"labels": map[string]any{
						"sec_m1": "v",
					},
				},
			}
			input := strings.Join([]string{
				"'traces.labels' has invalid keys: sec_t1",
				"'traces.labels' has invalid keys: ml_a",
				"'encoding' id must not be empty",
				"ml_b",
				"'metrics.labels' has invalid keys: sec_m1",
				"'traces.labels' has invalid keys: sec_t1, lit_kept_t",
				"'metrics.labels' has invalid keys: ml_a",
				"'encoding' id must not be empty",
				"ml_b",
			}, "\n")
			out := scrubInterpolatedErrorWithScope(nil, rawNode, resolvedNode, errors.New(input)).Error()
			want := strings.Join([]string{
				"'traces.labels' has invalid keys: [REDACTED]",
				"'traces.labels' has invalid keys: [REDACTED]",
				"'metrics.labels' has invalid keys: [REDACTED]",
				"'traces.labels' has invalid keys: [REDACTED], lit_kept_t",
				"'metrics.labels' has invalid keys: ml_a",
				"'encoding' id must not be empty",
				"ml_b",
			}, "\n")
			if out != want {
				t.Fatalf("scrub multi-header output =\n%s\nwant:\n%s", out, want)
			}
		})

	})

	t.Run("s7_review_followups", func(t *testing.T) {
		t.Parallel()
		t.Run("item3_repeated_multiline_invalid_keys_and_chained_redactors_parity", func(t *testing.T) {
			rawNode := map[string]any{
				"traces": map[string]any{
					"labels": map[string]any{
						"${env:T_ML}": "v",
					},
				},
				"batch": map[string]any{
					"timeout": "${env:T_DUR}",
				},
			}
			resolvedNode := map[string]any{
				"traces": map[string]any{
					"labels": map[string]any{
						"ml_a\n'encoding' id must not be empty\nml_b": "v",
					},
				},
				"batch": map[string]any{
					"timeout": "10bad\nsec_dur",
				},
			}
			in := strings.Join([]string{
				"1 error(s) decoding:",
				"* 'traces.labels' has invalid keys: ml_a",
				"'encoding' id must not be empty",
				"ml_b",
				"* 'batch' decoding failed due to the following error(s):",
				`* error decoding 'timeout': for 'timeout': got '10bad`,
				`sec_dur' value expected duration: time: invalid duration "10bad\nsec_dur"`,
				"* 'traces.labels' has invalid keys: ml_a",
				"'encoding' id must not be empty",
				"ml_b",
			}, "\n")
			out := scrubInterpolatedErrorWithScope(nil, rawNode, resolvedNode, errors.New(in)).Error()
			want := strings.Join([]string{
				"1 error(s) decoding:",
				"* 'traces.labels' has invalid keys: [REDACTED]",
				"* 'batch' decoding failed due to the following error(s):",
				`* error decoding 'timeout': for 'timeout': got '[REDACTED]' value expected duration: time: invalid duration [REDACTED]`,
				"* 'traces.labels' has invalid keys: [REDACTED]",
			}, "\n")
			if out != want {
				t.Fatalf("chained immutable scrub output =\n%s\nwant:\n%s", out, want)
			}

			// Verify redactConfmapGotExpectedLinesFrom skips structural lines cleanly without mutating lines.
			gotMultiIn := strings.Join([]string{
				"1 error(s) decoding:",
				"* 'traces.labels' has invalid keys: ml_a",
				"'encoding' id must not be empty",
				"ml_b",
				"* 'batch' decoding failed due to the following error(s):",
				`* error decoding 'timeout': for 'timeout': got 'spoof`,
				`hidden_mid_got_line`,
				`sec_dur' value expected duration: time: invalid duration "10bad\nsec_dur"`,
				"* 'traces.labels' has invalid keys: ml_a",
				"'encoding' id must not be empty",
				"ml_b",
			}, "\n")
			gotMultiOut := scrubInterpolatedErrorWithScope(nil, rawNode, resolvedNode, errors.New(gotMultiIn)).Error()
			wantGotMultiOut := strings.Join([]string{
				"1 error(s) decoding:",
				"* 'traces.labels' has invalid keys: [REDACTED]",
				"* 'batch' decoding failed due to the following error(s):",
				`* error decoding 'timeout': for 'timeout': got '[REDACTED]' value expected duration: time: invalid duration [REDACTED]`,
				"* 'traces.labels' has invalid keys: [REDACTED]",
			}, "\n")
			if gotMultiOut != wantGotMultiOut {
				t.Fatalf("got-expected immutable scrub output =\n%s\nwant:\n%s", gotMultiOut, wantGotMultiOut)
			}
		})

	})

	t.Run("s8_review_followups", func(t *testing.T) {
		t.Parallel()
		t.Run("item1_overlong_nested_bearer_when_min_fold_bytes_1", func(t *testing.T) {
			tok300K := strings.Repeat("a", 300*1024)
			sp300K := strings.Repeat(" ", 300*1024)

			for _, tc := range []struct {
				name      string
				direct    string
				chunks    []string
				wantSub   []string
				forbidden []string
			}{
				{
					name:   "pending_fold_sep_then_nested_bearer_fold_gap",
					direct: "Authorization: Bearer tok12345678\n  " + sp300K + `Bearer\n  tok12345678` + "\n  zzzzzzzz\n",
					chunks: []string{
						"Authorization: Bearer tok12345678\n",
						"  " + sp300K + `Bearer\n  tok12345678` + "\n",
						"  zzzzzzzz\n",
					},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"tok12345678", "zzzzzzzz"},
				},
				{
					name:   "pending_fold_token_eq_then_nested_bearer_fold_gap",
					direct: "Authorization: Bearer tok12345678\n  " + tok300K + `=Bearer\n  tok_after_eq_12` + "\n  zzzzzzzz\n",
					chunks: []string{
						"Authorization: Bearer tok12345678\n",
						"  " + tok300K + `=Bearer\n  tok_after_eq_12` + "\n",
						"  zzzzzzzz\n",
					},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"tok12345678", "tok_after_eq_12", "zzzzzzzz"},
				},
				{
					name:   "pending_fold_token_chunk_split_across_nested_bearer",
					direct: "Authorization: Bearer tok12345678\n  " + tok300K + `=Bearer\n  tok_split_eq_12` + "\n  zzzzzzzz\n",
					chunks: []string{
						"Authorization: Bearer tok12345678\n",
						"  " + tok300K + "=Be",
						`arer\n  tok_split_eq_12` + "\n",
						"  zzzzzzzz\n",
					},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"tok12345678", "tok_split_eq_12", "zzzzzzzz"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					directGot := diagredact.SanitizeCollectorDiagnostics(tc.direct, nil, nil)
					if !strings.Contains(directGot, "[REDACTED]") {
						t.Fatalf("direct sanitize missing redaction: %q", directGot)
					}
					for _, sec := range tc.forbidden {
						if strings.Contains(directGot, sec) {
							t.Fatalf("direct sanitize leaked %q in %q", sec, directGot)
						}
					}

					var buf diagredact.BoundedDiagBuffer
					for _, chunk := range tc.chunks {
						if _, err := buf.Write([]byte(chunk)); err != nil {
							t.Fatalf("Write: %v", err)
						}
					}
					got := buf.String()
					for _, sub := range tc.wantSub {
						if !strings.Contains(got, sub) {
							t.Fatalf("missing %q in %q", sub, got)
						}
					}
					for _, sec := range tc.forbidden {
						if strings.Contains(got, sec) {
							t.Fatalf("leaked %q in %q", sec, got)
						}
					}
				})
			}
		})

		t.Run("item2_multiline_pairs_partial_split_with_invalid_keys_correctness", func(t *testing.T) {
			rawNode := map[string]any{
				"traces": map[string]any{
					"labels": map[string]any{
						"${env:I168_S8_ML}": "v",
					},
				},
				"batch": map[string]any{
					"p1": "${env:I168_S8_P1}",
					"p2": "${env:I168_S8_P2}",
				},
			}
			resolvedNode := map[string]any{
				"traces": map[string]any{
					"labels": map[string]any{
						"ml_a\n'encoding' id must not be empty\nml_b": "v",
					},
				},
				"batch": map[string]any{
					"p1": "s1_a\ns1_b",
					"p2": "s2_a\ns2_b\ns2_c",
				},
			}
			in := strings.Join([]string{
				"1 error(s) decoding:",
				"* 'traces.labels' has invalid keys: ml_a",
				"'encoding' id must not be empty",
				"ml_b",
				"* 'batch' decoding failed due to the following error(s):",
				"* error decoding 'p1': note='p2 s2_a' val='s1_a",
				"s1_b'",
				"normal_line_after_split",
				"* 'traces.labels' has invalid keys: ml_a",
				"'encoding' id must not be empty",
				"ml_b",
			}, "\n")
			out := scrubInterpolatedErrorWithScope(nil, rawNode, resolvedNode, errors.New(in)).Error()
			want := strings.Join([]string{
				"1 error(s) decoding:",
				"* 'traces.labels' has invalid keys: [REDACTED]",
				"* 'batch' decoding failed due to the following error(s):",
				"* error decoding 'p1': note='p2 s2_a' val='[REDACTED]'",
				"normal_line_after_split",
				"* 'traces.labels' has invalid keys: [REDACTED]",
			}, "\n")
			if out != want {
				t.Fatalf("partial split output =\n%s\nwant:\n%s", out, want)
			}
		})
	})

	t.Run("s9_review_followups", func(t *testing.T) {
		t.Parallel()
		t.Run("item1_overlong_fold_gap_trailing_bearer_arms_next_line", func(t *testing.T) {
			fill300K := strings.Repeat("x", 300*1024)
			sp1500 := strings.Repeat(" ", 1500)
			sp300K := strings.Repeat(" ", 300*1024)

			// Direct vs non-overlong stream vs overlong stream parity.
			directIn := `Authorization: Bearer abcdef\n  Bearer   ` + "\nsecret_next_line\n"
			if got := diagredact.SanitizeCollectorDiagnostics(directIn, nil, nil); strings.Contains(got, "secret_next_line") || !strings.Contains(got, "[REDACTED]") {
				t.Fatalf("direct sanitize failed to redact next line: %q", got)
			}

			var nonOverlongBuf diagredact.BoundedDiagBuffer
			for _, chunk := range []string{`Authorization: Bearer abcdef\n  Bearer   ` + "\n", "secret_next_line\n"} {
				if _, err := nonOverlongBuf.Write([]byte(chunk)); err != nil {
					t.Fatalf("Write: %v", err)
				}
			}
			if got := nonOverlongBuf.String(); strings.Contains(got, "secret_next_line") || !strings.Contains(got, "[REDACTED]") {
				t.Fatalf("nonOverlong stream failed to redact next line: %q", got)
			}

			for _, tc := range []struct {
				name      string
				chunks    []string
				wantSub   []string
				forbidden []string
			}{
				{
					name: "overlong_spaces_trailing_fold_gap_bearer",
					chunks: []string{
						`Authorization: Bearer abcdef\n  Bearer` + sp300K + "\n",
						"secret_next_line\n",
					},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"secret_next_line"},
				},
				{
					name: "overlong_prefix_then_fold_gap_bearer_sp1500",
					chunks: []string{
						fill300K + ` Authorization: Bearer abcdef\n  Bearer` + sp1500 + "\n",
						"secret_next_line\n",
					},
					wantSub:   []string{"[overlong diagnostic line omitted]", "[REDACTED]"},
					forbidden: []string{"secret_next_line"},
				},
				{
					name: "overlong_fold_gap_non_pending_x_dash_bearer_preserved",
					chunks: []string{
						fill300K + ` Authorization: Bearer abcdef\n  x-Bearer` + sp1500 + "\n",
						"connection refused\n",
					},
					wantSub:   []string{"[overlong diagnostic line omitted]", "connection refused"},
					forbidden: []string{"[REDACTED]"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var buf diagredact.BoundedDiagBuffer
					for _, chunk := range tc.chunks {
						if _, err := buf.Write([]byte(chunk)); err != nil {
							t.Fatalf("Write: %v", err)
						}
					}
					got := buf.String()
					for _, sub := range tc.wantSub {
						if !strings.Contains(got, sub) {
							t.Fatalf("missing %q in %q", sub, got)
						}
					}
					for _, sec := range tc.forbidden {
						if strings.Contains(got, sec) {
							t.Fatalf("leaked %q in %q", sec, got)
						}
					}
				})
			}
		})

		t.Run("item2_min_fold_bytes_1_short_tail_matches_direct", func(t *testing.T) {
			sp1500 := strings.Repeat(" ", 1500)
			sp300K := strings.Repeat(" ", 300*1024)
			for _, tc := range []struct {
				name   string
				direct string
				chunks []string
			}{
				{
					name:   "leading_spaces_bearer_nl_sp300k_xy",
					direct: "Authorization: Bearer abcdefgh\n  " + `Bearer\n` + sp300K + "xy\n  zzzzzzzz\n",
					chunks: []string{
						"Authorization: Bearer abcdefgh\n",
						"  " + `Bearer\n` + sp300K + "xy\n",
						"  zzzzzzzz\n",
					},
				},
				{
					name:   "sp300k_before_bearer_nl_sp1500_xy",
					direct: "Authorization: Bearer abcdefgh\n  " + sp300K + `Bearer\n` + sp1500 + "xy\n  zzzzzzzz\n",
					chunks: []string{
						"Authorization: Bearer abcdefgh\n",
						"  " + sp300K + `Bearer\n` + sp1500 + "xy\n",
						"  zzzzzzzz\n",
					},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					directGot := diagredact.SanitizeCollectorDiagnostics(tc.direct, nil, nil)
					if strings.Contains(directGot, "abcdefgh") || strings.Contains(directGot, "zzzzzzzz") || !strings.Contains(directGot, "[REDACTED]") {
						t.Fatalf("direct sanitize failed on short tail: %q", directGot)
					}
					var buf diagredact.BoundedDiagBuffer
					for _, chunk := range tc.chunks {
						if _, err := buf.Write([]byte(chunk)); err != nil {
							t.Fatalf("Write: %v", err)
						}
					}
					got := buf.String()
					if strings.Contains(got, "abcdefgh") || strings.Contains(got, "zzzzzzzz") || !strings.Contains(got, "[REDACTED]") {
						t.Fatalf("overlong stream leaked on short tail: %q", got)
					}
				})
			}
		})

		t.Run("item3_queued_invalid_keys_spanning_into_lines_tail", func(t *testing.T) {
			rawNode := map[string]any{
				"traces": map[string]any{
					"labels": map[string]any{
						"${env:I168_Q_S}":  "v",
						"${env:I168_Q_M1}": "v",
						"${env:I168_Q_M2}": "v",
					},
				},
				"batch": map[string]any{
					"p1": "${env:I168_Q_P1}",
					"p2": "${env:I168_Q_P2}",
				},
			}
			resolvedNode := map[string]any{
				"traces": map[string]any{
					"labels": map[string]any{
						"ml_a": "v",
						"ml_a\n'encoding' id must not be empty\nml_b": "v",
						"ml_a\nsecret_line_2":                         "v",
					},
				},
				"batch": map[string]any{
					"p1": "s1_a\ns1_b",
					"p2": "s2_a\ns2_b\ns2_c",
				},
			}

			// Immediately after multilinePairs partial split (no intervening padding line).
			inPrefixAndML := strings.Join([]string{
				"1 error(s) decoding:",
				"* 'batch' decoding failed due to the following error(s):",
				"* error decoding 'p1': note='p2 s2_a' val='s1_a",
				"s1_b'",
				"* 'traces.labels' has invalid keys: ml_a",
				"secret_line_2",
				"* 'traces.labels' has invalid keys: ml_a",
				"'encoding' id must not be empty",
				"ml_b",
				"* 'batch' trailing_kept_error",
			}, "\n")
			out := scrubInterpolatedErrorWithScope(nil, rawNode, resolvedNode, errors.New(inPrefixAndML)).Error()
			want := strings.Join([]string{
				"1 error(s) decoding:",
				"* 'batch' decoding failed due to the following error(s):",
				"* error decoding 'p1': note='p2 s2_a' val='[REDACTED]'",
				"* 'traces.labels' has invalid keys: [REDACTED]",
				"* 'traces.labels' has invalid keys: [REDACTED]",
				"* 'batch' trailing_kept_error",
			}, "\n")
			if out != want {
				t.Fatalf("queued invalid keys spanning into lines tail =\n%s\nwant:\n%s", out, want)
			}

			// Also verify spanning from firstLine -> non-empty queuedLines -> lines[nextContIdx:].
			rawBridge := map[string]any{
				"traces": map[string]any{
					"labels": map[string]any{
						"${env:I168_QB_M}": "v",
					},
				},
				"batch": map[string]any{
					"p1": "${env:I168_QB_P1}",
					"p2": "${env:I168_QB_P2}",
				},
			}
			resolvedBridge := map[string]any{
				"traces": map[string]any{
					"labels": map[string]any{
						"ml_a\n'encoding' id must not be empty\nml_b": "v",
					},
				},
				"batch": map[string]any{
					"p1": "s1_a\ns1_b",
					"p2": "s2_a\ns2_b\ns2_c\ns2_d",
				},
			}
			inBridge := strings.Join([]string{
				"1 error(s) decoding:",
				"* 'batch' decoding failed due to the following error(s):",
				"* error decoding 'p1': note='p2 s2_a' val='s1_a",
				"s1_b'",
				"* 'traces.labels' has invalid keys: ml_a",
				"'encoding' id must not be empty",
				"ml_b",
				"* 'batch' trailing_kept_error",
			}, "\n")
			outBridge := scrubInterpolatedErrorWithScope(nil, rawBridge, resolvedBridge, errors.New(inBridge)).Error()
			wantBridge := strings.Join([]string{
				"1 error(s) decoding:",
				"* 'batch' decoding failed due to the following error(s):",
				"* error decoding 'p1': note='p2 s2_a' val='[REDACTED]'",
				"* 'traces.labels' has invalid keys: [REDACTED]",
				"* 'batch' trailing_kept_error",
			}, "\n")
			if outBridge != wantBridge {
				t.Fatalf("queued+lines bridge output =\n%s\nwant:\n%s", outBridge, wantBridge)
			}
		})
	})

	t.Run("s14_review_followups", func(t *testing.T) {
		t.Parallel()
		t.Run("item2_matchesAt_upper_bound_guard", func(t *testing.T) {
			var groups []interpolatedInvalidKeyGroup
			appendInvalidKeyGroup([]string{"traces", "labels"}, []string{"k1\nk2", "k3\nk4"}, &groups)
			lines := []string{
				"unrelated",
				"traces.labels has invalid keys: k1",
				"k2",
				"traces.labels has invalid keys: k3",
				"k4",
			}
			promoted := buildInvalidKeyLineIndex(lines, 1, groups)
			if promoted == nil || len(promoted.matchesByStart) == 0 {
				t.Fatalf("expected promoted matchesByStart index, got %+v", promoted)
			}
			for _, badPos := range []int{-1, 0, len(lines), len(lines) + 5} {
				if got := promoted.matchesAt(badPos); got != nil {
					t.Fatalf("promoted.matchesAt(%d) = %v, want nil", badPos, got)
				}
			}
			if got := promoted.matchesAt(1); len(got) != 1 || got[0].endIdx != 2 {
				t.Fatalf("promoted.matchesAt(1) = %v, want endIdx=2", got)
			}

			var singleGroup []interpolatedInvalidKeyGroup
			appendInvalidKeyGroup([]string{"traces", "labels"}, []string{"k1\nk2"}, &singleGroup)
			single := buildInvalidKeyLineIndex(lines[:3], 1, singleGroup)
			if single == nil || len(single.matchesByStart) != 0 || len(single.singleMatches) == 0 {
				t.Fatalf("expected single-start index, got %+v", single)
			}
			for _, badPos := range []int{-1, 0, 3, 10} {
				if got := single.matchesAt(badPos); got != nil {
					t.Fatalf("single.matchesAt(%d) = %v, want nil", badPos, got)
				}
			}
		})

	})

	t.Run("issue174_and_issue177_followups", func(t *testing.T) {
		t.Run("i174_5_redaction_enabled_null_env_parity", func(t *testing.T) {
			exe, exeErr := os.Executable()
			if exeErr != nil {
				t.Fatalf("os.Executable: %v", exeErr)
			}
			ep := collectorEndpointOverride{useBQFake: true, fakeGRPCURL: "127.0.0.1:4317", fakeRESTURL: "http://127.0.0.1:8080"}
			baseCfg := RunnerConfig{
				Mode:            ModeCollector,
				CollectorBin:    exe,
				ProjectID:       "bench-project",
				DatasetID:       "otel_bench",
				CollectorConfig: "",
				Signals:         []string{"logs"},
				BatchSize:       10,
				Workers:         1,
				Duration:        time.Second,
			}
			_ = baseCfg.Normalize()

			rawYAML := `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    redaction:
      enabled: '${env:I174_REDACT_BOOL_ENV}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
			for _, tc := range []struct {
				envVal     string
				wantErr    bool
				wantRedact bool
			}{
				{envVal: "null", wantErr: false, wantRedact: false},
				{envVal: "Null", wantErr: false, wantRedact: false},
				{envVal: "NULL", wantErr: false, wantRedact: false},
				{envVal: "~", wantErr: false, wantRedact: false},
				{envVal: "  null  ", wantErr: false, wantRedact: false},
				{envVal: "", wantErr: false, wantRedact: false},
				{envVal: "true", wantErr: false, wantRedact: true},
				{envVal: "false", wantErr: false, wantRedact: false},
				{envVal: `"null"`, wantErr: true},
				{envVal: "yes", wantErr: true},
				{envVal: "SECRET_BAD_BOOL", wantErr: true},
			} {
				t.Run("env_"+tc.envVal, func(t *testing.T) {
					cfgPath := filepath.Join(t.TempDir(), "redact-bool.yaml")
					if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
						t.Fatalf("write config: %v", err)
					}
					c := baseCfg
					c.CollectorConfig = cfgPath
					t.Setenv("I174_REDACT_BOOL_ENV", tc.envVal)

					_, meta, rwErr := rewriteCollectorLoopbackConfig([]byte(rawYAML), c, "logs", ep)
					preErr := validateRunConfig(t.Context(), &c, nil)
					if tc.wantErr {
						if rwErr == nil || preErr == nil {
							t.Fatalf("expected errors for %q, got rw=%v pre=%v", tc.envVal, rwErr, preErr)
						}
						if strings.Contains(rwErr.Error(), "SECRET_BAD_BOOL") || strings.Contains(preErr.Error(), "SECRET_BAD_BOOL") {
							t.Fatalf("secret leaked in bool error: rw=%v pre=%v", rwErr, preErr)
						}
					} else {
						if rwErr != nil || preErr != nil {
							t.Fatalf("unexpected error for %q: rw=%v pre=%v", tc.envVal, rwErr, preErr)
						}
						if meta.effectiveRedaction != tc.wantRedact {
							t.Fatalf("effectiveRedaction = %v, want %v", meta.effectiveRedaction, tc.wantRedact)
						}
					}
				})
			}
		})

		t.Run("10_invalid_key_last_line_boundary", func(t *testing.T) {
			for _, tc := range []struct {
				rest string
				want bool
			}{
				{rest: "", want: true},
				{rest: ", rest", want: true},
				{rest: ",rest", want: false},
				{rest: "suffix", want: false},
			} {
				if got := isInvalidKeyLastLineBoundary(tc.rest); got != tc.want {
					t.Fatalf("isInvalidKeyLastLineBoundary(%q) = %v, want %v", tc.rest, got, tc.want)
				}
			}
			if !invalidKeyLastLineMatches("k1, field", "k1") || invalidKeyLastLineMatches("k1extra", "k1") {
				t.Fatalf("invalidKeyLastLineMatches mismatch")
			}
		})

	})

	if os.Getenv("BQ_TEST_COLLECTOR_INTEGRATION") == "1" {
		t.Run("otelcol_binary_validate_parity_issue168", func(t *testing.T) {
			collectorBin := findCollectorDistBinary(t)
			for _, ptc := range []struct {
				name   string
				yml    string
				env    map[string]string
				wantOK bool
			}{
				{
					name:   "padded_compression_level_env_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: {project: bench-project, dataset: otel_bench, location: US}\n  file/archive:\n    path: /tmp/a.json\n    compression: zstd\n    compression_params:\n      level: '  ${env:I168_P_LVL}  '\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I168_P_LVL": "3"},
					wantOK: false,
				},
				{
					name:   "unpadded_compression_level_env_with_spaces_ok",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: {project: bench-project, dataset: otel_bench, location: US}\n  file/archive:\n    path: /tmp/a.json\n    compression: zstd\n    compression_params:\n      level: '${env:I168_P_LVL}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I168_P_LVL": "  3  "},
					wantOK: true,
				},
				{
					name:   "padded_sending_queue_sizer_env_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      sizer: '  ${env:I168_P_SZ}  '\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I168_P_SZ": "items"},
					wantOK: false,
				},
				{
					name:   "unpadded_sending_queue_sizer_env_with_spaces_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      sizer: '${env:I168_P_SZ}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I168_P_SZ": "  items  "},
					wantOK: false,
				},
				{
					name:   "unpadded_sending_queue_sizer_env_spaced_null_ok",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      sizer: '${env:I168_P_SZ}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I168_P_SZ": "  null  "},
					wantOK: true,
				},
				{
					name:   "padded_sending_queue_enabled_bool_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      enabled: '  ${env:I168_P_EN}  '\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I168_P_EN": "true"},
					wantOK: false,
				},
				{
					name:   "sending_queue_storage_map_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      storage: {bad: 1}\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					wantOK: false,
				},
				{
					name:   "sending_queue_storage_env_true_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      storage: '${env:I168_P_ST}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I168_P_ST": "true"},
					wantOK: false,
				},
				{
					name:   "inactive_file_blank_encoding_and_rotation_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery: {project: bench-project, dataset: otel_bench, location: US}\n  file/inactive:\n    path: /tmp/out.json\n    encoding: \"   \"\n    rotation: '${env:I168_P_ROT}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I168_P_ROT": "{bad_rot: 1}"},
					wantOK: false,
				},
				{
					name:   "clustering_csv_over_4_got_5_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    traces:\n      clustering: '${env:I168_P_CL}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I168_P_CL": "a,b,c,d,5"},
					wantOK: false,
				},
				{
					name:   "sending_queue_whole_block_bool_env_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue: '${env:I168_P_SQ_BODY}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I168_P_SQ_BODY": "{storage: true}"},
					wantOK: false,
				},
				{
					name:   "redaction_enabled_env_null_ok",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    redaction:\n      enabled: '${env:I168_P_REDACT}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I168_P_REDACT": "null"},
					wantOK: true,
				},
				{
					name:   "redaction_enabled_env_tilde_ok",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    redaction:\n      enabled: '${env:I168_P_REDACT}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I168_P_REDACT": "~"},
					wantOK: true,
				},
				{
					name:   "redaction_enabled_env_quoted_null_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    redaction:\n      enabled: '${env:I168_P_REDACT}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I168_P_REDACT": `"null"`},
					wantOK: false,
				},
				{
					name:   "sending_queue_whole_block_map_env_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue: '${env:I168_P_SQ_BODY}'\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I168_P_SQ_BODY": "{storage: {secret_nested: 1}}"},
					wantOK: false,
				},
				{
					name:   "sending_queue_interpolated_key_env_err",
					yml:    "receivers:\n  otlp: {protocols: {grpc: {endpoint: 127.0.0.1:4317}}}\nexporters:\n  bigquery:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n    sending_queue:\n      '${env:I168_P_SQ_K}': \"secret/bad/id\"\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [bigquery]}}}",
					env:    map[string]string{"I168_P_SQ_K": "storage"},
					wantOK: false,
				},
			} {
				t.Run(ptc.name, func(t *testing.T) {
					for k, v := range ptc.env {
						t.Setenv(k, v)
					}
					p := filepath.Join(t.TempDir(), ptc.name+".yaml")
					if err := os.WriteFile(p, []byte(ptc.yml), 0o600); err != nil {
						t.Fatalf("write: %v", err)
					}
					out, otelErr := exec.CommandContext(t.Context(), collectorBin, "validate", "--config="+p).CombinedOutput()
					tbErr := validateRunConfig(t.Context(), new(baseCfg(t, p)), nil)
					if ptc.wantOK {
						if otelErr != nil {
							t.Fatalf("otelcol-bq validate failed unexpectedly: %v (%s)", otelErr, out)
						}
						if tbErr != nil {
							t.Fatalf("validateRunConfig failed unexpectedly: %v", tbErr)
						}
					} else {
						if otelErr == nil {
							t.Fatalf("otelcol-bq validate succeeded unexpectedly")
						}
						if tbErr == nil {
							t.Fatalf("validateRunConfig succeeded unexpectedly")
						}
					}
				})
			}
		})
	}
}

func TestIsCollectorStartupPortBindErr(t *testing.T) {
	t.Parallel()
	reserved := []string{"127.0.0.1:40451", "127.0.0.1:39055", "127.0.0.1:41903"}
	cases := []struct {
		name     string
		err      error
		reserved []string
		want     bool
	}{
		{
			name:     "nil_error",
			err:      nil,
			reserved: reserved,
			want:     false,
		},
		{
			name:     "unix_health_check_bind_conflict",
			err:      errors.New("collector exited before becoming ready (exit status 1): Error: failed to start extensions: failed to bind to address 127.0.0.1:40451: listen tcp 127.0.0.1:40451: bind: address already in use"),
			reserved: reserved,
			want:     true,
		},
		{
			name:     "unix_otlp_bind_conflict",
			err:      errors.New("collector exited before becoming ready (exit status 2): listen otlp: listen tcp 127.0.0.1:39055: bind: address already in use"),
			reserved: reserved,
			want:     true,
		},
		{
			name:     "unix_metrics_ipv6_colon_port_token",
			err:      errors.New("collector exited before becoming ready (exit status 1): listen tcp [::1]:41903: bind: address already in use"),
			reserved: reserved,
			want:     true,
		},
		{
			name:     "bare_colon_port_matches",
			err:      errors.New("collector exited before becoming ready (exit status 1): listen tcp :40451: bind: address already in use"),
			reserved: reserved,
			want:     true,
		},
		{
			name:     "ipv4_wildcard_matches",
			err:      errors.New("collector exited before becoming ready (exit status 1): listen tcp 0.0.0.0:40451: bind: address already in use"),
			reserved: reserved,
			want:     true,
		},
		{
			name:     "ipv6_wildcard_matches",
			err:      errors.New("collector exited before becoming ready (exit status 1): listen tcp6 [::]:40451: bind: address already in use"),
			reserved: reserved,
			want:     true,
		},
		{
			name:     "localhost_matches",
			err:      errors.New("collector exited before becoming ready (exit status 1): listen tcp localhost:40451: bind: address already in use"),
			reserved: reserved,
			want:     true,
		},
		{
			name:     "bind_to_address_clause_only_matches",
			err:      errors.New("collector exited before becoming ready (exit status 1): Error: failed to start extensions: failed to bind to address 127.0.0.1:40451: address already in use"),
			reserved: reserved,
			want:     true,
		},
		{
			name:     "json_escaped_quotes_around_clause_matches",
			err:      errors.New(`collector exited before becoming ready (exit status 1): {"level":"error","error":"cannot start: \"listen tcp 127.0.0.1:40451: bind: address already in use\""}`),
			reserved: reserved,
			want:     true,
		},
		{
			name:     "json_escaped_quotes_around_addr_matches",
			err:      errors.New(`collector exited before becoming ready (exit status 1): {"level":"error","error":"listen tcp \"127.0.0.1:40451\": bind: address already in use"}`),
			reserved: reserved,
			want:     true,
		},
		{
			name:     "udp6_bind_conflict_matches",
			err:      errors.New("collector exited before becoming ready (exit status 1): listen udp6 [::1]:41903: bind: address already in use"),
			reserved: reserved,
			want:     true,
		},
		{
			name:     "udp_bind_conflict_matches",
			err:      errors.New("collector exited before becoming ready (exit status 1): listen udp 127.0.0.1:41903: bind: address already in use"),
			reserved: reserved,
			want:     true,
		},
		{
			name:     "space_preceded_quoted_addr_matches",
			err:      errors.New(`collector exited before becoming ready (exit status 1): Error: listen tcp "127.0.0.1:40451": bind: address already in use`),
			reserved: reserved,
			want:     true,
		},
		{
			name:     "second_bind_clause_on_line_matches",
			err:      errors.New("collector exited before becoming ready (exit status 1): listen tcp 127.0.0.1:4317: bind: address already in use; listen tcp 127.0.0.1:40451: bind: address already in use"),
			reserved: reserved,
			want:     true,
		},
		{
			name:     "windows_wsa_eaddrinuse",
			err:      errors.New("collector exited before becoming ready (exit status 1): listen tcp 127.0.0.1:40451: bind: Only one usage of each socket address (protocol/network address/port) is normally permitted"),
			reserved: reserved,
			want:     true,
		},
		{
			name:     "conflicting_explicit_ipv4_host_does_not_retry",
			err:      errors.New("collector exited before becoming ready (exit status 1): listen tcp 192.0.2.1:40451: bind: address already in use"),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "conflicting_loopback_sibling_host_does_not_retry",
			err:      errors.New("collector exited before becoming ready (exit status 1): listen tcp 127.0.0.2:40451: bind: address already in use"),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "conflicting_hostname_does_not_retry",
			err:      errors.New("collector exited before becoming ready (exit status 1): listen tcp example.com:40451: bind: address already in use"),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "json_msg_listen_separate_error_bind_does_not_retry",
			err:      errors.New(`collector exited before becoming ready (exit status 1): {"level":"error","msg":"listen tcp 127.0.0.1:40451: starting","error":"bind: address already in use"}`),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "logfmt_msg_listen_separate_error_bind_does_not_retry",
			err:      errors.New(`collector exited before becoming ready (exit status 1): msg="listen tcp 127.0.0.1:40451: starting" error="bind: address already in use"`),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "json_escaped_nested_msg_listen_separate_error_bind_does_not_retry",
			err:      errors.New(`collector exited before becoming ready (exit status 1): {"error":"{\"msg\":\"listen tcp 127.0.0.1:40451: starting\",\"error\":\"bind: address already in use\"}"}`),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "logfmt_permission_denied_separate_err_bind_does_not_retry",
			err:      errors.New(`collector exited before becoming ready (exit status 1): msg="listen tcp 127.0.0.1:40451: permission denied" err="bind: address already in use"`),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "semicolon_separated_permission_denied_then_bare_bind_does_not_retry",
			err:      errors.New("collector exited before becoming ready (exit status 1): listen tcp 127.0.0.1:40451: bind: permission denied; bind: address already in use"),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "json_reserved_endpoint_with_unrelated_bind_error_does_not_retry",
			err:      errors.New(`collector exited before becoming ready (exit status 1): {"endpoint":"127.0.0.1:40451","error":"listen tcp 127.0.0.1:4317: bind: address already in use"}`),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "json_reserved_endpoint_with_bare_bind_error_does_not_retry",
			err:      errors.New(`collector exited before becoming ready (exit status 1): {"endpoint":"127.0.0.1:40451","error":"bind: address already in use"}`),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "json_listen_token_in_separate_endpoint_field_does_not_retry",
			err:      errors.New(`collector exited before becoming ready (exit status 1): {"endpoint":"listen tcp 127.0.0.1:40451","error":"bind: address already in use"}`),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "outer_bind_to_address_reserved_inner_listen_unrelated_does_not_retry",
			err:      errors.New("collector exited before becoming ready (exit status 1): Error: failed to start extensions: failed to bind to address 127.0.0.1:40451: listen tcp 127.0.0.1:4317: bind: address already in use"),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "windows_wsa_conflicting_explicit_host_does_not_retry",
			err:      errors.New("collector exited before becoming ready (exit status 1): listen tcp 192.0.2.1:40451: bind: Only one usage of each socket address (protocol/network address/port) is normally permitted"),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "windows_wsa_json_reserved_endpoint_unrelated_error_does_not_retry",
			err:      errors.New(`collector exited before becoming ready (exit status 1): {"endpoint":"127.0.0.1:40451","error":"listen tcp 127.0.0.1:4317: bind: Only one usage of each socket address (protocol/network address/port) is normally permitted"}`),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "earlier_non_eaddrinuse_clause_semicolon_unrelated_bind_does_not_retry",
			err:      errors.New("collector exited before becoming ready (exit status 1): listen tcp 127.0.0.1:40451: bind: permission denied; listen tcp 127.0.0.1:4317: bind: address already in use"),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "unrelated_port_does_not_retry",
			err:      errors.New("collector exited before becoming ready (exit status 1): listen tcp 127.0.0.1:4317: bind: address already in use"),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "port_prefix_substring_does_not_match",
			err:      errors.New("collector exited before becoming ready (exit status 1): listen tcp 127.0.0.1:40451: bind: address already in use"),
			reserved: []string{"127.0.0.1:4045"},
			want:     false,
		},
		{
			name:     "readiness_timeout_does_not_retry",
			err:      errors.New("timed out after 20s waiting for collector readiness on 127.0.0.1:39055: listen tcp 127.0.0.1:40451: bind: address already in use"),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "readiness_timeout_with_spoofed_prefix_in_diag_does_not_retry",
			err:      errors.New("timed out after 20s waiting for collector readiness on 127.0.0.1:39055: collector exited before becoming ready: listen tcp 127.0.0.1:40451: bind: address already in use"),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "non_bind_startup_failure_does_not_retry",
			err:      errors.New("collector exited before becoming ready (exit status 1): Error: cannot start pipelines: failed to resolve authenticator"),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "info_endpoint_before_non_bind_error",
			err:      errors.New("collector exited before becoming ready (exit status 1): 2026-12-13T00:00:00.000Z\tinfo\thealthcheckextension\tStarting healthcheck extension\t{\"Endpoint\": \"127.0.0.1:40451\"}\nError: cannot start pipelines: failed to resolve authenticator"),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "cross_line_info_endpoint_and_unrelated_bind_error",
			err:      errors.New("collector exited before becoming ready (exit status 1): 2026-12-13T00:00:00.000Z\tinfo\thealthcheckextension\tStarting healthcheck extension\t{\"Endpoint\": \"127.0.0.1:40451\"}\nError: failed to start receivers: listen tcp 127.0.0.1:8888: bind: address already in use"),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "within_512_byte_lookback_matches",
			err:      errors.New("collector exited before becoming ready (exit status 1): listen tcp 127.0.0.1:40451: " + strings.Repeat("x", maxBindClauseLookbackBytes-len("listen tcp 127.0.0.1:40451: ")) + "address already in use"),
			reserved: reserved,
			want:     true,
		},
		{
			name:     "beyond_512_byte_lookback_does_not_retry",
			err:      errors.New("collector exited before becoming ready (exit status 1): listen tcp 127.0.0.1:40451: " + strings.Repeat("x", maxBindClauseLookbackBytes) + " address already in use"),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "closed_attr_quote_before_unquoted_bind_does_not_retry",
			err:      errors.New(`collector exited before becoming ready (exit status 1): msg="listen tcp 127.0.0.1:40451: starting" bind: address already in use`),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "open_attr_quote_excludes_outer_listen_clause",
			err:      errors.New(`collector exited before becoming ready (exit status 1): listen tcp 127.0.0.1:40451: note="bind: address already in use"`),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "posix_followed_by_windows_bind_clause_matches",
			err:      errors.New("collector exited before becoming ready (exit status 1): listen tcp 127.0.0.1:4317: bind: address already in use; listen tcp 127.0.0.1:40451: bind: Only one usage of each socket address (protocol/network address/port) is normally permitted"),
			reserved: reserved,
			want:     true,
		},
		{
			name:     "windows_followed_by_posix_bind_clause_matches",
			err:      errors.New("collector exited before becoming ready (exit status 1): listen tcp 127.0.0.1:4317: bind: Only one usage of each socket address (protocol/network address/port) is normally permitted; listen tcp 127.0.0.1:40451: bind: address already in use"),
			reserved: reserved,
			want:     true,
		},
		{
			name:     "windows_reserved_clause_before_posix_unrelated_matches",
			err:      errors.New("collector exited before becoming ready (exit status 1): listen tcp 127.0.0.1:40451: bind: Only one usage of each socket address (normally permitted); listen tcp 127.0.0.1:4317: bind: address already in use"),
			reserved: reserved,
			want:     true,
		},
		{
			name:     "posix_reserved_clause_before_windows_unrelated_matches",
			err:      errors.New("collector exited before becoming ready (exit status 1): listen tcp 127.0.0.1:40451: bind: address already in use; listen tcp 127.0.0.1:4317: bind: Only one usage of each socket address (normally permitted)"),
			reserved: reserved,
			want:     true,
		},
		{
			name:     "within_literal_400_byte_lookback_matches",
			err:      errors.New("collector exited before becoming ready (exit status 1): listen tcp 127.0.0.1:40451: " + strings.Repeat("x", 400) + " address already in use"),
			reserved: reserved,
			want:     true,
		},
		{
			name:     "beyond_literal_600_byte_lookback_does_not_retry",
			err:      errors.New("collector exited before becoming ready (exit status 1): listen tcp 127.0.0.1:40451: " + strings.Repeat("x", 600) + " address already in use"),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "quoted_phrase_followed_by_bare_phrase_does_not_retry",
			err:      errors.New(`collector exited before becoming ready (exit status 1): listen tcp 127.0.0.1:40451: note "bind: address already in use" and address already in use`),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "quoted_comma_inside_msg_does_not_reset_quote",
			err:      errors.New(`collector exited before becoming ready (exit status 1): msg="starting, listen tcp 127.0.0.1:40451: ready" error="bind: address already in use"`),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "quoted_semicolon_inside_msg_does_not_reset_quote",
			err:      errors.New(`collector exited before becoming ready (exit status 1): msg="starting; listen tcp 127.0.0.1:40451: ready" error="bind: address already in use"`),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "quoted_open_brace_inside_msg_does_not_reset_quote",
			err:      errors.New(`collector exited before becoming ready (exit status 1): msg="starting {listen tcp 127.0.0.1:40451: ready" error="bind: address already in use"`),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "quoted_braces_inside_msg_does_not_reset_quote",
			err:      errors.New(`collector exited before becoming ready (exit status 1): msg="starting {listen tcp 127.0.0.1:40451: ready}" error="bind: address already in use"`),
			reserved: reserved,
			want:     false,
		},
		{
			name:     "unquoted_comma_before_real_bind_clause_matches",
			err:      errors.New(`collector exited before becoming ready (exit status 1): msg="starting", listen tcp 127.0.0.1:40451: bind: address already in use`),
			reserved: reserved,
			want:     true,
		},
		{
			name:     "quoted_braces_before_bind_in_same_error_matches",
			err:      errors.New(`collector exited before becoming ready (exit status 1): error="listen tcp 127.0.0.1:40451: failed {port busy} bind: address already in use"`),
			reserved: reserved,
			want:     true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := isCollectorStartupPortBindErr(tc.err, tc.reserved); got != tc.want {
				t.Fatalf("isCollectorStartupPortBindErr(%v, %v) = %v, want %v", tc.err, tc.reserved, got, tc.want)
			}
		})
	}
}

func TestIsCollectorStartupPortBindTextLinearTimeBudget(t *testing.T) {
	t.Parallel()
	const (
		maxBytesPerInput = 4
		maxScalingRatio  = 4.2
		maxHangWallTime  = 5 * time.Second
	)
	smallPOSIX := strings.Repeat("address already in use ", 4000)
	largePOSIX := strings.Repeat("address already in use ", 16000)
	smallWin := strings.Repeat("Only one usage of each socket address ", 2500)
	largeWin := strings.Repeat("Only one usage of each socket address ", 10000)

	cases := []struct {
		name      string
		smallText string
		largeText string
		reserved  []string
		want      bool
	}{
		{
			name:      "dense_unrelated_bind_phrases_without_clause",
			smallText: smallPOSIX,
			largeText: largePOSIX,
			reserved:  []string{"127.0.0.1:40451"},
			want:      false,
		},
		{
			name:      "dense_unrelated_phrases_followed_by_matching_clause",
			smallText: smallPOSIX + "listen tcp 127.0.0.1:40451: bind: address already in use",
			largeText: largePOSIX + "listen tcp 127.0.0.1:40451: bind: address already in use",
			reserved:  []string{"127.0.0.1:40451"},
			want:      true,
		},
		{
			name:      "dense_windows_unrelated_phrases_without_clause",
			smallText: smallWin,
			largeText: largeWin,
			reserved:  []string{"127.0.0.1:40451"},
			want:      false,
		},
		{
			name:      "dense_windows_unrelated_phrases_followed_by_posix_clause",
			smallText: smallWin + "listen tcp 127.0.0.1:40451: bind: address already in use",
			largeText: largeWin + "listen tcp 127.0.0.1:40451: bind: address already in use",
			reserved:  []string{"127.0.0.1:40451"},
			want:      true,
		},
		{
			name:      "dense_posix_unrelated_phrases_followed_by_windows_clause",
			smallText: smallPOSIX + "listen tcp 127.0.0.1:40451: bind: Only one usage of each socket address (protocol/network address/port) is normally permitted",
			largeText: largePOSIX + "listen tcp 127.0.0.1:40451: bind: Only one usage of each socket address (protocol/network address/port) is normally permitted",
			reserved:  []string{"127.0.0.1:40451"},
			want:      true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			gotSmall, inspectedSmall := isCollectorStartupPortBindTextCounted(tc.smallText, tc.reserved)
			if gotSmall != tc.want {
				t.Fatalf("small isCollectorStartupPortBindTextCounted(len=%d) = %v, want %v", len(tc.smallText), gotSmall, tc.want)
			}
			lStart := time.Now()
			gotLarge, inspectedLarge := isCollectorStartupPortBindTextCounted(tc.largeText, tc.reserved)
			largeElapsed := time.Since(lStart)
			if gotLarge != tc.want {
				t.Fatalf("large isCollectorStartupPortBindTextCounted(len=%d) = %v, want %v", len(tc.largeText), gotLarge, tc.want)
			}
			if inspectedLarge > maxBytesPerInput*len(tc.largeText) {
				t.Fatalf("inspectedLarge = %d > %d*%d (%d), want O(n)", inspectedLarge, maxBytesPerInput, len(tc.largeText), maxBytesPerInput*len(tc.largeText))
			}
			if inspectedSmall <= 0 {
				t.Fatalf("inspectedSmall = %d, want > 0", inspectedSmall)
			}
			ratio := float64(inspectedLarge) / float64(inspectedSmall)
			if ratio > maxScalingRatio {
				t.Fatalf("4n/n byte-inspection ratio = %.2fx (small=%d large=%d) > %.1fx, want O(n)", ratio, inspectedSmall, inspectedLarge, maxScalingRatio)
			}
			if testing.CoverMode() == "" && largeElapsed > maxHangWallTime {
				t.Fatalf("4n wall-clock elapsed %s > %s (len=%d)", largeElapsed, maxHangWallTime, len(tc.largeText))
			}
		})
	}
}

func TestSeparateStdoutStderrDiagBuffersTypedNilDiagSourceIsSafe(t *testing.T) {
	t.Parallel()
	var nilBuf *diagredact.BoundedDiagBuffer
	var nilCombined *diagredact.CombinedCollectorDiag
	if got := formatCollectorExitErr("collector exited", errors.New("exit status 1"), nilBuf).Error(); !strings.Contains(got, "collector exited") {
		t.Fatalf("formatCollectorExitErr(nilBuf) = %q, want prefix", got)
	}
	if got := formatCollectorExitErr("collector exited", errors.New("exit status 1"), nilCombined).Error(); !strings.Contains(got, "collector exited") {
		t.Fatalf("formatCollectorExitErr(nilCombined) = %q, want prefix", got)
	}
}

func TestIndexFoldASCIICountedCountsInnerComparisons(t *testing.T) {
	t.Parallel()
	haystack := strings.Repeat("a", 10000)
	needle := "aaaaaaaaaab"
	idx, comparisons := indexFoldASCIICounted(haystack, needle)
	if idx != -1 {
		t.Fatalf("indexFoldASCIICounted(...) idx = %d, want -1", idx)
	}
	wantComparisons := (len(haystack) - len(needle) + 1) * len(needle)
	if comparisons != wantComparisons {
		t.Fatalf("indexFoldASCIICounted(...) comparisons = %d, want %d", comparisons, wantComparisons)
	}
}

func TestSeparateStdoutStderrDiagBuffersCrossStreamLauncherRedaction(t *testing.T) {
	baseYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
    path: /readyz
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

	cases := []struct {
		name     string
		mode     string
		wantSubs []string
		forbid   []string
	}{
		{
			name:     "splits_bearer_token_across_stdout_and_stderr",
			mode:     "exit1_split_bearer_across_streams",
			wantSubs: []string{"[REDACTED]", "Error: bearer split failure"},
			forbid:   []string{"ya29." + "cross_stream_bearer_secret_987654"},
		},
		{
			name:     "splits_pem_block_across_stdout_and_stderr",
			mode:     "exit1_split_pem_across_streams",
			wantSubs: []string{"[REDACTED_PRIVATE_KEY]", "Error: pem split failure"},
			forbid:   []string{"CROSS_STREAM_PEM_BODY", "END PRIVATE KEY"},
		},
		{
			name:     "benign_single_token_stderr_preserved_without_opener",
			mode:     "exit1_split_benign_stderr_token",
			wantSubs: []string{"retryable_startup_status_token", "Error: benign failure"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bin := configureCollectorHelperEnv(t, tc.mode)
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			_, err := startCollectorWithLoopbackRetryWithMaxAttempts(ctx, collectorLaunchSpec{
				collectorBin:    bin,
				collectorBinArg: bin,
				rawYAML:         []byte(baseYAML),
				cfg:             cfg,
				signal:          "logs",
			}, 1)
			if err == nil {
				t.Fatal("startCollectorWithLoopbackRetryWithMaxAttempts() err = nil, want non-nil")
			}
			msg := err.Error()
			for _, bad := range tc.forbid {
				if strings.Contains(msg, bad) {
					t.Fatalf("launcher error leaked %q: %v", bad, err)
				}
			}
			for _, want := range tc.wantSubs {
				if !strings.Contains(msg, want) {
					t.Fatalf("launcher error missing %q: %v", want, err)
				}
			}
		})
	}
}

// TestCollectorLauncherRedactsADCFileSecretsWhateverItsName starts a collector
// that inherits GOOGLE_APPLICATION_CREDENTIALS naming a file without a .json
// suffix and fails with the file's token endpoint on stderr. The launcher must
// read that file and redact the endpoint from the startup error.
func TestCollectorLauncherRedactsADCFileSecretsWhateverItsName(t *testing.T) {
	baseYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
    path: /readyz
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
	keyJSON, err := json.Marshal(map[string]string{
		"type":           "gdch_service_account",
		"format_version": "1",
		"project":        "launcher-adc-proj",
		"name":           "launcher-adc-sa",
		"private_key_id": "launcher-adc-key-id",
		"private_key":    "-----BEGIN PRIVATE KEY-----\nLAUNCHERADCKEY\n-----END PRIVATE KEY-----\n",
		"ca_cert_path":   "/etc/gdch/launcher-adc-ca.pem",
		"token_uri":      fakeCollectorADCTokenURI,
	})
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	adcPath := filepath.Join(t.TempDir(), "credentials")
	if err := os.WriteFile(adcPath, keyJSON, 0o600); err != nil {
		t.Fatalf("os.WriteFile: %v", err)
	}
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", adcPath)

	bin := configureCollectorHelperEnv(t, "exit1_echo_adc_token_uri")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	_, err = startCollectorWithLoopbackRetryWithMaxAttempts(ctx, collectorLaunchSpec{
		collectorBin:    bin,
		collectorBinArg: bin,
		rawYAML:         []byte(baseYAML),
		cfg:             cfg,
		signal:          "logs",
	}, 1)
	if err == nil {
		t.Fatal("startCollectorWithLoopbackRetryWithMaxAttempts() err = nil, want non-nil")
	}
	msg := err.Error()
	if strings.Contains(msg, "launcher-adc-secret-4242") {
		t.Fatalf("launcher error leaked the ADC token_uri: %v", err)
	}
	for _, want := range []string{"[REDACTED]", "Error: adc token failure"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("launcher error missing %q: %v", want, err)
		}
	}
}

func TestCollectorPortBindLatch(t *testing.T) {
	t.Parallel()
	reserved := []string{"127.0.0.1:4317", "127.0.0.1:40451"}

	t.Run("early_bind_collision_followed_by_70kb_cleanup_matches", func(t *testing.T) {
		t.Parallel()
		latch := newCollectorPortBindLatch(reserved)
		if _, err := latch.Write([]byte("listen tcp 127.0.0.1:4317: bind: address already in use\n")); err != nil {
			t.Fatalf("Write(bind): %v", err)
		}
		cleanup := strings.Repeat("2026-12-14T00:00:00.000Z\tinfo\tservice\tcleanup shutdown log line\n", 1200)
		if len(cleanup) <= 70*1024 {
			t.Fatalf("precondition: len(cleanup) = %d, want > 70 KiB", len(cleanup))
		}
		if _, err := latch.Write([]byte(cleanup)); err != nil {
			t.Fatalf("Write(cleanup): %v", err)
		}
		if !latch.Matched() {
			t.Fatal("Matched() = false after >70 KB cleanup, want true")
		}
	})

	t.Run("preserves_trailing_bind_error_after_64kb_padding", func(t *testing.T) {
		t.Parallel()
		latch := newCollectorPortBindLatch([]string{"127.0.0.1:40451"})
		padding := strings.Repeat("2026-12-13T00:00:00.000Z\tinfo\tservice\tverbose startup log entry\n", 1400)
		if _, err := latch.Write([]byte(padding)); err != nil {
			t.Fatalf("Write(padding): %v", err)
		}
		finalErr := "Error: failed to start extensions: listen tcp 127.0.0.1:40451: bind: address already in use\n"
		if _, err := latch.Write([]byte(finalErr)); err != nil {
			t.Fatalf("Write(finalErr): %v", err)
		}
		if !latch.Matched() {
			t.Fatal("Matched() = false after 64 KiB padding, want true")
		}
	})

	t.Run("split_across_write_chunks_matches", func(t *testing.T) {
		t.Parallel()
		latch := newCollectorPortBindLatch(reserved)
		for _, chunk := range []string{"listen tcp 127.0.0.1:431", "7: bind: address already in use\n"} {
			if _, err := latch.Write([]byte(chunk)); err != nil {
				t.Fatalf("Write(%q): %v", chunk, err)
			}
		}
		if !latch.Matched() {
			t.Fatal("Matched() = false across split Write chunks, want true")
		}
	})

	t.Run("matched_before_close_latches_non_newline_fragment", func(t *testing.T) {
		t.Parallel()
		latch := newCollectorPortBindLatch(reserved)
		if _, err := latch.Write([]byte("listen tcp 127.0.0.1:40451: bind: address already in use")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if !latch.Matched() {
			t.Fatal("Matched() = false before Close() on non-newline fragment, want true")
		}
	})

	t.Run("close_before_matched_latches_non_newline_fragment", func(t *testing.T) {
		t.Parallel()
		latch := newCollectorPortBindLatch(reserved)
		if _, err := latch.Write([]byte("listen tcp 127.0.0.1:40451: bind: address already in use")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := latch.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if !latch.Matched() {
			t.Fatal("Matched() = false when Close() runs before Matched(), want true")
		}
	})

	t.Run("exact_max_line_bytes_vs_plus_one_boundary", func(t *testing.T) {
		t.Parallel()
		const maxLine = 3072
		quoteGuardPrefix := `msg="start `
		quoteGuardSuffix := ` listen tcp 127.0.0.1:4317: ok" error="bind: address already in use"`
		padLen := maxLine - len(quoteGuardPrefix) - len(quoteGuardSuffix)
		exactLine := quoteGuardPrefix + strings.Repeat("a", padLen) + quoteGuardSuffix
		if len(exactLine) != maxLine {
			t.Fatalf("precondition: len(exactLine) = %d, want %d", len(exactLine), maxLine)
		}

		exactLatch := newCollectorPortBindLatch(reserved)
		exactLatch.maxLineBytes = maxLine
		if _, err := exactLatch.Write([]byte(exactLine)); err != nil {
			t.Fatalf("Write(exact): %v", err)
		}
		if exactLatch.droppingLine || exactLatch.pending.Len() != maxLine {
			t.Fatalf("at maxLine: droppingLine=%v pending=%d, want false/%d", exactLatch.droppingLine, exactLatch.pending.Len(), maxLine)
		}
		if exactLatch.Matched() {
			t.Fatal("Matched() = true for exact maxLine quoted false positive, want false")
		}

		overLatch := newCollectorPortBindLatch(reserved)
		overLatch.maxLineBytes = maxLine
		if _, err := overLatch.Write([]byte(strings.Repeat("x", maxLine+1))); err != nil {
			t.Fatalf("Write(over): %v", err)
		}
		if !overLatch.droppingLine || overLatch.pending.Len() != 0 {
			t.Fatalf("at maxLine+1: droppingLine=%v pending=%d, want true/0", overLatch.droppingLine, overLatch.pending.Len())
		}
		if _, err := overLatch.Write([]byte("\n" + exactLine[:2500])); err != nil {
			t.Fatalf("Write(follow-up prefix): %v", err)
		}
		if overLatch.droppingLine || overLatch.pending.Len() != 2500 {
			t.Fatalf("after newline: droppingLine=%v pending=%d, want false/2500", overLatch.droppingLine, overLatch.pending.Len())
		}
		if _, err := overLatch.Write([]byte(exactLine[2500:] + "\n")); err != nil {
			t.Fatalf("Write(follow-up suffix): %v", err)
		}
		if overLatch.Matched() {
			t.Fatal("Matched() = true on follow-up quoted line after overlong reset, want false")
		}
		if _, err := overLatch.Write([]byte("listen tcp 127.0.0.1:4317: bind: address already in use\n")); err != nil {
			t.Fatalf("Write(next): %v", err)
		}
		if !overLatch.Matched() {
			t.Fatal("Matched() = false after follow-up bind line, want true")
		}
	})

	t.Run("overlong_padded_quoted_non_bind_clause_does_not_match", func(t *testing.T) {
		t.Parallel()
		latch := newCollectorPortBindLatch(reserved)
		line := `msg="` + strings.Repeat("x", 300000) + ` listen tcp 127.0.0.1:4317: ok" error="bind: address already in use"` + "\n"
		if _, err := latch.Write([]byte(line)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if latch.Matched() {
			t.Fatal("Matched() = true for >256 KiB quoted non-bind clause, want false")
		}
	})

	t.Run("overlong_padded_quoted_prefix_before_unquoted_bind_matches", func(t *testing.T) {
		t.Parallel()
		latch := newCollectorPortBindLatch(reserved)
		line := `msg="foo ` + strings.Repeat("x", 300000) +
			`" listen tcp 127.0.0.1:4317: note "x" bind: address already in use` + "\n"
		if _, err := latch.Write([]byte(line)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if !latch.Matched() {
			t.Fatal("Matched() = false for unquoted bind after >256 KiB quoted prefix, want true")
		}
	})

	t.Run("overlong_cr_progress_segments_reset_across_cr", func(t *testing.T) {
		t.Parallel()
		latch := newCollectorPortBindLatch(reserved)
		line := strings.Repeat("progress\r", 40000) +
			"listen tcp 127.0.0.1:4317: ok\rError: unrelated socket: bind: address already in use\r"
		if _, err := latch.Write([]byte(line)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := latch.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if latch.Matched() {
			t.Fatal("Matched() = true across CR segment reset, want false")
		}
	})

	t.Run("one_mib_empty_cr_stays_fast_and_resumes", func(t *testing.T) {
		t.Parallel()
		latch := newCollectorPortBindLatch(reserved)
		crBurst := strings.Repeat("\r", 1024*1024)
		if _, err := latch.Write([]byte(crBurst)); err != nil {
			t.Fatalf("Write(1MiB CR): %v", err)
		}
		if latch.overlongFeedSteps != 1 {
			t.Fatalf("overlongFeedSteps = %d for 1 MiB CR burst, want 1 (O(N) contiguous CR skip)", latch.overlongFeedSteps)
		}
		if _, err := latch.Write([]byte("listen tcp 127.0.0.1:4317: bind: address already in use\n")); err != nil {
			t.Fatalf("Write(bind): %v", err)
		}
		if !latch.Matched() {
			t.Fatal("Matched() = false after 1 MiB CR burst, want true")
		}
	})

	t.Run("overlong_bind_followed_by_3000_bytes_across_512b_and_32kb_writes", func(t *testing.T) {
		t.Parallel()
		line := strings.Repeat("x", 300000) +
			" listen tcp 127.0.0.1:4317: bind: address already in use " +
			strings.Repeat("y", 3000) + "\n"
		for _, chunkSize := range []int{512, 32 * 1024} {
			latch := newCollectorPortBindLatch(reserved)
			for off := 0; off < len(line); off += chunkSize {
				end := min(off+chunkSize, len(line))
				if _, err := latch.Write([]byte(line[off:end])); err != nil {
					t.Fatalf("chunkSize=%d Write: %v", chunkSize, err)
				}
			}
			if !latch.Matched() {
				t.Fatalf("chunkSize=%d Matched() = false, want true", chunkSize)
			}
		}
	})

	t.Run("overlong_cr_clause_straddling_step_before_1kb_cr_padding", func(t *testing.T) {
		t.Parallel()
		latch := newCollectorPortBindLatch(reserved)
		if _, err := latch.Write([]byte(strings.Repeat("x", 300000))); err != nil {
			t.Fatalf("Write(prefix): %v", err)
		}
		tail := strings.Repeat("z", 480) + "listen tcp 127.0.0.1:4317: bind: address already in use\r" +
			strings.Repeat("progress\r", 200)
		if _, err := latch.Write([]byte(tail)); err != nil {
			t.Fatalf("Write(tail): %v", err)
		}
		if !latch.Matched() {
			t.Fatal("Matched() = false on straddling CR clause before >1 KiB CR padding, want true")
		}
	})

	t.Run("overlong_300kb_unterminated_bind_clause_latches_on_close", func(t *testing.T) {
		t.Parallel()
		latch := newCollectorPortBindLatch(reserved)
		line := strings.Repeat("x", 300000) + " listen tcp 127.0.0.1:4317: bind: address already in use"
		if _, err := latch.Write([]byte(line)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := latch.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if !latch.Matched() {
			t.Fatal("Matched() = false after Close() on unterminated >300 KB bind clause, want true")
		}
	})

	t.Run("pending_early_bind_clause_then_256kb_write_without_newline", func(t *testing.T) {
		t.Parallel()
		latch := newCollectorPortBindLatch(reserved)
		early := "listen tcp 127.0.0.1:4317: bind: address already in use " + strings.Repeat("a", 2048)
		if _, err := latch.Write([]byte(early)); err != nil {
			t.Fatalf("Write(early): %v", err)
		}
		if _, err := latch.Write([]byte(strings.Repeat("b", diagredact.MaxPendingDiagLineBytes+4096))); err != nil {
			t.Fatalf("Write(over): %v", err)
		}
		if !latch.Matched() {
			t.Fatal("Matched() = false when early bind in pending precedes >256 KiB write, want true")
		}
	})

	t.Run("bind_clause_split_across_pending_overflow_seam", func(t *testing.T) {
		t.Parallel()
		const maxLine = 256
		prefix := strings.Repeat("p", maxLine-len("listen tcp 127.0.0.1:431")) + "listen tcp 127.0.0.1:431"
		for _, withNL := range []bool{true, false} {
			latch := newCollectorPortBindLatch(reserved)
			latch.maxLineBytes = maxLine
			if _, err := latch.Write([]byte(prefix)); err != nil {
				t.Fatalf("Write(prefix): %v", err)
			}
			suffix := "7: bind: address already in use " + strings.Repeat("y", 3000)
			if withNL {
				suffix += "\n"
			}
			if _, err := latch.Write([]byte(suffix)); err != nil {
				t.Fatalf("Write(suffix): %v", err)
			}
			if !withNL {
				_ = latch.Close()
			}
			if !latch.Matched() {
				t.Fatalf("withNL=%v Matched() = false across pending/overflow seam, want true", withNL)
			}
		}
	})

	t.Run("overlong_256kb_line_ending_in_bind_error_matches", func(t *testing.T) {
		t.Parallel()
		latch := newCollectorPortBindLatch(reserved)
		line := strings.Repeat("x", diagredact.MaxPendingDiagLineBytes+4096) +
			" listen tcp 127.0.0.1:4317: bind: address already in use\n"
		if _, err := latch.Write([]byte(line)); err != nil {
			t.Fatalf("Write(overlong bind): %v", err)
		}
		if !latch.Matched() {
			t.Fatal("Matched() = false for >256 KiB line ending in bind error, want true")
		}
	})

	t.Run("overlong_256kb_cr_only_line_ending_in_bind_error_matches", func(t *testing.T) {
		t.Parallel()
		latch := newCollectorPortBindLatch(reserved)
		line := strings.Repeat("progress\r", 40000) +
			"listen tcp 127.0.0.1:4317: bind: address already in use\r"
		if len(line) <= diagredact.MaxPendingDiagLineBytes {
			t.Fatalf("precondition: len(line) = %d, want > %d", len(line), diagredact.MaxPendingDiagLineBytes)
		}
		if _, err := latch.Write([]byte(line)); err != nil {
			t.Fatalf("Write(cr-only overlong): %v", err)
		}
		if err := latch.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if !latch.Matched() {
			t.Fatal("Matched() = false for >256 KiB CR-only line ending in bind error, want true")
		}
	})

	t.Run("overlong_pending_cr_tail_exceeding_window_before_overflow_matches", func(t *testing.T) {
		t.Parallel()
		bind := "listen tcp 127.0.0.1:4317: bind: address already in use "
		payload := strings.Repeat("x", 230000) + "\r" + bind + strings.Repeat("a", 20000) +
			strings.Repeat("b", 20000) + "\n"
		for _, chunkSize := range []int{len(payload), 32 * 1024, 4 * 1024} {
			latch := newCollectorPortBindLatch(reserved)
			for off := 0; off < len(payload); off += chunkSize {
				end := min(off+chunkSize, len(payload))
				if _, err := latch.Write([]byte(payload[off:end])); err != nil {
					t.Fatalf("chunkSize=%d Write: %v", chunkSize, err)
				}
			}
			if !latch.Matched() {
				t.Fatalf("chunkSize=%d Matched() = false for pendingTail > 2 KiB after lastCR, want true", chunkSize)
			}
		}
	})

	t.Run("overlong_pending_cr_tail_short_prefix_before_large_overflow_matches", func(t *testing.T) {
		t.Parallel()
		bind := "listen tcp 127.0.0.1:4317: bind: address already in use"
		latch := newCollectorPortBindLatch(reserved)
		if _, err := latch.Write([]byte(strings.Repeat("x", 1000) + "\r" + bind + " " + strings.Repeat("y", 5000))); err != nil {
			t.Fatalf("Write(first): %v", err)
		}
		if _, err := latch.Write([]byte(strings.Repeat("w", 300000) + "\n")); err != nil {
			t.Fatalf("Write(second): %v", err)
		}
		if !latch.Matched() {
			t.Fatal("Matched() = false for short-prefix CR tail before large overflow, want true")
		}
	})

	t.Run("overlong_pending_before_cr_then_large_overflow_matches", func(t *testing.T) {
		t.Parallel()
		bind := "listen tcp 127.0.0.1:4317: bind: address already in use"
		for _, withNL := range []bool{true, false} {
			latch := newCollectorPortBindLatch(reserved)
			part1 := strings.Repeat("x", 1000) + " " + bind + " " + strings.Repeat("y", 2000) + "\r" + strings.Repeat("z", 3000)
			if _, err := latch.Write([]byte(part1)); err != nil {
				t.Fatalf("withNL=%v Write(1): %v", withNL, err)
			}
			part2 := strings.Repeat("w", 300000)
			if withNL {
				part2 += "\n"
			}
			if _, err := latch.Write([]byte(part2)); err != nil {
				t.Fatalf("withNL=%v Write(2): %v", withNL, err)
			}
			if !withNL {
				_ = latch.Close()
			}
			if !latch.Matched() {
				t.Fatalf("withNL=%v Matched() = false for pending clause before CR + overflow, want true", withNL)
			}
		}
	})

	t.Run("overlong_single_write_cr_search_scales_linearly", func(t *testing.T) {
		t.Parallel()
		runBytes := func(n int) (int, int64) {
			payload := []byte(strings.Repeat("x", n))
			latch := newCollectorPortBindLatch(reserved)
			if _, err := latch.Write(payload); err != nil {
				t.Fatalf("Write(%d): %v", n, err)
			}
			_ = latch.Close()
			if latch.Matched() {
				t.Fatalf("Write(%d) unexpectedly matched plain 'x'", n)
			}
			return latch.overlongFeedSteps, latch.overlongCRScanBytes
		}
		const n1M = 1024 * 1024
		const n8M = 8 * 1024 * 1024
		steps1M, bytes1M := runBytes(n1M)
		steps8M, bytes8M := runBytes(n8M)
		const stepMax = 512
		if steps1M <= 0 || steps1M > n1M/stepMax+4 {
			t.Fatalf("1 MiB single write overlongFeedSteps = %d, want <= %d", steps1M, n1M/stepMax+4)
		}
		if steps8M != 8*steps1M {
			t.Fatalf("8 MiB single write overlongFeedSteps = %d, want 8 * steps1M (%d) for O(N) CR search", steps8M, 8*steps1M)
		}
		if bytes1M <= 0 || bytes1M > int64(n1M)+stepMax {
			t.Fatalf("1 MiB single write overlongCRScanBytes = %d, want in (0, %d] for O(N) CR search", bytes1M, n1M+stepMax)
		}
		if bytes8M != 8*bytes1M {
			t.Fatalf("8 MiB single write overlongCRScanBytes = %d, want 8 * bytes1M (%d) for O(N) CR search", bytes8M, 8*bytes1M)
		}
	})

	t.Run("large_pending_overflow_tracks_evicted_quote_state", func(t *testing.T) {
		t.Parallel()
		const maxLine = 3072
		negLatch := newCollectorPortBindLatch(reserved)
		negLatch.maxLineBytes = maxLine
		if _, err := negLatch.Write([]byte(`msg="` + strings.Repeat("x", 2500))); err != nil {
			t.Fatalf("Write(neg1): %v", err)
		}
		if _, err := negLatch.Write([]byte(strings.Repeat("y", 1000) + ` listen tcp 127.0.0.1:4317: ok" error="bind: address already in use"` + "\n")); err != nil {
			t.Fatalf("Write(neg2): %v", err)
		}
		if negLatch.Matched() {
			t.Fatal("Matched() = true for >2 KiB pending overflow quoted non-bind, want false")
		}

		posLatch := newCollectorPortBindLatch(reserved)
		posLatch.maxLineBytes = maxLine
		if _, err := posLatch.Write([]byte(`msg="` + strings.Repeat("x", 2500))); err != nil {
			t.Fatalf("Write(pos1): %v", err)
		}
		if _, err := posLatch.Write([]byte(strings.Repeat("y", 1000) + `" listen tcp 127.0.0.1:4317: note "x" bind: address already in use` + "\n")); err != nil {
			t.Fatalf("Write(pos2): %v", err)
		}
		if !posLatch.Matched() {
			t.Fatal("Matched() = false for >2 KiB pending overflow unquoted bind, want true")
		}
	})

	t.Run("overlong_evicted_escaped_quote_preserves_quote_parity", func(t *testing.T) {
		t.Parallel()
		posLatch := newCollectorPortBindLatch(reserved)
		posLine := `msg="foo \"` + strings.Repeat("x", 300000) +
			`" listen tcp 127.0.0.1:4317: note "x" bind: address already in use` + "\n"
		if _, err := posLatch.Write([]byte(posLine)); err != nil {
			t.Fatalf("Write(pos): %v", err)
		}
		if !posLatch.Matched() {
			t.Fatal("Matched() = false after evicted escaped quote, want true")
		}

		negLatch := newCollectorPortBindLatch(reserved)
		negLine := `msg="foo \"` + strings.Repeat("x", 300000) +
			` listen tcp 127.0.0.1:4317: ok" error="bind: address already in use"` + "\n"
		if _, err := negLatch.Write([]byte(negLine)); err != nil {
			t.Fatalf("Write(neg): %v", err)
		}
		if negLatch.Matched() {
			t.Fatal("Matched() = true after evicted escaped quote inside attr, want false")
		}
	})

	t.Run("overlong_512_byte_lookback_survives_step_window", func(t *testing.T) {
		t.Parallel()
		latch := newCollectorPortBindLatch(reserved)
		prefix := "listen tcp 127.0.0.1:4317: "
		pad := strings.Repeat("x", maxBindClauseLookbackBytes-len(prefix))
		// Align so a 512 B scan runs 1 B before the phrase ends,
		// leaving 535 + 511 = 1046 B before the next scan (> 1024 B).
		clauseNoLast := " " + prefix + pad + "address already in us"
		fillLen := diagredact.MaxPendingDiagLineBytes + 38400 - len(clauseNoLast)%512
		line := strings.Repeat("p", fillLen) + clauseNoLast + "e " +
			strings.Repeat("y", 1000) + "\n"
		if _, err := latch.Write([]byte(line)); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if !latch.Matched() {
			t.Fatal("Matched() = false for 512-byte lookback clause before 1000 trailing bytes, want true")
		}
	})

	t.Run("unrelated_port_with_70kb_cleanup_does_not_match", func(t *testing.T) {
		t.Parallel()
		latch := newCollectorPortBindLatch([]string{"127.0.0.1:40451"})
		if _, err := latch.Write([]byte("listen tcp 127.0.0.1:4317: bind: address already in use\n")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if _, err := latch.Write([]byte(strings.Repeat("cleanup line\n", 6000))); err != nil {
			t.Fatalf("Write(cleanup): %v", err)
		}
		if latch.Matched() {
			t.Fatal("Matched() = true for unrelated port, want false")
		}
	})
}

func TestShouldRetryCollectorStartup(t *testing.T) {
	t.Parallel()
	reserved := []string{"127.0.0.1:40451"}
	earlyExitErr := errors.New("collector exited before becoming ready (exit status 1): failed")
	timeoutErr := errors.New("timed out after 20s waiting for collector readiness on 127.0.0.1:39055: failed")
	matchingStderr := "Error: listen tcp 127.0.0.1:40451: bind: address already in use\n"

	cases := []struct {
		name       string
		ctxErr     error
		readyErr   error
		earlyExit  bool
		stderrTail string
		reserved   []string
		want       bool
	}{
		{
			name:       "early_exit_matching_bind_retries",
			ctxErr:     nil,
			readyErr:   earlyExitErr,
			earlyExit:  true,
			stderrTail: matchingStderr,
			reserved:   reserved,
			want:       true,
		},
		{
			name:       "non_early_exit_timeout_does_not_retry",
			ctxErr:     nil,
			readyErr:   timeoutErr,
			earlyExit:  false,
			stderrTail: matchingStderr,
			reserved:   reserved,
			want:       false,
		},
		{
			name:       "canceled_ctx_does_not_retry",
			ctxErr:     context.Canceled,
			readyErr:   earlyExitErr,
			earlyExit:  true,
			stderrTail: matchingStderr,
			reserved:   reserved,
			want:       false,
		},
		{
			name:       "nil_ready_err_does_not_retry",
			ctxErr:     nil,
			readyErr:   nil,
			earlyExit:  true,
			stderrTail: matchingStderr,
			reserved:   reserved,
			want:       false,
		},
		{
			name:       "unrelated_stderr_does_not_retry",
			ctxErr:     nil,
			readyErr:   earlyExitErr,
			earlyExit:  true,
			stderrTail: "Error: listen tcp 127.0.0.1:4317: bind: address already in use\n",
			reserved:   reserved,
			want:       false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			latch := newCollectorPortBindLatch(tc.reserved)
			if _, err := latch.Write([]byte(tc.stderrTail)); err != nil {
				t.Fatalf("latch.Write: %v", err)
			}
			_ = latch.Close()
			if got := shouldRetryCollectorStartupMatched(tc.ctxErr, tc.readyErr, tc.earlyExit, latch.Matched()); got != tc.want {
				t.Fatalf("shouldRetryCollectorStartupMatched(ctxErr=%v, readyErr=%v, earlyExit=%v, matched=%v) = %v, want %v",
					tc.ctxErr, tc.readyErr, tc.earlyExit, latch.Matched(), got, tc.want)
			}
		})
	}
}

func TestStartCollectorWithLoopbackRetryZeroMaxAttemptsReturnsError(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name       string
		cancelCtx  bool
		wantErrSub string
		wantIsErr  error
	}{
		{
			name:       "uncanceled_ctx_returns_explicit_exhausted_error",
			cancelCtx:  false,
			wantErrSub: "retries exhausted",
		},
		{
			name:      "canceled_ctx_returns_ctx_err",
			cancelCtx: true,
			wantIsErr: context.Canceled,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancel(t.Context())
			if tc.cancelCtx {
				cancel()
			} else {
				defer cancel()
			}
			proc, err := startCollectorWithLoopbackRetryWithMaxAttempts(ctx, collectorLaunchSpec{}, 0)
			if proc != nil {
				t.Fatalf("startCollectorWithLoopbackRetryWithMaxAttempts(cancel=%v, maxAttempts=0) proc = %v, want nil", tc.cancelCtx, proc)
			}
			if tc.wantIsErr != nil && !errors.Is(err, tc.wantIsErr) {
				t.Fatalf("startCollectorWithLoopbackRetryWithMaxAttempts(cancel=%v, maxAttempts=0) err = %v, want errors.Is(..., %v)", tc.cancelCtx, err, tc.wantIsErr)
			}
			if tc.wantErrSub != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErrSub)) {
				t.Fatalf("startCollectorWithLoopbackRetryWithMaxAttempts(cancel=%v, maxAttempts=0) err = %v, want non-nil error containing %q", tc.cancelCtx, err, tc.wantErrSub)
			}
		})
	}
}

func TestCollectorPortBindRetryInSubprocess(t *testing.T) {
	baseYAML := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
    path: /readyz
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
	cfgPath := filepath.Join(t.TempDir(), "retry-collector.yaml")
	if err := os.WriteFile(cfgPath, []byte(baseYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	type collideAttempt struct {
		endpoints [3]string
		outcome   string
		raw       string
	}
	readAttempts := func(t *testing.T, stateFile string) []collideAttempt {
		t.Helper()
		raw, err := os.ReadFile(stateFile)
		if err != nil {
			t.Fatalf("read collide state file: %v", err)
		}
		trimmed := strings.TrimSpace(string(raw))
		if trimmed == "" {
			return nil
		}
		lines := strings.Split(trimmed, "\n")
		out := make([]collideAttempt, 0, len(lines))
		for i, line := range lines {
			parts := strings.Split(line, "|")
			if len(parts) != 4 {
				t.Fatalf("attempt[%d] = %q, want 4 pipe-separated fields (hc|otlp|metrics|outcome)", i, line)
			}
			out = append(out, collideAttempt{
				endpoints: [3]string{parts[0], parts[1], parts[2]},
				outcome:   parts[3],
				raw:       line,
			})
		}
		return out
	}

	checkRecoveryAttempts := func(attempts []collideAttempt, wantScriptedFails int) (int, error) {
		var scriptedFails, realListenBindFails, startedCount int
		for i, a := range attempts {
			switch a.outcome {
			case "scripted_bind_fail":
				scriptedFails++
			case "real_listen_bind_fail":
				realListenBindFails++
			case "started":
				startedCount++
				if i != len(attempts)-1 {
					return 0, fmt.Errorf("attempt[%d] has outcome %q before final attempt %d: %v", i, a.outcome, len(attempts)-1, attempts)
				}
			default:
				return 0, fmt.Errorf("attempt[%d] has unexpected outcome %q: %v", i, a.outcome, attempts)
			}
		}
		if scriptedFails != wantScriptedFails {
			return 0, fmt.Errorf("scripted_bind_fail count = %d, want %d: %v", scriptedFails, wantScriptedFails, attempts)
		}
		if startedCount != 1 {
			return 0, fmt.Errorf("started count = %d, want 1: %v", startedCount, attempts)
		}
		wantTotal := wantScriptedFails + realListenBindFails + 1
		if len(attempts) != wantTotal {
			return 0, fmt.Errorf("attempt count = %d, want %d (scripted=%d + real_listen_bind_fail=%d + 1): %v",
				len(attempts), wantTotal, wantScriptedFails, realListenBindFails, attempts)
		}
		if len(attempts) > collectorPortBindMaxAttempts {
			return 0, fmt.Errorf("attempt count = %d, exceeds collectorPortBindMaxAttempts (%d): %v",
				len(attempts), collectorPortBindMaxAttempts, attempts)
		}
		return realListenBindFails, nil
	}

	targetCol := map[string]int{
		"health":  0,
		"otlp":    1,
		"metrics": 2,
	}

	for _, target := range []string{"health", "otlp", "metrics"} {
		t.Run("recovers_transient_"+target+"_bind_conflict", func(t *testing.T) {
			stateFile := filepath.Join(t.TempDir(), "collide.log")
			t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_FILE", stateFile)
			t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_FAIL_COUNT", "2")
			t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_TARGET", target)

			bin := configureCollectorHelperEnv(t, "ok")
			cfg := RunnerConfig{
				Mode:            ModeCollector,
				CollectorBin:    bin,
				CollectorConfig: cfgPath,
				Signals:         []string{"logs"},
				Workers:         1,
				BatchSize:       4,
				maxBatches:      1,
				Duration:        5 * time.Second,
			}
			if err := cfg.Normalize(); err != nil {
				t.Fatalf("Normalize: %v", err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()

			res, softErr, hardErr := runCollectorSingleSignal(ctx, cfg, "logs")
			if hardErr != nil || softErr != nil {
				t.Fatalf("runCollectorSingleSignal() hardErr=%v softErr=%v, want nil/nil after retry", hardErr, softErr)
			}
			if res.DeliveredRows != 4 || !res.UniqueDeliveryVerified {
				t.Fatalf("res.DeliveredRows=%d res.UniqueDeliveryVerified=%v, want 4/true", res.DeliveredRows, res.UniqueDeliveryVerified)
			}
			attempts := readAttempts(t, stateFile)
			if _, err := checkRecoveryAttempts(attempts, 2); err != nil {
				t.Fatal(err)
			}
			colIdx := targetCol[target]
			distinctAddrs := make(map[string]struct{}, len(attempts))
			for _, a := range attempts {
				distinctAddrs[a.endpoints[colIdx]] = struct{}{}
			}
			// The kernel can hand back a just-released port, so one repeat is
			// legitimate; the same endpoint on every attempt means retries are
			// not re-reserving ports.
			if len(distinctAddrs) == 1 {
				t.Fatalf("all %d attempts used the same %s endpoint, want a fresh reservation per retry (attempts=%v)", len(attempts), target, attempts)
			}
		})
	}

	t.Run("recovers_in_startCollectorWithLoopbackRetry_direct", func(t *testing.T) {
		stateFile := filepath.Join(t.TempDir(), "collide-direct.log")
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_FILE", stateFile)
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_FAIL_COUNT", "1")
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_TARGET", "health")

		scratchTmp := t.TempDir()
		t.Setenv("TMPDIR", scratchTmp)
		t.Setenv("TMP", scratchTmp)
		t.Setenv("TEMP", scratchTmp)

		bin := configureCollectorHelperEnv(t, "ok")
		fakeSrv := bqfake.NewServer(t)
		cfg := RunnerConfig{
			Mode:         ModeCollector,
			CollectorBin: bin,
			ProjectID:    "bench-project",
			DatasetID:    "otel_bench",
			Location:     "US",
			Signals:      []string{"logs"},
			Workers:      1,
			BatchSize:    4,
			Duration:     5 * time.Second,
		}
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()

		var beforeCalls int
		started, err := startCollectorWithLoopbackRetry(ctx, collectorLaunchSpec{
			collectorBin:    bin,
			collectorBinArg: bin,
			rawYAML:         []byte(baseYAML),
			cfg:             cfg,
			signal:          "logs",
			useBQFake:       true,
			fakeSrv:         fakeSrv,
			beforeStart: func(collectorRewriteMeta) error {
				beforeCalls++
				return nil
			},
		})
		if err != nil {
			t.Fatalf("startCollectorWithLoopbackRetry() err = %v, want nil", err)
		}

		entriesWhileRunning, err := os.ReadDir(scratchTmp)
		if err != nil {
			started.cleanup()
			t.Fatalf("os.ReadDir(%q) = %v, want nil", scratchTmp, err)
		}
		var activeCfgs, activeDirs int
		for _, ent := range entriesWhileRunning {
			switch {
			case strings.HasPrefix(ent.Name(), "bq-otel-collector-") && strings.HasSuffix(ent.Name(), ".yaml"):
				activeCfgs++
			case strings.HasPrefix(ent.Name(), "bq-otel-collector-storage-") && ent.IsDir():
				activeDirs++
			}
		}
		if activeCfgs != 1 || activeDirs != 1 {
			started.cleanup()
			t.Fatalf("active temp configs=%d storageDirs=%d while running, want 1/1 (failed attempt artifacts must be cleaned before retry)", activeCfgs, activeDirs)
		}

		started.cleanup()
		entriesAfterCleanup, err := os.ReadDir(scratchTmp)
		if err != nil {
			t.Fatalf("os.ReadDir(%q) after cleanup = %v, want nil", scratchTmp, err)
		}
		if len(entriesAfterCleanup) != 0 {
			t.Fatalf("remaining temp entries after cleanup = %d, want 0", len(entriesAfterCleanup))
		}

		if beforeCalls != 1 {
			t.Fatalf("beforeStart calls = %d, want 1", beforeCalls)
		}
		attempts := readAttempts(t, stateFile)
		if _, err := checkRecoveryAttempts(attempts, 1); err != nil {
			t.Fatal(err)
		}
		distinctTuples := make(map[string]struct{}, len(attempts))
		for _, a := range attempts {
			distinctTuples[strings.Join(a.endpoints[:], "|")] = struct{}{}
		}
		if len(distinctTuples) == 1 {
			t.Fatalf("all %d attempts reused identical endpoints %q, want non-identical endpoints across retry attempts", len(attempts), attempts[0].raw)
		}
		if strings.Contains(started.diag.String(), "address already in use") {
			t.Fatalf("successful retry diag = %q, want attempt 1 bind error excluded", started.diag.String())
		}
	})

	t.Run("recovers_with_real_listen_bind_conflict", func(t *testing.T) {
		stateFile := filepath.Join(t.TempDir(), "collide-real-listen.log")
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_FILE", stateFile)
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_FAIL_COUNT", "1")
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_TARGET", "health")
		t.Setenv("GO_WANT_FAKE_COLLECTOR_REAL_LISTEN_COLLIDE_ATTEMPT", "2")

		bin := configureCollectorHelperEnv(t, "ok")
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    bin,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			Workers:         1,
			BatchSize:       4,
			maxBatches:      1,
			Duration:        5 * time.Second,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()

		res, softErr, hardErr := runCollectorSingleSignal(ctx, cfg, "logs")
		if hardErr != nil || softErr != nil {
			t.Fatalf("runCollectorSingleSignal() hardErr=%v softErr=%v, want nil/nil after real_listen_bind_fail recovery", hardErr, softErr)
		}
		if res.DeliveredRows != 4 || !res.UniqueDeliveryVerified {
			t.Fatalf("res.DeliveredRows=%d res.UniqueDeliveryVerified=%v, want 4/true", res.DeliveredRows, res.UniqueDeliveryVerified)
		}
		attempts := readAttempts(t, stateFile)
		realListenBindFails, err := checkRecoveryAttempts(attempts, 1)
		if err != nil {
			t.Fatal(err)
		}
		if realListenBindFails < 1 {
			t.Fatalf("checkRecoveryAttempts(%v, 1) realListenBindFails = %d, want >= 1", attempts, realListenBindFails)
		}
	})

	t.Run("retries_when_stderr_has_verbose_prefix_and_noisy_stdout", func(t *testing.T) {
		stateFile := filepath.Join(t.TempDir(), "collide-verbose-stderr.log")
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_FILE", stateFile)
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_FAIL_COUNT", "1")
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_TARGET", "verbose_stderr_and_stdout_prefix")

		bin := configureCollectorHelperEnv(t, "ok")
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    bin,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			Workers:         1,
			BatchSize:       4,
			maxBatches:      1,
			Duration:        5 * time.Second,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()

		res, softErr, hardErr := runCollectorSingleSignal(ctx, cfg, "logs")
		if hardErr != nil || softErr != nil {
			t.Fatalf("runCollectorSingleSignal() hardErr=%v softErr=%v, want nil/nil after retry", hardErr, softErr)
		}
		if res.DeliveredRows != 4 || !res.UniqueDeliveryVerified {
			t.Fatalf("res.DeliveredRows=%d res.UniqueDeliveryVerified=%v, want 4/true", res.DeliveredRows, res.UniqueDeliveryVerified)
		}
		attempts := readAttempts(t, stateFile)
		if _, err := checkRecoveryAttempts(attempts, 1); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("retries_when_early_bind_followed_by_70kb_stderr_cleanup", func(t *testing.T) {
		stateFile := filepath.Join(t.TempDir(), "collide-early-70kb.log")
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_FILE", stateFile)
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_FAIL_COUNT", "1")
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_TARGET", "early_bind_then_70kb_cleanup")

		bin := configureCollectorHelperEnv(t, "ok")
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    bin,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			Workers:         1,
			BatchSize:       4,
			maxBatches:      1,
			Duration:        5 * time.Second,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()

		res, softErr, hardErr := runCollectorSingleSignal(ctx, cfg, "logs")
		if hardErr != nil || softErr != nil {
			t.Fatalf("runCollectorSingleSignal() hardErr=%v softErr=%v, want nil/nil after retry", hardErr, softErr)
		}
		if res.DeliveredRows != 4 || !res.UniqueDeliveryVerified {
			t.Fatalf("res.DeliveredRows=%d res.UniqueDeliveryVerified=%v, want 4/true", res.DeliveredRows, res.UniqueDeliveryVerified)
		}
		attempts := readAttempts(t, stateFile)
		if _, err := checkRecoveryAttempts(attempts, 1); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("fails_after_max_attempts_on_persistent_bind_conflict", func(t *testing.T) {
		stateFile := filepath.Join(t.TempDir(), "collide-exhaust.log")
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_FILE", stateFile)
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_FAIL_COUNT", "10")
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_TARGET", "health")

		bin := configureCollectorHelperEnv(t, "ok")
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    bin,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			Workers:         1,
			BatchSize:       4,
			maxBatches:      1,
			Duration:        5 * time.Second,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()

		_, _, hardErr := runCollectorSingleSignal(ctx, cfg, "logs")
		if hardErr == nil || !strings.Contains(hardErr.Error(), "address already in use") {
			t.Fatalf("runCollectorSingleSignal() hardErr = %v, want error containing %q", hardErr, "address already in use")
		}
		attempts := readAttempts(t, stateFile)
		if len(attempts) != collectorPortBindMaxAttempts {
			t.Fatalf("attempt count = %d, want %d", len(attempts), collectorPortBindMaxAttempts)
		}
	})

	t.Run("does_not_retry_stdout_only_bind_conflict", func(t *testing.T) {
		stateFile := filepath.Join(t.TempDir(), "collide-stdout-only.log")
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_FILE", stateFile)
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_FAIL_COUNT", "1")
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_TARGET", "stdout_only_bind_with_stderr_nonbind")

		bin := configureCollectorHelperEnv(t, "ok")
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    bin,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			Workers:         1,
			BatchSize:       4,
			maxBatches:      1,
			Duration:        5 * time.Second,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()

		_, _, hardErr := runCollectorSingleSignal(ctx, cfg, "logs")
		if hardErr == nil || !strings.Contains(hardErr.Error(), "failed to resolve authenticator") {
			t.Fatalf("runCollectorSingleSignal() hardErr = %v, want immediate failure containing %q", hardErr, "failed to resolve authenticator")
		}
		attempts := readAttempts(t, stateFile)
		if len(attempts) != 1 {
			t.Fatalf("attempt count = %d, want 1 (must not retry bind conflict emitted only to stdout)", len(attempts))
		}
	})

	t.Run("does_not_retry_unrelated_port_bind_conflict", func(t *testing.T) {
		stateFile := filepath.Join(t.TempDir(), "collide-unrelated.log")
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_FILE", stateFile)
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_FAIL_COUNT", "1")
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_TARGET", "unrelated")

		bin := configureCollectorHelperEnv(t, "ok")
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    bin,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			Workers:         1,
			BatchSize:       4,
			maxBatches:      1,
			Duration:        5 * time.Second,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()

		_, _, hardErr := runCollectorSingleSignal(ctx, cfg, "logs")
		if hardErr == nil || !strings.Contains(hardErr.Error(), "127.0.0.1:4317") {
			t.Fatalf("runCollectorSingleSignal() hardErr = %v, want immediate failure containing %q", hardErr, "127.0.0.1:4317")
		}
		attempts := readAttempts(t, stateFile)
		if len(attempts) != 1 {
			t.Fatalf("attempt count = %d, want 1 (must not retry unrelated port)", len(attempts))
		}
	})

	t.Run("does_not_retry_cross_line_info_endpoint_and_unrelated_bind", func(t *testing.T) {
		stateFile := filepath.Join(t.TempDir(), "collide-cross-line.log")
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_FILE", stateFile)
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_FAIL_COUNT", "1")
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_TARGET", "cross_line_unrelated")

		bin := configureCollectorHelperEnv(t, "ok")
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    bin,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			Workers:         1,
			BatchSize:       4,
			maxBatches:      1,
			Duration:        5 * time.Second,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()

		_, _, hardErr := runCollectorSingleSignal(ctx, cfg, "logs")
		if hardErr == nil || !strings.Contains(hardErr.Error(), "127.0.0.1:4317") {
			t.Fatalf("runCollectorSingleSignal() hardErr = %v, want immediate failure containing %q", hardErr, "127.0.0.1:4317")
		}
		attempts := readAttempts(t, stateFile)
		if len(attempts) != 1 {
			t.Fatalf("attempt count = %d, want 1 (must not match reserved endpoint across lines)", len(attempts))
		}
	})

	t.Run("does_not_retry_info_endpoint_before_non_bind_failure", func(t *testing.T) {
		stateFile := filepath.Join(t.TempDir(), "collide-info-nonbind.log")
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_FILE", stateFile)
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_FAIL_COUNT", "1")
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_TARGET", "info_then_nonbind")

		bin := configureCollectorHelperEnv(t, "ok")
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    bin,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			Workers:         1,
			BatchSize:       4,
			maxBatches:      1,
			Duration:        5 * time.Second,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()

		_, _, hardErr := runCollectorSingleSignal(ctx, cfg, "logs")
		if hardErr == nil {
			t.Fatal("runCollectorSingleSignal() hardErr = nil, want non-bind startup error")
		}
		attempts := readAttempts(t, stateFile)
		if len(attempts) != 1 {
			t.Fatalf("attempt count = %d, want 1 (must not retry non-bind failure even when reserved endpoint appears in info logs)", len(attempts))
		}
	})

	t.Run("does_not_retry_non_bind_startup_failure", func(t *testing.T) {
		stateFile := filepath.Join(t.TempDir(), "collide-nonbind.log")
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_FILE", stateFile)
		t.Setenv("GO_WANT_FAKE_COLLECTOR_PORT_COLLIDE_FAIL_COUNT", "0")

		bin := configureCollectorHelperEnv(t, "fail_startup_with_exporter_id")
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    bin,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
			Workers:         1,
			BatchSize:       4,
			maxBatches:      1,
			Duration:        5 * time.Second,
		}
		if err := cfg.Normalize(); err != nil {
			t.Fatalf("Normalize: %v", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()

		_, _, hardErr := runCollectorSingleSignal(ctx, cfg, "logs")
		if hardErr == nil {
			t.Fatal("runCollectorSingleSignal() hardErr = nil, want non-bind startup error")
		}
		attempts := readAttempts(t, stateFile)
		if len(attempts) != 1 {
			t.Fatalf("attempt count = %d, want 1 (must not retry non-bind failure)", len(attempts))
		}
	})
}

func TestIssue540PortBindLatchRegressions(t *testing.T) {
	t.Parallel()

	t.Run("540_3_bind_latch_and_startup_text_split_cr_overwritten_records", func(t *testing.T) {
		t.Parallel()
		reserved := []string{"127.0.0.1:4317"}
		falsePosLine := "listen tcp 127.0.0.1:4317: ok\rError: unrelated socket 127.0.0.1:9999: bind: address already in use"

		if isCollectorStartupPortBindText(falsePosLine+"\n", reserved) {
			t.Fatal("isCollectorStartupPortBindText() = true across CR-overwritten non-bind prefix, want false")
		}
		posLine := "progress 10%\rlisten tcp 127.0.0.1:4317: bind: address already in use\rtrailing status\n"
		if !isCollectorStartupPortBindText(posLine, reserved) {
			t.Fatal("isCollectorStartupPortBindText() = false when valid bind error is in middle CR record, want true")
		}

		// 1. Single Write with newline (pending.Len() == 0 fast path).
		latchSingle := newCollectorPortBindLatch(reserved)
		_, _ = latchSingle.Write([]byte(falsePosLine + "\n"))
		if latchSingle.Matched() {
			t.Fatal("latchSingle.Matched() = true across CR-overwritten record in single Write, want false")
		}

		// 2. Chunked Write across pending buffer + newline.
		latchChunked := newCollectorPortBindLatch(reserved)
		_, _ = latchChunked.Write([]byte(falsePosLine[:20]))
		_, _ = latchChunked.Write([]byte(falsePosLine[20:] + "\n"))
		if latchChunked.Matched() {
			t.Fatal("latchChunked.Matched() = true across CR-overwritten record in chunked Write, want false")
		}

		// 3. Unterminated pending checked via Matched() and Close()/flushLocked().
		latchPending := newCollectorPortBindLatch(reserved)
		_, _ = latchPending.Write([]byte(falsePosLine))
		if latchPending.Matched() {
			t.Fatal("latchPending.Matched() = true on unterminated CR-overwritten pending buffer, want false")
		}
		_ = latchPending.Close()
		if latchPending.Matched() {
			t.Fatal("latchPending.Matched() = true after Close() on CR-overwritten pending buffer, want false")
		}

		// Positive control in short-line latch.
		latchPos := newCollectorPortBindLatch(reserved)
		_, _ = latchPos.Write([]byte(posLine))
		if !latchPos.Matched() {
			t.Fatal("latchPos.Matched() = false when valid bind record sits between CRs, want true")
		}
	})

	t.Run("540_4_attribute_opening_at_first_overlong_tail_byte_keeps_delimiter", func(t *testing.T) {
		t.Parallel()
		reserved := []string{"127.0.0.1:4317"}
		for _, delim := range []string{"=", ":"} {
			tailCore := `"listen tcp 127.0.0.1:4317: ok" bind: address already in use`
			if len(tailCore) >= maxBindLatchOverlongTailBytes {
				t.Fatalf("tailCore too long: %d", len(tailCore))
			}
			tailExact := tailCore + strings.Repeat(" ", maxBindLatchOverlongTailBytes-len(tailCore))
			line := strings.Repeat("x", diagredact.MaxPendingDiagLineBytes+4096) + " msg" + delim + tailExact + "\n"

			latch := newCollectorPortBindLatch(reserved)
			if _, err := latch.Write([]byte(line)); err != nil {
				t.Fatalf("delim=%q Write: %v", delim, err)
			}
			if latch.Matched() {
				t.Fatalf("delim=%q Matched() = true when attribute quote opened at overlongTail[0], want false", delim)
			}
		}
	})

}
