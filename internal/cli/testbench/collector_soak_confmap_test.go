// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/testbench/diagredact"
)

func TestCollectorRejectsConfmapDelimiterKeys(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	ep := collectorEndpointOverride{
		otlpAddr:    "127.0.0.1:4317",
		healthAddr:  "127.0.0.1:13133",
		storageRoot: t.TempDir(),
		useBQFake:   true,
		fakeGRPCURL: "127.0.0.1:50051",
		fakeRESTURL: "http://127.0.0.1:8080",
	}

	cases := []struct {
		name string
		yaml string
	}{
		{
			name: "top_level_exporters_bigquery_dataset",
			yaml: `
receivers:
  otlp: {}
exporters:
  bigquery: {}
exporters::bigquery::dataset: prod_ds
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
		},
		{
			name: "top_level_exporters_bigquery_logs_table",
			yaml: `
receivers:
  otlp: {}
exporters:
  bigquery: {}
exporters::bigquery::logs::table: custom_logs
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
		},
		{
			name: "top_level_exporters_bigquery_offload_enabled",
			yaml: `
receivers:
  otlp: {}
exporters:
  bigquery: {}
exporters::bigquery::offload::enabled: true
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
		},
		{
			name: "top_level_extensions_file_storage_directory",
			yaml: `
extensions:
  file_storage: {}
extensions::file_storage::directory: /var/lib/otelcol/shared
receivers:
  otlp: {}
exporters:
  bigquery: {}
service:
  extensions: [file_storage]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
		},
		{
			name: "nested_logs_table_under_exporters_bigquery",
			yaml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    logs::table: bad
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
		},
		{
			name: "nested_write_max_inflight_under_exporters_bigquery",
			yaml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    write::max_inflight_requests: 64
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := filepath.Join(t.TempDir(), "delim.yaml")
			if wErr := os.WriteFile(cfgPath, []byte(tc.yaml), 0o600); wErr != nil {
				t.Fatalf("write config: %v", wErr)
			}
			cfg := RunnerConfig{
				Mode:            ModeCollector,
				CollectorBin:    exe,
				CollectorConfig: cfgPath,
				Signals:         []string{"logs"},
			}
			if _, _, rwErr := rewriteCollectorLoopbackConfig([]byte(tc.yaml), cfg, "logs", ep); rwErr == nil || !strings.Contains(rwErr.Error(), "::") {
				t.Fatalf("rewriteCollectorLoopbackConfig(%s) err = %v, want confmap \"::\" error", tc.name, rwErr)
			}
			if preErr := validateRunConfig(t.Context(), &cfg, nil); preErr == nil || !strings.Contains(preErr.Error(), "::") {
				t.Fatalf("validateRunConfig(%s) err = %v, want confmap \"::\" error", tc.name, preErr)
			}
		})
	}

	// Non-string / map blocked_value_patterns elements (even with "::" keys)
	// must fail with index-only or sequence-type errors and never leak map keys
	// on either active or inactive exporters.
	for _, patCase := range []struct {
		name     string
		yaml     string
		wantSubs []string
		secrets  []string
	}{
		{
			name: "active_exporter_map_elem_with_confmap_delimiter",
			yaml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    redaction:
      enabled: true
      blocked_value_patterns:
        - "secret::token": "secret_pattern_val"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			wantSubs: []string{"exporters.bigquery.redaction.blocked_value_patterns[0]", "expected string, got map"},
			secrets:  []string{"secret::token", "secret_pattern_val", "::"},
		},
		{
			name: "inactive_exporter_map_elem_with_confmap_delimiter",
			yaml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: p
    dataset: d
    location: US
  bigquery/unused:
    redaction:
      enabled: true
      blocked_value_patterns:
        - "secret::token": "secret_pattern_val"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			wantSubs: []string{"exporters.bigquery/unused.redaction.blocked_value_patterns[0]", "expected string, got map"},
			secrets:  []string{"secret::token", "secret_pattern_val", "::"},
		},
		{
			name: "active_exporter_map_container_with_confmap_delimiter",
			yaml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    redaction:
      enabled: true
      blocked_value_patterns:
        "secret::token": "secret_pattern_val"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			wantSubs: []string{"exporters.bigquery.redaction.blocked_value_patterns", "expected YAML sequence of strings, got map"},
			secrets:  []string{"secret::token", "secret_pattern_val", "::"},
		},
		{
			name: "inactive_exporter_map_container_with_confmap_delimiter",
			yaml: `
receivers:
  otlp: {}
exporters:
  bigquery: {}
  bigquery/unused:
    redaction:
      enabled: true
      blocked_value_patterns:
        "secret::token": "secret_pattern_val"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
			wantSubs: []string{"exporters.bigquery/unused.redaction.blocked_value_patterns", "expected YAML sequence of strings, got map"},
			secrets:  []string{"secret::token", "secret_pattern_val", "::"},
		},
	} {
		t.Run(patCase.name, func(t *testing.T) {
			cfgPath := filepath.Join(t.TempDir(), "delim-pattern.yaml")
			if wErr := os.WriteFile(cfgPath, []byte(patCase.yaml), 0o600); wErr != nil {
				t.Fatalf("write config: %v", wErr)
			}
			cfg := RunnerConfig{
				Mode:            ModeCollector,
				CollectorBin:    exe,
				CollectorConfig: cfgPath,
				Signals:         []string{"logs"},
			}
			checkErr := func(label string, gotErr error) {
				t.Helper()
				if gotErr == nil {
					t.Fatalf("%s(%s) succeeded, want error", label, patCase.name)
				}
				for _, want := range patCase.wantSubs {
					if !strings.Contains(gotErr.Error(), want) {
						t.Fatalf("%s(%s) error = %q, want %q", label, patCase.name, gotErr.Error(), want)
					}
				}
				for _, secret := range patCase.secrets {
					if strings.Contains(gotErr.Error(), secret) {
						t.Fatalf("%s(%s) error leaked secret %q: %q", label, patCase.name, secret, gotErr.Error())
					}
				}
			}
			_, _, rwErr := rewriteCollectorLoopbackConfig([]byte(patCase.yaml), cfg, "logs", ep)
			checkErr("rewriteCollectorLoopbackConfig", rwErr)
			preErr := validateRunConfig(t.Context(), &cfg, nil)
			checkErr("validateRunConfig", preErr)
		})
	}

	t.Run("exporter_name_ending_with_redaction_blocked_value_patterns_checked_by_components", func(t *testing.T) {
		const expName = "bigquery/west.redaction.blocked_value_patterns"
		okYAML := fmt.Sprintf(`
receivers:
  otlp: {}
exporters:
  %s:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [%s]
`, expName, expName)
		cfgPath := filepath.Join(t.TempDir(), "dotted-exporter-ok.yaml")
		if wErr := os.WriteFile(cfgPath, []byte(okYAML), 0o600); wErr != nil {
			t.Fatalf("write config: %v", wErr)
		}
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    exe,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
		}
		if _, _, rwErr := rewriteCollectorLoopbackConfig([]byte(okYAML), cfg, "logs", ep); rwErr != nil {
			t.Fatalf("rewriteCollectorLoopbackConfig(dotted exporter ok) error = %v, want nil", rwErr)
		}
		if preErr := validateRunConfig(t.Context(), &cfg, nil); preErr != nil {
			t.Fatalf("validateRunConfig(dotted exporter ok) error = %v, want nil", preErr)
		}

		delimYAML := fmt.Sprintf(`
receivers:
  otlp: {}
exporters:
  %s:
    project: bench-project
    dataset: otel_bench
    location: US
    logs::table: bad_table
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [%s]
`, expName, expName)
		delimPath := filepath.Join(t.TempDir(), "dotted-exporter-delim.yaml")
		if wErr := os.WriteFile(delimPath, []byte(delimYAML), 0o600); wErr != nil {
			t.Fatalf("write config: %v", wErr)
		}
		delimCfg := cfg
		delimCfg.CollectorConfig = delimPath
		if _, _, rwErr := rewriteCollectorLoopbackConfig([]byte(delimYAML), delimCfg, "logs", ep); rwErr == nil || !strings.Contains(rwErr.Error(), "::") {
			t.Fatalf("rewriteCollectorLoopbackConfig(dotted exporter delim) = %v, want \"::\" error", rwErr)
		}

		patMapYAML := fmt.Sprintf(`
receivers:
  otlp: {}
exporters:
  %s:
    project: bench-project
    dataset: otel_bench
    location: US
    redaction:
      enabled: true
      blocked_value_patterns:
        - "secret::token": "secret_pattern_val"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [%s]
`, expName, expName)
		patMapPath := filepath.Join(t.TempDir(), "dotted-exporter-pat-map.yaml")
		if wErr := os.WriteFile(patMapPath, []byte(patMapYAML), 0o600); wErr != nil {
			t.Fatalf("write config: %v", wErr)
		}
		patMapCfg := cfg
		patMapCfg.CollectorConfig = patMapPath
		_, _, rwErr := rewriteCollectorLoopbackConfig([]byte(patMapYAML), patMapCfg, "logs", ep)
		if rwErr == nil || !strings.Contains(rwErr.Error(), "expected string, got map") {
			t.Fatalf("rewriteCollectorLoopbackConfig(dotted exporter pattern map) = %v, want expected string, got map", rwErr)
		}
		if strings.Contains(rwErr.Error(), "secret::token") || strings.Contains(rwErr.Error(), "::") {
			t.Fatalf("rewriteCollectorLoopbackConfig(dotted exporter pattern map) leaked key: %q", rwErr.Error())
		}
	})

	t.Run("unused_non_bigquery_exporter_map_blocked_patterns_allowed_while_delimiters_and_bigquery_variants_checked", func(t *testing.T) {
		nonBQAllowedYAML := `
receivers:
  otlp: {}
exporters:
  custom/audit:
    redaction:
      blocked_value_patterns:
        mode: strict
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		allowedPath := filepath.Join(t.TempDir(), "unused-nonbq-map.yaml")
		if wErr := os.WriteFile(allowedPath, []byte(nonBQAllowedYAML), 0o600); wErr != nil {
			t.Fatalf("write config: %v", wErr)
		}
		allowedCfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    exe,
			CollectorConfig: allowedPath,
			Signals:         []string{"logs"},
		}
		if _, _, rwErr := rewriteCollectorLoopbackConfig([]byte(nonBQAllowedYAML), allowedCfg, "logs", ep); rwErr != nil {
			t.Fatalf("rewriteCollectorLoopbackConfig(unused non-bigquery exporter) = %v, want nil", rwErr)
		}
		if preErr := validateRunConfig(t.Context(), &allowedCfg, nil); preErr != nil {
			t.Fatalf("validateRunConfig(unused non-bigquery exporter) = %v, want nil", preErr)
		}

		nonBQDelimYAML := `
receivers:
  otlp: {}
exporters:
  custom/audit:
    redaction:
      blocked_value_patterns:
        "custom::key": custom_secret_val
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		delimPath := filepath.Join(t.TempDir(), "unused-nonbq-delim.yaml")
		if wErr := os.WriteFile(delimPath, []byte(nonBQDelimYAML), 0o600); wErr != nil {
			t.Fatalf("write config: %v", wErr)
		}
		delimCfg := allowedCfg
		delimCfg.CollectorConfig = delimPath
		checkNonBQDelimErr := func(label string, gotErr error, wantPath string, secrets []string) {
			t.Helper()
			if gotErr == nil {
				t.Fatalf("%s = nil, want safe delimiter error at %s", label, wantPath)
			}
			msg := gotErr.Error()
			if !strings.Contains(msg, wantPath) || !strings.Contains(msg, "unsupported confmap path delimiter \"::\"") {
				t.Fatalf("%s = %q, want safe path %q and delimiter notice", label, msg, wantPath)
			}
			for _, secret := range secrets {
				if strings.Contains(msg, secret) {
					t.Fatalf("%s leaked key/value %q in %q", label, secret, msg)
				}
			}
		}
		_, _, delimRWErr := rewriteCollectorLoopbackConfig([]byte(nonBQDelimYAML), delimCfg, "logs", ep)
		checkNonBQDelimErr("rewriteCollectorLoopbackConfig(non-bigquery delimiter)", delimRWErr, "exporters.custom/audit.redaction.blocked_value_patterns", []string{"custom::key", "custom_secret_val"})
		preDelimErr := validateRunConfig(t.Context(), &delimCfg, nil)
		checkNonBQDelimErr("validateRunConfig(non-bigquery delimiter)", preDelimErr, "exporters.custom/audit.redaction.blocked_value_patterns", []string{"custom::key", "custom_secret_val"})

		for _, nestedTC := range []struct {
			name     string
			yaml     string
			wantPath string
			secrets  []string
		}{
			{
				name: "nested_map_delimiter_does_not_leak_ancestor_or_leaf_keys",
				yaml: `
receivers:
  otlp: {}
exporters:
  custom/audit:
    redaction:
      blocked_value_patterns:
        OUTER_SECRET_ANCESTOR:
          "NESTED_SECRET::TOKEN": nested_secret_val
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantPath: "exporters.custom/audit.redaction.blocked_value_patterns",
				secrets:  []string{"OUTER_SECRET_ANCESTOR", "NESTED_SECRET::TOKEN", "NESTED_SECRET", "nested_secret_val"},
			},
			{
				name: "slice_of_maps_delimiter_reports_index_without_key_names",
				yaml: `
receivers:
  otlp: {}
exporters:
  custom/audit:
    redaction:
      blocked_value_patterns:
        - "SAFE_FIRST": "ok"
        - "SLICE_ANCESTOR_SECRET":
            "mode::kind": slice_secret_val
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantPath: "exporters.custom/audit.redaction.blocked_value_patterns[1]",
				secrets:  []string{"SLICE_ANCESTOR_SECRET", "mode::kind", "slice_secret_val", "SAFE_FIRST"},
			},
			{
				name: "flattened_blocked_value_patterns_key_under_non_bigquery_redaction",
				yaml: `
receivers:
  otlp: {}
exporters:
  custom/audit:
    redaction:
      "blocked_value_patterns::SECRET_FLATTENED_KEY": flattened_secret_val
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantPath: "exporters.custom/audit.redaction.blocked_value_patterns",
				secrets:  []string{"SECRET_FLATTENED_KEY", "flattened_secret_val"},
			},
			{
				name: "flattened_redaction_blocked_value_patterns_key_under_bigquery",
				yaml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    "redaction::blocked_value_patterns::BQ_FLATTENED_SECRET": bq_flattened_val
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantPath: "exporters.bigquery.redaction.blocked_value_patterns",
				secrets:  []string{"BQ_FLATTENED_SECRET", "bq_flattened_val"},
			},
			{
				name: "flattened_blocked_value_patterns_key_under_bigquery_redaction",
				yaml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    redaction:
      "blocked_value_patterns::BQ_SUB_FLATTENED_SECRET": bq_sub_flattened_val
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantPath: "exporters.bigquery.redaction.blocked_value_patterns",
				secrets:  []string{"BQ_SUB_FLATTENED_SECRET", "bq_sub_flattened_val"},
			},
			{
				name: "invalid_exporter_id_uses_fixed_placeholder_in_blocked_value_patterns_error",
				yaml: `
receivers:
  otlp: {}
exporters:
  "bad SECRET_EXPORTER_ID/":
    redaction:
      blocked_value_patterns:
        "INNER_SECRET::TOKEN": inner_secret_val
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantPath: "exporters.<invalid-exporter-id>.redaction.blocked_value_patterns",
				secrets:  []string{"SECRET_EXPORTER_ID", "bad SECRET_EXPORTER_ID/", "INNER_SECRET::TOKEN", "inner_secret_val"},
			},
			{
				name: "case_folded_blocked_value_patterns_key_under_non_bigquery_redaction",
				yaml: `
receivers:
  otlp: {}
exporters:
  custom/audit:
    redaction:
      "Blocked_Value_Patterns::CASE_FOLD_SECRET": case_fold_val
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantPath: "exporters.custom/audit.redaction.blocked_value_patterns",
				secrets:  []string{"CASE_FOLD_SECRET", "Blocked_Value_Patterns", "case_fold_val"},
			},
			{
				name: "leading_delimiter_blocked_value_patterns_key_under_redaction",
				yaml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    redaction:
      "::blocked_value_patterns::LEADING_SEG_SECRET": leading_seg_val
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantPath: "exporters.bigquery.redaction.blocked_value_patterns",
				secrets:  []string{"LEADING_SEG_SECRET", "leading_seg_val"},
			},
			{
				name: "empty_segment_delimiter_blocked_value_patterns_key_under_redaction",
				yaml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    redaction:
      "blocked_value_patterns::::EMPTY_SEG_SECRET": empty_seg_val
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantPath: "exporters.bigquery.redaction.blocked_value_patterns",
				secrets:  []string{"EMPTY_SEG_SECRET", "empty_seg_val"},
			},
			{
				name: "case_folded_redaction_and_blocked_value_patterns_under_bigquery",
				yaml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    "Redaction::Blocked_Value_Patterns::CASE_FULL_SECRET": case_full_val
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantPath: "exporters.bigquery.redaction.blocked_value_patterns",
				secrets:  []string{"CASE_FULL_SECRET", "Redaction", "Blocked_Value_Patterns", "case_full_val"},
			},
			{
				name: "one_element_list_under_redaction_flattened_delimiter",
				yaml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    redaction:
      - "blocked_value_patterns::LIST_FLAT_SECRET": list_flat_val
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantPath: "exporters.bigquery.redaction[0].blocked_value_patterns",
				secrets:  []string{"LIST_FLAT_SECRET", "list_flat_val"},
			},
			{
				name: "one_element_list_under_redaction_case_folded_empty_segment",
				yaml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    redaction:
      - "::Blocked_Value_Patterns::::LIST_CASE_SECRET": list_case_val
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantPath: "exporters.bigquery.redaction[0].blocked_value_patterns",
				secrets:  []string{"LIST_CASE_SECRET", "Blocked_Value_Patterns", "list_case_val"},
			},
			{
				name: "one_element_list_under_non_bigquery_redaction_nested_map",
				yaml: `
receivers:
  otlp: {}
exporters:
  custom/audit:
    redaction:
      - blocked_value_patterns:
          "LIST_MAP_SECRET::k": list_map_val
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantPath: "exporters.custom/audit.redaction[0].blocked_value_patterns",
				secrets:  []string{"LIST_MAP_SECRET", "LIST_MAP_SECRET::k", "list_map_val"},
			},
			{
				name: "exporters_sequence_with_redaction_flattened_delimiter",
				yaml: `
receivers:
  otlp: {}
exporters:
  - redaction:
      "blocked_value_patterns::SEQ_FLAT_SECRET": seq_flat_val
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantPath: "exporters[0].redaction.blocked_value_patterns",
				secrets:  []string{"SEQ_FLAT_SECRET", "seq_flat_val"},
			},
			{
				name: "exporters_sequence_with_redaction_blocked_patterns_combined_key",
				yaml: `
receivers:
  otlp: {}
exporters:
  - "redaction::blocked_value_patterns::SEQ_COMBINED_SECRET": seq_combined_val
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantPath: "exporters[0].redaction.blocked_value_patterns",
				secrets:  []string{"SEQ_COMBINED_SECRET", "seq_combined_val"},
			},
			{
				name: "exporters_sequence_with_non_bigquery_nested_map_delimiter",
				yaml: `
receivers:
  otlp: {}
exporters:
  - custom/audit:
      redaction:
        blocked_value_patterns:
          "SEQ_CUSTOM_SECRET::k": seq_custom_val
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantPath: "exporters[0].custom/audit.redaction.blocked_value_patterns",
				secrets:  []string{"SEQ_CUSTOM_SECRET", "SEQ_CUSTOM_SECRET::k", "seq_custom_val"},
			},
			{
				name: "exporters_sequence_with_invalid_exporter_id_uses_placeholder",
				yaml: `
receivers:
  otlp: {}
exporters:
  - "bad SEQ_EXP_SECRET/":
      redaction:
        blocked_value_patterns:
          "SEQ_INNER_SECRET::k": seq_inner_val
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantPath: "exporters[0].<invalid-exporter-id>.redaction.blocked_value_patterns",
				secrets:  []string{"SEQ_EXP_SECRET", "bad SEQ_EXP_SECRET/", "SEQ_INNER_SECRET", "SEQ_INNER_SECRET::k", "seq_inner_val"},
			},
			{
				name: "flattened_empty_exporter_id_at_root",
				yaml: `
receivers:
  otlp: {}
"exporters::::redaction::blocked_value_patterns::ROOT_EMPTY_ID_SECRET": root_empty_id_val
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantPath: "exporters.<invalid-exporter-id>.redaction.blocked_value_patterns",
				secrets:  []string{"ROOT_EMPTY_ID_SECRET", "root_empty_id_val"},
			},
			{
				name: "flattened_empty_exporter_id_under_exporters_map",
				yaml: `
receivers:
  otlp: {}
exporters:
  "::redaction::blocked_value_patterns::MAP_EMPTY_ID_SECRET": map_empty_id_val
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantPath: "exporters.<invalid-exporter-id>.redaction.blocked_value_patterns",
				secrets:  []string{"MAP_EMPTY_ID_SECRET", "map_empty_id_val"},
			},
			{
				name: "empty_exporter_key_in_exporters_map_with_flattened_policy",
				yaml: `
receivers:
  otlp: {}
exporters:
  "":
    "redaction::blocked_value_patterns::EMPTY_MAP_KEY_SECRET": empty_map_key_val
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantPath: "exporters.<invalid-exporter-id>.redaction.blocked_value_patterns",
				secrets:  []string{"EMPTY_MAP_KEY_SECRET", "empty_map_key_val"},
			},
		} {
			t.Run(nestedTC.name, func(t *testing.T) {
				p := filepath.Join(t.TempDir(), nestedTC.name+".yaml")
				if wErr := os.WriteFile(p, []byte(nestedTC.yaml), 0o600); wErr != nil {
					t.Fatalf("write config: %v", wErr)
				}
				c := allowedCfg
				c.CollectorConfig = p
				_, _, rErr := rewriteCollectorLoopbackConfig([]byte(nestedTC.yaml), c, "logs", ep)
				checkNonBQDelimErr("rewriteCollectorLoopbackConfig", rErr, nestedTC.wantPath, nestedTC.secrets)
				pErr := validateRunConfig(t.Context(), &c, nil)
				checkNonBQDelimErr("validateRunConfig", pErr, nestedTC.wantPath, nestedTC.secrets)
			})
		}

		t.Run("one_element_list_under_bigquery_redaction_nested_map_redacts_keys", func(t *testing.T) {
			listMapYAML := `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    redaction:
      - blocked_value_patterns:
          "BQ_LIST_MAP_SECRET::k": bq_list_map_val
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
			p := filepath.Join(t.TempDir(), "bq-redaction-list-map.yaml")
			if wErr := os.WriteFile(p, []byte(listMapYAML), 0o600); wErr != nil {
				t.Fatalf("write config: %v", wErr)
			}
			c := allowedCfg
			c.CollectorConfig = p
			checkListMapErr := func(label string, gotErr error) {
				t.Helper()
				if gotErr == nil {
					t.Fatalf("%s = nil, want expected YAML sequence of strings error", label)
				}
				msg := gotErr.Error()
				if !strings.Contains(msg, "exporters.bigquery.redaction[0].blocked_value_patterns") || !strings.Contains(msg, "expected YAML sequence of strings, got map") {
					t.Fatalf("%s = %q, want redacted map error", label, msg)
				}
				for _, secret := range []string{"BQ_LIST_MAP_SECRET", "BQ_LIST_MAP_SECRET::k", "bq_list_map_val"} {
					if strings.Contains(msg, secret) {
						t.Fatalf("%s leaked %q in %q", label, secret, msg)
					}
				}
			}
			_, _, rErr := rewriteCollectorLoopbackConfig([]byte(listMapYAML), c, "logs", ep)
			checkListMapErr("rewriteCollectorLoopbackConfig", rErr)
			checkListMapErr("validateRunConfig", validateRunConfig(t.Context(), &c, nil))
		})

		t.Run("exporters_sequence_under_bigquery_redacts_blocked_patterns_map_keys", func(t *testing.T) {
			seqBQMapYAML := `
receivers:
  otlp: {}
exporters:
  - bigquery:
      redaction:
        blocked_value_patterns:
          "SEQ_BQ_MAP_SECRET::k": seq_bq_map_val
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
			p := filepath.Join(t.TempDir(), "exporters-seq-bq-map.yaml")
			if wErr := os.WriteFile(p, []byte(seqBQMapYAML), 0o600); wErr != nil {
				t.Fatalf("write config: %v", wErr)
			}
			c := allowedCfg
			c.CollectorConfig = p
			checkSeqBQMapErr := func(label string, gotErr error) {
				t.Helper()
				if gotErr == nil {
					t.Fatalf("%s = nil, want expected YAML sequence of strings error", label)
				}
				msg := gotErr.Error()
				if !strings.Contains(msg, "exporters[0].bigquery.redaction.blocked_value_patterns") || !strings.Contains(msg, "expected YAML sequence of strings, got map") {
					t.Fatalf("%s = %q, want redacted map error", label, msg)
				}
				for _, secret := range []string{"SEQ_BQ_MAP_SECRET", "SEQ_BQ_MAP_SECRET::k", "seq_bq_map_val"} {
					if strings.Contains(msg, secret) {
						t.Fatalf("%s leaked %q in %q", label, secret, msg)
					}
				}
			}
			_, _, rErr := rewriteCollectorLoopbackConfig([]byte(seqBQMapYAML), c, "logs", ep)
			checkSeqBQMapErr("rewriteCollectorLoopbackConfig", rErr)
			checkSeqBQMapErr("validateRunConfig", validateRunConfig(t.Context(), &c, nil))
		})

		bqCustomYAML := `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  bigquery/custom:
    redaction:
      enabled: true
      blocked_value_patterns:
        "secret::token": val
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		bqCustomPath := filepath.Join(t.TempDir(), "unused-bq-custom-map.yaml")
		if wErr := os.WriteFile(bqCustomPath, []byte(bqCustomYAML), 0o600); wErr != nil {
			t.Fatalf("write config: %v", wErr)
		}
		bqCustomCfg := allowedCfg
		bqCustomCfg.CollectorConfig = bqCustomPath
		_, _, rwErr := rewriteCollectorLoopbackConfig([]byte(bqCustomYAML), bqCustomCfg, "logs", ep)
		if rwErr == nil || !strings.Contains(rwErr.Error(), "exporters.bigquery/custom.redaction.blocked_value_patterns") || !strings.Contains(rwErr.Error(), "expected YAML sequence of strings, got map") {
			t.Fatalf("rewriteCollectorLoopbackConfig(bigquery/custom map) = %v, want index-safe map rejection", rwErr)
		}
		if strings.Contains(rwErr.Error(), "secret::token") || strings.Contains(rwErr.Error(), "::") {
			t.Fatalf("rewriteCollectorLoopbackConfig(bigquery/custom map) leaked key: %q", rwErr.Error())
		}

		bqSpacedUnusedMapYAML := `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  "bigquery /west":
    redaction:
      enabled: true
      blocked_value_patterns:
        mode: strict
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		spacedUnusedPath := filepath.Join(t.TempDir(), "unused-bq-spaced-map.yaml")
		if wErr := os.WriteFile(spacedUnusedPath, []byte(bqSpacedUnusedMapYAML), 0o600); wErr != nil {
			t.Fatalf("write config: %v", wErr)
		}
		spacedUnusedCfg := allowedCfg
		spacedUnusedCfg.CollectorConfig = spacedUnusedPath
		if _, _, sRWErr := rewriteCollectorLoopbackConfig([]byte(bqSpacedUnusedMapYAML), spacedUnusedCfg, "logs", ep); sRWErr == nil ||
			!strings.Contains(sRWErr.Error(), "exporters.bigquery/west.redaction.blocked_value_patterns") ||
			!strings.Contains(sRWErr.Error(), "expected YAML sequence of strings, got map") {
			t.Fatalf("rewriteCollectorLoopbackConfig(unused \"bigquery /west\" map) = %v, want normalized bigquery/west map error", sRWErr)
		}
		if sPreErr := validateRunConfig(t.Context(), &spacedUnusedCfg, nil); sPreErr == nil ||
			!strings.Contains(sPreErr.Error(), "exporters.bigquery/west.redaction.blocked_value_patterns") ||
			!strings.Contains(sPreErr.Error(), "expected YAML sequence of strings, got map") {
			t.Fatalf("validateRunConfig(unused \"bigquery /west\" map) = %v, want normalized bigquery/west map error", sPreErr)
		}

		for _, rejCase := range []struct {
			name     string
			yaml     string
			wantSubs []string
		}{
			{
				name: "active_noncanonical_bigquery_exporter_key_rejected",
				yaml: `
receivers:
  otlp: {}
exporters:
  "bigquery /west":
    project: bench-project
    dataset: otel_bench
    location: US
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: ["bigquery /west"]
`,
				wantSubs: []string{`"bigquery /west"`, `"bigquery/west"`},
			},
			{
				name: "unused_noncanonical_valid_bigquery_exporter_key_rejected",
				yaml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  "bigquery /west":
    project: bench-project
    dataset: otel_bench
    location: US
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantSubs: []string{`"bigquery /west"`, `"bigquery/west"`},
			},
			{
				name: "unused_trailing_space_bigquery_exporter_key_rejected",
				yaml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  "bigquery/west ":
    project: bench-project
    dataset: otel_bench
    location: US
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantSubs: []string{`"bigquery/west "`, `"bigquery/west"`},
			},
			{
				name: "unused_duplicate_canonical_bigquery_exporter_keys_rejected",
				yaml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
  "bigquery /west":
    project: bench-project
    dataset: otel_bench
    location: US
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantSubs: []string{"duplicate exporters", `"bigquery/west"`},
			},
			{
				name: "unused_duplicate_canonical_non_bigquery_exporter_keys_rejected",
				yaml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  debug/a: {}
  "debug /a": {}
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantSubs: []string{"duplicate exporters", `"debug/a"`},
			},
			{
				name: "unused_noncanonical_file_exporter_with_path_rejected",
				yaml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  "file /audit":
    path: /tmp/audit.json
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantSubs: []string{`"file /audit"`, `"file/audit"`},
			},
			{
				name: "unused_noncanonical_file_exporter_empty_rejected",
				yaml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  "file /audit": {}
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantSubs: []string{`"file /audit"`, `"file/audit"`},
			},
			{
				name: "unused_noncanonical_otlp_exporter_rejected",
				yaml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  "otlp /a": {}
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantSubs: []string{`"otlp /a"`, `"otlp/a"`},
			},
			{
				name: "unused_noncanonical_otlphttp_exporter_rejected",
				yaml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  "otlphttp /a": {}
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantSubs: []string{`"otlphttp /a"`, `"otlphttp/a"`},
			},
			{
				name: "unused_noncanonical_debug_bool_body_rejected",
				yaml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  "debug /a": true
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantSubs: []string{`"debug /a"`, "YAML map or null", "boolean"},
			},
			{
				name: "unused_noncanonical_debug_slice_body_rejected",
				yaml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  "debug /a": [1, 2]
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantSubs: []string{`"debug /a"`, "YAML map or null", "sequence"},
			},
		} {
			t.Run(rejCase.name, func(t *testing.T) {
				p := filepath.Join(t.TempDir(), rejCase.name+".yaml")
				if wErr := os.WriteFile(p, []byte(rejCase.yaml), 0o600); wErr != nil {
					t.Fatalf("write config: %v", wErr)
				}
				c := allowedCfg
				c.CollectorConfig = p
				for _, fn := range []struct {
					label string
					err   error
				}{
					{label: "rewriteCollectorLoopbackConfig", err: func() error { _, _, e := rewriteCollectorLoopbackConfig([]byte(rejCase.yaml), c, "logs", ep); return e }()},
					{label: "validateRunConfig", err: validateRunConfig(t.Context(), &c, nil)},
				} {
					if fn.err == nil {
						t.Fatalf("%s(%s) succeeded, want error matching %v", fn.label, rejCase.name, rejCase.wantSubs)
					}
					for _, sub := range rejCase.wantSubs {
						if !strings.Contains(fn.err.Error(), sub) {
							t.Fatalf("%s(%s) = %q, want %q", fn.label, rejCase.name, fn.err.Error(), sub)
						}
					}
				}
			})
		}

		// Canonical exporters map key referenced by spaced pipeline ID is valid;
		// env-expanded pipeline references (e.g. "bigquery /${env:LANE}") also normalize.
		bqCanonicalWithSpacedPipeRefYAML := `
receivers:
  otlp: {}
exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: ["bigquery /west"]
`
		spacedPipePath := filepath.Join(t.TempDir(), "canonical-bq-spaced-pipe-ref.yaml")
		if wErr := os.WriteFile(spacedPipePath, []byte(bqCanonicalWithSpacedPipeRefYAML), 0o600); wErr != nil {
			t.Fatalf("write config: %v", wErr)
		}
		spacedPipeCfg := allowedCfg
		spacedPipeCfg.CollectorConfig = spacedPipePath
		rewrittenSpacedYAML, spacedMeta, activeSpacedErr := rewriteCollectorLoopbackConfig([]byte(bqCanonicalWithSpacedPipeRefYAML), spacedPipeCfg, "logs", ep)
		if activeSpacedErr != nil {
			t.Fatalf("rewriteCollectorLoopbackConfig(canonical exporters + spaced pipeline ref) = %v, want nil", activeSpacedErr)
		}
		if spacedMeta.activeExporterID != "bigquery/west" {
			t.Fatalf("activeExporterID = %q, want normalized \"bigquery/west\"", spacedMeta.activeExporterID)
		}
		var rewrittenSpacedDoc map[string]any
		if uErr := yaml.Unmarshal(rewrittenSpacedYAML, &rewrittenSpacedDoc); uErr != nil {
			t.Fatalf("unmarshal rewrittenSpacedYAML: %v", uErr)
		}
		rewrittenExps, _ := rewrittenSpacedDoc["exporters"].(map[string]any)
		if _, ok := rewrittenExps["bigquery/west"]; !ok || len(rewrittenExps) != 1 {
			t.Fatalf("rewritten exporters = %+v, want only bigquery/west", rewrittenExps)
		}
		svcMap, _ := rewrittenSpacedDoc["service"].(map[string]any)
		pipesMap, _ := svcMap["pipelines"].(map[string]any)
		logsPipe, _ := pipesMap["logs"].(map[string]any)
		pipeExps, pErr := extractYAMLStringSlice(logsPipe["exporters"])
		if pErr != nil || !slices.Equal(pipeExps, []string{"bigquery/west"}) {
			t.Fatalf("rewritten service.pipelines.logs.exporters = (%v, %v), want [bigquery/west]", pipeExps, pErr)
		}
		if preSpacedErr := validateRunConfig(t.Context(), &spacedPipeCfg, nil); preSpacedErr != nil {
			t.Fatalf("validateRunConfig(canonical exporters + spaced pipeline ref) = %v, want nil", preSpacedErr)
		}
		if !matchesExporterLabel(map[string]string{"exporter": "bigquery/west"}, "bigquery /west") ||
			!matchesExporterLabel(map[string]string{"exporter": "bigquery/west"}, spacedMeta.activeExporterID) {
			t.Fatal("matchesExporterLabel failed to normalize spaced bigquery component ID")
		}

		t.Run("unused_noncanonical_debug_nop_exporters_allowed_and_pruned", func(t *testing.T) {
			debugYAML := `
receivers:
  otlp: {}
exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
  "debug /a": {}
  "debug /detail":
    verbosity: detailed
  "debug /nil": null
  "nop /audit": {}
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: ["bigquery /west"]
`
			debugPath := filepath.Join(t.TempDir(), "unused-noncanonical-debug.yaml")
			if wErr := os.WriteFile(debugPath, []byte(debugYAML), 0o600); wErr != nil {
				t.Fatalf("write config: %v", wErr)
			}
			debugCfg := allowedCfg
			debugCfg.CollectorConfig = debugPath
			rwDebugYAML, debugMeta, rwErr := rewriteCollectorLoopbackConfig([]byte(debugYAML), debugCfg, "logs", ep)
			if rwErr != nil {
				t.Fatalf("rewriteCollectorLoopbackConfig(unused non-canonical debug) = %v, want nil", rwErr)
			}
			if debugMeta.activeExporterID != "bigquery/west" {
				t.Fatalf("activeExporterID = %q, want bigquery/west", debugMeta.activeExporterID)
			}
			var rwDoc map[string]any
			if uErr := yaml.Unmarshal(rwDebugYAML, &rwDoc); uErr != nil {
				t.Fatalf("unmarshal rewritten YAML: %v", uErr)
			}
			exps, _ := rwDoc["exporters"].(map[string]any)
			if _, hasBQ := exps["bigquery/west"]; !hasBQ || len(exps) != 1 {
				t.Fatalf("rewritten exporters = %+v, want only bigquery/west", exps)
			}
			if preErr := validateRunConfig(t.Context(), &debugCfg, nil); preErr != nil {
				t.Fatalf("validateRunConfig(unused non-canonical debug) = %v, want nil", preErr)
			}
		})

		t.Run("unused_noncanonical_unfamiliar_exporter_types_rejected", func(t *testing.T) {
			for _, tc := range []struct {
				name      string
				key       string
				canonical string
			}{
				{name: "custom_empty", key: "custom /a", canonical: "custom/a"},
				{name: "kafka_empty", key: "kafka /a", canonical: "kafka/a"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					rejYAML := fmt.Sprintf(`
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  %q: {}
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`, tc.key)
					p := filepath.Join(t.TempDir(), tc.name+".yaml")
					if wErr := os.WriteFile(p, []byte(rejYAML), 0o600); wErr != nil {
						t.Fatalf("write config: %v", wErr)
					}
					c := allowedCfg
					c.CollectorConfig = p
					for _, fn := range []struct {
						label string
						err   error
					}{
						{label: "rewriteCollectorLoopbackConfig", err: func() error { _, _, e := rewriteCollectorLoopbackConfig([]byte(rejYAML), c, "logs", ep); return e }()},
						{label: "validateRunConfig", err: validateRunConfig(t.Context(), &c, nil)},
					} {
						if fn.err == nil {
							t.Fatalf("%s(%s) succeeded, want non-canonical rejection", fn.label, tc.name)
						}
						msg := fn.err.Error()
						if !strings.Contains(msg, fmt.Sprintf("%q", tc.key)) || !strings.Contains(msg, fmt.Sprintf("%q", tc.canonical)) || !strings.Contains(msg, "must use canonical component ID") {
							t.Fatalf("%s(%s) = %q, want canonical ID error for %q -> %q", fn.label, tc.name, msg, tc.key, tc.canonical)
						}
					}
				})
			}
		})

		t.Run("env_provided_exporter_bodies_checked_after_expansion", func(t *testing.T) {
			envBodyYAML := `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  debug/a: '${env:ENV_EXPORTER_BODY}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
			envBodyPath := filepath.Join(t.TempDir(), "env-body.yaml")
			if wErr := os.WriteFile(envBodyPath, []byte(envBodyYAML), 0o600); wErr != nil {
				t.Fatalf("write config: %v", wErr)
			}
			for _, okCase := range []struct {
				name string
				set  bool
				val  string
			}{
				{name: "map_body", set: true, val: "{verbosity: basic}"},
				{name: "null_body", set: true, val: "null"},
				{name: "empty_body", set: true, val: ""},
				{name: "whitespace_comment_body", set: true, val: "   \n# comment\n"},
				{name: "unset_body", set: false},
			} {
				t.Run(okCase.name, func(t *testing.T) {
					t.Setenv("ENV_EXPORTER_BODY", "")
					if !okCase.set {
						_ = os.Unsetenv("ENV_EXPORTER_BODY")
					} else {
						t.Setenv("ENV_EXPORTER_BODY", okCase.val)
					}
					c := allowedCfg
					c.CollectorConfig = envBodyPath
					rwOut, _, rwErr := rewriteCollectorLoopbackConfig([]byte(envBodyYAML), c, "logs", ep)
					if rwErr != nil {
						t.Fatalf("rewriteCollectorLoopbackConfig(%s) = %v, want nil", okCase.name, rwErr)
					}
					var rwDoc map[string]any
					if uErr := yaml.Unmarshal(rwOut, &rwDoc); uErr != nil {
						t.Fatalf("unmarshal rewritten YAML: %v", uErr)
					}
					if exps, _ := rwDoc["exporters"].(map[string]any); len(exps) != 1 {
						t.Fatalf("rewritten exporters = %+v, want only bigquery", exps)
					}
					if preErr := validateRunConfig(t.Context(), &c, nil); preErr != nil {
						t.Fatalf("validateRunConfig(%s) = %v, want nil", okCase.name, preErr)
					}
				})
			}

			for _, badCase := range []struct {
				name     string
				rawExpr  string
				set      bool
				envVal   string
				wantSubs []string
				secrets  []string
			}{
				{
					name:     "resolved_bool_rejected_without_leak",
					rawExpr:  "'${env:ENV_EXPORTER_BODY}'",
					set:      true,
					envVal:   "true",
					wantSubs: []string{"YAML map or null", "boolean"},
					secrets:  []string{"ENV_EXPORTER_BODY", "true"},
				},
				{
					name:     "resolved_sequence_rejected_without_leak",
					rawExpr:  "'${env:ENV_EXPORTER_BODY}'",
					set:      true,
					envVal:   "[SECRET_ITEM_A, SECRET_ITEM_B]",
					wantSubs: []string{"YAML map or null", "sequence"},
					secrets:  []string{"SECRET_ITEM_A", "SECRET_ITEM_B"},
				},
				{
					name:     "resolved_plain_string_rejected_without_leak",
					rawExpr:  "'${env:ENV_EXPORTER_BODY}'",
					set:      true,
					envVal:   "SECRET_PLAIN_TEXT",
					wantSubs: []string{"YAML map or null", "string"},
					secrets:  []string{"SECRET_PLAIN_TEXT"},
				},
				{
					name:     "resolved_quoted_map_string_rejected_without_leak",
					rawExpr:  "'${env:ENV_EXPORTER_BODY}'",
					set:      true,
					envVal:   `"{verbosity: SECRET_BASIC}"`,
					wantSubs: []string{"YAML map or null", "string"},
					secrets:  []string{"SECRET_BASIC", "verbosity"},
				},
				{
					name:     "composite_string_with_map_rejected_without_leak",
					rawExpr:  "'prefix_${env:ENV_EXPORTER_BODY}'",
					set:      true,
					envVal:   "{verbosity: SECRET_BASIC}",
					wantSubs: []string{"YAML map or null", "string"},
					secrets:  []string{"prefix_", "SECRET_BASIC", "ENV_EXPORTER_BODY"},
				},
				{
					name:     "escaped_dollar_string_rejected_without_leak",
					rawExpr:  "'$${env:SECRET_ESCAPED_BODY}'",
					wantSubs: []string{"YAML map or null", "string"},
					secrets:  []string{"SECRET_ESCAPED_BODY"},
				},
				{
					name:     "plain_literal_string_without_dollar_rejected",
					rawExpr:  "plain_literal_str",
					wantSubs: []string{"YAML map or null", "string"},
				},
				{
					name:     "non_string_map_keys_rejected_without_leak",
					rawExpr:  "'${env:ENV_EXPORTER_BODY}'",
					set:      true,
					envVal:   "1:\n  SECRET_INT_VAL",
					wantSubs: []string{"invalid environment variable YAML value"},
					secrets:  []string{"SECRET_INT_VAL"},
				},
				{
					name:     "multidoc_yaml_env_rejected_without_leak",
					rawExpr:  "'${env:ENV_EXPORTER_BODY}'",
					set:      true,
					envVal:   "verbosity: SECRET_DOC1\n---\nother: SECRET_DOC2",
					wantSubs: []string{"multi-document YAML"},
					secrets:  []string{"SECRET_DOC1", "SECRET_DOC2"},
				},
				{
					name:     "unclosed_nested_ref_rejected_without_leak",
					rawExpr:  "'${env:ENV_EXPORTER_BODY}'",
					set:      true,
					envVal:   "${env:SECRET_UNCLOSED_BODY",
					wantSubs: []string{"unclosed ${...} reference"},
					secrets:  []string{"SECRET_UNCLOSED_BODY"},
				},
				{
					name:     "unsupported_scheme_rejected_without_leak",
					rawExpr:  "'${file:/SECRET_FILE_PATH}'",
					wantSubs: []string{"unsupported collector config provider"},
					secrets:  []string{"SECRET_FILE_PATH"},
				},
			} {
				t.Run(badCase.name, func(t *testing.T) {
					t.Setenv("ENV_EXPORTER_BODY", "")
					if !badCase.set {
						_ = os.Unsetenv("ENV_EXPORTER_BODY")
					} else {
						t.Setenv("ENV_EXPORTER_BODY", badCase.envVal)
					}
					y := fmt.Sprintf(`
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  debug/a: %s
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`, badCase.rawExpr)
					p := filepath.Join(t.TempDir(), badCase.name+".yaml")
					if wErr := os.WriteFile(p, []byte(y), 0o600); wErr != nil {
						t.Fatalf("write config: %v", wErr)
					}
					c := allowedCfg
					c.CollectorConfig = p
					for _, fn := range []struct {
						label string
						err   error
					}{
						{label: "rewriteCollectorLoopbackConfig", err: func() error { _, _, e := rewriteCollectorLoopbackConfig([]byte(y), c, "logs", ep); return e }()},
						{label: "validateRunConfig", err: validateRunConfig(t.Context(), &c, nil)},
					} {
						if fn.err == nil {
							t.Fatalf("%s(%s) succeeded unexpectedly", fn.label, badCase.name)
						}
						msg := fn.err.Error()
						for _, sub := range badCase.wantSubs {
							if !strings.Contains(msg, sub) {
								t.Fatalf("%s(%s) = %q, want %q", fn.label, badCase.name, msg, sub)
							}
						}
						for _, secret := range badCase.secrets {
							if strings.Contains(msg, secret) {
								t.Fatalf("%s(%s) leaked %q in %q", fn.label, badCase.name, secret, msg)
							}
						}
					}
				})
			}

			t.Run("interpolated_active_exporter_bool_body_masks_selected_key", func(t *testing.T) {
				t.Setenv("ROUTE", "SECRET_BLUE_ROUTE")
				t.Setenv("ACTIVE_BODY", "true")
				y := `
receivers:
  otlp: {}
exporters:
  bigquery/SECRET_BLUE_ROUTE: '${env:ACTIVE_BODY}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: ["bigquery/${env:ROUTE}"]
`
				p := filepath.Join(t.TempDir(), "active-bool-body.yaml")
				if wErr := os.WriteFile(p, []byte(y), 0o600); wErr != nil {
					t.Fatalf("write config: %v", wErr)
				}
				c := allowedCfg
				c.CollectorConfig = p
				for _, fn := range []struct {
					label string
					err   error
				}{
					{label: "rewriteCollectorLoopbackConfig", err: func() error { _, _, e := rewriteCollectorLoopbackConfig([]byte(y), c, "logs", ep); return e }()},
					{label: "validateRunConfig", err: validateRunConfig(t.Context(), &c, nil)},
				} {
					if fn.err == nil {
						t.Fatalf("%s succeeded unexpectedly", fn.label)
					}
					msg := fn.err.Error()
					if !strings.Contains(msg, "<interpolated-exporter>") || !strings.Contains(msg, "boolean") {
						t.Fatalf("%s = %q, want <interpolated-exporter> and boolean", fn.label, msg)
					}
					for _, secret := range []string{"SECRET_BLUE_ROUTE", "ROUTE", "ACTIVE_BODY"} {
						if strings.Contains(msg, secret) {
							t.Fatalf("%s leaked %q in %q", fn.label, secret, msg)
						}
					}
				}
			})
		})

		t.Run("pipeline_exporter_env_expansion_accepts_valid_and_redacts_bad_refs", func(t *testing.T) {
			t.Setenv("TEST_BQ_LANE", "west")
			t.Setenv("TEST_BQ_UNSET_LANE", "")
			_ = os.Unsetenv("TEST_BQ_UNSET_LANE")
			t.Setenv("TEST_BQ_FULL_EXP", "bigquery/west")
			t.Setenv("TEST_BQ_SECRET_INT", "987654")
			t.Setenv("TEST_BQ_SECRET_BOOL", "TRUE")
			for _, pipeExpr := range []string{
				`["bigquery /${env:TEST_BQ_LANE}"]`,
				`["bigquery/${env:TEST_BQ_LANE:-west}"]`,
				`["bigquery /${env:TEST_BQ_UNSET_LANE:-west}"]`,
				`["${env:TEST_BQ_FULL_EXP}"]`,
			} {
				envYAML := fmt.Sprintf(`
receivers:
  otlp: {}
exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: %s
`, pipeExpr)
				envPath := filepath.Join(t.TempDir(), "pipe-env.yaml")
				if wErr := os.WriteFile(envPath, []byte(envYAML), 0o600); wErr != nil {
					t.Fatalf("write config: %v", wErr)
				}
				envCfg := allowedCfg
				envCfg.CollectorConfig = envPath
				rwOut, envMeta, rwErr := rewriteCollectorLoopbackConfig([]byte(envYAML), envCfg, "logs", ep)
				if rwErr != nil {
					t.Fatalf("rewriteCollectorLoopbackConfig(%s) = %v, want nil", pipeExpr, rwErr)
				}
				if envMeta.activeExporterID != "bigquery/west" {
					t.Fatalf("activeExporterID = %q, want bigquery/west", envMeta.activeExporterID)
				}
				var envDoc map[string]any
				if uErr := yaml.Unmarshal(rwOut, &envDoc); uErr != nil {
					t.Fatalf("unmarshal rewritten: %v", uErr)
				}
				sMap, _ := envDoc["service"].(map[string]any)
				pMap, _ := sMap["pipelines"].(map[string]any)
				lPipe, _ := pMap["logs"].(map[string]any)
				gotPipeExps, eErr := extractYAMLStringSlice(lPipe["exporters"])
				if eErr != nil || !slices.Equal(gotPipeExps, []string{"bigquery/west"}) {
					t.Fatalf("rewritten exporters = (%v, %v), want [bigquery/west]", gotPipeExps, eErr)
				}
				if preErr := validateRunConfig(t.Context(), &envCfg, nil); preErr != nil {
					t.Fatalf("validateRunConfig(%s) = %v, want nil", pipeExpr, preErr)
				}
			}

			for _, badCase := range []struct {
				name    string
				expr    string
				secrets []string
			}{
				{name: "odd_escaped_dollar", expr: `["bigquery /$$${env:TEST_BQ_LANE}"]`, secrets: []string{"TEST_BQ_LANE", "west"}},
				{name: "unclosed_env_ref", expr: `["bigquery /${env:SECRET_UNCLOSED"]`, secrets: []string{"SECRET_UNCLOSED"}},
				{name: "unsupported_provider", expr: `["bigquery /${file:/SECRET_PROVIDER_PATH}"]`, secrets: []string{"SECRET_PROVIDER_PATH", "file"}},
				{name: "set_var_unused_default_dollar_dollar", expr: `["bigquery/${env:TEST_BQ_LANE:-$$}"]`, secrets: []string{"TEST_BQ_LANE", "west", "$$"}},
				{name: "unset_var_default_dollar_dollar", expr: `["bigquery/${env:TEST_BQ_UNSET_LANE:-$$}"]`, secrets: []string{"TEST_BQ_UNSET_LANE"}},
				{name: "set_var_unused_default_opaque_dollar", expr: `["bigquery/${env:TEST_BQ_LANE:-$SECRET_UNUSED}"]`, secrets: []string{"TEST_BQ_LANE", "west", "SECRET_UNUSED"}},
				{name: "unset_var_default_opaque_dollar", expr: `["bigquery/${env:TEST_BQ_UNSET_LANE:-$SECRET_UNUSED}"]`, secrets: []string{"TEST_BQ_UNSET_LANE", "SECRET_UNUSED"}},
				{name: "set_var_escaped_braces_default", expr: `["bigquery/${env:TEST_BQ_LANE:-$${SECRET_ESCAPED}}"]`, secrets: []string{"TEST_BQ_LANE", "west", "SECRET_ESCAPED"}},
				{name: "unset_var_escaped_braces_default", expr: `["bigquery/${env:TEST_BQ_UNSET_LANE:-$${SECRET_ESCAPED}}"]`, secrets: []string{"TEST_BQ_UNSET_LANE", "SECRET_ESCAPED"}},
				{name: "standalone_coerced_int_secret", expr: `["${env:TEST_BQ_SECRET_INT}"]`, secrets: []string{"987654", "TEST_BQ_SECRET_INT"}},
				{name: "standalone_coerced_bool_secret", expr: `["${env:TEST_BQ_SECRET_BOOL}"]`, secrets: []string{"TRUE", "TEST_BQ_SECRET_BOOL"}},
			} {
				badYAML := fmt.Sprintf(`
receivers:
  otlp: {}
exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: %s
`, badCase.expr)
				badPath := filepath.Join(t.TempDir(), badCase.name+".yaml")
				if wErr := os.WriteFile(badPath, []byte(badYAML), 0o600); wErr != nil {
					t.Fatalf("write config: %v", wErr)
				}
				badCfg := allowedCfg
				badCfg.CollectorConfig = badPath
				_, _, rwErr := rewriteCollectorLoopbackConfig([]byte(badYAML), badCfg, "logs", ep)
				if rwErr == nil {
					t.Fatalf("rewriteCollectorLoopbackConfig(%s) succeeded, want error", badCase.name)
				}
				preErr := validateRunConfig(t.Context(), &badCfg, nil)
				if preErr == nil {
					t.Fatalf("validateRunConfig(%s) succeeded, want error", badCase.name)
				}
				for _, secret := range badCase.secrets {
					if strings.Contains(rwErr.Error(), secret) || strings.Contains(preErr.Error(), secret) {
						t.Fatalf("%s leaked %q: rwErr=%q preErr=%q", badCase.name, secret, rwErr.Error(), preErr.Error())
					}
				}
			}

			t.Run("escaped_double_dollar_preserves_literal_without_env_expansion", func(t *testing.T) {
				t.Setenv("SECRET_LITERAL", "SHOULD_NOT_EXPAND_VAL")
				for _, litCase := range []struct {
					name    string
					expr    string
					wantSub string
				}{
					{name: "space_literal", expr: `["bigquery /$${SECRET_LITERAL}"]`, wantSub: "bigquery /${SECRET_LITERAL}"},
					{name: "env_prefix_literal", expr: `["bigquery/$${env:SECRET_LITERAL}"]`, wantSub: "bigquery/${env:SECRET_LITERAL}"},
				} {
					litYAML := fmt.Sprintf(`
receivers:
  otlp: {}
exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: %s
`, litCase.expr)
					litPath := filepath.Join(t.TempDir(), litCase.name+".yaml")
					if wErr := os.WriteFile(litPath, []byte(litYAML), 0o600); wErr != nil {
						t.Fatalf("write config: %v", wErr)
					}
					litCfg := allowedCfg
					litCfg.CollectorConfig = litPath
					_, _, rwErr := rewriteCollectorLoopbackConfig([]byte(litYAML), litCfg, "logs", ep)
					if rwErr == nil || !strings.Contains(rwErr.Error(), litCase.wantSub) {
						t.Fatalf("rewriteCollectorLoopbackConfig(%s) = %v, want %q", litCase.name, rwErr, litCase.wantSub)
					}
					preErr := validateRunConfig(t.Context(), &litCfg, nil)
					if preErr == nil || !strings.Contains(preErr.Error(), litCase.wantSub) {
						t.Fatalf("validateRunConfig(%s) = %v, want %q", litCase.name, preErr, litCase.wantSub)
					}
					if strings.Contains(rwErr.Error(), "SHOULD_NOT_EXPAND_VAL") || strings.Contains(preErr.Error(), "SHOULD_NOT_EXPAND_VAL") {
						t.Fatalf("%s expanded escaped env literal: rwErr=%q preErr=%q", litCase.name, rwErr.Error(), preErr.Error())
					}
				}
			})

			t.Run("interpolated_undefined_exporter_uses_value_free_label", func(t *testing.T) {
				t.Setenv("ROUTE", "SECRET_ROUTE_MARKER")
				for _, undefTC := range []struct {
					name          string
					exportersYAML string
					wantSub       string
				}{
					{
						name:          "missing_exporters_section",
						exportersYAML: "",
						wantSub:       "exporters section is missing",
					},
					{
						name: "missing_key_in_exporters_section",
						exportersYAML: `exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
`,
						wantSub: "defined exporters:",
					},
				} {
					t.Run(undefTC.name, func(t *testing.T) {
						undefYAML := fmt.Sprintf(`
receivers:
  otlp: {}
%sservice:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: ["bigquery/${env:ROUTE}"]
`, undefTC.exportersYAML)
						undefPath := filepath.Join(t.TempDir(), undefTC.name+".yaml")
						if wErr := os.WriteFile(undefPath, []byte(undefYAML), 0o600); wErr != nil {
							t.Fatalf("write config: %v", wErr)
						}
						undefCfg := allowedCfg
						undefCfg.CollectorConfig = undefPath
						for _, res := range []struct {
							label string
							err   error
						}{
							{label: "rewriteCollectorLoopbackConfig", err: func() error {
								_, _, e := rewriteCollectorLoopbackConfig([]byte(undefYAML), undefCfg, "logs", ep)
								return e
							}()},
							{label: "validateRunConfig", err: validateRunConfig(t.Context(), &undefCfg, nil)},
						} {
							if res.err == nil {
								t.Fatalf("%s succeeded, want undefined exporter error", res.label)
							}
							msg := res.err.Error()
							if !strings.Contains(msg, "<interpolated-exporter>") || !strings.Contains(msg, undefTC.wantSub) {
								t.Fatalf("%s = %q, want <interpolated-exporter> and %q", res.label, msg, undefTC.wantSub)
							}
							for _, secret := range []string{"SECRET_ROUTE_MARKER", "ROUTE"} {
								if strings.Contains(msg, secret) {
									t.Fatalf("%s leaked %q in %q", res.label, secret, msg)
								}
							}
						}
					})
				}
			})

			t.Run("multi_exporter_count_error_redacts_interpolated_entries", func(t *testing.T) {
				t.Setenv("SECRET_VAR", "SECRET_VALUE_MARKER")
				multiYAML := `
receivers:
  otlp: {}
exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery/west, "bigquery/${env:SECRET_VAR:-SECRET_DEFAULT}"]
`
				multiPath := filepath.Join(t.TempDir(), "multi-interpolated-exporter.yaml")
				if wErr := os.WriteFile(multiPath, []byte(multiYAML), 0o600); wErr != nil {
					t.Fatalf("write config: %v", wErr)
				}
				multiCfg := allowedCfg
				multiCfg.CollectorConfig = multiPath
				for _, res := range []struct {
					label string
					err   error
				}{
					{label: "rewriteCollectorLoopbackConfig", err: func() error {
						_, _, e := rewriteCollectorLoopbackConfig([]byte(multiYAML), multiCfg, "logs", ep)
						return e
					}()},
					{label: "validateRunConfig", err: validateRunConfig(t.Context(), &multiCfg, nil)},
				} {
					if res.err == nil {
						t.Fatalf("%s succeeded, want multi-exporter error", res.label)
					}
					msg := res.err.Error()
					if !strings.Contains(msg, "<interpolated-exporter>") || !strings.Contains(msg, "got 2") {
						t.Fatalf("%s = %q, want <interpolated-exporter> and got 2", res.label, msg)
					}
					for _, secret := range []string{"SECRET_VAR", "SECRET_DEFAULT", "SECRET_VALUE_MARKER"} {
						if strings.Contains(msg, secret) {
							t.Fatalf("%s leaked %q in %q", res.label, secret, msg)
						}
					}
				}
			})

			t.Run("env_selected_exporter_uses_diagnostic_label_in_field_and_cross_signal_errors", func(t *testing.T) {
				for _, pipeForm := range []struct {
					name       string
					pipeLine   string
					crossLine  string
					setEnvFunc func(t *testing.T, route string)
				}{
					{
						name:      "element_env",
						pipeLine:  `["bigquery/${env:ROUTE}"]`,
						crossLine: `["bigquery/${env:ROUTE}"]`,
						setEnvFunc: func(t *testing.T, route string) {
							t.Helper()
							t.Setenv("ROUTE", route)
						},
					},
					{
						name:      "whole_list_env",
						pipeLine:  `'${env:PIPE_EXPORTERS}'`,
						crossLine: `'${env:PIPE_EXPORTERS}'`,
						setEnvFunc: func(t *testing.T, route string) {
							t.Helper()
							t.Setenv("PIPE_EXPORTERS", fmt.Sprintf("[bigquery/%s]", route))
						},
					},
				} {
					t.Run(pipeForm.name, func(t *testing.T) {
						makeExportersPair := func(body string) string {
							var b strings.Builder
							for _, route := range []string{"blue", "green"} {
								fmt.Fprintf(&b, "  bigquery/%s:\n    project: bench-project\n    dataset: otel_bench\n    location: US\n%s", route, body)
							}
							return b.String()
						}

						for _, errCase := range []struct {
							name          string
							expBody       string
							wantSub       string
							preflightOnly bool
						}{
							{
								name: "field_blocked_value_patterns",
								expBody: `    redaction:
      enabled: true
      blocked_value_patterns:
        - "[unclosed"
`,
								wantSub: "exporters.<interpolated-exporter>.redaction.blocked_value_patterns",
							},
							{
								name: "decode_retry_duration",
								expBody: `    retry_on_failure:
      max_elapsed_time: not_a_duration
`,
								wantSub:       `decoding collector exporter "<interpolated-exporter>" config`,
								preflightOnly: true,
							},
							{
								name: "decode_write_int",
								expBody: `    write:
      stream_pool_size: not_an_int
`,
								wantSub: `decoding collector exporter "<interpolated-exporter>" write config`,
							},
							{
								name: "write_stream_pool_limit",
								expBody: `    write:
      stream_pool_size: 99
`,
								wantSub: `validating collector exporter "<interpolated-exporter>" write config`,
							},
							{
								name: "sending_queue_storage_disabled",
								expBody: `    sending_queue:
      enabled: true
      storage: file_storage/shared
`,
								wantSub: `collector exporter "<interpolated-exporter>" sending_queue.storage`,
							},
							{
								name: "sending_queue_decode_error",
								expBody: `    sending_queue:
      enabled: true
      queue_size: not_an_int
`,
								wantSub: `decoding collector exporter "<interpolated-exporter>" sending_queue config`,
							},
						} {
							t.Run(errCase.name, func(t *testing.T) {
								yml := fmt.Sprintf("receivers:\n  otlp: {}\nexporters:\n%sservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: %s\n",
									makeExportersPair(errCase.expBody), pipeForm.pipeLine)
								p := filepath.Join(t.TempDir(), errCase.name+".yaml")
								if wErr := os.WriteFile(p, []byte(yml), 0o600); wErr != nil {
									t.Fatalf("write config: %v", wErr)
								}
								runRoute := func(route string) (string, string) {
									pipeForm.setEnvFunc(t, route)
									c := allowedCfg
									c.CollectorConfig = p
									preErr := validateRunConfig(t.Context(), &c, nil)
									if preErr == nil {
										t.Fatalf("expected validateRunConfig error for route %s", route)
									}
									if errCase.preflightOnly {
										return preErr.Error(), preErr.Error()
									}
									_, _, rwErr := rewriteCollectorLoopbackConfig([]byte(yml), c, "logs", ep)
									if rwErr == nil {
										t.Fatalf("expected rewriteCollectorLoopbackConfig error for route %s", route)
									}
									return rwErr.Error(), preErr.Error()
								}
								rwBlue, preBlue := runRoute("blue")
								rwGreen, preGreen := runRoute("green")
								if rwBlue != rwGreen || preBlue != preGreen {
									t.Fatalf("route selection altered error strings:\nrwBlue=%q\nrwGreen=%q\npreBlue=%q\npreGreen=%q", rwBlue, rwGreen, preBlue, preGreen)
								}
								for _, msg := range []string{rwBlue, preBlue} {
									if !strings.Contains(msg, errCase.wantSub) {
										t.Fatalf("error = %q, want %q", msg, errCase.wantSub)
									}
									for _, secret := range []string{"blue", "green"} {
										if strings.Contains(msg, secret) {
											t.Fatalf("error leaked selected route %q in %q", secret, msg)
										}
									}
								}
							})
						}

						// Also verify cross-signal table collision redacts env-selected exporter IDs.
						crossSignalYAML := fmt.Sprintf(`
receivers:
  otlp: {}
exporters:
  bigquery/traces:
    project: bench-project
    dataset: otel_bench
    location: US
    endpoint:
      url: http://127.0.0.1:19001
      admin_url: http://127.0.0.1:19001
      without_authentication: true
    traces:
      table: shared_tbl
  bigquery/blue:
    project: bench-project
    dataset: otel_bench
    location: US
    endpoint:
      url: http://127.0.0.1:19001
      admin_url: http://127.0.0.1:19001
      without_authentication: true
    logs:
      table: shared_tbl
  bigquery/green:
    project: bench-project
    dataset: otel_bench
    location: US
    endpoint:
      url: http://127.0.0.1:19001
      admin_url: http://127.0.0.1:19001
      without_authentication: true
    logs:
      table: shared_tbl
service:
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [bigquery/traces]
    logs:
      receivers: [otlp]
      exporters: %s
`, pipeForm.crossLine)
						crossPath := filepath.Join(t.TempDir(), "cross-signal-route.yaml")
						if wErr := os.WriteFile(crossPath, []byte(crossSignalYAML), 0o600); wErr != nil {
							t.Fatalf("write config: %v", wErr)
						}
						runCross := func(route string) string {
							pipeForm.setEnvFunc(t, route)
							c := RunnerConfig{
								Mode:               ModeCollector,
								CollectorBin:       exe,
								CollectorConfig:    crossPath,
								CollectorAllowLive: true,
								ProjectID:          "live-proj",
								DatasetID:          "live_ds",
								Location:           "US",
								Signals:            []string{"traces", "logs"},
								WorkloadProfile:    WorkloadProfileGenAIMixed,
								Workers:            1,
								BatchSize:          10,
								Duration:           5 * time.Second,
							}
							if nErr := c.Normalize(); nErr != nil {
								t.Fatalf("Normalize(route=%s): %v", route, nErr)
							}
							err := validateRunConfig(t.Context(), &c, nil)
							if err == nil {
								t.Fatalf("validateRunConfig(route=%s) succeeded unexpectedly", route)
							}
							return err.Error()
						}
						cBlue := runCross("blue")
						cGreen := runCross("green")
						if cBlue != cGreen {
							t.Fatalf("cross-signal error differed by route:\nblue:  %q\ngreen: %q", cBlue, cGreen)
						}
						if !strings.Contains(cBlue, "<interpolated-exporter>") {
							t.Fatalf("cross-signal error = %q, want <interpolated-exporter>", cBlue)
						}
						if strings.Contains(cBlue, "blue") || strings.Contains(cBlue, "green") {
							t.Fatalf("cross-signal error leaked route: %q", cBlue)
						}
					})
				}
			})

			t.Run("startup_failure_child_logs_redact_interpolated_exporter_id", func(t *testing.T) {
				bin := configureCollectorHelperEnv(t, "fail_startup_with_exporter_id")
				exportersBlock := `  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  bigquery/east:
    project: bench-project
    dataset: otel_bench
    location: US
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
`
				runStartup := func(pipeLine string) string {
					t.Helper()
					yml := fmt.Sprintf("receivers:\n  otlp: {}\nexporters:\n%sservice:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: %s\n", exportersBlock, pipeLine)
					p := filepath.Join(t.TempDir(), "startup-fail.yaml")
					if wErr := os.WriteFile(p, []byte(yml), 0o600); wErr != nil {
						t.Fatalf("write config: %v", wErr)
					}
					c := RunnerConfig{
						Mode:            ModeCollector,
						CollectorBin:    bin,
						CollectorConfig: p,
						Signals:         []string{"logs"},
						Workers:         1,
						BatchSize:       10,
						TargetRate:      10,
						Duration:        200 * time.Millisecond,
					}
					if nErr := c.Normalize(); nErr != nil {
						t.Fatalf("Normalize: %v", nErr)
					}
					ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
					defer cancel()
					_, _, hardErr := runCollectorSingleSignal(ctx, c, "logs")
					if hardErr == nil {
						t.Fatalf("runCollectorSingleSignal succeeded, want startup error")
					}
					return hardErr.Error()
				}

				// Element form: east vs west produce byte-identical redacted startup diagnostics.
				t.Setenv("STARTUP_ROUTE", "east")
				elemEast := runStartup(`["bigquery/${env:STARTUP_ROUTE}"]`)
				t.Setenv("STARTUP_ROUTE", "west")
				elemWest := runStartup(`["bigquery/${env:STARTUP_ROUTE}"]`)
				if elemEast != elemWest {
					t.Fatalf("element form startup error differed across routes:\neast: %q\nwest: %q", elemEast, elemWest)
				}

				// Whole-list form: [bigquery/east], [bigquery/west], and bare [bigquery] produce byte-identical startup diagnostics.
				t.Setenv("STARTUP_EXPORTERS", "[bigquery/east]")
				listEast := runStartup(`'${env:STARTUP_EXPORTERS}'`)
				t.Setenv("STARTUP_EXPORTERS", "[bigquery/west]")
				listWest := runStartup(`'${env:STARTUP_EXPORTERS}'`)
				t.Setenv("STARTUP_EXPORTERS", "[bigquery]")
				listBare := runStartup(`'${env:STARTUP_EXPORTERS}'`)
				if listEast != listWest || listEast != listBare || elemEast != listEast {
					t.Fatalf("interpolated startup error differed across routes/forms:\nelemEast=%q\nlistEast=%q\nlistWest=%q\nlistBare=%q",
						elemEast, listEast, listWest, listBare)
				}
				for _, want := range []string{
					`"otelcol.component.id": "<interpolated-exporter>"`,
					`failed to start "<interpolated-exporter>" exporter`,
					`bigquerystorage.mtls.googleapis.com:443`,
					`https://bigquery.googleapis.com`,
				} {
					if !strings.Contains(listEast, want) {
						t.Fatalf("startup error = %q, want %q", listEast, want)
					}
				}
				for _, forbidden := range []string{"bigquery/east", "bigquery/west", "east", "west"} {
					if strings.Contains(listEast, forbidden) {
						t.Fatalf("startup error leaked %q in %q", forbidden, listEast)
					}
				}

				// Non-interpolated literal exporter IDs remain visible in startup logs.
				literalErr := runStartup(`[bigquery/west]`)
				if !strings.Contains(literalErr, `"otelcol.component.id": "bigquery/west"`) || strings.Contains(literalErr, "<interpolated-exporter>") {
					t.Fatalf("literal startup error = %q, want bigquery/west without placeholder", literalErr)
				}
			})

			t.Run("interpolated_scalar_and_storage_errors_suppress_resolved_operands", func(t *testing.T) {
				t.Run("sending_queue_storage_interpolated_no_leak", func(t *testing.T) {
					yml := `
extensions:
  file_storage/active: {}
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      storage: '${env:SQ_STORAGE_VAL}'
service:
  extensions: [file_storage/active]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
					p := filepath.Join(t.TempDir(), "sq-storage-env.yaml")
					if wErr := os.WriteFile(p, []byte(yml), 0o600); wErr != nil {
						t.Fatalf("write config: %v", wErr)
					}
					runStorageExpectNil := func(name, cfgYAML, envVal string, setEnv bool) {
						t.Helper()
						t.Run(name, func(t *testing.T) {
							if setEnv {
								t.Setenv("SQ_STORAGE_VAL", envVal)
							} else {
								t.Setenv("SQ_STORAGE_VAL", "")
								if unsetErr := os.Unsetenv("SQ_STORAGE_VAL"); unsetErr != nil {
									t.Fatalf("unsetenv SQ_STORAGE_VAL: %v", unsetErr)
								}
								if val, ok := os.LookupEnv("SQ_STORAGE_VAL"); ok {
									t.Fatalf("SQ_STORAGE_VAL unexpectedly still set to %q", val)
								}
							}
							fp := filepath.Join(t.TempDir(), name+".yaml")
							if wErr := os.WriteFile(fp, []byte(cfgYAML), 0o600); wErr != nil {
								t.Fatalf("write %s: %v", name, wErr)
							}
							c := allowedCfg
							c.CollectorConfig = fp
							if _, _, rwErr := rewriteCollectorLoopbackConfig([]byte(cfgYAML), c, "logs", ep); rwErr != nil {
								t.Fatalf("%s rewrite unexpected error: %v", name, rwErr)
							}
							if preErr := validateRunConfig(t.Context(), &c, nil); preErr != nil {
								t.Fatalf("%s validateRunConfig unexpected error: %v", name, preErr)
							}
						})
					}
					runStorageErr := func(name, cfgYAML, val string) string {
						t.Helper()
						t.Setenv("SQ_STORAGE_VAL", val)
						fp := filepath.Join(t.TempDir(), name+".yaml")
						if wErr := os.WriteFile(fp, []byte(cfgYAML), 0o600); wErr != nil {
							t.Fatalf("write %s: %v", name, wErr)
						}
						c := allowedCfg
						c.CollectorConfig = fp
						_, _, rwErr := rewriteCollectorLoopbackConfig([]byte(cfgYAML), c, "logs", ep)
						preErr := validateRunConfig(t.Context(), &c, nil)
						if rwErr == nil || preErr == nil || rwErr.Error() != preErr.Error() {
							t.Fatalf("%s val=%q rw=%v pre=%v, want matching non-nil errors", name, val, rwErr, preErr)
						}
						return rwErr.Error()
					}
					e1 := runStorageErr("east", yml, "file_storage/SECRET_EAST_EXT")
					e2 := runStorageErr("west", yml, "file_storage/SECRET_WEST_EXT")
					if e1 != e2 || !strings.Contains(e1, "is not enabled in service.extensions") {
						t.Fatalf("inactive storage errors e1=%q e2=%q", e1, e2)
					}
					for _, s := range []string{"SECRET_EAST_EXT", "SECRET_WEST_EXT", "SQ_STORAGE_VAL"} {
						if strings.Contains(e1, s) {
							t.Fatalf("inactive storage error leaked %q in %q", s, e1)
						}
					}

					u1 := runStorageErr("unsupported", yml, "custom_storage/SECRET_UNSUPPORTED")
					if !strings.Contains(u1, "is unsupported; only file_storage*") || strings.Contains(u1, "SECRET_UNSUPPORTED") || strings.Contains(u1, "SQ_STORAGE_VAL") {
						t.Fatalf("unsupported storage error = %q", u1)
					}

					// Standalone confmap YAML-nil env expansions resolve StorageID to nil (valid).
					for _, nilCase := range []struct {
						name string
						val  string
						set  bool
					}{
						{name: "empty", val: "", set: true},
						{name: "spaces", val: "   ", set: true},
						{name: "yaml_null", val: "null", set: true},
						{name: "yaml_tilde", val: "~", set: true},
						{name: "unset", set: false},
					} {
						runStorageExpectNil("nil_"+nilCase.name, yml, nilCase.val, nilCase.set)
					}

					// Non-nil empty / invalid confmap-resolved storage errors suppress secrets.
					for _, badCase := range []struct {
						name string
						tmpl string
						val  string
						sec  string
					}{
						{name: "quoted_empty", tmpl: yml, val: `""`},
						{name: "bool_true", tmpl: yml, val: "true"},
						{name: "prefix_bad_secret", tmpl: strings.ReplaceAll(yml, `'${env:SQ_STORAGE_VAL}'`, `'file_storage/${env:SQ_STORAGE_VAL}'`), val: "bad secret!", sec: "bad secret!"},
						{name: "padded_empty", tmpl: strings.ReplaceAll(yml, `'${env:SQ_STORAGE_VAL}'`, `'  ${env:SQ_STORAGE_VAL}  '`), val: ""},
						{name: "empty_default", tmpl: strings.ReplaceAll(yml, `'${env:SQ_STORAGE_VAL}'`, `'${env:SQ_STORAGE_UNSET:-}'`), val: ""},
					} {
						gotErr := runStorageErr(badCase.name, badCase.tmpl, badCase.val)
						if strings.Contains(gotErr, "SQ_STORAGE_VAL") || strings.Contains(gotErr, "SQ_STORAGE_UNSET") || (badCase.sec != "" && strings.Contains(gotErr, badCase.sec)) {
							t.Fatalf("%s storage error leaked env/secret in %q", badCase.name, gotErr)
						}
					}

					litYAML := strings.ReplaceAll(yml, `'${env:SQ_STORAGE_VAL}'`, `file_storage/missing_literal`)
					if _, _, litErr := rewriteCollectorLoopbackConfig([]byte(litYAML), allowedCfg, "logs", ep); litErr == nil || !strings.Contains(litErr.Error(), "file_storage/missing_literal") {
						t.Fatalf("literal storage error = %v, want file_storage/missing_literal preserved", litErr)
					}
				})

				t.Run("interpolated_boolean_errors_suppress_operand_and_wrapped_numerror", func(t *testing.T) {
					lookup := func(name string) (string, bool) {
						switch name {
						case "BOOL_A":
							return "SECRET_BAD_BOOL_A", true
						case "BOOL_B":
							return "SECRET_BAD_BOOL_B", true
						default:
							return "", false
						}
					}
					_, errA := resolveCollectorYAMLBoolWithLookup("${env:BOOL_A}", "exporters.<interpolated-exporter>.redaction.enabled", lookup)
					_, errB := resolveCollectorYAMLBoolWithLookup("${env:BOOL_B}", "exporters.<interpolated-exporter>.redaction.enabled", lookup)
					if errA == nil || errB == nil {
						t.Fatalf("expected parse bool errors: %v / %v", errA, errB)
					}
					if errA.Error() != errB.Error() {
						t.Fatalf("interpolated boolean errors differed: %q vs %q", errA.Error(), errB.Error())
					}
					if !errors.Is(errA, strconv.ErrSyntax) {
						t.Fatalf("expected errors.Is(errA, strconv.ErrSyntax), got %v", errA)
					}
					fullChain := fmt.Sprintf("%s | %+v", errA.Error(), errors.Unwrap(errA))
					for _, s := range []string{"SECRET_BAD_BOOL_A", "SECRET_BAD_BOOL_B", "BOOL_A", "BOOL_B"} {
						if strings.Contains(fullChain, s) {
							t.Fatalf("boolean error chain leaked %q in %q", s, fullChain)
						}
					}

					_, litErr := resolveCollectorYAMLBoolWithLookup("literal_bad_bool", "exporters.bigquery.redaction.enabled", lookup)
					if litErr == nil || !strings.Contains(litErr.Error(), "literal_bad_bool") {
						t.Fatalf("literal boolean error = %v, want literal_bad_bool preserved", litErr)
					}

					// Exercise through rewriteCollectorLoopbackConfig / validateRunConfig.
					t.Setenv("BOOL_SECRET", "SECRET_NOT_A_BOOL")
					boolYAML := `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    redaction:
      enabled: '${env:BOOL_SECRET}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
					bp := filepath.Join(t.TempDir(), "bool-secret.yaml")
					if wErr := os.WriteFile(bp, []byte(boolYAML), 0o600); wErr != nil {
						t.Fatalf("write config: %v", wErr)
					}
					bc := allowedCfg
					bc.CollectorConfig = bp
					_, _, rwErr := rewriteCollectorLoopbackConfig([]byte(boolYAML), bc, "logs", ep)
					preErr := validateRunConfig(t.Context(), &bc, nil)
					if rwErr == nil || preErr == nil {
						t.Fatalf("expected bool errors: rw=%v pre=%v", rwErr, preErr)
					}
					for _, msg := range []string{rwErr.Error(), preErr.Error()} {
						if !strings.Contains(msg, "invalid syntax") || strings.Contains(msg, "SECRET_NOT_A_BOOL") {
							t.Fatalf("bool error = %q", msg)
						}
					}
				})

				t.Run("interpolated_batch_and_table_errors_suppress_operands", func(t *testing.T) {
					t.Setenv("BAD_DUR", "SECRET_BAD_DURATION")
					t.Setenv("BAD_INT", "SECRET_BAD_INT")
					t.Setenv("BAD_TBL", "secret-bad-table!")
					for _, tc := range []struct {
						name   string
						yml    string
						secret string
					}{
						{
							name: "batch_timeout",
							yml: `
receivers:
  otlp: {}
processors:
  batch:
    timeout: '${env:BAD_DUR}'
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
`,
							secret: "SECRET_BAD_DURATION",
						},
						{
							name: "batch_send_size",
							yml: `
receivers:
  otlp: {}
processors:
  batch:
    send_batch_size: '${env:BAD_INT}'
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch]
      exporters: [bigquery]
`,
							secret: "SECRET_BAD_INT",
						},
						{
							name: "signal_table",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      table: '${env:BAD_TBL}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							secret: "secret-bad-table!",
						},
					} {
						t.Run(tc.name, func(t *testing.T) {
							p := filepath.Join(t.TempDir(), tc.name+".yaml")
							if wErr := os.WriteFile(p, []byte(tc.yml), 0o600); wErr != nil {
								t.Fatalf("write config: %v", wErr)
							}
							c := allowedCfg
							c.CollectorConfig = p
							_, _, rwErr := rewriteCollectorLoopbackConfig([]byte(tc.yml), c, "logs", ep)
							preErr := validateRunConfig(t.Context(), &c, nil)
							if rwErr == nil || preErr == nil {
								t.Fatalf("expected error for %s", tc.name)
							}
							for _, msg := range []string{rwErr.Error(), preErr.Error()} {
								if strings.Contains(msg, tc.secret) {
									t.Fatalf("%s leaked %q in %q", tc.name, tc.secret, msg)
								}
							}
						})
					}
				})

				t.Run("interpolated_write_logs_and_sending_queue_redact_values_and_preserve_literals", func(t *testing.T) {
					for _, tc := range []struct {
						name        string
						yml         string
						env         map[string]string
						wantSub     string
						secrets     []string
						literalYML  string
						wantLiteral string
					}{
						{
							name: "sending_queue_queue_size_nested_unclosed",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      queue_size: '${env:OUTER_SQ}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"OUTER_SQ": "${env:SECRET_INNER_UNCLOSED"},
							wantSub: "unclosed ${...} reference",
							secrets: []string{"SECRET_INNER_UNCLOSED", "OUTER_SQ"},
						},
						{
							name: "write_stream_pool_nested_unsupported_scheme",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    write:
      stream_pool_size: '${env:OUTER_WR}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"OUTER_WR": "${file:/SECRET_INNER_FILE}"},
							wantSub: "unsupported collector config provider",
							secrets: []string{"SECRET_INNER_FILE", "OUTER_WR"},
						},
						{
							name: "logs_log_name_attr_nested_unclosed",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      log_name_attribute: '${env:OUTER_LOGS}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"OUTER_LOGS": "${env:SECRET_LOG_UNCLOSED"},
							wantSub: "unclosed ${...} reference",
							secrets: []string{"SECRET_LOG_UNCLOSED", "OUTER_LOGS"},
						},
						{
							name: "sending_queue_sizer_interpolated",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      sizer: '${env:SECRET_SIZER}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_SIZER": "SECRET_SIZER_VAL"},
							wantSub: "invalid sizer",
							secrets: []string{"SECRET_SIZER_VAL", "SECRET_SIZER"},
							literalYML: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      sizer: literal_bad_sizer
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							wantLiteral: "literal_bad_sizer",
						},
						{
							name: "sending_queue_batch_sizer_interpolated",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      batch:
        sizer: '${env:SECRET_BSIZER}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_BSIZER": "SECRET_BSIZER_VAL"},
							wantSub: "invalid sizer",
							secrets: []string{"SECRET_BSIZER_VAL", "SECRET_BSIZER"},
							literalYML: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      batch:
        sizer: literal_bad_bsizer
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							wantLiteral: "literal_bad_bsizer",
						},
						{
							name: "write_compression_interpolated",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    write:
      compression: '${env:SECRET_COMP}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_COMP": "SECRET_COMP_VAL"},
							wantSub: "write.compression",
							secrets: []string{"SECRET_COMP_VAL", "SECRET_COMP"},
							literalYML: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    write:
      compression: literal_lz4
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							wantLiteral: "literal_lz4",
						},
						{
							name: "write_stream_pool_size_interpolated",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    write:
      stream_pool_size: '${env:SECRET_POOL}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_POOL": "99"},
							wantSub: "effective write.stream_pool_size must be between 1 and 16",
							secrets: []string{"99", "SECRET_POOL"},
							literalYML: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    write:
      stream_pool_size: 99
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							wantLiteral: "99",
						},
						{
							name: "write_connection_pool_size_interpolated",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    write:
      connection_pool_size: '${env:SECRET_CONN}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_CONN": "99"},
							wantSub: "effective write.connection_pool_size must be between 1 and 16",
							secrets: []string{"99", "SECRET_CONN"},
						},
						{
							name: "write_max_inflight_requests_interpolated",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    write:
      max_inflight_requests: '${env:SECRET_INF}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_INF": "999999"},
							wantSub: "effective write.max_inflight_requests must be between 1 and",
							secrets: []string{"999999", "SECRET_INF"},
						},
						{
							name: "write_max_request_bytes_interpolated",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    write:
      max_request_bytes: '${env:SECRET_REQ}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_REQ": "-5"},
							wantSub: "effective write.max_request_bytes must be > 0",
							secrets: []string{"-5", "SECRET_REQ"},
						},
						{
							name: "write_max_row_bytes_validate_interpolated",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    write:
      max_row_bytes: '${env:SECRET_ROW}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_ROW": "99999999"},
							wantSub: "write.max_row_bytes ([REDACTED])",
							secrets: []string{"99999999", "SECRET_ROW"},
						},
						{
							name: "write_max_row_bytes_embedded_numeric_string",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    write:
      max_row_bytes: '9${env:SECRET_ROW}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_ROW": "9999999"},
							wantSub: "'max_row_bytes' expected type 'int', got unconvertible type 'string'",
							secrets: []string{"9999999", "99999999", "SECRET_ROW"},
						},
						{
							name: "write_backpressure_decrease_factor_embedded_float_string",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    write:
      backpressure:
        enabled: true
        decrease_factor: '1.${env:SECRET_DF}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_DF": "55"},
							wantSub: "'backpressure.decrease_factor' expected type 'float64', got unconvertible type 'string'",
							secrets: []string{"55", "1.55", "SECRET_DF"},
						},
						{
							name: "limits_max_attribute_count_got_integer_interpolated",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    limits:
      max_attribute_count: '${env:SECRET_LIM_ATTR}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_LIM_ATTR": "-7"},
							wantSub: "limits.max_attribute_count must be positive, got [REDACTED]",
							secrets: []string{"-7", "SECRET_LIM_ATTR"},
							literalYML: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    limits:
      max_attribute_count: -7
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							wantLiteral: "limits.max_attribute_count must be positive, got -7",
						},
						{
							name: "limits_whole_map_interpolated",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    limits: '${env:SECRET_LIMITS_MAP}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_LIMITS_MAP": "{max_event_count: -556677}"},
							wantSub: "limits.max_event_count must be positive, got [REDACTED]",
							secrets: []string{"-556677", "SECRET_LIMITS_MAP"},
						},
						{
							name: "limits_whole_map_unknown_key_interpolated",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    limits: '${env:SECRET_LIMITS_UNKNOWN}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_LIMITS_UNKNOWN": "{SECRET_BAD_LIMIT_KEY: 1}"},
							wantSub: "has invalid keys: [REDACTED]",
							secrets: []string{"SECRET_BAD_LIMIT_KEY", "SECRET_LIMITS_UNKNOWN"},
						},
						{
							name: "sending_queue_batch_min_size_found_integer_interpolated",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      batch:
        min_size: '${env:SECRET_BATCH_MIN}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_BATCH_MIN": "-5"},
							wantSub: "min_size value must be greater than or equal to 0",
							secrets: []string{"-5", "SECRET_BATCH_MIN"},
							literalYML: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      batch:
        min_size: -5
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							wantLiteral: "min_size value must be greater than or equal to 0",
						},
						{
							name: "sending_queue_batch_max_size_found_integer_interpolated",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      batch:
        min_size: 10
        max_size: '${env:SECRET_BATCH_MAX}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_BATCH_MAX": "-9"},
							wantSub: "max_size value must be greater than or equal to 0",
							secrets: []string{"-9", "SECRET_BATCH_MAX"},
						},
						{
							name: "sending_queue_enabled_single_quoted_confmap",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled: '${env:SECRET_SQ_BOOL}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_SQ_BOOL": "SECRET_BAD_BOOL"},
							wantSub: "got '[REDACTED]'",
							secrets: []string{"SECRET_BAD_BOOL", "SECRET_SQ_BOOL"},
							literalYML: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled: LITERAL_BAD_BOOL
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							wantLiteral: "got 'LITERAL_BAD_BOOL'",
						},
						{
							name: "sending_queue_enabled_single_quoted_with_apostrophe",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled: '${env:SECRET_SQ_APOS}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_SQ_APOS": "bad'quote"},
							wantSub: "got '[REDACTED]'",
							secrets: []string{"bad'quote", "SECRET_SQ_APOS"},
						},
						{
							name: "labels_whole_map_interpolated_key",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    labels: '${env:SECRET_LBL_MAP}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_LBL_MAP": "{SECRET_LBL_KEY: SECRET_LBL_VAL}"},
							wantSub: "labels key [REDACTED]",
							secrets: []string{"SECRET_LBL_KEY", "SECRET_LBL_VAL", "SECRET_LBL_MAP"},
						},
						{
							name: "traces_labels_interpolated_value_preserves_literal_key",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    traces:
      labels:
        ok_key: '${env:SECRET_TR_VAL}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_TR_VAL": "SECRET_UPPER_VAL"},
							wantSub: `traces.labels["ok_key"] value [REDACTED]`,
							secrets: []string{"SECRET_UPPER_VAL", "SECRET_TR_VAL"},
						},
						{
							name: "traces_clustering_whole_slice_interpolated",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    traces:
      clustering: '${env:SECRET_TR_CLUST}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_TR_CLUST": "[sec_c1, sec_c2, sec_c3, sec_c4, sec_c5]"},
							wantSub: "traces.clustering supports at most 4 columns, got 5 ([REDACTED])",
							secrets: []string{"sec_c1", "sec_c2", "sec_c3", "sec_c4", "sec_c5", "SECRET_TR_CLUST"},
						},
						{
							name: "logs_clustering_mixed_slice_preserves_literals",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    logs:
      clustering: ["timestamp", '${env:SECRET_LOG_COL}', "trace_id", "span_id", "severity_text"]
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_LOG_COL": "SECRET_COL2"},
							wantSub: "logs.clustering supports at most 4 columns, got 5 ([timestamp [REDACTED] trace_id span_id severity_text])",
							secrets: []string{"SECRET_COL2", "SECRET_LOG_COL"},
						},
						{
							name: "traces_duplicate_search_index_interpolated",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    traces:
      search_index:
        columns: ['${env:SECRET_IDX1}', '${env:SECRET_IDX2}']
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_IDX1": "attributes", "SECRET_IDX2": "attributes"},
							wantSub: "traces.duplicate search_index column [REDACTED]",
							secrets: []string{"attributes", "SECRET_IDX1", "SECRET_IDX2"},
						},
						{
							name: "traces_nonindexable_search_index_interpolated",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    traces:
      search_index:
        columns: ['${env:SECRET_BAD_IDX}']
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_BAD_IDX": "SECRET_BAD_COL"},
							wantSub: "traces.search_index column [REDACTED] is not an indexable column",
							secrets: []string{"SECRET_BAD_COL", "SECRET_BAD_IDX"},
						},
						{
							name: "valid_zero_sibling_does_not_redact_literal_decrease_factor_zero",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    traces:
      partition_expiration_days: '${env:VALID_ZERO_DAYS}'
    write:
      backpressure:
        enabled: true
        decrease_factor: 0
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"VALID_ZERO_DAYS": "0"},
							wantSub: "write.backpressure.decrease_factor (0) must be strictly between 0 and 1",
							secrets: []string{"VALID_ZERO_DAYS"},
						},
						{
							name: "sending_queue_enabled_single_quoted_int",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled: '${env:SECRET_SQ_INT}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_SQ_INT": "123456"},
							wantSub: "got '[REDACTED]' value expected 'true' or 'false'",
							secrets: []string{"123456", "SECRET_SQ_INT"},
							literalYML: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled: 123456
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							wantLiteral: "got '123456' value expected 'true' or 'false'",
						},
						{
							name: "sending_queue_enabled_single_quoted_float",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled: '${env:SECRET_SQ_FLT}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_SQ_FLT": "12.345"},
							wantSub: "got '[REDACTED]' value expected 'true' or 'false'",
							secrets: []string{"12.345", "SECRET_SQ_FLT"},
						},
						{
							name: "sending_queue_enabled_single_quoted_sci_float",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled: '${env:SECRET_SQ_SCI}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_SQ_SCI": "1e5"},
							wantSub: "got '[REDACTED]' value expected 'true' or 'false'",
							secrets: []string{"100000", "1e5", "SECRET_SQ_SCI"},
						},
						{
							name: "sending_queue_enabled_single_quoted_map",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled: '${env:SECRET_SQ_MAP}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_SQ_MAP": "{sec_sq_k: sec_sq_v}"},
							wantSub: "got '[REDACTED]' value expected 'true' or 'false'",
							secrets: []string{"sec_sq_k", "sec_sq_v", "SECRET_SQ_MAP"},
						},
						{
							name: "sending_queue_enabled_single_quoted_slice",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled: '${env:SECRET_SQ_SLICE}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_SQ_SLICE": "[sec_a, sec_b]"},
							wantSub: "got '[REDACTED]' value expected 'true' or 'false'",
							secrets: []string{"sec_a", "sec_b", "SECRET_SQ_SLICE"},
						},
						{
							name: "sending_queue_batch_enabled_single_quoted_int",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      batch:
        enabled: '${env:SECRET_BATCH_EN_INT}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_BATCH_EN_INT": "987654"},
							wantSub: "got '[REDACTED]' value expected 'true' or 'false'",
							secrets: []string{"987654", "SECRET_BATCH_EN_INT"},
						},
						{
							name: "sending_queue_batch_flush_timeout_negative_ms_ns",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      batch:
        flush_timeout: '${env:SECRET_FT_NEG}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_FT_NEG": "-10ms"},
							wantSub: "flush_timeout value must be greater than 0",
							secrets: []string{"-10000000", "-10ms", "SECRET_FT_NEG"},
							literalYML: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      batch:
        flush_timeout: -10ms
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							wantLiteral: "flush_timeout value must be greater than 0",
						},
						{
							name: "sending_queue_batch_flush_timeout_zero_s_ns",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      batch:
        flush_timeout: '${env:SECRET_FT_ZERO}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_FT_ZERO": "0s"},
							wantSub: "flush_timeout value must be greater than 0",
							secrets: []string{"found 0", "0s", "SECRET_FT_ZERO"},
						},
						{
							name: "limits_max_attribute_count_truncated_float",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    limits:
      max_attribute_count: '${env:SECRET_LIM_FLT}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_LIM_FLT": "-98.765"},
							wantSub: "limits.max_attribute_count must be positive, got [REDACTED]",
							secrets: []string{"-98", "-98.765", "SECRET_LIM_FLT"},
							literalYML: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    limits:
      max_attribute_count: -98.765
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							wantLiteral: "limits.max_attribute_count must be positive, got -98",
						},
						{
							name: "sending_queue_enabled_raw_map_interpolated_value_preserves_literal_map",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled:
        sec_mk: '${env:SECRET_RAW_MAP_V}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_RAW_MAP_V": "sec_mv_secret"},
							wantSub: "got '[REDACTED]' value expected 'true' or 'false'",
							secrets: []string{"sec_mk", "sec_mv_secret", "SECRET_RAW_MAP_V"},
							literalYML: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled:
        lit_k: lit_v
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							wantLiteral: "got 'map[lit_k:lit_v]' value expected 'true' or 'false'",
						},
						{
							name: "sending_queue_enabled_raw_map_mixed_interpolated_and_literal",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled:
        z_k: '${env:SECRET_MIXED_V1}'
        a_k: lit_v
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_MIXED_V1": "sec_v1"},
							wantSub: "got '[REDACTED]' value expected 'true' or 'false'",
							secrets: []string{"sec_v1", "z_k", "a_k", "lit_v", "SECRET_MIXED_V1"},
						},
						{
							name: "sending_queue_enabled_nested_raw_map_interpolated",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled:
        top_k:
          sub_k: '${env:SECRET_DEEP_V}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_DEEP_V": "sec_deep_v"},
							wantSub: "got '[REDACTED]' value expected 'true' or 'false'",
							secrets: []string{"top_k", "sub_k", "sec_deep_v", "SECRET_DEEP_V"},
						},
						{
							name: "sending_queue_batch_enabled_raw_map_interpolated",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      batch:
        enabled:
          sec_bk: '${env:SECRET_BATCH_RAW_V}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_BATCH_RAW_V": "sec_bv_secret"},
							wantSub: "got '[REDACTED]' value expected 'true' or 'false'",
							secrets: []string{"sec_bk", "sec_bv_secret", "SECRET_BATCH_RAW_V"},
						},
						{
							name: "sending_queue_enabled_int_keyed_map_from_env",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled: '${env:SECRET_INT_MAP}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_INT_MAP": "{42: sec_v42, 7: sec_v7}"},
							wantSub: "got '[REDACTED]' value expected 'true' or 'false'",
							secrets: []string{"42", "sec_v42", "7", "sec_v7", "SECRET_INT_MAP"},
						},
						{
							name: "sending_queue_enabled_nested_int_keyed_map_from_env",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled: '${env:SECRET_NESTED_INT_MAP}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_NESTED_INT_MAP": "{outer: {42: sec_42, 7: sec_7}}"},
							wantSub: "got '[REDACTED]' value expected 'true' or 'false'",
							secrets: []string{"outer", "42", "sec_42", "7", "sec_7", "SECRET_NESTED_INT_MAP"},
						},
						{
							name: "sending_queue_enabled_slice_of_int_keyed_maps_from_env",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled: '${env:SECRET_SLICE_INT_MAP}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_SLICE_INT_MAP": "[{42: sec_42, 7: sec_7}]"},
							wantSub: "got '[REDACTED]' value expected 'true' or 'false'",
							secrets: []string{"42", "sec_42", "7", "sec_7", "SECRET_SLICE_INT_MAP"},
						},
						{
							name: "sending_queue_enabled_literal_slice_with_int_keyed_map_env_value",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled:
        - 42: '${env:SECRET_IN_INT_MAP}'
          7: lit7
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_IN_INT_MAP": "sec_42"},
							wantSub: "got '[REDACTED]' value expected 'true' or 'false'",
							secrets: []string{"42", "sec_42", "7", "lit7", "SECRET_IN_INT_MAP"},
						},
						{
							name: "sending_queue_enabled_time_time_date_interpolated_preserves_literal",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled: '${env:SECRET_SQ_DATE}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_SQ_DATE": "2026-11-23"},
							wantSub: "got '[REDACTED]' value expected 'true' or 'false'",
							secrets: []string{"2026-11-23", "00:00:00", "SECRET_SQ_DATE"},
							literalYML: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled: 2026-11-23
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							wantLiteral: "got '2026-11-23 00:00:00 +0000 UTC' value expected 'true' or 'false'",
						},
						{
							name: "sending_queue_enabled_time_time_rfc3339_interpolated",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled: '${env:SECRET_SQ_TS}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_SQ_TS": "2026-11-23T15:04:05Z"},
							wantSub: "got '[REDACTED]' value expected 'true' or 'false'",
							secrets: []string{"2026-11-23", "15:04:05", "SECRET_SQ_TS"},
						},
						{
							name: "sending_queue_batch_enabled_time_time_interpolated",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      batch:
        enabled: '${env:SECRET_BATCH_TS}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_BATCH_TS": "2026-11-23T15:04:05Z"},
							wantSub: "got '[REDACTED]' value expected 'true' or 'false'",
							secrets: []string{"2026-11-23", "15:04:05", "SECRET_BATCH_TS"},
						},
						{
							name: "sending_queue_enabled_nil_interpolated_preserves_literal_null",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled: '${env:SECRET_SQ_NULL}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_SQ_NULL": "null"},
							wantSub: "got '[REDACTED]' value expected 'true' or 'false'",
							secrets: []string{"got '<nil>'", "SECRET_SQ_NULL"},
							literalYML: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled: null
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							wantLiteral: "got '<nil>' value expected 'true' or 'false'",
						},
					} {
						t.Run(tc.name, func(t *testing.T) {
							for k, v := range tc.env {
								t.Setenv(k, v)
							}
							p := filepath.Join(t.TempDir(), tc.name+".yaml")
							if wErr := os.WriteFile(p, []byte(tc.yml), 0o600); wErr != nil {
								t.Fatalf("write config: %v", wErr)
							}
							c := allowedCfg
							c.CollectorConfig = p
							_, _, rwErr := rewriteCollectorLoopbackConfig([]byte(tc.yml), c, "logs", ep)
							preErr := validateRunConfig(t.Context(), &c, nil)
							if preErr == nil {
								t.Fatalf("validateRunConfig(%s) succeeded unexpectedly", tc.name)
							}
							checkErrs := []error{preErr}
							if rwErr != nil {
								checkErrs = append(checkErrs, rwErr)
							}
							for _, gotErr := range checkErrs {
								full := fmt.Sprintf("%s | %+v", gotErr.Error(), errors.Unwrap(gotErr))
								if !strings.Contains(gotErr.Error(), tc.wantSub) {
									t.Fatalf("%s = %q, want %q", tc.name, gotErr.Error(), tc.wantSub)
								}
								for _, secret := range tc.secrets {
									if strings.Contains(full, secret) {
										t.Fatalf("%s leaked %q in %q", tc.name, secret, full)
									}
								}
							}
							if tc.literalYML != "" {
								lp := filepath.Join(t.TempDir(), tc.name+"-lit.yaml")
								if wErr := os.WriteFile(lp, []byte(tc.literalYML), 0o600); wErr != nil {
									t.Fatalf("write literal config: %v", wErr)
								}
								lc := allowedCfg
								lc.CollectorConfig = lp
								litErr := validateRunConfig(t.Context(), &lc, nil)
								if litErr == nil || !strings.Contains(litErr.Error(), tc.wantLiteral) {
									t.Fatalf("literal %s = %v, want %q preserved", tc.name, litErr, tc.wantLiteral)
								}
							}
						})
					}
				})

				t.Run("colliding_nonstring_keys_deterministic_and_parent_child_enabled_isolated", func(t *testing.T) {
					for _, tc := range []struct {
						name    string
						yml     string
						env     map[string]string
						wantSub string
						secrets []string
					}{
						{
							name: "env_colliding_keys_1_and_1f",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled: '${env:SECRET_COLLIDE}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_COLLIDE": "{1: sec_int_one, 1.0: sec_flt_one}"},
							wantSub: "ambiguous duplicate map keys",
							secrets: []string{"sec_int_one", "sec_flt_one", "SECRET_COLLIDE"},
						},
						{
							name: "raw_colliding_keys_1_and_1f",
							yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
    sending_queue:
      enabled:
        1: '${env:SECRET_RAW_INT}'
        1.0: '${env:SECRET_RAW_FLT}'
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
							env:     map[string]string{"SECRET_RAW_INT": "sec_raw_1", "SECRET_RAW_FLT": "sec_raw_1f"},
							wantSub: "ambiguous duplicate map keys",
							secrets: []string{"sec_raw_1", "sec_raw_1f", "SECRET_RAW_INT", "SECRET_RAW_FLT"},
						},
					} {
						t.Run(tc.name, func(t *testing.T) {
							for k, v := range tc.env {
								t.Setenv(k, v)
							}
							p := filepath.Join(t.TempDir(), tc.name+".yaml")
							if wErr := os.WriteFile(p, []byte(tc.yml), 0o600); wErr != nil {
								t.Fatalf("write config: %v", wErr)
							}
							var firstPre, firstRW string
							for iter := range 200 {
								c := allowedCfg
								c.CollectorConfig = p
								_, _, rwErr := rewriteCollectorLoopbackConfig([]byte(tc.yml), c, "logs", ep)
								preErr := validateRunConfig(t.Context(), &c, nil)
								if preErr == nil {
									t.Fatalf("iter %d: validateRunConfig(%s) succeeded unexpectedly", iter, tc.name)
								}
								if rwErr == nil {
									t.Fatalf("iter %d: rewriteCollectorLoopbackConfig(%s) succeeded unexpectedly", iter, tc.name)
								}
								if iter == 0 {
									firstPre = preErr.Error()
									firstRW = rwErr.Error()
								} else if preErr.Error() != firstPre || rwErr.Error() != firstRW {
									t.Fatalf("iter %d: non-deterministic colliding-key error:\nfirstPre=%q\ngotPre=%q\nfirstRW=%q\ngotRW=%q", iter, firstPre, preErr.Error(), firstRW, rwErr.Error())
								}
								for _, gotErr := range []error{preErr, rwErr} {
									if !strings.Contains(gotErr.Error(), tc.wantSub) {
										t.Fatalf("iter %d: %s = %q, want %q", iter, tc.name, gotErr.Error(), tc.wantSub)
									}
									for _, secret := range tc.secrets {
										if strings.Contains(gotErr.Error(), secret) {
											t.Fatalf("iter %d: %s leaked %q in %q", iter, tc.name, secret, gotErr.Error())
										}
									}
								}
							}
						})
					}

					t.Run("parent_and_batch_enabled_stay_isolated", func(t *testing.T) {
						rawParentOnly := map[string]any{
							"sending_queue": map[string]any{
								"enabled": "${env:SECRET_PARENT_TS}",
								"batch": map[string]any{
									"enabled": "lit_batch_val",
								},
							},
						}
						resParentOnly := map[string]any{
							"sending_queue": map[string]any{
								"enabled": time.Date(2026, 11, 23, 15, 4, 5, 0, time.UTC),
								"batch": map[string]any{
									"enabled": "lit_batch_val",
								},
							},
						}
						multiErr := errors.New(strings.Join([]string{
							`'sending_queue' decoding failed due to the following error(s):`,
							`'enabled' unexpected type time.Time for 'enabled': got '2026-11-23 15:04:05 +0000 UTC' value expected 'true' or 'false'`,
							`'batch' unexpected type string for 'enabled': got 'lit_batch_val' value expected 'true' or 'false'`,
						}, "\n"))
						got1 := scrubInterpolatedError(rawParentOnly, resParentOnly, multiErr)
						if got1 == nil {
							t.Fatal("scrubInterpolatedError returned nil")
						}
						if !strings.Contains(got1.Error(), "for 'enabled': got '[REDACTED]'") || !strings.Contains(got1.Error(), "got 'lit_batch_val'") {
							t.Fatalf("got %q, want redacted parent enabled and preserved literal batch.enabled", got1.Error())
						}
						if strings.Contains(got1.Error(), "2026-11-23") || strings.Contains(got1.Error(), "15:04:05") {
							t.Fatalf("leaked timestamp in %q", got1.Error())
						}

						rawBatchOnly := map[string]any{
							"sending_queue": map[string]any{
								"enabled": "lit_parent_val",
								"batch": map[string]any{
									"enabled": "${env:SECRET_BATCH_ONLY_TS}",
								},
							},
						}
						resBatchOnly := map[string]any{
							"sending_queue": map[string]any{
								"enabled": "lit_parent_val",
								"batch": map[string]any{
									"enabled": time.Date(2026, 11, 23, 15, 4, 5, 0, time.UTC),
								},
							},
						}
						multiErr2 := errors.New(strings.Join([]string{
							`'sending_queue' unexpected type string for 'enabled': got 'lit_parent_val' value expected 'true' or 'false'`,
							`'sending_queue' decoding failed due to the following error(s):`,
							`'batch' unexpected type time.Time for 'enabled': got '2026-11-23 15:04:05 +0000 UTC' value expected 'true' or 'false'`,
						}, "\n"))
						got2 := scrubInterpolatedError(rawBatchOnly, resBatchOnly, multiErr2)
						if got2 == nil {
							t.Fatal("scrubInterpolatedError returned nil")
						}
						if !strings.Contains(got2.Error(), "got 'lit_parent_val'") || !strings.Contains(got2.Error(), "'batch' unexpected type time.Time for 'enabled': got '[REDACTED]'") {
							t.Fatalf("got %q, want preserved literal parent enabled and redacted batch.enabled", got2.Error())
						}
						if strings.Contains(got2.Error(), "2026-11-23") || strings.Contains(got2.Error(), "15:04:05") {
							t.Fatalf("leaked timestamp in %q", got2.Error())
						}
					})
				})

				t.Run("scoped_redaction_preserves_empty_quotes_siblings_and_multiline_sections", func(t *testing.T) {
					raw := map[string]any{
						"write": map[string]any{
							"compression":   "${env:EMPTY}",
							"max_row_bytes": "9${env:SECRET_ROW}",
							"backpressure": map[string]any{
								"decrease_factor": "1.${env:SECRET_DF}",
							},
						},
						"traces": map[string]any{
							"partition_expiration_days": "${env:ZERO_DAYS}",
							"labels":                    "${env:TR_LBL}",
						},
						"labels": map[string]any{
							"LIT_TOP_KEY": "ok",
						},
						"limits": "${env:LIM_MAP}",
						"sending_queue": map[string]any{
							"batch": "${env:BATCH_MAP}",
						},
					}
					resolved := map[string]any{
						"write": map[string]any{
							"compression":   "",
							"max_row_bytes": "99999999",
							"backpressure": map[string]any{
								"decrease_factor": "1.55",
							},
						},
						"traces": map[string]any{
							"partition_expiration_days": 0,
							"labels": map[string]any{
								"SECRET_TR_KEY": "ok",
								"LIT_TOP_KEY":   "BAD_TR_VAL",
							},
						},
						"labels": map[string]any{
							"LIT_TOP_KEY": "ok",
						},
						"limits": map[string]any{
							"max_event_count": -556677,
						},
						"sending_queue": map[string]any{
							"batch": map[string]any{
								"min_size": -5,
								"max_size": 1,
							},
						},
					}
					orig := errors.New(strings.Join([]string{
						`some field "" remained empty`,
						`write.max_row_bytes (99999999) must not exceed write.max_request_bytes (10485760)`,
						`write.backpressure.decrease_factor (1.55) must be strictly between 0 and 1`,
						`write.backpressure.decrease_factor (0) must be strictly between 0 and 1`,
						`labels key "LIT_TOP_KEY" must start with a lowercase letter`,
						`traces.labels key "SECRET_TR_KEY" must start with a lowercase letter`,
						`traces.labels["LIT_TOP_KEY"] value "BAD_TR_VAL" must contain lowercase letters`,
						`limits.max_event_count must be positive, got -556677`,
						"sending_queue: `num_consumers` must be positive",
						"batch: `min_size` must be non-negative, found -5",
					}, "\n"))
					got := scrubInterpolatedError(raw, resolved, orig)
					if got == nil {
						t.Fatal("scrubInterpolatedError returned nil")
					}
					msg := got.Error()
					for _, want := range []string{
						`some field "" remained empty`,
						`write.max_row_bytes ([REDACTED]) must not exceed write.max_request_bytes (10485760)`,
						`write.backpressure.decrease_factor ([REDACTED]) must be strictly between 0 and 1`,
						`write.backpressure.decrease_factor (0) must be strictly between 0 and 1`,
						`labels key "LIT_TOP_KEY" must start with a lowercase letter`,
						`traces.labels key [REDACTED] must start with a lowercase letter`,
						`traces.labels[[REDACTED]] value [REDACTED] must contain lowercase letters`,
						`limits.max_event_count must be positive, got [REDACTED]`,
						"batch: `min_size` must be non-negative, found [REDACTED]",
					} {
						if !strings.Contains(msg, want) {
							t.Fatalf("scrubbed message missing %q:\n%s", want, msg)
						}
					}
					for _, leaked := range []string{"99999999", "1.55", "SECRET_TR_KEY", "BAD_TR_VAL", "-556677", "found -5"} {
						if strings.Contains(msg, leaked) {
							t.Fatalf("scrubbed message leaked %q:\n%s", leaked, msg)
						}
					}
				})

				t.Run("startup_diag_buffer_redacts_json_escaped_component_ids", func(t *testing.T) {
					for _, tc := range []struct {
						name       string
						exporterID string
						logLine    string
						leaked     []string
					}{
						{
							name:       "embedded_quote",
							exporterID: `bigquery/east"tag`,
							logLine:    `{"otelcol.component.id": "bigquery/east\"tag", "error": "failed to start \"bigquery/east\\\"tag\" exporter"}`,
							leaked:     []string{`bigquery/east"tag`, `bigquery/east\"tag`, `east"tag`, `east\"tag`},
						},
						{
							name:       "embedded_backslash",
							exporterID: `bigquery/east\tag`,
							logLine:    `{"otelcol.component.id": "bigquery/east\\tag", "error": "failed to start \"bigquery/east\\\\tag\" exporter"}`,
							leaked:     []string{`bigquery/east\tag`, `bigquery/east\\tag`, `east\tag`, `east\\tag`},
						},
						{
							name:       "trailing_backslash",
							exporterID: `bigquery/east\`,
							logLine:    `{"otelcol.component.id": "bigquery/east\\", "error": "failed to start \"bigquery/east\\\\\" exporter"}`,
							leaked:     []string{`bigquery/east\`, `bigquery/east\\`, `east\`, `east\\`},
						},
						{
							name:       "trailing_quote",
							exporterID: `bigquery/east"`,
							logLine:    `{"otelcol.component.id": "bigquery/east\"", "error": "failed to start \"bigquery/east\\\"\" exporter"}`,
							leaked:     []string{`bigquery/east"`, `bigquery/east\"`, `east"`, `east\"`},
						},
					} {
						t.Run(tc.name, func(t *testing.T) {
							d := &diagredact.BoundedDiagBuffer{}
							d.SetExporterIDRedaction(tc.exporterID)
							_, _ = d.Write([]byte(tc.logLine + "\n"))
							out := d.String()
							if !strings.Contains(out, `"otelcol.component.id": "<interpolated-exporter>"`) {
								t.Fatalf("diag = %q, want redacted component id", out)
							}
							for _, s := range tc.leaked {
								if strings.Contains(out, s) {
									t.Fatalf("diag leaked %q in %q", s, out)
								}
							}
						})
					}
				})
			})

			t.Run("sequence_and_map_exporter_named_redaction_delimiter_redacted", func(t *testing.T) {
				for _, tc := range []struct {
					name     string
					yml      string
					wantPath string
					secrets  []string
				}{
					{
						name: "sequence_nested_redaction_exporter_blocked_patterns",
						yml: `
receivers:
  otlp: {}
exporters:
  - bigquery:
      project: bench-project
      dataset: otel_bench
      location: US
  - redaction:
      redaction:
        blocked_value_patterns:
          "SEQ_EXPORTER_SECRET::k": seq_secret_val
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
						wantPath: "exporters[1].redaction.redaction.blocked_value_patterns",
						secrets:  []string{"SEQ_EXPORTER_SECRET", "seq_secret_val"},
					},
					{
						name: "sequence_flattened_redaction_exporter_key",
						yml: `
receivers:
  otlp: {}
exporters:
  - bigquery:
      project: bench-project
      dataset: otel_bench
      location: US
  - redaction:
      "redaction::blocked_value_patterns::SEQ_FLAT_SECRET": seq_flat_val
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
						wantPath: "exporters[1].redaction.redaction.blocked_value_patterns",
						secrets:  []string{"SEQ_FLAT_SECRET", "seq_flat_val"},
					},
					{
						name: "sequence_nested_redaction_flattened_blocked_patterns",
						yml: `
receivers:
  otlp: {}
exporters:
  - bigquery:
      project: bench-project
      dataset: otel_bench
      location: US
  - redaction:
      redaction:
        "blocked_value_patterns::SEQ_NEST_FLAT": seq_nest_val
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
						wantPath: "exporters[1].redaction.redaction.blocked_value_patterns",
						secrets:  []string{"SEQ_NEST_FLAT", "seq_nest_val"},
					},
					{
						name: "sequence_slice_under_redaction_exporter",
						yml: `
receivers:
  otlp: {}
exporters:
  - bigquery:
      project: bench-project
      dataset: otel_bench
      location: US
  - redaction:
      - redaction:
          blocked_value_patterns:
            "SEQ_SLICE_SECRET::k": seq_slice_val
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
						wantPath: "exporters[1].redaction[0].redaction.blocked_value_patterns",
						secrets:  []string{"SEQ_SLICE_SECRET", "seq_slice_val"},
					},
					{
						name: "sequence_legacy_redaction_settings_block",
						yml: `
receivers:
  otlp: {}
exporters:
  - bigquery:
      project: bench-project
      dataset: otel_bench
      location: US
  - redaction:
      blocked_value_patterns:
        "SEQ_LEGACY_SECRET::k": seq_legacy_val
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
						wantPath: "exporters[1].redaction.blocked_value_patterns",
						secrets:  []string{"SEQ_LEGACY_SECRET", "seq_legacy_val"},
					},
					{
						name: "mapping_exporter_named_redaction",
						yml: `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: bench-project
    dataset: otel_bench
    location: US
  redaction:
    redaction:
      blocked_value_patterns:
        "MAP_EXPORTER_SECRET::k": map_secret_val
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
						wantPath: "exporters.redaction.redaction.blocked_value_patterns",
						secrets:  []string{"MAP_EXPORTER_SECRET", "map_secret_val"},
					},
				} {
					t.Run(tc.name, func(t *testing.T) {
						p := filepath.Join(t.TempDir(), tc.name+".yaml")
						if wErr := os.WriteFile(p, []byte(tc.yml), 0o600); wErr != nil {
							t.Fatalf("write config: %v", wErr)
						}
						c := allowedCfg
						c.CollectorConfig = p
						for _, res := range []struct {
							label string
							err   error
						}{
							{label: "rewriteCollectorLoopbackConfig", err: func() error { _, _, e := rewriteCollectorLoopbackConfig([]byte(tc.yml), c, "logs", ep); return e }()},
							{label: "validateRunConfig", err: validateRunConfig(t.Context(), &c, nil)},
						} {
							if res.err == nil {
								t.Fatalf("%s(%s) succeeded unexpectedly", res.label, tc.name)
							}
							msg := res.err.Error()
							if !strings.Contains(msg, tc.wantPath) || !strings.Contains(msg, "unsupported confmap path delimiter") {
								t.Fatalf("%s(%s) = %q, want %q and delimiter message", res.label, tc.name, msg, tc.wantPath)
							}
							for _, s := range tc.secrets {
								if strings.Contains(msg, s) {
									t.Fatalf("%s(%s) leaked %q in %q", res.label, tc.name, s, msg)
								}
							}
						}
					})
				}
			})

			t.Run("whole_list_pipeline_exporter_confmap_expansion", func(t *testing.T) {
				wholeListYAML := `
receivers:
  otlp: {}
exporters:
  bigquery/west:
    project: bench-project
    dataset: otel_bench
    location: US
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: '${env:PIPE_EXPORTERS}'
`
				wlPath := filepath.Join(t.TempDir(), "whole-list.yaml")
				if wErr := os.WriteFile(wlPath, []byte(wholeListYAML), 0o600); wErr != nil {
					t.Fatalf("write config: %v", wErr)
				}
				for _, listVal := range []string{`[bigquery/west]`, `["bigquery /west"]`} {
					t.Setenv("PIPE_EXPORTERS", listVal)
					wlCfg := allowedCfg
					wlCfg.CollectorConfig = wlPath
					rwOut, wlMeta, rwErr := rewriteCollectorLoopbackConfig([]byte(wholeListYAML), wlCfg, "logs", ep)
					if rwErr != nil {
						t.Fatalf("rewriteCollectorLoopbackConfig(%s) = %v", listVal, rwErr)
					}
					if wlMeta.activeExporterID != "bigquery/west" {
						t.Fatalf("activeExporterID = %q, want bigquery/west", wlMeta.activeExporterID)
					}
					if wlMeta.exporterDiagnosticID() != "<interpolated-exporter>" {
						t.Fatalf("exporterDiagnosticID = %q, want <interpolated-exporter>", wlMeta.exporterDiagnosticID())
					}
					var rwDoc map[string]any
					if uErr := yaml.Unmarshal(rwOut, &rwDoc); uErr != nil {
						t.Fatalf("unmarshal rewritten: %v", uErr)
					}
					sMap, _ := rwDoc["service"].(map[string]any)
					pMap, _ := sMap["pipelines"].(map[string]any)
					lPipe, _ := pMap["logs"].(map[string]any)
					gotExps, eErr := extractYAMLStringSlice(lPipe["exporters"])
					if eErr != nil || !slices.Equal(gotExps, []string{"bigquery/west"}) {
						t.Fatalf("rewritten exporters = (%v, %v), want [bigquery/west]", gotExps, eErr)
					}
					if preErr := validateRunConfig(t.Context(), &wlCfg, nil); preErr != nil {
						t.Fatalf("validateRunConfig(%s) = %v, want nil", listVal, preErr)
					}
				}

				for _, badList := range []struct {
					name    string
					set     bool
					val     string
					wantSub string
					secrets []string
				}{
					{name: "unset", set: false, wantSub: "got 0", secrets: []string{"PIPE_EXPORTERS"}},
					{name: "map_value", set: true, val: "{SECRET_KEY: SECRET_VAL}", wantSub: "expected YAML sequence of strings", secrets: []string{"SECRET_KEY", "SECRET_VAL"}},
					{name: "scalar_string", set: true, val: "SECRET_SINGLE_STR", wantSub: "expected YAML sequence of strings, got string", secrets: []string{"SECRET_SINGLE_STR"}},
					{name: "non_string_element", set: true, val: "[987654]", wantSub: "expected string item", secrets: []string{"987654"}},
					{name: "unclosed_nested_ref", set: true, val: `["bigquery/${env:SECRET_NESTED_UNCLOSED"]`, wantSub: "unclosed ${...} reference", secrets: []string{"SECRET_NESTED_UNCLOSED"}},
					{name: "unsupported_dollar_default", set: true, val: `["bigquery/${env:SECRET_LANE:-$$}"]`, wantSub: "unsupported '$' character", secrets: []string{"SECRET_LANE", "$$"}},
					{name: "undefined_exporter", set: true, val: `["bigquery/SECRET_MISSING"]`, wantSub: "<interpolated-exporter>", secrets: []string{"SECRET_MISSING"}},
					{name: "multiple_exporters", set: true, val: `[bigquery/SECRET_A, bigquery/SECRET_B]`, wantSub: "<interpolated-exporter>", secrets: []string{"SECRET_A", "SECRET_B"}},
				} {
					t.Run(badList.name, func(t *testing.T) {
						t.Setenv("PIPE_EXPORTERS", "")
						if !badList.set {
							_ = os.Unsetenv("PIPE_EXPORTERS")
						} else {
							t.Setenv("PIPE_EXPORTERS", badList.val)
						}
						wlCfg := allowedCfg
						wlCfg.CollectorConfig = wlPath
						for _, res := range []struct {
							label string
							err   error
						}{
							{label: "rewriteCollectorLoopbackConfig", err: func() error {
								_, _, e := rewriteCollectorLoopbackConfig([]byte(wholeListYAML), wlCfg, "logs", ep)
								return e
							}()},
							{label: "validateRunConfig", err: validateRunConfig(t.Context(), &wlCfg, nil)},
						} {
							if res.err == nil {
								t.Fatalf("%s(%s) succeeded unexpectedly", res.label, badList.name)
							}
							msg := res.err.Error()
							if !strings.Contains(msg, badList.wantSub) {
								t.Fatalf("%s(%s) = %q, want %q", res.label, badList.name, msg, badList.wantSub)
							}
							for _, secret := range badList.secrets {
								if strings.Contains(msg, secret) {
									t.Fatalf("%s(%s) leaked %q in %q", res.label, badList.name, secret, msg)
								}
							}
						}
					})
				}
			})
		})
	})

	t.Run("duplicate_yaml_mapping_key_redacts_key_and_keeps_line_numbers", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			yaml    string
			secrets []string
		}{
			{
				name: "plain_duplicate_key_in_blocked_value_patterns",
				yaml: `receivers:
  otlp: {}
exporters:
  bigquery:
    redaction:
      enabled: true
      blocked_value_patterns:
        - "SENSITIVE_DUP_KEY": 1
          "SENSITIVE_DUP_KEY": 2
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				secrets: []string{"SENSITIVE_DUP_KEY"},
			},
			{
				name: "quoted_and_colon_duplicate_key_in_blocked_value_patterns",
				yaml: `receivers:
  otlp: {}
exporters:
  bigquery:
    redaction:
      enabled: true
      blocked_value_patterns:
        - 'secret"dup:key': 1
          'secret"dup:key': 2
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				secrets: []string{`secret"dup:key`, "secret", "dup:key"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfgPath := filepath.Join(t.TempDir(), "dup-key.yaml")
				if wErr := os.WriteFile(cfgPath, []byte(tc.yaml), 0o600); wErr != nil {
					t.Fatalf("write config: %v", wErr)
				}
				cfg := RunnerConfig{
					Mode:            ModeCollector,
					CollectorBin:    exe,
					CollectorConfig: cfgPath,
					Signals:         []string{"logs"},
				}
				checkDupErr := func(label string, gotErr error) {
					t.Helper()
					if gotErr == nil {
						t.Fatalf("%s expected duplicate-key YAML parse error", label)
					}
					msg := gotErr.Error()
					for _, want := range []string{"mapping key already defined", "line ", "at line "} {
						if !strings.Contains(msg, want) {
							t.Fatalf("%s error = %q, want %q", label, msg, want)
						}
					}
					for _, secret := range tc.secrets {
						if strings.Contains(msg, secret) {
							t.Fatalf("%s error leaked duplicate key %q: %q", label, secret, msg)
						}
					}
				}
				_, _, rwErr := rewriteCollectorLoopbackConfig([]byte(tc.yaml), cfg, "logs", ep)
				checkDupErr("rewriteCollectorLoopbackConfig", rwErr)
				preErr := validateRunConfig(t.Context(), &cfg, nil)
				checkDupErr("validateRunConfig", preErr)
			})
		}
	})

	t.Run("sequence_mapping_key_yaml_parse_error_redacts_key_e2e", func(t *testing.T) {
		seqKeyYAML := `receivers:
  otlp: {}
exporters:
  bigquery:
    redaction:
      enabled: true
      blocked_value_patterns:
        [SECRET_MARKER]: 1
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		cfgPath := filepath.Join(t.TempDir(), "seq-map-key.yaml")
		if wErr := os.WriteFile(cfgPath, []byte(seqKeyYAML), 0o600); wErr != nil {
			t.Fatalf("write config: %v", wErr)
		}
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    exe,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
		}
		checkSeqKeyErr := func(label string, gotErr error) {
			t.Helper()
			if gotErr == nil {
				t.Fatalf("%s expected invalid mapping key YAML parse error", label)
			}
			msg := gotErr.Error()
			if !strings.Contains(msg, "invalid mapping key") {
				t.Fatalf("%s error = %q, want \"invalid mapping key\"", label, msg)
			}
			for _, secret := range []string{"SECRET_MARKER", "invalid map key:", "[]interface {}"} {
				if strings.Contains(msg, secret) {
					t.Fatalf("%s error leaked %q: %q", label, secret, msg)
				}
			}
		}
		_, _, rwErr := rewriteCollectorLoopbackConfig([]byte(seqKeyYAML), cfg, "logs", ep)
		checkSeqKeyErr("rewriteCollectorLoopbackConfig", rwErr)
		preErr := validateRunConfig(t.Context(), &cfg, nil)
		checkSeqKeyErr("validateRunConfig", preErr)
	})
}

func TestSanitizeCollectorYAMLParseError(t *testing.T) {
	t.Parallel()
	t.Run("fail_closed_already_defined_non_double_quoted", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			err     error
			want    string
			secrets []string
		}{
			{
				name:    "single_quoted_with_line_prefix",
				err:     errors.New("yaml: line 12: mapping key 'SECRET_DUP_VAL' already defined at line 3"),
				want:    "line 12: mapping key already defined",
				secrets: []string{"SECRET_DUP_VAL", "at line 3"},
			},
			{
				name:    "mixed_case_without_line_prefix",
				err:     errors.New("mapping key SECRET_UNQUOTED ALREADY DEFINED in node"),
				want:    "mapping key already defined",
				secrets: []string{"SECRET_UNQUOTED", "in node"},
			},
			{
				name: "type_error_mixed_standard_and_synthetic_already_defined",
				err: &yaml.TypeError{Errors: []string{
					`line 4: mapping key "SECRET_Q" already defined at line 2`,
					`line 9: mapping key 'SECRET_S' already defined at line 5`,
				}},
				want:    "yaml: unmarshal errors:\n  line 4: mapping key already defined at line 2\n  line 9: mapping key already defined",
				secrets: []string{"SECRET_Q", "SECRET_S", "at line 5"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got := sanitizeCollectorYAMLParseError(tc.err)
				if got == nil {
					t.Fatal("got nil, want sanitized error")
				}
				if got.Error() != tc.want {
					t.Fatalf("got %q, want %q", got.Error(), tc.want)
				}
				for _, secret := range tc.secrets {
					if strings.Contains(got.Error(), secret) {
						t.Fatalf("error leaked %q: %q", secret, got.Error())
					}
				}
			})
		}
	})

	t.Run("invalid_map_key_unit_and_multiline", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			err     error
			want    string
			secrets []string
		}{
			{
				name:    "with_yaml_and_line_prefix",
				err:     errors.New(`yaml: line 7: invalid map key: []interface {}{"SECRET_MARKER"}`),
				want:    "line 7: invalid mapping key",
				secrets: []string{"SECRET_MARKER", "[]interface", "invalid map key:"},
			},
			{
				name:    "without_line_prefix",
				err:     errors.New(`yaml: invalid map key: map[string]interface {}{"SECRET_KEY":interface {}(nil)}`),
				want:    "invalid mapping key",
				secrets: []string{"SECRET_KEY", "map[string]", "invalid map key:"},
			},
			{
				name:    "multiline_dumped_key_swallows_continuation",
				err:     errors.New("yaml: line 5: invalid map key: map[string]any{\"SECRET_LINE1\":\n  \"SECRET_LINE2\"}"),
				want:    "line 5: invalid mapping key",
				secrets: []string{"SECRET_LINE1", "SECRET_LINE2"},
			},
			{
				name: "multiline_type_error",
				err: &yaml.TypeError{Errors: []string{
					`line 3: invalid map key: []interface {}{"SECRET_ERR_1"}`,
					`line 8: mapping key 'SECRET_ERR_2' already defined`,
				}},
				want:    "yaml: unmarshal errors:\n  line 3: invalid mapping key\n  line 8: mapping key already defined",
				secrets: []string{"SECRET_ERR_1", "SECRET_ERR_2"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got := sanitizeCollectorYAMLParseError(tc.err)
				if got == nil {
					t.Fatal("got nil, want sanitized error")
				}
				if got.Error() != tc.want {
					t.Fatalf("got %q, want %q", got.Error(), tc.want)
				}
				for _, secret := range tc.secrets {
					if strings.Contains(got.Error(), secret) {
						t.Fatalf("error leaked %q: %q", secret, got.Error())
					}
				}
			})
		}
	})

	t.Run("whole_diagnostic_sanitization_and_fail_closed_yaml_errors", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			err     error
			want    string
			secrets []string
		}{
			{
				name:    "mistagged_int_multiline_with_already_defined_on_line_2",
				err:     errors.New("yaml: cannot decode !!str `SECRET_POLICY_KEY_LINE1\n  already defined` as a !!int"),
				want:    "invalid YAML scalar value",
				secrets: []string{"SECRET_POLICY_KEY_LINE1", "already defined"},
			},
			{
				name:    "duplicate_key_text_containing_invalid_map_key_preserves_both_lines",
				err:     &yaml.TypeError{Errors: []string{`line 15: mapping key "invalid map key: example SECRET_KEY" already defined at line 8`}},
				want:    "yaml: unmarshal errors:\n  line 15: mapping key already defined at line 8",
				secrets: []string{"example", "SECRET_KEY", "invalid mapping key"},
			},
			{
				name:    "duplicate_key_with_trailing_secret_text_dropped",
				err:     errors.New(`yaml: line 4: mapping key "SECRET_K" already defined at line 2 TRAILING_SECRET_TEXT`),
				want:    "line 4: mapping key already defined",
				secrets: []string{"SECRET_K", "TRAILING_SECRET_TEXT", "at line 2"},
			},
			{
				name:    "multiline_diagnostic_never_resumes_passing_later_lines",
				err:     errors.New("yaml: line 6: mapping key \"SECRET_A\" already defined at line 2\nline 10: SECRET_LINE_TWO"),
				want:    "line 6: mapping key already defined",
				secrets: []string{"SECRET_A", "SECRET_LINE_TWO", "line 10"},
			},
			{
				name:    "cannot_decode_typed_scalar",
				err:     errors.New("yaml: cannot decode !!str `SECRET_SCALAR` as a !!timestamp"),
				want:    "invalid YAML scalar value",
				secrets: []string{"SECRET_SCALAR", "!!timestamp"},
			},
			{
				name:    "unknown_anchor",
				err:     errors.New("yaml: unknown anchor 'SECRET_ANCHOR' referenced"),
				want:    "unknown YAML anchor",
				secrets: []string{"SECRET_ANCHOR"},
			},
			{
				name:    "cannot_unmarshal_root_scalar",
				err:     &yaml.TypeError{Errors: []string{"line 1: cannot unmarshal !!str `SECRET_ROOT` into map[string]interface {}"}},
				want:    "yaml: unmarshal errors:\n  line 1: invalid YAML structure",
				secrets: []string{"SECRET_ROOT", "!!str"},
			},
			{
				name:    "unrecognized_diagnostic_fails_closed_keeping_line_only",
				err:     errors.New("yaml: line 19: unfamiliar parser detail 'SECRET_DETAIL'\nline 20: SECRET_SECOND_LINE"),
				want:    "line 19: invalid YAML syntax",
				secrets: []string{"SECRET_DETAIL", "SECRET_SECOND_LINE", "unfamiliar"},
			},
			{
				name:    "unrecognized_diagnostic_without_line_fails_closed",
				err:     errors.New("unexpected scalar `SECRET_SCALAR_NO_LINE`"),
				want:    "invalid YAML syntax",
				secrets: []string{"SECRET_SCALAR_NO_LINE"},
			},
			{
				name:    "invalid_binary_base64_preserves_reason",
				err:     errors.New("yaml: !!binary value contains invalid base64 data"),
				want:    "!!binary value contains invalid base64 data",
				secrets: nil,
			},
			{
				name:    "invalid_binary_base64_with_line_prefix_preserves_both",
				err:     errors.New("yaml: line 7: !!binary value contains invalid base64 data"),
				want:    "line 7: !!binary value contains invalid base64 data",
				secrets: nil,
			},
			{
				name:    "leading_whitespace_cannot_spoof_line_number",
				err:     errors.New("  line 999: unexpected token 'SECRET_LEAD_SPACE'"),
				want:    "invalid YAML syntax",
				secrets: []string{"999", "SECRET_LEAD_SPACE"},
			},
			{
				name:    "case_mismatched_prefix_cannot_spoof_line_number",
				err:     errors.New("YAML: LINE 999: unexpected token 'SECRET_UPPER'"),
				want:    "invalid YAML syntax",
				secrets: []string{"999", "SECRET_UPPER"},
			},
			{
				name:    "newline_after_yaml_colon_cannot_spoof_line_number",
				err:     errors.New("yaml:\nline 999: unexpected token 'SECRET_NL'"),
				want:    "invalid YAML syntax",
				secrets: []string{"999", "SECRET_NL"},
			},
			{
				name:    "already_defined_inside_unfamiliar_scalar_text_not_misclassified",
				err:     errors.New("yaml: unexpected field 'SECRET already defined' in scalar"),
				want:    "invalid YAML syntax",
				secrets: []string{"SECRET", "already defined"},
			},
			{
				name:    "cannot_decode_with_already_defined_and_line_in_scalar_not_misclassified",
				err:     errors.New("yaml: cannot decode !!str `line 999: SECRET already defined` as a !!int"),
				want:    "invalid YAML scalar value",
				secrets: []string{"999", "SECRET", "already defined"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				got := sanitizeCollectorYAMLParseError(tc.err)
				if got == nil {
					t.Fatal("got nil, want sanitized error")
				}
				if got.Error() != tc.want {
					t.Fatalf("got %q, want %q", got.Error(), tc.want)
				}
				for _, secret := range tc.secrets {
					if strings.Contains(got.Error(), secret) {
						t.Fatalf("error leaked %q: %q", secret, got.Error())
					}
				}
			})
		}
	})

	t.Run("real_yaml_parser_diagnostics_fail_closed_without_leak_e2e", func(t *testing.T) {
		exe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		for _, tc := range []struct {
			name    string
			yaml    string
			wantSub string
			secrets []string
		}{
			{
				name: "invalid_binary_base64_preserves_reason_and_redacts_secret",
				yaml: `receivers:
  otlp: {}
exporters:
  bigquery:
    redaction:
      enabled: true
      blocked_value_patterns:
        - !!binary "SECRET_BAD_BASE64!"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantSub: "!!binary value contains invalid base64 data",
				secrets: []string{"SECRET_BAD_BASE64"},
			},
			{
				name: "mistagged_int_multiline_already_defined",
				yaml: `receivers:
  otlp: {}
exporters:
  bigquery:
    redaction:
      enabled: true
      blocked_value_patterns:
        - !!int "SAMPLE_SECRET_KEY_LINE1\n  already defined"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantSub: "invalid YAML scalar value",
				secrets: []string{"SAMPLE_SECRET_KEY_LINE1", "already defined"},
			},
			{
				name: "mistagged_int_bool_float_timestamp_variants",
				yaml: `receivers:
  otlp: {}
exporters:
  bigquery:
    redaction:
      enabled: true
      blocked_value_patterns:
        - !!bool SECRET_BOOL_VAL
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantSub: "invalid YAML scalar value",
				secrets: []string{"SECRET_BOOL_VAL"},
			},
			{
				name: "mistagged_float_variant",
				yaml: `receivers:
  otlp: {}
exporters:
  bigquery:
    redaction:
      enabled: true
      blocked_value_patterns:
        - !!float SECRET_FLOAT_VAL
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantSub: "invalid YAML scalar value",
				secrets: []string{"SECRET_FLOAT_VAL"},
			},
			{
				name: "mistagged_timestamp_variant",
				yaml: `receivers:
  otlp: {}
exporters:
  bigquery:
    redaction:
      enabled: true
      blocked_value_patterns:
        - !!timestamp SECRET_TS_VAL
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantSub: "invalid YAML scalar value",
				secrets: []string{"SECRET_TS_VAL"},
			},
			{
				name: "unknown_anchor_reference",
				yaml: `receivers:
  otlp: {}
exporters:
  bigquery:
    redaction:
      enabled: true
      blocked_value_patterns:
        - *SECRET_ANCHOR_NAME
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantSub: "unknown YAML anchor",
				secrets: []string{"SECRET_ANCHOR_NAME"},
			},
			{
				name:    "root_level_cannot_unmarshal_scalar",
				yaml:    "SECRET_ROOT\n",
				wantSub: "line 1: invalid YAML structure",
				secrets: []string{"SECRET_ROOT"},
			},
			{
				name: "duplicate_key_containing_invalid_map_key_keeps_both_lines",
				yaml: `receivers:
  otlp: {}
exporters:
  bigquery:
    redaction:
      enabled: true
      blocked_value_patterns:
        - "invalid map key: example SECRET": 1
          "invalid map key: example SECRET": 2
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
				wantSub: "line 9: mapping key already defined at line 8",
				secrets: []string{"example", "SECRET", "invalid mapping key"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfgPath := filepath.Join(t.TempDir(), tc.name+".yaml")
				if wErr := os.WriteFile(cfgPath, []byte(tc.yaml), 0o600); wErr != nil {
					t.Fatalf("write config: %v", wErr)
				}
				cfg := RunnerConfig{
					Mode:            ModeCollector,
					CollectorBin:    exe,
					CollectorConfig: cfgPath,
					Signals:         []string{"logs"},
				}
				for _, gotErr := range []error{
					func() error {
						_, _, e := rewriteCollectorLoopbackConfig([]byte(tc.yaml), cfg, "logs", collectorEndpointOverride{})
						return e
					}(),
					validateRunConfig(t.Context(), &cfg, nil),
				} {
					if gotErr == nil {
						t.Fatalf("expected error containing %q", tc.wantSub)
					}
					msg := gotErr.Error()
					if !strings.Contains(msg, tc.wantSub) {
						t.Fatalf("error = %q, want %q", msg, tc.wantSub)
					}
					for _, secret := range tc.secrets {
						if strings.Contains(msg, secret) {
							t.Fatalf("error leaked %q: %q", secret, msg)
						}
					}
				}
			})
		}
	})
}

func TestCollectorRejectsEmptyOrOmittedServicePipelines(t *testing.T) {
	t.Parallel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	ep := collectorEndpointOverride{
		otlpAddr:    "127.0.0.1:4317",
		healthAddr:  "127.0.0.1:13133",
		storageRoot: t.TempDir(),
		useBQFake:   true,
	}

	cases := []struct {
		name string
		yaml string
	}{
		{
			name: "empty_service_pipelines_map",
			yaml: `
receivers:
  otlp: {}
exporters:
  bigquery: {}
service:
  pipelines: {}
`,
		},
		{
			name: "omitted_service_pipelines_key",
			yaml: `
receivers:
  otlp: {}
exporters:
  bigquery: {}
service:
  extensions: []
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := filepath.Join(t.TempDir(), "empty-pipelines.yaml")
			if wErr := os.WriteFile(cfgPath, []byte(tc.yaml), 0o600); wErr != nil {
				t.Fatalf("write config: %v", wErr)
			}
			cfg := RunnerConfig{
				Mode:            ModeCollector,
				CollectorBin:    exe,
				CollectorConfig: cfgPath,
				Signals:         []string{"logs"},
			}
			if _, _, rwErr := rewriteCollectorLoopbackConfig([]byte(tc.yaml), cfg, "logs", ep); rwErr == nil || !strings.Contains(rwErr.Error(), "service.pipelines is empty") {
				t.Fatalf("rewriteCollectorLoopbackConfig(%s) err = %v, want service.pipelines is empty error", tc.name, rwErr)
			}
			if preErr := validateRunConfig(t.Context(), &cfg, nil); preErr == nil || !strings.Contains(preErr.Error(), "service.pipelines is empty") {
				t.Fatalf("validateRunConfig(%s) err = %v, want service.pipelines is empty error", tc.name, preErr)
			}
		})
	}
}

func TestCollectorRejectsOTLPGRPCTLSReceiver(t *testing.T) {
	t.Parallel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	ep := collectorEndpointOverride{
		otlpAddr:    "127.0.0.1:4317",
		healthAddr:  "127.0.0.1:13133",
		storageRoot: t.TempDir(),
		useBQFake:   true,
	}

	cases := []struct {
		name string
		yaml string
	}{
		{
			name: "inline_grpc_tls_map",
			yaml: `
receivers:
  otlp:
    protocols:
      grpc:
        tls:
          cert_file: /etc/cert.pem
          key_file: /etc/key.pem
exporters:
  bigquery: {}
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
		},
		{
			name: "file_ref_grpc_tls",
			yaml: `
receivers:
  otlp:
    protocols:
      grpc:
        tls: "${file:tls.yaml}"
exporters:
  bigquery: {}
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := filepath.Join(t.TempDir(), "grpc-tls.yaml")
			if wErr := os.WriteFile(cfgPath, []byte(tc.yaml), 0o600); wErr != nil {
				t.Fatalf("write config: %v", wErr)
			}
			cfg := RunnerConfig{
				Mode:            ModeCollector,
				CollectorBin:    exe,
				CollectorConfig: cfgPath,
				Signals:         []string{"logs"},
			}
			if _, _, rwErr := rewriteCollectorLoopbackConfig([]byte(tc.yaml), cfg, "logs", ep); rwErr == nil || !strings.Contains(rwErr.Error(), "protocols.grpc.tls") {
				t.Fatalf("rewriteCollectorLoopbackConfig(%s) err = %v, want protocols.grpc.tls error", tc.name, rwErr)
			}
			if preErr := validateRunConfig(t.Context(), &cfg, nil); preErr == nil || !strings.Contains(preErr.Error(), "protocols.grpc.tls") {
				t.Fatalf("validateRunConfig(%s) err = %v, want protocols.grpc.tls error", tc.name, preErr)
			}
		})
	}
}

func TestCollectorRejectsActiveHealthCheckTLS(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	ep := collectorEndpointOverride{
		otlpAddr:    "127.0.0.1:4317",
		healthAddr:  "127.0.0.1:13133",
		storageRoot: t.TempDir(),
		useBQFake:   true,
	}

	const sentinelSecret = "super-secret-hc-key-token-12345"
	t.Setenv("TEST_HC_TLS_SET", sentinelSecret)
	t.Setenv("TEST_HC_TLS_MAP", "cert_file: /etc/hc.pem")

	rejectCases := []struct {
		name string
		yaml string
	}{
		{
			name: "inline_tls_map",
			yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
    tls:
      cert_file: /etc/hc-cert.pem
      key_file: /etc/` + sentinelSecret + `.pem
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery: {}
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
		},
		{
			name: "empty_tls_map",
			yaml: `
extensions:
  health_check/ready:
    endpoint: 0.0.0.0:13133
    tls: {}
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery: {}
service:
  extensions: [health_check/ready]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
		},
		{
			name: "file_ref_tls",
			yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
    tls: "${file:hc-tls-secret.yaml}"
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery: {}
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
		},
		{
			name: "env_ref_tls_scalar",
			yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
    tls: "${env:TEST_HC_TLS_SET}"
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery: {}
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
		},
		{
			name: "env_ref_tls_map",
			yaml: `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
    tls: "${env:TEST_HC_TLS_MAP}"
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery: {}
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`,
		},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := filepath.Join(t.TempDir(), "hc-tls.yaml")
			if wErr := os.WriteFile(cfgPath, []byte(tc.yaml), 0o600); wErr != nil {
				t.Fatalf("write config: %v", wErr)
			}
			cfg := RunnerConfig{
				Mode:            ModeCollector,
				CollectorBin:    exe,
				CollectorConfig: cfgPath,
				Signals:         []string{"logs"},
			}
			_, _, rwErr := rewriteCollectorLoopbackConfig([]byte(tc.yaml), cfg, "logs", ep)
			if rwErr == nil || !strings.Contains(rwErr.Error(), "tls") {
				t.Fatalf("rewriteCollectorLoopbackConfig(%s) err = %v, want tls error", tc.name, rwErr)
			}
			for _, forbidden := range []string{sentinelSecret, "hc-tls-secret.yaml", "/etc/hc.pem"} {
				if strings.Contains(rwErr.Error(), forbidden) {
					t.Fatalf("rewriteCollectorLoopbackConfig(%s) leaked %q in err %v", tc.name, forbidden, rwErr)
				}
			}
			preErr := validateRunConfig(t.Context(), &cfg, nil)
			if preErr == nil || !strings.Contains(preErr.Error(), "tls") {
				t.Fatalf("validateRunConfig(%s) err = %v, want tls error", tc.name, preErr)
			}
		})
	}

	t.Run("RunPreflightRejectsBeforeEphemeralDatasetCreation", func(t *testing.T) {
		var adminCalls atomic.Int32
		adminSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			adminCalls.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer adminSrv.Close()

		yamlCfg := fmt.Sprintf(`
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
    tls:
      cert_file: /etc/cert.pem
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery:
    project: hc-tls-proj
    dataset: ds
    location: US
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
`, adminSrv.URL)
		cfgPath := filepath.Join(t.TempDir(), "hc-tls-eph.yaml")
		if wErr := os.WriteFile(cfgPath, []byte(yamlCfg), 0o600); wErr != nil {
			t.Fatalf("write config: %v", wErr)
		}
		_, runErr := Run(t.Context(), RunnerConfig{
			Mode:               ModeCollector,
			CollectorAllowLive: true,
			CollectorBin:       exe,
			CollectorConfig:    cfgPath,
			ProjectID:          "hc-tls-proj",
			Location:           "US",
			EphemeralDataset:   true,
			Signals:            []string{"logs"},
			Workers:            1,
			BatchSize:          2,
			maxBatches:         1,
			Duration:           100 * time.Millisecond,
		})
		if runErr == nil || !strings.Contains(runErr.Error(), "tls") {
			t.Fatalf("Run(health_check tls) err = %v, want tls error", runErr)
		}
		if got := adminCalls.Load(); got != 0 {
			t.Fatalf("expected preflight to reject health_check tls before any admin REST calls, got %d calls", got)
		}
	})

	t.Run("PrunesInactiveHealthCheckWithTLSAndAllowsEmptyEnvTLS", func(t *testing.T) {
		yamlCfg := `
extensions:
  health_check:
    endpoint: 0.0.0.0:13133
    tls: "${env:TEST_HC_TLS_UNSET:-}"
  health_check/unused:
    endpoint: 0.0.0.0:13134
    tls:
      cert_file: /etc/unused-cert.pem
      key_file: /etc/unused-key.pem
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  bigquery: {}
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`
		cfgPath := filepath.Join(t.TempDir(), "hc-inactive-tls.yaml")
		if wErr := os.WriteFile(cfgPath, []byte(yamlCfg), 0o600); wErr != nil {
			t.Fatalf("write config: %v", wErr)
		}
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    exe,
			CollectorConfig: cfgPath,
			Signals:         []string{"logs"},
		}
		rewritten, _, rwErr := rewriteCollectorLoopbackConfig([]byte(yamlCfg), cfg, "logs", ep)
		if rwErr != nil {
			t.Fatalf("rewriteCollectorLoopbackConfig unexpected error: %v", rwErr)
		}
		if strings.Contains(string(rewritten), "health_check/unused") {
			t.Fatalf("expected inactive health_check/unused to be pruned, got:\n%s", rewritten)
		}
		if preErr := validateRunConfig(t.Context(), &cfg, nil); preErr != nil {
			t.Fatalf("validateRunConfig unexpected error: %v", preErr)
		}
	})
}

func TestCollectorPreflightRejectsIncompatibleSharedTables(t *testing.T) {
	t.Parallel()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	writeCfg := func(t *testing.T, body string) string {
		t.Helper()
		p := filepath.Join(t.TempDir(), "shared-table.yaml")
		if wErr := os.WriteFile(p, []byte(body), 0o600); wErr != nil {
			t.Fatalf("write config: %v", wErr)
		}
		return p
	}

	t.Run("LogsAndTracesShareTableRejectedBeforeEphemeralCreate", func(t *testing.T) {
		var adminCalls atomic.Int32
		adminSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			adminCalls.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer adminSrv.Close()

		cfgPath := writeCfg(t, fmt.Sprintf(`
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
    project: shared-tbl-proj
    dataset: placeholder_ds
    location: US
    logs:
      table: shared_events
    endpoint:
      url: 127.0.0.1:44321
      admin_url: %s/bigquery/v2/
      insecure: true
      without_authentication: true
  bigquery/traces:
    project: shared-tbl-proj
    dataset: placeholder_ds
    location: US
    traces:
      table: shared_events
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
`, adminSrv.URL, adminSrv.URL))

		cfg := RunnerConfig{
			Mode:               ModeCollector,
			CollectorAllowLive: true,
			CollectorBin:       exe,
			CollectorConfig:    cfgPath,
			ProjectID:          "shared-tbl-proj",
			Location:           "US",
			EphemeralDataset:   true,
			Signals:            []string{"logs", "traces"},
			Workers:            1,
			BatchSize:          2,
			maxBatches:         1,
			Duration:           100 * time.Millisecond,
		}
		_, runErr := Run(t.Context(), cfg)
		if runErr == nil || !strings.Contains(runErr.Error(), "logs") || !strings.Contains(runErr.Error(), "traces") || !strings.Contains(runErr.Error(), "shared_events") {
			t.Fatalf("Run error = %v, want conflict citing logs, traces, and shared_events", runErr)
		}
		if got := adminCalls.Load(); got != 0 {
			t.Fatalf("expected preflight to fail before dataset creation, got %d admin calls", got)
		}
	})

	t.Run("SingleSignalAndQuarantineShareTableRejected", func(t *testing.T) {
		cfgPath := writeCfg(t, `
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
    project: shared-tbl-proj
    dataset: placeholder_ds
    location: US
    logs:
      table: otel_quarantine
    quarantine:
      table: otel_quarantine
    endpoint:
      url: 127.0.0.1:44321
      admin_url: http://127.0.0.1:44322/bigquery/v2/
      insecure: true
      without_authentication: true
service:
  extensions: [health_check]
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`)
		cfg := RunnerConfig{
			Mode:               ModeCollector,
			CollectorAllowLive: true,
			CollectorBin:       exe,
			CollectorConfig:    cfgPath,
			ProjectID:          "shared-tbl-proj",
			Location:           "US",
			EphemeralDataset:   true,
			Signals:            []string{"logs"},
		}
		preErr := validateRunConfig(t.Context(), &cfg, nil)
		if preErr == nil || !strings.Contains(preErr.Error(), "logs") || !strings.Contains(preErr.Error(), "quarantine") || !strings.Contains(preErr.Error(), "otel_quarantine") {
			t.Fatalf("validateRunConfig error = %v, want conflict citing logs, quarantine, and otel_quarantine", preErr)
		}
	})

	t.Run("TracesQuarantineAndLogsPrimaryCollisionRejected", func(t *testing.T) {
		cfgPath := writeCfg(t, `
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
    project: shared-tbl-proj
    dataset: placeholder_ds
    location: US
    traces:
      table: custom_spans
    logs:
      table: shared_q_and_logs
    quarantine:
      table: shared_q_and_logs
service:
  extensions: [health_check]
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [bigquery]
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`)
		cfg := RunnerConfig{
			Mode:               ModeCollector,
			CollectorAllowLive: true,
			CollectorBin:       exe,
			CollectorConfig:    cfgPath,
			ProjectID:          "shared-tbl-proj",
			Location:           "US",
			EphemeralDataset:   true,
			Signals:            []string{"traces", "logs"},
		}
		preErr := validateRunConfig(t.Context(), &cfg, nil)
		if preErr == nil || !strings.Contains(preErr.Error(), "traces") || !strings.Contains(preErr.Error(), "logs") || !strings.Contains(preErr.Error(), "quarantine") || !strings.Contains(preErr.Error(), "shared_q_and_logs") {
			t.Fatalf("validateRunConfig error = %v, want conflict citing traces, logs, quarantine, and shared_q_and_logs", preErr)
		}
	})

	t.Run("MultipleSignalsSharingQuarantineAllowed", func(t *testing.T) {
		cfgPath := writeCfg(t, `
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
    project: shared-tbl-proj
    dataset: placeholder_ds
    location: US
    traces:
      table: custom_spans
    logs:
      table: custom_logs
    metrics:
      table: custom_metrics
    quarantine:
      table: common_quarantine
    endpoint:
      url: 127.0.0.1:44321
      admin_url: http://127.0.0.1:44322/bigquery/v2/
      insecure: true
      without_authentication: true
service:
  extensions: [health_check]
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [bigquery]
    logs:
      receivers: [otlp]
      exporters: [bigquery]
    metrics:
      receivers: [otlp]
      exporters: [bigquery]
`)
		cfg := RunnerConfig{
			Mode:               ModeCollector,
			CollectorAllowLive: true,
			CollectorBin:       exe,
			CollectorConfig:    cfgPath,
			ProjectID:          "shared-tbl-proj",
			Location:           "US",
			EphemeralDataset:   true,
			Signals:            []string{"traces", "logs", "metrics"},
		}
		if preErr := validateRunConfig(t.Context(), &cfg, nil); preErr != nil {
			t.Fatalf("validateRunConfig(shared quarantine) unexpected error: %v", preErr)
		}
		var got []string
		for _, sp := range cfg.collectorEphemeralTables {
			got = append(got, sp.signal+":"+sp.table)
		}
		want := []string{"traces:custom_spans", "quarantine:common_quarantine", "logs:custom_logs", "metrics:custom_metrics"}
		if !slices.Equal(got, want) {
			t.Fatalf("collectorEphemeralTables = %v, want %v", got, want)
		}
	})
}
