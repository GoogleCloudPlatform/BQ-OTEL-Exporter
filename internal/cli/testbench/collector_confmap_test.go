// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"go.opentelemetry.io/collector/confmap"
	"gopkg.in/yaml.v3"
)

func TestCollectorConfmap_UserAgentStringPreservationAndScope(t *testing.T) {
	if !preserveResolvedCollectorStringPath("exporters.bigquery.user_agent") {
		t.Fatal("preserveResolvedCollectorStringPath(\"exporters.bigquery.user_agent\") = false, want true")
	}
	if !preserveResolvedCollectorStringPath("user_agent") {
		t.Fatal("preserveResolvedCollectorStringPath(\"user_agent\") = false, want true")
	}
	if got := extractLeadingTopLevelPath("user_agent: invalid value"); !slices.Equal(got, []string{"user_agent"}) {
		t.Fatalf("extractLeadingTopLevelPath(\"user_agent: invalid value\") = %v, want [user_agent]", got)
	}
	if _, ok := bigQueryConfigTopLevelSections["user_agent"]; !ok {
		t.Fatal("bigQueryConfigTopLevelSections missing \"user_agent\"")
	}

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

	const rawYAML = `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: test-proj
    dataset: otel
    user_agent: "${env:TEST_UA}"
service:
  pipelines:
    logs:
      receivers: [otlp]
      exporters: [bigquery]
`

	for _, wantUA := range []string{"12345", "1.20", "true"} {
		t.Run("env_"+wantUA, func(t *testing.T) {
			t.Setenv("TEST_UA", wantUA)

			// 1. Rewritten child Collector YAML keeps ${env:TEST_UA} as a string node.
			cfgPath := filepath.Join(t.TempDir(), "collector.yaml")
			if err := os.WriteFile(cfgPath, []byte(rawYAML), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			cfg := RunnerConfig{
				Mode:            ModeCollector,
				CollectorBin:    exe,
				CollectorConfig: cfgPath,
				Signals:         []string{"logs"},
			}
			rewritten, _, err := rewriteCollectorLoopbackConfig([]byte(rawYAML), cfg, "logs", ep)
			if err != nil {
				t.Fatalf("rewriteCollectorLoopbackConfig(TEST_UA=%q) error = %v", wantUA, err)
			}

			var doc yaml.Node
			if err := yaml.Unmarshal(rewritten, &doc); err != nil {
				t.Fatalf("yaml.Unmarshal(rewritten): %v", err)
			}
			uaNode := findYAMLMappingPath(&doc, "exporters", "bigquery", "user_agent")
			if uaNode == nil {
				t.Fatalf("rewritten config missing exporters.bigquery.user_agent:\n%s", rewritten)
			}
			if uaNode.Tag != "!!str" || uaNode.Value != "${env:TEST_UA}" {
				t.Fatalf("exporters.bigquery.user_agent node = (tag=%q, val=%q), want (\"!!str\", \"${env:TEST_UA}\")\nrewritten:\n%s",
					uaNode.Tag, uaNode.Value, rewritten)
			}

			// 2. Preflight env resolution + confmap decode preserves numeric/bool tokens as strings.
			resolvedVal, resErr := resolveCollectorEnvYAMLValueTracked(
				map[string]any{
					"project":    "test-proj",
					"dataset":    "otel",
					"user_agent": "${env:TEST_UA}",
				},
				"exporters.bigquery",
				os.LookupEnv,
				true,
				nil,
			)
			if resErr != nil {
				t.Fatalf("resolveCollectorEnvYAMLValueTracked(TEST_UA=%q) error = %v", wantUA, resErr)
			}
			resolvedMap, ok := resolvedVal.(map[string]any)
			if !ok {
				t.Fatalf("resolved value type = %T, want map[string]any", resolvedVal)
			}
			gotResolvedStr, ok := resolvedMap["user_agent"].(string)
			if !ok || gotResolvedStr != wantUA {
				t.Fatalf("resolved user_agent = (%T) %#v, want (string) %q", resolvedMap["user_agent"], resolvedMap["user_agent"], wantUA)
			}

			expCfg := bigqueryexporter.NewFactory().CreateDefaultConfig().(*bigqueryexporter.Config)
			if err := confmap.NewFromStringMap(resolvedMap).Unmarshal(expCfg); err != nil {
				t.Fatalf("confmap Unmarshal(TEST_UA=%q) error = %v", wantUA, err)
			}
			if expCfg.UserAgent != wantUA {
				t.Fatalf("expCfg.UserAgent = %q, want %q", expCfg.UserAgent, wantUA)
			}
		})
	}
}

func findYAMLMappingPath(root *yaml.Node, keys ...string) *yaml.Node {
	cur := root
	if cur != nil && cur.Kind == yaml.DocumentNode && len(cur.Content) > 0 {
		cur = cur.Content[0]
	}
	for _, key := range keys {
		if cur == nil || cur.Kind != yaml.MappingNode {
			return nil
		}
		var next *yaml.Node
		for i := 0; i+1 < len(cur.Content); i += 2 {
			if cur.Content[i].Value == key {
				next = cur.Content[i+1]
				break
			}
		}
		if next == nil {
			return nil
		}
		cur = next
	}
	return cur
}

func TestLookupEnvConfmapProvider_EnvProviderV173ParityAndCollisionGuards(t *testing.T) {
	t.Parallel()

	// confmap v1.73.0 (and envprovider@v1.73.0 in otelcol-bq) decodes YAML via
	// go.yaml.in/yaml/v4, which accepts tab-prefixed trailing lines after "..."
	// as valid single-document YAML. Verify lookupEnvConfmapProvider matches
	// envprovider@v1.73.0 while rejecting colliding map keys across both
	// yaml.v3 prefixes and yaml/v4 decoded values.
	t.Run("trailing_tab_after_doc_end_matches_envprovider_v173", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			val  string
		}{
			{name: "seq_tab_space_bom_comment", val: "- '^secret_pat$'\n...\n\t \uFEFF  # trailing comment"},
			{name: "seq_tab_comment", val: "- '^secret_pat$'\n...\n\t# trailing comment"},
			{name: "seq_tab_bom_blank", val: "- '^secret_pat$'\n...\n\t\uFEFF   "},
			{name: "seq_tab_blank", val: "- '^secret_pat$'\n...\n\t   "},
			{name: "bom_comment", val: "- '^secret_pat$'\n...\n\uFEFF# trailing comment"},
			{name: "repeated_bom_comment", val: "- '^secret_pat$'\n...\n\uFEFF\uFEFF# trailing comment"},
			{name: "spaces_bom_comment", val: "- '^secret_pat$'\n...\n  \uFEFF  # trailing comment"},
			{name: "bom_blank", val: "- '^secret_pat$'\n...\n\uFEFF   "},
			{name: "spaces_bom_blank", val: "- '^secret_pat$'\n...\n  \uFEFF   "},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				lookup := func(name string) (string, bool) {
					if name == "TARGET" {
						return tc.val, true
					}
					return "", false
				}
				provider := &lookupEnvConfmapProvider{lookupEnv: lookup}
				ret, err := provider.Retrieve(t.Context(), "env:TARGET", nil)
				if err != nil {
					t.Fatalf("Retrieve(%q) error = %v", tc.val, err)
				}
				defer func() { _ = ret.Close(t.Context()) }()
				gotRaw, err := ret.AsRaw()
				if err != nil {
					t.Fatalf("AsRaw() error = %v", err)
				}
				wantRet, err := confmap.NewRetrievedFromYAML([]byte(tc.val))
				if err != nil {
					t.Fatalf("NewRetrievedFromYAML(%q) error = %v", tc.val, err)
				}
				defer func() { _ = wantRet.Close(t.Context()) }()
				wantRaw, _ := wantRet.AsRaw()
				gotSlice, ok1 := gotRaw.([]any)
				wantSlice, ok2 := wantRaw.([]any)
				if !ok1 || !ok2 || len(gotSlice) != len(wantSlice) || gotSlice[0] != wantSlice[0] {
					t.Fatalf("Retrieve(%q).AsRaw() = %#v, want %#v", tc.val, gotRaw, wantRaw)
				}

				gotPatterns, err := resolveAndValidateCollectorBlockedValuePatterns("${env:TARGET}", "exporters.bigquery", lookup)
				if err != nil || !slices.Equal(gotPatterns, []string{"^secret_pat$"}) {
					t.Fatalf("resolveAndValidateCollectorBlockedValuePatterns(%q) = (%v, %v), want [^secret_pat$]", tc.val, gotPatterns, err)
				}
			})
		}

		// Empty blocked_key element followed by trailing tab after "..." must
		// decode as []string{""} and fail Exporter validation identically to
		// otelcol-bq validate (rather than falling back to a non-empty string).
		t.Run("empty_blocked_key_with_trailing_tab_fails_validation", func(t *testing.T) {
			t.Parallel()
			lookup := func(name string) (string, bool) {
				if name == "BK" {
					return "- ''\n...\n\t # trailing comment", true
				}
				return "", false
			}
			resolvedVal, err := resolveCollectorEnvYAMLValueTracked(
				map[string]any{
					"project": "test-proj",
					"dataset": "otel",
					"redaction": map[string]any{
						"enabled":      true,
						"blocked_keys": "${env:BK}",
					},
				},
				"exporters.bigquery",
				lookup,
				true,
				nil,
			)
			if err != nil {
				t.Fatalf("resolveCollectorEnvYAMLValueTracked error = %v", err)
			}
			resolvedMap, ok := resolvedVal.(map[string]any)
			if !ok {
				t.Fatalf("resolved value type = %T, want map[string]any", resolvedVal)
			}
			expCfg := bigqueryexporter.NewFactory().CreateDefaultConfig().(*bigqueryexporter.Config)
			if err := confmap.NewFromStringMap(resolvedMap).Unmarshal(expCfg); err != nil {
				t.Fatalf("confmap Unmarshal error = %v", err)
			}
			if !slices.Equal(expCfg.Redaction.BlockedKeys, []string{""}) {
				t.Fatalf("expCfg.Redaction.BlockedKeys = %#v, want []string{\"\"}", expCfg.Redaction.BlockedKeys)
			}
			if err := expCfg.Validate(); err == nil || !strings.Contains(err.Error(), "blocked_keys[0]") {
				t.Fatalf("expCfg.Validate() = %v, want blocked_keys[0] empty error", err)
			}
		})

		// Valid map env var with trailing tab after "..." decodes as a map
		// matching envprovider@v1.73.0.
		t.Run("map_with_trailing_tab_after_doc_end_decodes_as_map", func(t *testing.T) {
			t.Parallel()
			provider := &lookupEnvConfmapProvider{
				lookupEnv: func(name string) (string, bool) {
					if name == "TEST_EXP_BODY" {
						return "verbosity: basic\n...\n\t # trailing comment", true
					}
					return "", false
				},
			}
			ret, err := provider.Retrieve(t.Context(), "env:TEST_EXP_BODY", nil)
			if err != nil {
				t.Fatalf("Retrieve error = %v", err)
			}
			defer func() { _ = ret.Close(t.Context()) }()
			cfg, err := ret.AsConf()
			if err != nil {
				t.Fatalf("AsConf() error = %v", err)
			}
			if got := cfg.Get("verbosity"); got != "basic" {
				t.Fatalf("cfg.Get(\"verbosity\") = %#v, want \"basic\"", got)
			}
		})
	})

	t.Run("colliding_map_keys_fail_closed_across_yaml_v3_and_v4", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name string
			val  string
		}{
			{name: "top_level_int_float_trailing_bom", val: "{1: a, 1.0: b}\n...\n\uFEFF# trailing comment"},
			{name: "top_level_int_float_trailing_tab", val: "{1: a, 1.0: b}\n...\n\t # trailing comment"},
			{name: "nested_int_float_trailing_tab", val: "{outer: {1: a, 1.0: b}}\n...\n\t # trailing comment"},
			{name: "nested_int_float_tab_comment_no_doc_end", val: "{outer: {1: a, 1.0: b}}\n\t# tab comment"},
			{name: "yaml_v4_seq_plus_max_uint64_vs_string", val: `- {+18446744073709551615: a, "18446744073709551615": b}`},
			{name: "yaml_v4_map_plus_max_uint64_vs_string", val: `k: {+18446744073709551615: a, "18446744073709551615": b}`},
			{name: "yaml_v4_map_merge_key_minus_zero", val: `k: {<<: {"-0": a}, -0: b}`},
			{name: "yaml_v4_seq_merge_key_minus_zero", val: `- {<<: {"-0": a}, -0: b}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				lookup := func(name string) (string, bool) {
					if name == "COLLIDE" {
						return tc.val, true
					}
					return "", false
				}
				provider := &lookupEnvConfmapProvider{lookupEnv: lookup}
				_, err := provider.Retrieve(t.Context(), "env:COLLIDE", nil)
				if err == nil || !strings.Contains(err.Error(), "ambiguous duplicate map keys") {
					t.Fatalf("Retrieve(%q) err = %v, want ambiguous duplicate map keys error", tc.val, err)
				}
				_, resErr := resolveCollectorEnvYAMLValueTracked("${env:COLLIDE}", "exporters.bigquery", lookup, true, nil)
				if resErr == nil || !strings.Contains(resErr.Error(), "ambiguous duplicate map keys") {
					t.Fatalf("resolveCollectorEnvYAMLValueTracked(%q) err = %v, want ambiguous duplicate map keys error", tc.val, resErr)
				}
			})
		}
	})
}

func TestCollectorPreflightAndRewriteRejectsDynamicRouting(t *testing.T) {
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

	const routedYAML = `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: static-proj
    dataset: static_ds
    routing:
      from_resource_attribute: tenant.id
      allowed_destinations:
        - alias: tenant-a
          project: prod-tenant-a
          dataset: prod_otel_a
service:
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [bigquery]
`
	const allowedOnlyYAML = `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: static-proj
    dataset: static_ds
    routing:
      allowed_destinations:
        - project: prod-tenant-a
          dataset: prod_otel_a
service:
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [bigquery]
`
	const staticYAML = `
receivers:
  otlp: {}
exporters:
  bigquery:
    project: static-proj
    dataset: static_ds
    routing: {}
service:
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [bigquery]
`

	for _, tc := range []struct {
		name      string
		yaml      string
		allowLive bool
	}{
		{name: "routed_live", yaml: routedYAML, allowLive: true},
		{name: "routed_fake", yaml: routedYAML, allowLive: false},
		{name: "allowed_destinations_only_live", yaml: allowedOnlyYAML, allowLive: true},
	} {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			cfgPath := filepath.Join(t.TempDir(), "collector.yaml")
			if err := os.WriteFile(cfgPath, []byte(tc.yaml), 0o600); err != nil {
				t.Fatalf("write config: %v", err)
			}
			cfg := RunnerConfig{
				Mode:               ModeCollector,
				CollectorBin:       exe,
				CollectorConfig:    cfgPath,
				CollectorAllowLive: tc.allowLive,
				ProjectID:          "bench-proj",
				DatasetID:          "bench_ds",
				Location:           "US",
				Signals:            []string{"traces"},
			}
			if _, _, err := rewriteCollectorLoopbackConfig([]byte(tc.yaml), cfg, "traces", ep); err == nil || !strings.Contains(err.Error(), "routing") {
				t.Fatalf("rewriteCollectorLoopbackConfig(%s) err = %v, want dynamic routing rejection", tc.name, err)
			}
			if err := validateCollectorPreflightConfig(cfg, "traces"); err == nil || !strings.Contains(err.Error(), "routing") {
				t.Fatalf("validateCollectorPreflightConfig(%s) err = %v, want dynamic routing rejection", tc.name, err)
			}
		})
	}

	t.Run("allow_static_with_empty_routing", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "collector.yaml")
		if err := os.WriteFile(cfgPath, []byte(staticYAML), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		cfg := RunnerConfig{
			Mode:            ModeCollector,
			CollectorBin:    exe,
			CollectorConfig: cfgPath,
			ProjectID:       "bench-proj",
			DatasetID:       "bench_ds",
			Location:        "US",
			Signals:         []string{"traces"},
		}
		if _, _, err := rewriteCollectorLoopbackConfig([]byte(staticYAML), cfg, "traces", ep); err != nil {
			t.Fatalf("rewriteCollectorLoopbackConfig(static) unexpected error: %v", err)
		}
		if err := validateCollectorPreflightConfig(cfg, "traces"); err != nil {
			t.Fatalf("validateCollectorPreflightConfig(static) unexpected error: %v", err)
		}
	})
}
