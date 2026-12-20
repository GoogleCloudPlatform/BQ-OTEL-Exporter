// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package testbench

import (
	"os"
	"path/filepath"
	"slices"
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
