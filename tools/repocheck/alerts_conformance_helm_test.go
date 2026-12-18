// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

type helmPromAlertRuleFile struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name      string            `yaml:"name"`
		Namespace string            `yaml:"namespace"`
		Labels    map[string]string `yaml:"labels"`
	} `yaml:"metadata"`
	Spec struct {
		Groups []promAlertRuleGroup `yaml:"groups"`
	} `yaml:"spec"`
}

func decodeHelmPromAlertRule(t *testing.T, rendered string) helmPromAlertRuleFile {
	t.Helper()
	if strings.Contains(rendered, "<no value>") {
		t.Fatalf("rendered prometheusrule.yaml contains <no value>:\n%s", rendered)
	}
	if idx := dashNonASCII(rendered); idx >= 0 {
		t.Fatalf("rendered prometheusrule.yaml has non-ASCII byte at offset %d", idx)
	}
	var doc helmPromAlertRuleFile
	dec := yaml.NewDecoder(strings.NewReader(rendered))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("strict YAML decode of rendered prometheusrule.yaml failed: %v\nrendered:\n%s", err, rendered)
	}
	return doc
}

func decodeStandalonePromAlertRule(t *testing.T) promAlertRuleFile {
	t.Helper()
	raw := testsupport.NormalizeEOL(testsupport.ReadRepoText(t, promAlertsRulePath))
	var doc promAlertRuleFile
	dec := yaml.NewDecoder(strings.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("decode %s: %v", promAlertsRulePath, err)
	}
	return doc
}

func TestHelmPrometheusRuleMatchesStandaloneAlerts(t *testing.T) {
	standalone := decodeStandalonePromAlertRule(t)
	_, alertsReadme, metadataYAML, repoFiles := loadPromAlertsRepoFiles(t)

	t.Run("values.yaml disables prometheusRule by default", func(t *testing.T) {
		values := helmValues(t, nil)
		prBlock, ok := values["prometheusRule"].(map[string]any)
		if !ok {
			t.Fatalf("values.yaml missing prometheusRule mapping (got %T)", values["prometheusRule"])
		}
		if enabled, ok := prBlock["enabled"].(bool); !ok || enabled {
			t.Errorf("values.yaml prometheusRule.enabled = %#v, want false", prBlock["enabled"])
		}
		if labels, ok := prBlock["labels"].(map[string]any); !ok || len(labels) != 0 {
			t.Errorf("values.yaml prometheusRule.labels = %#v, want empty map", prBlock["labels"])
		}
		if interval, ok := prBlock["interval"].(string); !ok || interval != "" {
			t.Errorf("values.yaml prometheusRule.interval = %#v, want empty string", prBlock["interval"])
		}
	})

	t.Run("default and missing/null values render empty", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			values func() map[string]any
		}{
			{
				name:   "chart defaults",
				values: func() map[string]any { return helmValues(t, nil) },
			},
			{
				name: "omitted block (reuse-values upgrade)",
				values: func() map[string]any {
					v := helmValues(t, nil)
					delete(v, "prometheusRule")
					return v
				},
			},
			{
				name: "explicit null block",
				values: func() map[string]any {
					return helmValues(t, map[string]any{"prometheusRule": nil})
				},
			},
			{
				name: "explicit null enabled",
				values: func() map[string]any {
					return helmValues(t, map[string]any{"prometheusRule": map[string]any{"enabled": nil}})
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rendered, err := renderHelmTemplateWithValuesErr(t, "prometheusrule.yaml", tc.values())
				if err != nil {
					t.Fatalf("render prometheusrule.yaml failed: %v", err)
				}
				if strings.TrimSpace(rendered) != "" {
					t.Errorf("expected empty render when disabled, got:\n%s", rendered)
				}
			})
		}
	})

	t.Run("enabled default matches deploy/alerts/prometheus-rules.yaml exactly", func(t *testing.T) {
		rendered, err := renderHelmTemplateWithValuesErr(t, "prometheusrule.yaml", helmValues(t, map[string]any{
			"prometheusRule": map[string]any{"enabled": true},
		}))
		if err != nil {
			t.Fatalf("render prometheusrule.yaml failed: %v", err)
		}
		doc := decodeHelmPromAlertRule(t, rendered)
		if doc.APIVersion != "monitoring.coreos.com/v1" {
			t.Errorf("apiVersion = %q, want monitoring.coreos.com/v1", doc.APIVersion)
		}
		if doc.Kind != "PrometheusRule" {
			t.Errorf("kind = %q, want PrometheusRule", doc.Kind)
		}
		if doc.Metadata.Name != "bq-otel-alerts" {
			t.Errorf("metadata.name = %q, want bq-otel-alerts", doc.Metadata.Name)
		}
		if doc.Metadata.Namespace != "observability" {
			t.Errorf("metadata.namespace = %q, want observability", doc.Metadata.Namespace)
		}
		wantLabels := map[string]string{
			"app.kubernetes.io/name":      "bigquery-otel-collector",
			"app.kubernetes.io/instance":  "bq-otel",
			"app.kubernetes.io/component": "alerting",
			"role":                        "alert-rules",
		}
		if !reflect.DeepEqual(doc.Metadata.Labels, wantLabels) {
			t.Errorf("metadata.labels = %v, want %v", doc.Metadata.Labels, wantLabels)
		}
		if !reflect.DeepEqual(doc.Spec.Groups, standalone.Spec.Groups) {
			t.Errorf("rendered spec.groups diverges from %s", promAlertsRulePath)
		}

		// Re-marshal without namespace and run the full standalone alert validator.
		var standaloneShape promAlertRuleFile
		standaloneShape.APIVersion = doc.APIVersion
		standaloneShape.Kind = doc.Kind
		standaloneShape.Metadata.Name = doc.Metadata.Name
		standaloneShape.Metadata.Labels = doc.Metadata.Labels
		standaloneShape.Spec.Groups = doc.Spec.Groups
		marshaled, err := yaml.Marshal(&standaloneShape)
		if err != nil {
			t.Fatalf("marshal rendered PrometheusRule: %v", err)
		}
		if problems := validatePrometheusAlerts(string(marshaled), alertsReadme, metadataYAML, repoFiles); len(problems) != 0 {
			t.Errorf("rendered Helm PrometheusRule failed alert conformance: %v", problems)
		}
	})

	t.Run("custom labels and interval override cleanly", func(t *testing.T) {
		rendered, err := renderHelmTemplateWithValuesErr(t, "prometheusrule.yaml", helmValues(t, map[string]any{
			"prometheusRule": map[string]any{
				"enabled":  true,
				"interval": "1m",
				"labels": map[string]any{
					"release": "kube-prometheus-stack",
					"role":    "custom-alert-rules",
				},
			},
		}))
		if err != nil {
			t.Fatalf("render prometheusrule.yaml failed: %v", err)
		}
		doc := decodeHelmPromAlertRule(t, rendered)
		wantLabels := map[string]string{
			"app.kubernetes.io/name":      "bigquery-otel-collector",
			"app.kubernetes.io/instance":  "bq-otel",
			"app.kubernetes.io/component": "alerting",
			"release":                     "kube-prometheus-stack",
			"role":                        "custom-alert-rules",
		}
		if !reflect.DeepEqual(doc.Metadata.Labels, wantLabels) {
			t.Errorf("metadata.labels = %v, want %v", doc.Metadata.Labels, wantLabels)
		}
		if len(doc.Spec.Groups) != len(standalone.Spec.Groups) {
			t.Fatalf("got %d groups, want %d", len(doc.Spec.Groups), len(standalone.Spec.Groups))
		}
		for i, g := range doc.Spec.Groups {
			if g.Interval != "1m" {
				t.Errorf("group %q interval = %q, want 1m", g.Name, g.Interval)
			}
			if g.Name != standalone.Spec.Groups[i].Name || !reflect.DeepEqual(g.Rules, standalone.Spec.Groups[i].Rules) {
				t.Errorf("group %q rules diverged from %s when interval overridden", g.Name, promAlertsRulePath)
			}
		}
	})

	t.Run("numeric release names stay YAML strings", func(t *testing.T) {
		for _, release := range []string{"123", "1e3"} {
			rendered, err := renderHelmTemplateWithReleaseAndLookupErr(t, release, "prometheusrule.yaml", helmValues(t, map[string]any{
				"prometheusRule": map[string]any{"enabled": true},
			}), nil)
			if err != nil {
				t.Fatalf("render prometheusrule.yaml for release %q failed: %v", release, err)
			}
			rawDoc := testsupport.ParseYAMLMap(t, "prometheusrule.yaml", rendered)
			if got, ok := testsupport.YAMLPath(rawDoc, "metadata", "name").(string); !ok || got != release+"-alerts" {
				t.Errorf("release %q metadata.name = %T(%v), want string(%q)", release, testsupport.YAMLPath(rawDoc, "metadata", "name"), testsupport.YAMLPath(rawDoc, "metadata", "name"), release+"-alerts")
			}
			if got, ok := testsupport.YAMLPath(rawDoc, "metadata", "labels", "app.kubernetes.io/instance").(string); !ok || got != release {
				t.Errorf("release %q instance label = %T(%v), want string(%q)", release, testsupport.YAMLPath(rawDoc, "metadata", "labels", "app.kubernetes.io/instance"), testsupport.YAMLPath(rawDoc, "metadata", "labels", "app.kubernetes.io/instance"), release)
			}
		}
	})

	t.Run("invalid prometheusRule values fail closed", func(t *testing.T) {
		cases := []struct {
			name      string
			overrides map[string]any
			wantSub   string
		}{
			{
				name:      "non-map prometheusRule",
				overrides: map[string]any{"prometheusRule": "true"},
				wantSub:   "prometheusRule must be a mapping",
			},
			{
				name:      "invalid enabled string",
				overrides: map[string]any{"prometheusRule": map[string]any{"enabled": "yes"}},
				wantSub:   "prometheusRule.enabled",
			},
			{
				name:      "zero interval",
				overrides: map[string]any{"prometheusRule": map[string]any{"enabled": true, "interval": "0s"}},
				wantSub:   "prometheusRule.interval",
			},
			{
				name:      "malformed interval",
				overrides: map[string]any{"prometheusRule": map[string]any{"enabled": true, "interval": "5x"}},
				wantSub:   "prometheusRule.interval",
			},
			{
				name:      "non-map labels",
				overrides: map[string]any{"prometheusRule": map[string]any{"enabled": true, "labels": "release=prom"}},
				wantSub:   "prometheusRule.labels must be a mapping",
			},
			{
				name:      "non-scalar label value",
				overrides: map[string]any{"prometheusRule": map[string]any{"enabled": true, "labels": map[string]any{"nested": map[string]any{"a": "b"}}}},
				wantSub:   "must be a scalar string",
			},
			{
				name:      "reserved chart label override",
				overrides: map[string]any{"prometheusRule": map[string]any{"enabled": true, "labels": map[string]any{"app.kubernetes.io/name": "other"}}},
				wantSub:   "reserved chart label",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := renderHelmTemplateWithValuesErr(t, "prometheusrule.yaml", helmValues(t, tc.overrides))
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tc.wantSub)
				}
				if !strings.Contains(err.Error(), tc.wantSub) {
					t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantSub)
				}
			})
		}
	})
}

func TestHelmCLIPrometheusRuleValidation(t *testing.T) {
	helmBin, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm not found in PATH")
	}
	root := testsupport.RepoRoot(t)
	chartPath := filepath.Join(root, helmChartDir)
	privateKubeconfig := writeKubeconfigWithMode(t, "promrule-kubeconfig", 0o600)
	standalone := decodeStandalonePromAlertRule(t)

	runHelm := func(args ...string) (string, string, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		return runHelmCLICommand(ctx, t, helmBin, cleanHelmCLIEnv(os.Environ(), privateKubeconfig), args...)
	}

	t.Run("default render omits PrometheusRule", func(t *testing.T) {
		stdout, stderr, err := runHelm("template", "bq-otel", chartPath)
		if err != nil {
			t.Fatalf("helm template default failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		for _, doc := range parseMultiDocYAML(t, "default helm template", stdout) {
			if doc["kind"] == "PrometheusRule" {
				t.Fatalf("default helm template unexpectedly rendered a PrometheusRule")
			}
		}
	})

	t.Run("enabled render matches standalone alert rules", func(t *testing.T) {
		stdout, stderr, err := runHelm("template", "bq-otel", chartPath,
			"--set", "prometheusRule.enabled=true",
			"--set", "prometheusRule.labels.release=kube-prometheus-stack",
			"--set", "prometheusRule.interval=1m",
		)
		if err != nil {
			t.Fatalf("helm template with prometheusRule.enabled=true failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		var matched []map[string]any
		for _, doc := range parseMultiDocYAML(t, "enabled helm template", stdout) {
			if doc["kind"] == "PrometheusRule" {
				matched = append(matched, doc)
			}
		}
		if len(matched) != 1 {
			t.Fatalf("rendered %d PrometheusRule documents, want 1", len(matched))
		}
		raw, err := yaml.Marshal(matched[0])
		if err != nil {
			t.Fatalf("marshal PrometheusRule doc: %v", err)
		}
		doc := decodeHelmPromAlertRule(t, string(raw))
		if doc.Metadata.Labels["release"] != "kube-prometheus-stack" {
			t.Errorf("release label = %q, want kube-prometheus-stack", doc.Metadata.Labels["release"])
		}
		if len(doc.Spec.Groups) != len(standalone.Spec.Groups) {
			t.Fatalf("got %d groups, want %d", len(doc.Spec.Groups), len(standalone.Spec.Groups))
		}
		for i, g := range doc.Spec.Groups {
			if g.Interval != "1m" {
				t.Errorf("group %q interval = %q, want 1m", g.Name, g.Interval)
			}
			if g.Name != standalone.Spec.Groups[i].Name || !reflect.DeepEqual(g.Rules, standalone.Spec.Groups[i].Rules) {
				t.Errorf("group %q rules diverged from %s", g.Name, promAlertsRulePath)
			}
		}
	})
}
