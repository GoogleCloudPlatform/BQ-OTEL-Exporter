// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"text/template"
	"time"

	"go.opentelemetry.io/collector/confmap"
	"gopkg.in/yaml.v3"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

// renderHelmTemplateRealSA renders a chart template alongside _helpers.tpl,
// serviceaccount.yaml, and configmap.yaml WITHOUT stubbing
// bigquery-otel-collector.serviceAccountName, matching real Helm template
// execution across chart files.
func renderHelmTemplateRealSA(t *testing.T, releaseName, templateName string, values map[string]any) (string, error) {
	t.Helper()
	return renderHelmTemplateWithUpgradeAndLookupErr(t, releaseName, templateName, false, values, nil)
}

// renderHelmTemplateWithUpgradeAndLookupErr renders a chart template with
// explicit .Release.IsUpgrade and an optional cluster lookup callback (nil
// returns an empty map, matching offline `helm template`).
func renderHelmTemplateWithUpgradeAndLookupErr(
	t *testing.T,
	releaseName, templateName string,
	isUpgrade bool,
	values map[string]any,
	lookupFn func(apiVersion, kind, namespace, name string) map[string]any,
) (string, error) {
	t.Helper()
	funcMap := template.FuncMap{}
	for k, v := range helmFuncs {
		funcMap[k] = v
	}
	funcMap["default"] = func(def, val any) any {
		if val == nil || val == "" || val == false || val == 0 || val == int64(0) || val == float64(0) {
			return def
		}
		if m, ok := val.(map[string]any); ok && len(m) == 0 {
			return def
		}
		return val
	}
	if lookupFn == nil {
		lookupFn = func(string, string, string, string) map[string]any { return map[string]any{} }
	}
	funcMap["lookup"] = lookupFn
	var tmpl *template.Template
	funcMap["include"] = func(name string, data any) (string, error) {
		if tmpl != nil && tmpl.Lookup(name) != nil {
			var buf bytes.Buffer
			if err := tmpl.ExecuteTemplate(&buf, name, data); err != nil {
				return "", err
			}
			return buf.String(), nil
		}
		return "", fmt.Errorf("unexpected include %q", name)
	}
	funcMap["sha256sum"] = func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return fmt.Sprintf("%x", sum)
	}

	tmpl = template.New("_root").Option("missingkey=zero").Funcs(funcMap)
	basePath := helmChartDir + "/templates"
	targetName := basePath + "/" + strings.TrimPrefix(templateName, basePath+"/")
	templatePaths := []string{
		basePath + "/_helpers.tpl",
		basePath + "/serviceaccount.yaml",
		basePath + "/configmap.yaml",
	}
	foundTarget := false
	for _, p := range templatePaths {
		if p == targetName {
			foundTarget = true
			break
		}
	}
	if !foundTarget {
		templatePaths = append(templatePaths, targetName)
	}
	for _, path := range templatePaths {
		if _, err := tmpl.New(path).Parse(testsupport.ReadRepoText(t, path)); err != nil {
			return "", fmt.Errorf("parsing %s: %w", path, err)
		}
	}

	var out bytes.Buffer
	data := map[string]any{
		"Release": map[string]any{
			"Name":      releaseName,
			"Namespace": "observability",
			"IsUpgrade": isUpgrade,
		},
		"Chart":    map[string]any{"AppVersion": "0.2.0"},
		"Template": map[string]any{"BasePath": basePath},
		"Values":   values,
	}
	if err := tmpl.ExecuteTemplate(&out, targetName, data); err != nil {
		return "", err
	}
	return out.String(), nil
}

func decodeHelmBigQueryExporterConfigUnvalidated(t *testing.T, cmManifest string) (*bigqueryexporter.Config, string) {
	t.Helper()
	var cm struct {
		Data map[string]string `yaml:"data"`
	}
	if err := yaml.Unmarshal([]byte(cmManifest), &cm); err != nil {
		t.Fatalf("ConfigMap manifest is not valid YAML: %v\n%s", err, cmManifest)
	}
	rawCfg, ok := cm.Data["config.yml"]
	if !ok {
		t.Fatalf("ConfigMap manifest missing data[config.yml]:\n%s", cmManifest)
	}
	expanded := expandDeployEnv(t, "rendered config.yml", rawCfg)
	parsed := testsupport.ParseYAMLMap(t, "rendered config.yml", expanded)
	bqRaw, ok := testsupport.YAMLPath(parsed, "exporters", "bigquery").(map[string]any)
	if !ok {
		t.Fatalf("rendered config.yml missing exporters.bigquery map:\n%s", expanded)
	}
	cfg := bigqueryexporter.NewFactory().CreateDefaultConfig().(*bigqueryexporter.Config)
	if err := confmap.NewFromStringMap(bqRaw).Unmarshal(cfg); err != nil {
		t.Fatalf("confmap.Unmarshal(exporters.bigquery) failed: %v\n%s", err, expanded)
	}
	return cfg, rawCfg
}

func decodeHelmBigQueryExporterConfig(t *testing.T, cmManifest string) (*bigqueryexporter.Config, string) {
	t.Helper()
	cfg, rawCfg := decodeHelmBigQueryExporterConfigUnvalidated(t, cmManifest)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate() failed: %v\n%s", err, rawCfg)
	}
	if err := confmap.Validate(cfg); err != nil {
		t.Fatalf("confmap.Validate(cfg) failed: %v\n%s", err, rawCfg)
	}
	return cfg, rawCfg
}

func TestHelmServiceAccountTemplatesAndRealHelper(t *testing.T) {
	t.Run("create_true_empty_name_uses_release_sa", func(t *testing.T) {
		vals := helmValues(t, nil)
		saRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "serviceaccount.yaml", vals)
		if err != nil {
			t.Fatalf("render serviceaccount.yaml: %v", err)
		}
		saDoc := testsupport.ParseYAMLMap(t, "serviceaccount.yaml", saRaw)
		if got := testsupport.YAMLPath(saDoc, "metadata", "name"); got != "bq-otel-sa" {
			t.Fatalf("ServiceAccount metadata.name = %v, want bq-otel-sa", got)
		}

		depRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "deployment.yaml", vals)
		if err != nil {
			t.Fatalf("render deployment.yaml: %v", err)
		}
		depDoc := testsupport.ParseYAMLMap(t, "deployment.yaml", depRaw)
		if got := testsupport.YAMLPath(depDoc, "spec", "template", "spec", "serviceAccountName"); got != "bq-otel-sa" {
			t.Fatalf("Deployment serviceAccountName = %v, want bq-otel-sa", got)
		}
	})

	t.Run("create_true_custom_name", func(t *testing.T) {
		vals := helmValues(t, map[string]any{
			"serviceAccount": map[string]any{"create": true, "name": "custom-sa"},
		})
		saRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "serviceaccount.yaml", vals)
		if err != nil {
			t.Fatalf("render serviceaccount.yaml: %v", err)
		}
		saDoc := testsupport.ParseYAMLMap(t, "serviceaccount.yaml", saRaw)
		if got := testsupport.YAMLPath(saDoc, "metadata", "name"); got != "custom-sa" {
			t.Fatalf("ServiceAccount metadata.name = %v, want custom-sa", got)
		}
		depRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "deployment.yaml", vals)
		if err != nil {
			t.Fatalf("render deployment.yaml: %v", err)
		}
		depDoc := testsupport.ParseYAMLMap(t, "deployment.yaml", depRaw)
		if got := testsupport.YAMLPath(depDoc, "spec", "template", "spec", "serviceAccountName"); got != "custom-sa" {
			t.Fatalf("Deployment serviceAccountName = %v, want custom-sa", got)
		}
	})

	t.Run("create_false_empty_name_falls_back_to_default_sa", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			create any
			saName any
		}{
			{name: "bool_false_empty", create: false, saName: ""},
			{name: "bool_false_nil_name", create: false, saName: nil},
			{name: "bool_false_whitespace_name", create: false, saName: "   "},
			{name: "set_string_false_empty", create: "false", saName: ""},
			{name: "set_string_FALSE_empty", create: "FALSE", saName: ""},
		} {
			t.Run(tc.name, func(t *testing.T) {
				vals := helmValues(t, map[string]any{
					"serviceAccount": map[string]any{"create": tc.create, "name": tc.saName},
				})
				saRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "serviceaccount.yaml", vals)
				if err != nil {
					t.Fatalf("render serviceaccount.yaml: %v", err)
				}
				if strings.TrimSpace(saRaw) != "" {
					t.Fatalf("expected empty serviceaccount.yaml when create=%v, got:\n%s", tc.create, saRaw)
				}
				depRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "deployment.yaml", vals)
				if err != nil {
					t.Fatalf("render deployment.yaml: %v", err)
				}
				depDoc := testsupport.ParseYAMLMap(t, "deployment.yaml", depRaw)
				if got := testsupport.YAMLPath(depDoc, "spec", "template", "spec", "serviceAccountName"); got != "default" {
					t.Fatalf("Deployment serviceAccountName = %v, want \"default\"", got)
				}
			})
		}
	})

	t.Run("create_false_explicit_name_uses_preexisting_sa", func(t *testing.T) {
		vals := helmValues(t, map[string]any{
			"serviceAccount": map[string]any{"create": false, "name": "preexisting-sa"},
		})
		saRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "serviceaccount.yaml", vals)
		if err != nil {
			t.Fatalf("render serviceaccount.yaml: %v", err)
		}
		if strings.TrimSpace(saRaw) != "" {
			t.Fatalf("expected empty serviceaccount.yaml, got:\n%s", saRaw)
		}
		depRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "deployment.yaml", vals)
		if err != nil {
			t.Fatalf("render deployment.yaml: %v", err)
		}
		depDoc := testsupport.ParseYAMLMap(t, "deployment.yaml", depRaw)
		if got := testsupport.YAMLPath(depDoc, "spec", "template", "spec", "serviceAccountName"); got != "preexisting-sa" {
			t.Fatalf("Deployment serviceAccountName = %v, want preexisting-sa", got)
		}
	})

	t.Run("serviceAccount_nil_or_omitted_does_not_crash", func(t *testing.T) {
		for _, mode := range []string{"nil", "omitted"} {
			t.Run(mode, func(t *testing.T) {
				vals := helmValues(t, nil)
				if mode == "nil" {
					vals["serviceAccount"] = nil
				} else {
					delete(vals, "serviceAccount")
				}
				saRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "serviceaccount.yaml", vals)
				if err != nil {
					t.Fatalf("render serviceaccount.yaml (%s): %v", mode, err)
				}
				saDoc := testsupport.ParseYAMLMap(t, "serviceaccount.yaml", saRaw)
				if got := testsupport.YAMLPath(saDoc, "metadata", "name"); got != "bq-otel-sa" {
					t.Fatalf("ServiceAccount metadata.name = %v, want bq-otel-sa", got)
				}
				depRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "deployment.yaml", vals)
				if err != nil {
					t.Fatalf("render deployment.yaml (%s): %v", mode, err)
				}
				depDoc := testsupport.ParseYAMLMap(t, "deployment.yaml", depRaw)
				if got := testsupport.YAMLPath(depDoc, "spec", "template", "spec", "serviceAccountName"); got != "bq-otel-sa" {
					t.Fatalf("Deployment serviceAccountName = %v, want bq-otel-sa", got)
				}
			})
		}
	})

	t.Run("serviceAccount_create_invalid_fails_closed", func(t *testing.T) {
		vals := helmValues(t, map[string]any{
			"serviceAccount": map[string]any{"create": "not-a-bool"},
		})
		for _, tmplName := range []string{"serviceaccount.yaml", "deployment.yaml"} {
			if _, err := renderHelmTemplateRealSA(t, "bq-otel", tmplName, vals); err == nil || !strings.Contains(err.Error(), "must be a boolean") {
				t.Fatalf("%s with serviceAccount.create=not-a-bool err = %v, want boolean error", tmplName, err)
			}
		}
	})
}

func TestHelmAutoCreateDatasetNilAndDeploymentNilBlocks(t *testing.T) {
	t.Run("autoCreateDataset_nil_omitted_and_set_string_render_valid_bool", func(t *testing.T) {
		cases := []struct {
			name string
			edit func(map[string]any)
			want bool
		}{
			{
				name: "nil",
				edit: func(v map[string]any) { v["bigquery"].(map[string]any)["autoCreateDataset"] = nil },
				want: false,
			},
			{
				name: "omitted",
				edit: func(v map[string]any) { delete(v["bigquery"].(map[string]any), "autoCreateDataset") },
				want: false,
			},
			{
				name: "empty_string",
				edit: func(v map[string]any) { v["bigquery"].(map[string]any)["autoCreateDataset"] = "" },
				want: false,
			},
			{
				name: "set_string_false",
				edit: func(v map[string]any) { v["bigquery"].(map[string]any)["autoCreateDataset"] = "false" },
				want: false,
			},
			{
				name: "set_string_true",
				edit: func(v map[string]any) { v["bigquery"].(map[string]any)["autoCreateDataset"] = "true" },
				want: true,
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				vals := helmValues(t, nil)
				tc.edit(vals)
				cmRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", vals)
				if err != nil {
					t.Fatalf("render configmap.yaml: %v", err)
				}
				if strings.Contains(cmRaw, "<no value>") {
					t.Fatalf("configmap.yaml rendered <no value>:\n%s", cmRaw)
				}
				cfg, _ := decodeHelmBigQueryExporterConfig(t, cmRaw)
				if cfg.AutoCreate.Dataset != tc.want {
					t.Fatalf("decoded AutoCreate.Dataset = %v, want %v", cfg.AutoCreate.Dataset, tc.want)
				}
			})
		}

		valsBad := helmValues(t, map[string]any{
			"bigquery": map[string]any{"autoCreateDataset": "maybe"},
		})
		if _, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", valsBad); err == nil || !strings.Contains(err.Error(), "must be a boolean") {
			t.Fatalf("configmap.yaml with invalid autoCreateDataset err = %v, want boolean error", err)
		}
	})

	t.Run("deployment_image_and_bigquery_null_omitted_or_non_map_fail_closed", func(t *testing.T) {
		for _, tc := range []struct {
			block   string
			tmpls   []string
			wantErr string
		}{
			{block: "image", tmpls: []string{"deployment.yaml"}, wantErr: "image must be a non-null mapping"},
			{block: "bigquery", tmpls: []string{"deployment.yaml", "configmap.yaml"}, wantErr: "bigquery must be a non-null mapping"},
		} {
			for _, mode := range []struct {
				name string
				edit func(map[string]any)
			}{
				{name: "null", edit: func(v map[string]any) { v[tc.block] = nil }},
				{name: "omitted", edit: func(v map[string]any) { delete(v, tc.block) }},
				{name: "string", edit: func(v map[string]any) { v[tc.block] = "bad" }},
				{name: "bool", edit: func(v map[string]any) { v[tc.block] = false }},
			} {
				t.Run(tc.block+"_"+mode.name, func(t *testing.T) {
					vals := helmValues(t, nil)
					mode.edit(vals)
					for _, tmpl := range tc.tmpls {
						if _, err := renderHelmTemplateRealSA(t, "bq-otel", tmpl, vals); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
							t.Fatalf("%s (%s=%s) err = %v, want error containing %q", tmpl, tc.block, mode.name, err, tc.wantErr)
						}
						if _, err := renderHelmTemplateWithValuesErr(t, tmpl, vals); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
							t.Fatalf("%s standalone (%s=%s) err = %v, want error containing %q", tmpl, tc.block, mode.name, err, tc.wantErr)
						}
					}
				})
			}
		}

		for _, tc := range []struct {
			name string
			edit func(map[string]any)
		}{
			{name: "empty", edit: func(v map[string]any) { v["image"].(map[string]any)["repository"] = "" }},
			{name: "whitespace", edit: func(v map[string]any) { v["image"].(map[string]any)["repository"] = "   " }},
			{name: "null", edit: func(v map[string]any) { v["image"].(map[string]any)["repository"] = nil }},
			{name: "omitted", edit: func(v map[string]any) { delete(v["image"].(map[string]any), "repository") }},
			{name: "non_string", edit: func(v map[string]any) { v["image"].(map[string]any)["repository"] = 123 }},
		} {
			t.Run("image_repository_"+tc.name, func(t *testing.T) {
				vals := helmValues(t, nil)
				tc.edit(vals)
				for _, fn := range []func(*testing.T, string, map[string]any) (string, error){
					func(t *testing.T, tmpl string, v map[string]any) (string, error) {
						return renderHelmTemplateRealSA(t, "bq-otel", tmpl, v)
					},
					renderHelmTemplateWithValuesErr,
				} {
					if _, err := fn(t, "deployment.yaml", vals); err == nil || !strings.Contains(err.Error(), "image.repository must be a non-empty string") {
						t.Fatalf("deployment.yaml (image.repository=%s) err = %v, want image.repository error", tc.name, err)
					}
				}
			})
		}
	})
}

func TestHelmBoolFlagSetStringFalseAcrossTemplates(t *testing.T) {
	t.Run("set_string_false_keeps_all_optional_features_disabled", func(t *testing.T) {
		vals := helmValues(t, map[string]any{
			"quarantine": map[string]any{"enabled": "false"},
			"redaction":  map[string]any{"enabled": "FALSE"},
			"sendingQueue": map[string]any{
				"batch": map[string]any{
					"enabled": "false",
					// Would trigger the synthesizeInsertID guard if batch.enabled
					// were misread as truthy string "false".
					"maxSize": 10,
				},
			},
			"persistentQueue": map[string]any{"enabled": "false"},
			"persistence":     map[string]any{"enabled": " false "},
			"autoscaling":     map[string]any{"enabled": "FALSE"},
		})

		cmRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", vals)
		if err != nil {
			t.Fatalf("render configmap.yaml with --set-string ...=false: %v", err)
		}
		cfg, rawCfg := decodeHelmBigQueryExporterConfig(t, cmRaw)
		if cfg.Quarantine.Enabled {
			t.Fatal("quarantine unexpectedly enabled for string \"false\"")
		}
		if cfg.Redaction.Enabled {
			t.Fatal("redaction unexpectedly enabled for string \"FALSE\"")
		}
		for _, forbidden := range []string{"quarantine:", "redaction:", "storage: file_storage", "file_storage:"} {
			if strings.Contains(rawCfg, forbidden) {
				t.Fatalf("config.yml unexpectedly contains %q when set to string false:\n%s", forbidden, rawCfg)
			}
		}
		parsedCfg := testsupport.ParseYAMLMap(t, "rendered config.yml", expandDeployEnv(t, "rendered config.yml", rawCfg))
		if got := testsupport.YAMLPath(parsedCfg, "exporters", "bigquery", "sending_queue", "batch"); got != nil {
			t.Fatalf("exporters.bigquery.sending_queue.batch = %#v, want nil when sendingQueue.batch.enabled=\"false\"", got)
		}
		svcExts, _ := testsupport.YAMLPath(parsedCfg, "service", "extensions").([]any)
		for _, ext := range svcExts {
			if ext == "file_storage" {
				t.Fatalf("service.extensions unexpectedly includes file_storage: %#v", svcExts)
			}
		}

		depRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "deployment.yaml", vals)
		if err != nil {
			t.Fatalf("render deployment.yaml: %v", err)
		}
		depDoc := testsupport.ParseYAMLMap(t, "deployment.yaml", depRaw)
		if got := testsupport.YAMLPath(depDoc, "kind"); got != "Deployment" {
			t.Fatalf("deployment.yaml kind = %v, want Deployment", got)
		}
		if got := testsupport.YAMLPath(depDoc, "spec", "replicas"); got != 1 {
			t.Fatalf("deployment.yaml replicas = %v, want 1 when autoscaling.enabled=\"FALSE\"", got)
		}
		if strings.Contains(depRaw, "volumeClaimTemplates:") || strings.Contains(depRaw, "file-storage") || strings.Contains(depRaw, "type: Recreate") {
			t.Fatalf("deployment.yaml unexpectedly enabled persistent storage for string false:\n%s", depRaw)
		}

		svcRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "service.yaml", vals)
		if err != nil {
			t.Fatalf("render service.yaml: %v", err)
		}
		if strings.Contains(svcRaw, "bq-otel-headless") || strings.Contains(svcRaw, "clusterIP: None") {
			t.Fatalf("service.yaml unexpectedly rendered headless Service for persistentQueue.enabled=\"false\":\n%s", svcRaw)
		}

		pvcRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "pvc.yaml", vals)
		if err != nil {
			t.Fatalf("render pvc.yaml: %v", err)
		}
		if strings.TrimSpace(pvcRaw) != "" {
			t.Fatalf("pvc.yaml unexpectedly rendered PVC for persistence.enabled=\" false \":\n%s", pvcRaw)
		}

		hpaRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "hpa.yaml", vals)
		if err != nil {
			t.Fatalf("render hpa.yaml: %v", err)
		}
		if strings.TrimSpace(hpaRaw) != "" {
			t.Fatalf("hpa.yaml unexpectedly rendered HPA for autoscaling.enabled=\"FALSE\":\n%s", hpaRaw)
		}
	})

	t.Run("hpa_sub_flags_respect_set_string_false", func(t *testing.T) {
		vals := helmValues(t, map[string]any{
			"persistentQueue": map[string]any{"enabled": "false"},
			"persistence":     map[string]any{"enabled": "false"},
			"autoscaling": map[string]any{
				"enabled":                        "true",
				"minReplicas":                    2,
				"maxReplicas":                    5,
				"targetCPUUtilizationPercentage": 70,
				"admittedRateMetric":             map[string]any{"enabled": "false"},
				"queueDepthMetric":               map[string]any{"enabled": "false"},
				"queueAgeMetric":                 map[string]any{"enabled": "false"},
			},
		})
		hpaRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "hpa.yaml", vals)
		if err != nil {
			t.Fatalf("render hpa.yaml: %v", err)
		}
		hpaDoc := testsupport.ParseYAMLMap(t, "hpa.yaml", hpaRaw)
		if got := testsupport.YAMLPath(hpaDoc, "spec", "scaleTargetRef", "kind"); got != "Deployment" {
			t.Fatalf("hpa.yaml scaleTargetRef.kind = %v, want Deployment", got)
		}
		metrics, _ := testsupport.YAMLPath(hpaDoc, "spec", "metrics").([]any)
		if len(metrics) != 1 {
			t.Fatalf("hpa.yaml metrics len = %d, want 1 (CPU only): %#v", len(metrics), metrics)
		}
		if got := testsupport.YAMLPath(hpaDoc, "spec", "behavior", "scaleDown", "selectPolicy"); got != nil {
			t.Fatalf("hpa.yaml spec.behavior.scaleDown.selectPolicy = %#v, want nil when persistentQueue.enabled=\"false\"", got)
		}
	})

	t.Run("isolated_persistence_and_persistent_queue_flags", func(t *testing.T) {
		t.Run("persistence_string_false_with_bool_persistentQueue_false", func(t *testing.T) {
			vals := helmValues(t, map[string]any{
				"persistence":     map[string]any{"enabled": " false "},
				"persistentQueue": map[string]any{"enabled": false},
			})
			depRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "deployment.yaml", vals)
			if err != nil {
				t.Fatalf("render deployment.yaml: %v", err)
			}
			depDoc := testsupport.ParseYAMLMap(t, "deployment.yaml", depRaw)
			if got := testsupport.YAMLPath(depDoc, "kind"); got != "Deployment" {
				t.Fatalf("deployment.yaml kind = %v, want Deployment", got)
			}
			if strings.Contains(depRaw, "type: Recreate") || strings.Contains(depRaw, "file-storage") {
				t.Fatalf("deployment.yaml unexpectedly enabled persistence for persistence.enabled=\" false \":\n%s", depRaw)
			}
			pvcRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "pvc.yaml", vals)
			if err != nil {
				t.Fatalf("render pvc.yaml: %v", err)
			}
			if strings.TrimSpace(pvcRaw) != "" {
				t.Fatalf("pvc.yaml unexpectedly rendered PVC for persistence.enabled=\" false \":\n%s", pvcRaw)
			}
			cmRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", vals)
			if err != nil {
				t.Fatalf("render configmap.yaml: %v", err)
			}
			_, rawCfg := decodeHelmBigQueryExporterConfig(t, cmRaw)
			parsedCfg := testsupport.ParseYAMLMap(t, "rendered config.yml", expandDeployEnv(t, "rendered config.yml", rawCfg))
			svcExts, _ := testsupport.YAMLPath(parsedCfg, "service", "extensions").([]any)
			for _, ext := range svcExts {
				if ext == "file_storage" {
					t.Fatalf("service.extensions unexpectedly includes file_storage: %#v", svcExts)
				}
			}
		})

		t.Run("persistence_true_with_persistentQueue_string_false", func(t *testing.T) {
			vals := helmValues(t, map[string]any{
				"persistence":     map[string]any{"enabled": true},
				"persistentQueue": map[string]any{"enabled": "false"},
			})
			depRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "deployment.yaml", vals)
			if err != nil {
				t.Fatalf("render deployment.yaml: %v", err)
			}
			depDoc := testsupport.ParseYAMLMap(t, "deployment.yaml", depRaw)
			if got := testsupport.YAMLPath(depDoc, "kind"); got != "Deployment" {
				t.Fatalf("deployment.yaml kind = %v, want Deployment", got)
			}
			if got := testsupport.YAMLPath(depDoc, "spec", "strategy", "type"); got != "Recreate" {
				t.Fatalf("deployment.yaml spec.strategy.type = %#v, want Recreate", got)
			}
			if !strings.Contains(depRaw, "file-storage") {
				t.Fatalf("deployment.yaml missing file-storage volume when persistence.enabled=true:\n%s", depRaw)
			}
			pvcRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "pvc.yaml", vals)
			if err != nil {
				t.Fatalf("render pvc.yaml: %v", err)
			}
			pvcDoc := testsupport.ParseYAMLMap(t, "pvc.yaml", pvcRaw)
			if got := testsupport.YAMLPath(pvcDoc, "kind"); got != "PersistentVolumeClaim" {
				t.Fatalf("pvc.yaml kind = %v, want PersistentVolumeClaim", got)
			}
			if got := testsupport.YAMLPath(pvcDoc, "metadata", "name"); got != "bq-otel-queue" {
				t.Fatalf("pvc.yaml metadata.name = %v, want bq-otel-queue", got)
			}
		})
	})

	t.Run("healthCheck_false_exercises_else_if_extensions_branch", func(t *testing.T) {
		t.Run("healthCheck_false_and_storage_string_false_omits_extensions", func(t *testing.T) {
			vals := helmValues(t, map[string]any{
				"healthCheck":     map[string]any{"enabled": "false"},
				"persistentQueue": map[string]any{"enabled": "false"},
				"persistence":     map[string]any{"enabled": " false "},
			})
			cmRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", vals)
			if err != nil {
				t.Fatalf("render configmap.yaml: %v", err)
			}
			_, rawCfg := decodeHelmBigQueryExporterConfig(t, cmRaw)
			parsedCfg := testsupport.ParseYAMLMap(t, "rendered config.yml", expandDeployEnv(t, "rendered config.yml", rawCfg))
			if got := testsupport.YAMLPath(parsedCfg, "extensions"); got != nil {
				t.Fatalf("extensions = %#v, want nil when healthCheck and persistence/persistentQueue are string false", got)
			}
			svcExts, _ := testsupport.YAMLPath(parsedCfg, "service", "extensions").([]any)
			if len(svcExts) != 0 {
				t.Fatalf("service.extensions = %#v, want empty", svcExts)
			}
		})

		t.Run("healthCheck_false_and_persistence_true_emits_only_file_storage", func(t *testing.T) {
			vals := helmValues(t, map[string]any{
				"healthCheck":     map[string]any{"enabled": "false"},
				"persistence":     map[string]any{"enabled": true},
				"persistentQueue": map[string]any{"enabled": "false"},
			})
			cmRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", vals)
			if err != nil {
				t.Fatalf("render configmap.yaml: %v", err)
			}
			_, rawCfg := decodeHelmBigQueryExporterConfig(t, cmRaw)
			parsedCfg := testsupport.ParseYAMLMap(t, "rendered config.yml", expandDeployEnv(t, "rendered config.yml", rawCfg))
			if got := testsupport.YAMLPath(parsedCfg, "extensions", "file_storage"); got == nil {
				t.Fatalf("extensions.file_storage unexpectedly nil:\n%s", rawCfg)
			}
			if got := testsupport.YAMLPath(parsedCfg, "extensions", "health_check"); got != nil {
				t.Fatalf("extensions.health_check = %#v, want nil", got)
			}
			svcExts, _ := testsupport.YAMLPath(parsedCfg, "service", "extensions").([]any)
			if len(svcExts) != 1 || svcExts[0] != "file_storage" {
				t.Fatalf("service.extensions = %#v, want [file_storage]", svcExts)
			}
		})
	})

	t.Run("persistentQueue_false_skips_mountPath_and_headless_service_guards", func(t *testing.T) {
		valsEmptyMount := helmValues(t, map[string]any{
			"persistentQueue": map[string]any{"enabled": "false", "mountPath": ""},
			"persistence":     map[string]any{"enabled": false},
		})
		cmRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", valsEmptyMount)
		if err != nil {
			t.Fatalf("configmap.yaml with persistentQueue.enabled=\"false\" and empty mountPath failed: %v", err)
		}
		_, rawCfg := decodeHelmBigQueryExporterConfig(t, cmRaw)
		parsedCfg := testsupport.ParseYAMLMap(t, "rendered config.yml", expandDeployEnv(t, "rendered config.yml", rawCfg))
		svcExts, _ := testsupport.YAMLPath(parsedCfg, "service", "extensions").([]any)
		for _, ext := range svcExts {
			if ext == "file_storage" {
				t.Fatalf("service.extensions unexpectedly includes file_storage: %#v", svcExts)
			}
		}

		valsDigitRelease := helmValues(t, map[string]any{
			"persistentQueue": map[string]any{"enabled": "false"},
		})
		svcRaw, err := renderHelmTemplateRealSA(t, "1-prod", "service.yaml", valsDigitRelease)
		if err != nil {
			t.Fatalf("service.yaml with release 1-prod and persistentQueue.enabled=\"false\" failed: %v", err)
		}
		if strings.Contains(svcRaw, "clusterIP: None") || strings.Contains(svcRaw, "-headless") {
			t.Fatalf("service.yaml unexpectedly rendered headless Service for persistentQueue.enabled=\"false\":\n%s", svcRaw)
		}
	})

	t.Run("invalid_bool_strings_fail_closed", func(t *testing.T) {
		badCases := []struct {
			name      string
			tmpl      string
			overrides map[string]any
		}{
			{
				name:      "quarantine.enabled",
				tmpl:      "configmap.yaml",
				overrides: map[string]any{"quarantine": map[string]any{"enabled": "yes"}},
			},
			{
				name:      "redaction.enabled",
				tmpl:      "configmap.yaml",
				overrides: map[string]any{"redaction": map[string]any{"enabled": "yes"}},
			},
			{
				name:      "sendingQueue.batch.enabled",
				tmpl:      "configmap.yaml",
				overrides: map[string]any{"sendingQueue": map[string]any{"batch": map[string]any{"enabled": "yes"}}},
			},
			{
				name:      "persistentQueue.enabled_service",
				tmpl:      "service.yaml",
				overrides: map[string]any{"persistentQueue": map[string]any{"enabled": "yes"}},
			},
			{
				name:      "persistence.enabled_pvc",
				tmpl:      "pvc.yaml",
				overrides: map[string]any{"persistence": map[string]any{"enabled": "yes"}},
			},
			{
				name:      "autoscaling.enabled_hpa",
				tmpl:      "hpa.yaml",
				overrides: map[string]any{"autoscaling": map[string]any{"enabled": "yes"}},
			},
			{
				name:      "persistentQueue.enabled_deployment",
				tmpl:      "deployment.yaml",
				overrides: map[string]any{"persistentQueue": map[string]any{"enabled": "yes"}},
			},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				vals := helmValues(t, tc.overrides)
				if _, err := renderHelmTemplateRealSA(t, "bq-otel", tc.tmpl, vals); err == nil || !strings.Contains(err.Error(), "must be a boolean") {
					t.Fatalf("%s (%s) err = %v, want boolean error", tc.tmpl, tc.name, err)
				}
			})
		}
	})
}

func TestHelmConfigMapIntegerFieldsNoScientificNotation(t *testing.T) {
	t.Run("all_12_integer_fields_render_plain_decimal_for_float64_ge_1e6", func(t *testing.T) {
		vals := helmValues(t, map[string]any{
			"bigquery": map[string]any{
				"traces":  map[string]any{"partitionExpirationDays": float64(1_000_000)},
				"logs":    map[string]any{"partitionExpirationDays": float64(1_000_001), "synthesizeInsertID": false},
				"metrics": map[string]any{"partitionExpirationDays": float64(1_000_002)},
			},
			"offload": map[string]any{
				"enabled":        true,
				"bucket":         "test-offload-bucket",
				"minBytes":       float64(1_048_576),
				"maxObjectBytes": float64(67_108_864),
				"maxConcurrency": float64(1_000_003),
				"cacheSize":      float64(1_000_004),
			},
			"quarantine": map[string]any{
				"enabled":                 true,
				"maxRawPayloadBytes":      float64(8_388_608),
				"partitionExpirationDays": float64(1_000_005),
			},
			"sendingQueue": map[string]any{
				"numConsumers": float64(1_000_006),
				"queueSize":    float64(10_000_000),
				"batch": map[string]any{
					"enabled": true,
					"maxSize": float64(2_000_000),
				},
			},
		})

		cmRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", vals)
		if err != nil {
			t.Fatalf("render configmap.yaml: %v", err)
		}
		cfg, rawCfg := decodeHelmBigQueryExporterConfigUnvalidated(t, cmRaw)

		sciNotation := regexp.MustCompile(`[0-9]e[+-][0-9]+`)
		if match := sciNotation.FindString(rawCfg); match != "" {
			t.Fatalf("rendered config.yml contains scientific notation %q:\n%s", match, rawCfg)
		}

		wantLines := []string{
			"partition_expiration_days: 1000000",
			"partition_expiration_days: 1000001",
			"partition_expiration_days: 1000002",
			"min_bytes: 1048576",
			"max_object_bytes: 67108864",
			"max_concurrency: 1000003",
			"cache_size: 1000004",
			"max_raw_payload_bytes: 8388608",
			"partition_expiration_days: 1000005",
			"num_consumers: 1000006",
			"queue_size: 10000000",
			"max_size: 2000000",
		}
		for _, want := range wantLines {
			if !strings.Contains(rawCfg, want) {
				t.Errorf("rendered config.yml missing expected decimal line %q", want)
			}
		}

		if cfg.Offload.MinBytes != 1_048_576 || cfg.Offload.MaxObjectBytes != 67_108_864 || cfg.Offload.MaxConcurrency != 1_000_003 || cfg.Offload.CacheSize != 1_000_004 {
			t.Fatalf("decoded offload ints = %+v, want {MinBytes:1048576 MaxObjectBytes:67108864 MaxConcurrency:1000003 CacheSize:1000004}", cfg.Offload)
		}
		if cfg.Quarantine.MaxRawPayloadBytes != 8_388_608 || cfg.Quarantine.PartitionExpirationDays != 1_000_005 {
			t.Fatalf("decoded quarantine ints = (MaxRawPayloadBytes=%d, PartitionExpirationDays=%d)", cfg.Quarantine.MaxRawPayloadBytes, cfg.Quarantine.PartitionExpirationDays)
		}
	})

	t.Run("explicit_zero_preserved_and_nil_omitted_for_cacheSize_and_quarantine_partitionExpirationDays", func(t *testing.T) {
		valsZero := helmValues(t, map[string]any{
			"offload":    map[string]any{"enabled": true, "bucket": "test-offload-bucket", "cacheSize": float64(0)},
			"quarantine": map[string]any{"enabled": true, "partitionExpirationDays": float64(0)},
		})
		cmZero, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", valsZero)
		if err != nil {
			t.Fatalf("render configmap.yaml (zeros): %v", err)
		}
		_, rawZero := decodeHelmBigQueryExporterConfig(t, cmZero)
		if !strings.Contains(rawZero, "cache_size: 0") {
			t.Fatalf("expected cache_size: 0 in config.yml:\n%s", rawZero)
		}
		if !strings.Contains(rawZero, "partition_expiration_days: 0") {
			t.Fatalf("expected partition_expiration_days: 0 in config.yml:\n%s", rawZero)
		}

		valsNil := helmValues(t, map[string]any{
			"offload":    map[string]any{"enabled": true, "bucket": "test-offload-bucket", "cacheSize": nil},
			"quarantine": map[string]any{"enabled": true, "partitionExpirationDays": nil},
		})
		cmNil, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", valsNil)
		if err != nil {
			t.Fatalf("render configmap.yaml (nils): %v", err)
		}
		_, rawNil := decodeHelmBigQueryExporterConfig(t, cmNil)
		if strings.Contains(rawNil, "cache_size:") || strings.Contains(rawNil, "partition_expiration_days:") {
			t.Fatalf("expected cache_size and partition_expiration_days omitted when nil:\n%s", rawNil)
		}
	})
}

func renderHelmHelperCall(t *testing.T, helperName string, arg any) (string, error) {
	t.Helper()
	funcMap := template.FuncMap{}
	for k, v := range helmFuncs {
		funcMap[k] = v
	}
	funcMap["default"] = func(def, val any) any {
		if val == nil || val == "" || val == false || val == 0 || val == int64(0) || val == float64(0) {
			return def
		}
		if m, ok := val.(map[string]any); ok && len(m) == 0 {
			return def
		}
		return val
	}
	funcMap["lookup"] = func(string, string, string, string) map[string]any { return map[string]any{} }
	var tmpl *template.Template
	funcMap["include"] = func(name string, data any) (string, error) {
		var buf bytes.Buffer
		if err := tmpl.ExecuteTemplate(&buf, name, data); err != nil {
			return "", err
		}
		return buf.String(), nil
	}
	tmpl = template.New("_root").Option("missingkey=zero").Funcs(funcMap)
	if _, err := tmpl.New("_helpers.tpl").Parse(testsupport.ReadRepoText(t, helmChartDir+"/templates/_helpers.tpl")); err != nil {
		return "", err
	}
	var out bytes.Buffer
	if err := tmpl.ExecuteTemplate(&out, helperName, arg); err != nil {
		return "", err
	}
	return out.String(), nil
}

func TestHelmIntValueHelperAndStrictFormatting(t *testing.T) {
	t.Run("helper_accepts_exact_whole_numbers_across_types_and_string_forms", func(t *testing.T) {
		cases := []struct {
			name string
			val  any
			want string
		}{
			{name: "int", val: int(42), want: "42"},
			{name: "int64_neg", val: int64(-1000000), want: "-1000000"},
			{name: "int64_max", val: int64(math.MaxInt64), want: "9223372036854775807"},
			{name: "int64_min", val: int64(math.MinInt64), want: "-9223372036854775808"},
			{name: "uint64_ok", val: uint64(1_000_000), want: "1000000"},
			{name: "uint64_max_int64", val: uint64(math.MaxInt64), want: "9223372036854775807"},
			{name: "float64_zero", val: float64(0), want: "0"},
			{name: "float64_neg_zero", val: math.Copysign(0, -1), want: "0"},
			{name: "float64_1e7", val: float64(1e7), want: "10000000"},
			{name: "float64_max_below_2p63", val: float64(9223372036854774784), want: "9223372036854774784"},
			{name: "float64_min_int64", val: float64(-9223372036854775808), want: "-9223372036854775808"},
			{name: "float32_whole", val: float32(1000000), want: "1000000"},
			{name: "str_plain", val: "1000000", want: "1000000"},
			{name: "str_trimmed", val: "  42  ", want: "42"},
			{name: "str_plus", val: "+42", want: "42"},
			{name: "str_neg", val: "-5", want: "-5"},
			{name: "str_zero", val: "0", want: "0"},
			{name: "str_plus_zero", val: "+0", want: "0"},
			{name: "str_neg_zero", val: "-0", want: "0"},
			{name: "str_decimal_zero", val: "0.0", want: "0"},
			{name: "str_dot_zero", val: ".0", want: "0"},
			{name: "str_zero_exp", val: "0e5", want: "0"},
			{name: "str_30_0", val: "30.0", want: "30"},
			{name: "str_30_000", val: "30.000", want: "30"},
			{name: "str_1e7", val: "1e7", want: "10000000"},
			{name: "str_1E_plus_7", val: "1E+7", want: "10000000"},
			{name: "str_1e_plus_07", val: "1e+07", want: "10000000"},
			{name: "str_1_5e3", val: "1.5e3", want: "1500"},
			{name: "str_dot5e3", val: ".5e3", want: "500"},
			{name: "str_3_5e1", val: "3.5e1", want: "35"},
			{name: "str_dot5e1", val: ".5e1", want: "5"},
			{name: "str_100e_neg2", val: "100e-2", want: "1"},
			{name: "str_100_0e_neg2", val: "100.0e-2", want: "1"},
			{name: "str_int64_max", val: "9223372036854775807", want: "9223372036854775807"},
			{name: "str_int64_min", val: "-9223372036854775808", want: "-9223372036854775808"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got, err := renderHelmHelperCall(t, "bigquery-otel-collector.intValue", map[string]any{
					"name":  "test.field",
					"value": tc.val,
				})
				if err != nil {
					t.Fatalf("intValue(%T(%v)) unexpected error: %v", tc.val, tc.val, err)
				}
				if got != tc.want {
					t.Fatalf("intValue(%T(%v)) = %q, want %q", tc.val, tc.val, got, tc.want)
				}
			})
		}
	})

	t.Run("helper_rejects_fractional_leading_zero_malformed_overflow_and_non_numeric", func(t *testing.T) {
		cases := []struct {
			name    string
			val     any
			wantSub string
		}{
			{name: "nil", val: nil, wantSub: "test.field"},
			{name: "bool_true", val: true, wantSub: "test.field"},
			{name: "bool_false", val: false, wantSub: "test.field"},
			{name: "map", val: map[string]any{"a": 1}, wantSub: "test.field"},
			{name: "slice", val: []any{1}, wantSub: "test.field"},
			{name: "empty", val: "", wantSub: "test.field"},
			{name: "whitespace_only", val: "   ", wantSub: "test.field"},
			{name: "suffix_30d", val: "30d", wantSub: "test.field"},
			{name: "hex_0x10", val: "0x10", wantSub: "test.field"},
			{name: "underscore_1_000", val: "1_000", wantSub: "test.field"},
			{name: "literal_nil", val: "<nil>", wantSub: "test.field"},
			{name: "multiline", val: "10\n20", wantSub: "test.field"},
			{name: "leading_zero_09", val: "09", wantSub: "without leading zeros"},
			{name: "leading_zero_030", val: "030", wantSub: "without leading zeros"},
			{name: "leading_zero_neg_030", val: "-030", wantSub: "without leading zeros"},
			{name: "leading_zero_00", val: "00", wantSub: "without leading zeros"},
			{name: "leading_zero_01e2", val: "01e2", wantSub: "without leading zeros"},
			{name: "str_frac_30_5", val: "30.5", wantSub: "fractional"},
			{name: "str_frac_1_5e0", val: "1.5e0", wantSub: "fractional"},
			{name: "str_frac_pos_exp_1_25e1", val: "1.25e1", wantSub: "fractional"},
			{name: "str_frac_1e_neg1", val: "1e-1", wantSub: "fractional"},
			{name: "str_frac_105e_neg2", val: "105e-2", wantSub: "fractional"},
			{name: "str_frac_1e_neg1000000", val: "1e-1000000", wantSub: "fractional"},
			{name: "float64_frac_30_5", val: float64(30.5), wantSub: "fractional"},
			{name: "float64_frac_1000000_5", val: float64(1000000.5), wantSub: "fractional"},
			{name: "float64_frac_1e_neg5", val: float64(1e-5), wantSub: "fractional"},
			{name: "float32_frac_30_5", val: float32(30.5), wantSub: "fractional"},
			{name: "float64_nan", val: math.NaN(), wantSub: "finite"},
			{name: "float64_pos_inf", val: math.Inf(1), wantSub: "finite"},
			{name: "float64_neg_inf", val: math.Inf(-1), wantSub: "finite"},
			{name: "float64_2p63_overflow", val: float64(9223372036854775808), wantSub: "64-bit integer range"},
			{name: "uint64_19_digit_overflow", val: uint64(math.MaxInt64) + 1, wantSub: "64-bit integer range"},
			{name: "uint64_overflow", val: uint64(math.MaxUint64), wantSub: "64-bit integer range"},
			{name: "str_int64_overflow", val: "9223372036854775808", wantSub: "64-bit integer range"},
			{name: "str_int64_underflow", val: "-9223372036854775809", wantSub: "64-bit integer range"},
			{name: "str_20_digit_overflow", val: "10000000000000000000", wantSub: "64-bit integer range"},
			{name: "str_20_digit_underflow", val: "-10000000000000000000", wantSub: "64-bit integer range"},
			{name: "str_10e18_overflow", val: "10e18", wantSub: "64-bit integer range"},
			{name: "str_1e19_overflow", val: "1e19", wantSub: "64-bit integer range"},
			{name: "str_1e1000000_overflow", val: "1e1000000", wantSub: "64-bit integer range"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got, err := renderHelmHelperCall(t, "bigquery-otel-collector.intValue", map[string]any{
					"name":  "test.field",
					"value": tc.val,
				})
				if err == nil {
					t.Fatalf("intValue(%T(%v)) succeeded with %q, want error containing %q", tc.val, tc.val, got, tc.wantSub)
				}
				if !strings.Contains(err.Error(), "test.field") || !strings.Contains(err.Error(), tc.wantSub) {
					t.Fatalf("intValue(%T(%v)) err = %v, want test.field and %q", tc.val, tc.val, err, tc.wantSub)
				}
			})
		}
	})

	t.Run("configmap_12_int_fields_accept_set_string_exp_and_decimal_and_reject_bad_values", func(t *testing.T) {
		vals := helmValues(t, map[string]any{
			"bigquery": map[string]any{
				"traces":  map[string]any{"partitionExpirationDays": "30.0"},
				"logs":    map[string]any{"partitionExpirationDays": "9e1", "synthesizeInsertID": " false "},
				"metrics": map[string]any{"partitionExpirationDays": "120.00"},
			},
			"offload": map[string]any{
				"enabled":        true,
				"bucket":         "test-offload-bucket",
				"minBytes":       "1e6",
				"maxObjectBytes": "1e7",
				"maxConcurrency": "1.6e1",
				"cacheSize":      "4096.0",
			},
			"quarantine": map[string]any{
				"enabled":                 true,
				"maxRawPayloadBytes":      "1e6",
				"partitionExpirationDays": "30.0",
			},
			"sendingQueue": map[string]any{
				"numConsumers": "1e1",
				"queueSize":    "1e7",
				"batch": map[string]any{
					"enabled": true,
					"minSize": "1e3",
					"maxSize": "1e4",
				},
			},
		})
		cmRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", vals)
		if err != nil {
			t.Fatalf("render configmap.yaml with string decimal/exp ints: %v", err)
		}
		cfg, rawCfg := decodeHelmBigQueryExporterConfig(t, cmRaw)
		for _, want := range []string{
			"partition_expiration_days: 30",
			"partition_expiration_days: 90",
			"partition_expiration_days: 120",
			"min_bytes: 1000000",
			"max_object_bytes: 10000000",
			"max_concurrency: 16",
			"cache_size: 4096",
			"max_raw_payload_bytes: 1000000",
			"num_consumers: 10",
			"queue_size: 10000000",
			"min_size: 1000",
			"max_size: 10000",
			"synthesize_insert_id: false",
		} {
			if !strings.Contains(rawCfg, want) {
				t.Errorf("rendered config.yml missing %q:\n%s", want, rawCfg)
			}
		}
		if cfg.Offload.MinBytes != 1_000_000 || cfg.Offload.MaxObjectBytes != 10_000_000 || cfg.Offload.MaxConcurrency != 16 || cfg.Offload.CacheSize != 4096 {
			t.Fatalf("decoded offload = %+v", cfg.Offload)
		}
		if cfg.Quarantine.MaxRawPayloadBytes != 1_000_000 || cfg.Quarantine.PartitionExpirationDays != 30 {
			t.Fatalf("decoded quarantine = %+v", cfg.Quarantine)
		}
		if cfg.Logs.SynthesizeInsertID {
			t.Fatal("expected Logs.SynthesizeInsertID=false for whitespace-padded \" false \"")
		}

		// sendingQueue.batch.maxSize="1e7" must still trip the synthesizeInsertID guard
		// rather than silently collapsing to 0 in the pre-render check.
		valsBatchGuard := helmValues(t, map[string]any{
			"sendingQueue": map[string]any{
				"batch": map[string]any{"enabled": true, "maxSize": "1e7"},
			},
		})
		if _, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", valsBatchGuard); err == nil || !strings.Contains(err.Error(), "sendingQueue.batch.maxSize > 0 splits log batches") {
			t.Fatalf("batch.maxSize=\"1e7\" with synthesizeInsertID=true err = %v, want batch-split guard error", err)
		}

		// Explicit string zero "0" / "0.0" preserved on cacheSize and quarantine.partitionExpirationDays;
		// whitespace-only "   " and malformed "30d" / "030" / "30.5" fail closed naming the field.
		valsStrZero := helmValues(t, map[string]any{
			"offload":    map[string]any{"enabled": true, "bucket": "test-offload-bucket", "cacheSize": "0.0"},
			"quarantine": map[string]any{"enabled": true, "partitionExpirationDays": "0"},
		})
		cmStrZero, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", valsStrZero)
		if err != nil {
			t.Fatalf("render string zero cacheSize/partitionExpirationDays: %v", err)
		}
		_, rawStrZero := decodeHelmBigQueryExporterConfig(t, cmStrZero)
		if !strings.Contains(rawStrZero, "cache_size: 0") || !strings.Contains(rawStrZero, "partition_expiration_days: 0") {
			t.Fatalf("expected string zero preserved:\n%s", rawStrZero)
		}

		badFieldCases := []struct {
			field     string
			overrides map[string]any
		}{
			{field: "quarantine.partitionExpirationDays", overrides: map[string]any{"quarantine": map[string]any{"enabled": true, "partitionExpirationDays": "30d"}}},
			{field: "quarantine.partitionExpirationDays", overrides: map[string]any{"quarantine": map[string]any{"enabled": true, "partitionExpirationDays": "   "}}},
			{field: "quarantine.partitionExpirationDays", overrides: map[string]any{"quarantine": map[string]any{"enabled": true, "partitionExpirationDays": "030"}}},
			{field: "offload.cacheSize", overrides: map[string]any{"offload": map[string]any{"enabled": true, "bucket": "b", "cacheSize": "   "}}},
			{field: "offload.cacheSize", overrides: map[string]any{"offload": map[string]any{"enabled": true, "bucket": "b", "cacheSize": false}}},
			{field: "sendingQueue.queueSize", overrides: map[string]any{"sendingQueue": map[string]any{"queueSize": "30.5"}}},
			{field: "sendingQueue.numConsumers", overrides: map[string]any{"sendingQueue": map[string]any{"numConsumers": "09"}}},
			{field: "bigquery.traces.partitionExpirationDays", overrides: map[string]any{"bigquery": map[string]any{"traces": map[string]any{"partitionExpirationDays": "30d"}}}},
		}
		for _, tc := range badFieldCases {
			t.Run("reject_"+tc.field, func(t *testing.T) {
				if _, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", helmValues(t, tc.overrides)); err == nil || !strings.Contains(err.Error(), tc.field) {
					t.Fatalf("configmap.yaml (%s) err = %v, want error naming %s", tc.field, err, tc.field)
				}
			})
		}
	})

	t.Run("limits_write_backpressure_strict_int_formatting", func(t *testing.T) {
		vals := helmValues(t, map[string]any{
			"limits": map[string]any{
				"maxAttributeCount":    "1.28e2",
				"maxEventCount":        "64.0",
				"maxLinkCount":         "32.0",
				"maxNestingDepth":      "8.0",
				"maxCollectionSize":    "1e2",
				"maxAttributeKeyBytes": "256.0",
				"maxValueBytes":        "1e6",
			},
			"write": map[string]any{
				"maxRequestBytes":     "1e6",
				"maxRowBytes":         "5e5",
				"maxInflightRequests": "1.6e1",
				"maxInflightBytes":    "1e7",
				"streamPoolSize":      "2.0",
				"connectionPoolSize":  "4.0",
				"backpressure": map[string]any{
					"enabled":             true,
					"minRequestBytes":     "1e5",
					"minInflightRequests": "4.0",
				},
			},
		})
		cmRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", vals)
		if err != nil {
			t.Fatalf("render configmap.yaml with string limits/write/backpressure ints: %v", err)
		}
		_, rawCfg := decodeHelmBigQueryExporterConfig(t, cmRaw)
		for _, want := range []string{
			"max_attribute_count: 128",
			"max_event_count: 64",
			"max_link_count: 32",
			"max_nesting_depth: 8",
			"max_collection_size: 100",
			"max_attribute_key_bytes: 256",
			"max_value_bytes: 1000000",
			"max_request_bytes: 1000000",
			"max_row_bytes: 500000",
			"max_inflight_requests: 16",
			"max_inflight_bytes: 10000000",
			"stream_pool_size: 2",
			"connection_pool_size: 4",
			"min_request_bytes: 100000",
			"min_inflight_requests: 4",
		} {
			if !strings.Contains(rawCfg, want) {
				t.Errorf("rendered config.yml missing %q:\n%s", want, rawCfg)
			}
		}

		// String "0" / "0.0" across all limits/write/backpressure omit-on-zero fields
		// must omit the keys (and empty limits/backpressure blocks) identically to numeric 0.
		valsZero := helmValues(t, map[string]any{
			"limits": map[string]any{
				"maxAttributeCount":    "0",
				"maxEventCount":        "0.0",
				"maxLinkCount":         "0",
				"maxNestingDepth":      "0.0",
				"maxCollectionSize":    "0",
				"maxAttributeKeyBytes": "0.0",
				"maxValueBytes":        "0",
			},
			"write": map[string]any{
				"maxRequestBytes":     "0",
				"maxRowBytes":         "0.0",
				"maxInflightRequests": "0",
				"maxInflightBytes":    "0.0",
				"streamPoolSize":      "0",
				"connectionPoolSize":  "0.0",
				"backpressure": map[string]any{
					"minRequestBytes":     "0",
					"minInflightRequests": "0.0",
				},
			},
		})
		cmZero, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", valsZero)
		if err != nil {
			t.Fatalf("render configmap.yaml with string zero limits/write: %v", err)
		}
		_, rawZero := decodeHelmBigQueryExporterConfig(t, cmZero)
		parsedZero := testsupport.ParseYAMLMap(t, "rendered config.yml", expandDeployEnv(t, "rendered config.yml", rawZero))
		if got := testsupport.YAMLPath(parsedZero, "exporters", "bigquery", "limits"); got != nil {
			t.Fatalf("exporters.bigquery.limits = %#v, want nil when all limits are string zero", got)
		}
		for _, forbidden := range []string{"max_request_bytes:", "max_row_bytes:", "max_inflight_requests:", "max_inflight_bytes:", "stream_pool_size:", "connection_pool_size:", "min_request_bytes:", "min_inflight_requests:"} {
			if strings.Contains(rawZero, forbidden) {
				t.Fatalf("rendered config.yml unexpectedly contains %q for string zero:\n%s", forbidden, rawZero)
			}
		}

		badCases := []struct {
			field     string
			overrides map[string]any
		}{
			{field: "limits.maxAttributeCount", overrides: map[string]any{"limits": map[string]any{"maxAttributeCount": "10x"}}},
			{field: "limits.maxValueBytes", overrides: map[string]any{"limits": map[string]any{"maxValueBytes": false}}},
			{field: "limits.maxCollectionSize", overrides: map[string]any{"limits": map[string]any{"maxCollectionSize": []any{}}}},
			{field: "write.maxRequestBytes", overrides: map[string]any{"write": map[string]any{"maxRequestBytes": "0100"}}},
			{field: "write.streamPoolSize", overrides: map[string]any{"write": map[string]any{"streamPoolSize": map[string]any{}}}},
			{field: "write.connectionPoolSize", overrides: map[string]any{"write": map[string]any{"connectionPoolSize": false}}},
			{field: "write.backpressure.minRequestBytes", overrides: map[string]any{"write": map[string]any{"backpressure": map[string]any{"minRequestBytes": "100.5"}}}},
			{field: "write.backpressure.minInflightRequests", overrides: map[string]any{"write": map[string]any{"backpressure": map[string]any{"minInflightRequests": false}}}},
		}
		for _, tc := range badCases {
			t.Run("reject_"+tc.field, func(t *testing.T) {
				if _, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", helmValues(t, tc.overrides)); err == nil || !strings.Contains(err.Error(), tc.field) {
					t.Fatalf("configmap.yaml (%s) err = %v, want error naming %s", tc.field, err, tc.field)
				}
			})
		}
	})

	t.Run("omit_on_zero_int_fields_match_numeric_zero_and_reject_bool_slice_map", func(t *testing.T) {
		valsZero := helmValues(t, map[string]any{
			"bigquery": map[string]any{
				"traces":  map[string]any{"partitionExpirationDays": "0"},
				"logs":    map[string]any{"partitionExpirationDays": "0.0"},
				"metrics": map[string]any{"partitionExpirationDays": "0e0"},
			},
			"offload": map[string]any{
				"enabled":        true,
				"bucket":         "test-offload-bucket",
				"minBytes":       "0",
				"maxObjectBytes": "0.0",
				"maxConcurrency": "0",
			},
			"quarantine": map[string]any{
				"enabled":            true,
				"maxRawPayloadBytes": "0.0",
			},
			"sendingQueue": map[string]any{
				"numConsumers": "0",
				"queueSize":    "0.0",
				"batch": map[string]any{
					"enabled": true,
					"maxSize": "0.0",
				},
			},
		})
		cmZero, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", valsZero)
		if err != nil {
			t.Fatalf("render configmap.yaml with string zeros: %v", err)
		}
		_, rawZero := decodeHelmBigQueryExporterConfig(t, cmZero)
		for _, forbidden := range []string{"min_bytes:", "max_object_bytes:", "max_concurrency:", "max_raw_payload_bytes:", "num_consumers:", "queue_size:", "max_size:"} {
			if strings.Contains(rawZero, forbidden) {
				t.Fatalf("rendered config.yml unexpectedly contains %q for string zero:\n%s", forbidden, rawZero)
			}
		}

		type fieldSpec struct {
			field     string
			overrides func(v any) map[string]any
		}
		specs := []fieldSpec{
			{field: "bigquery.traces.partitionExpirationDays", overrides: func(v any) map[string]any {
				return map[string]any{"bigquery": map[string]any{"traces": map[string]any{"partitionExpirationDays": v}}}
			}},
			{field: "bigquery.logs.partitionExpirationDays", overrides: func(v any) map[string]any {
				return map[string]any{"bigquery": map[string]any{"logs": map[string]any{"partitionExpirationDays": v}}}
			}},
			{field: "bigquery.metrics.partitionExpirationDays", overrides: func(v any) map[string]any {
				return map[string]any{"bigquery": map[string]any{"metrics": map[string]any{"partitionExpirationDays": v}}}
			}},
			{field: "offload.minBytes", overrides: func(v any) map[string]any {
				return map[string]any{"offload": map[string]any{"enabled": true, "bucket": "test-offload-bucket", "minBytes": v}}
			}},
			{field: "offload.maxObjectBytes", overrides: func(v any) map[string]any {
				return map[string]any{"offload": map[string]any{"enabled": true, "bucket": "test-offload-bucket", "maxObjectBytes": v}}
			}},
			{field: "offload.maxConcurrency", overrides: func(v any) map[string]any {
				return map[string]any{"offload": map[string]any{"enabled": true, "bucket": "test-offload-bucket", "maxConcurrency": v}}
			}},
			{field: "quarantine.maxRawPayloadBytes", overrides: func(v any) map[string]any {
				return map[string]any{"quarantine": map[string]any{"enabled": true, "maxRawPayloadBytes": v}}
			}},
			{field: "sendingQueue.numConsumers", overrides: func(v any) map[string]any { return map[string]any{"sendingQueue": map[string]any{"numConsumers": v}} }},
			{field: "sendingQueue.queueSize", overrides: func(v any) map[string]any { return map[string]any{"sendingQueue": map[string]any{"queueSize": v}} }},
			{field: "sendingQueue.batch.maxSize", overrides: func(v any) map[string]any {
				return map[string]any{"sendingQueue": map[string]any{"batch": map[string]any{"enabled": true, "maxSize": v}}}
			}},
		}
		for _, sp := range specs {
			for _, bad := range []any{false, []any{}, map[string]any{}} {
				if _, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", helmValues(t, sp.overrides(bad))); err == nil || !strings.Contains(err.Error(), sp.field) {
					t.Fatalf("configmap.yaml (%s=%T(%v)) err = %v, want error naming %s", sp.field, bad, bad, err, sp.field)
				}
			}
		}
	})
}

func TestHelmConfigMapRemainingBoolFlagsAndServiceAccountMapGuard(t *testing.T) {
	t.Run("all_10_remaining_configmap_bools_respect_set_string_false_true_and_fail_closed", func(t *testing.T) {
		type boolSpec struct {
			field     string
			yamlKey   string
			overrides func(v any) map[string]any
		}
		specs := []boolSpec{
			{
				field: "bigquery.autoCreateCompanionViews", yamlKey: "companion_views: true",
				overrides: func(v any) map[string]any {
					return map[string]any{"bigquery": map[string]any{"autoCreateTables": true, "autoCreateCompanionViews": v}}
				},
			},
			{
				field: "bigquery.autoCreateAllowUnprunableViews", yamlKey: "allow_unprunable_views: true",
				overrides: func(v any) map[string]any {
					return map[string]any{"bigquery": map[string]any{"autoCreateTables": true, "autoCreateCompanionViews": true, "autoCreateAllowUnprunableViews": v}}
				},
			},
			{
				field: "bigquery.autoCreateSearchIndexes", yamlKey: "search_indexes: true",
				overrides: func(v any) map[string]any {
					return map[string]any{"bigquery": map[string]any{"autoCreateTables": true, "autoCreateSearchIndexes": v}}
				},
			},
			{
				field: "bigquery.traces.requirePartitionFilter", yamlKey: "require_partition_filter: true",
				overrides: func(v any) map[string]any {
					return map[string]any{"bigquery": map[string]any{"traces": map[string]any{"requirePartitionFilter": v}}}
				},
			},
			{
				field: "bigquery.logs.requirePartitionFilter", yamlKey: "require_partition_filter: true",
				overrides: func(v any) map[string]any {
					return map[string]any{"bigquery": map[string]any{"logs": map[string]any{"requirePartitionFilter": v}}}
				},
			},
			{
				field: "bigquery.metrics.requirePartitionFilter", yamlKey: "require_partition_filter: true",
				overrides: func(v any) map[string]any {
					return map[string]any{"bigquery": map[string]any{"metrics": map[string]any{"requirePartitionFilter": v}}}
				},
			},
			{
				field: "quarantine.metadataOnly", yamlKey: "metadata_only: true",
				overrides: func(v any) map[string]any {
					return map[string]any{"quarantine": map[string]any{"enabled": true, "metadataOnly": v}}
				},
			},
			{
				field: "quarantine.requirePartitionFilter", yamlKey: "require_partition_filter: true",
				overrides: func(v any) map[string]any {
					return map[string]any{"quarantine": map[string]any{"enabled": true, "requirePartitionFilter": v}}
				},
			},
			{
				field: "redaction.disableDefaultKeys", yamlKey: "disable_default_keys: true",
				overrides: func(v any) map[string]any {
					return map[string]any{"redaction": map[string]any{"enabled": true, "blockedKeys": []any{"custom_secret"}, "disableDefaultKeys": v}}
				},
			},
			{
				field: "redaction.redactLogBody", yamlKey: "redact_log_body: true",
				overrides: func(v any) map[string]any {
					return map[string]any{"redaction": map[string]any{"enabled": true, "redactLogBody": v}}
				},
			},
		}

		for _, sp := range specs {
			t.Run(sp.field, func(t *testing.T) {
				cmFalse, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", helmValues(t, sp.overrides(" FALSE ")))
				if err != nil {
					t.Fatalf("render false %s: %v", sp.field, err)
				}
				_, rawFalse := decodeHelmBigQueryExporterConfig(t, cmFalse)
				if strings.Contains(rawFalse, sp.yamlKey) || strings.Contains(rawFalse, "FALSE") {
					t.Fatalf("%s=\" FALSE \" unexpectedly rendered %q:\n%s", sp.field, sp.yamlKey, rawFalse)
				}

				cmTrue, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", helmValues(t, sp.overrides(" TRUE ")))
				if err != nil {
					t.Fatalf("render true %s: %v", sp.field, err)
				}
				_, rawTrue := decodeHelmBigQueryExporterConfig(t, cmTrue)
				if !strings.Contains(rawTrue, sp.yamlKey) {
					t.Fatalf("%s=\" TRUE \" missing %q:\n%s", sp.field, sp.yamlKey, rawTrue)
				}

				if _, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", helmValues(t, sp.overrides("not-a-bool"))); err == nil || !strings.Contains(err.Error(), sp.field) || !strings.Contains(err.Error(), "must be a boolean") {
					t.Fatalf("%s=\"not-a-bool\" err = %v, want boolean error naming %s", sp.field, err, sp.field)
				}
			})
		}

		t.Run("bigquery.autoCreateTables", func(t *testing.T) {
			cmFalse, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", helmValues(t, map[string]any{
				"bigquery": map[string]any{"autoCreateTables": " FALSE "},
			}))
			if err != nil {
				t.Fatalf("render false bigquery.autoCreateTables: %v", err)
			}
			cfgFalse, rawFalse := decodeHelmBigQueryExporterConfig(t, cmFalse)
			if cfgFalse.AutoCreate.Tables || strings.Contains(rawFalse, "FALSE") {
				t.Fatalf("bigquery.autoCreateTables=\" FALSE \" rendered Tables=%v:\n%s", cfgFalse.AutoCreate.Tables, rawFalse)
			}

			cmTrue, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", helmValues(t, map[string]any{
				"bigquery": map[string]any{"autoCreateTables": " TRUE "},
			}))
			if err != nil {
				t.Fatalf("render true bigquery.autoCreateTables: %v", err)
			}
			cfgTrue, rawTrue := decodeHelmBigQueryExporterConfig(t, cmTrue)
			if !cfgTrue.AutoCreate.Tables || strings.Contains(rawTrue, "TRUE") {
				t.Fatalf("bigquery.autoCreateTables=\" TRUE \" rendered Tables=%v:\n%s", cfgTrue.AutoCreate.Tables, rawTrue)
			}

			if _, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", helmValues(t, map[string]any{
				"bigquery": map[string]any{"autoCreateTables": "not-a-bool"},
			})); err == nil || !strings.Contains(err.Error(), "bigquery.autoCreateTables") || !strings.Contains(err.Error(), "must be a boolean") {
				t.Fatalf("bigquery.autoCreateTables=\"not-a-bool\" err = %v, want boolean error", err)
			}

			cmNil, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", helmValues(t, map[string]any{
				"bigquery": map[string]any{"autoCreateTables": nil},
			}))
			if err != nil {
				t.Fatalf("render nil bigquery.autoCreateTables: %v", err)
			}
			cfgNil, _ := decodeHelmBigQueryExporterConfig(t, cmNil)
			if cfgNil.AutoCreate.Tables {
				t.Fatal("bigquery.autoCreateTables=nil rendered Tables=true, want false default")
			}
		})
	})

	t.Run("serviceAccount_non_map_fails_closed_across_templates", func(t *testing.T) {
		for _, bad := range []any{false, "false", []any{"sa"}} {
			for _, tmpl := range []string{"serviceaccount.yaml", "deployment.yaml"} {
				vals := helmValues(t, map[string]any{"serviceAccount": bad})
				if _, err := renderHelmTemplateRealSA(t, "bq-otel", tmpl, vals); err == nil || !strings.Contains(err.Error(), "serviceAccount must be a mapping") {
					t.Fatalf("%s with serviceAccount=%T(%v) err = %v, want mapping error", tmpl, bad, bad, err)
				}
			}
		}
	})
}

func TestHelmDeploymentAndHPAStrictIntegerFormatting(t *testing.T) {
	t.Run("deployment_replicaCount_and_terminationGracePeriodSeconds", func(t *testing.T) {
		vals := helmValues(t, map[string]any{
			"replicaCount":                  "2.0",
			"terminationGracePeriodSeconds": "1e6",
		})
		depRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "deployment.yaml", vals)
		if err != nil {
			t.Fatalf("render deployment.yaml: %v", err)
		}
		depDoc := testsupport.ParseYAMLMap(t, "deployment.yaml", depRaw)
		if got := testsupport.YAMLPath(depDoc, "spec", "replicas"); got != 2 {
			t.Fatalf("spec.replicas = %#v, want 2", got)
		}
		if got := testsupport.YAMLPath(depDoc, "spec", "template", "spec", "terminationGracePeriodSeconds"); got != 1_000_000 {
			t.Fatalf("terminationGracePeriodSeconds = %#v, want 1000000", got)
		}

		// String "0" / "0.0" on terminationGracePeriodSeconds must omit the field
		// identically to numeric 0 rather than emitting immediate-SIGKILL 0.
		for _, zeroVal := range []any{"0", "0.0"} {
			depZeroRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "deployment.yaml", helmValues(t, map[string]any{
				"terminationGracePeriodSeconds": zeroVal,
			}))
			if err != nil {
				t.Fatalf("render deployment.yaml terminationGracePeriodSeconds=%q: %v", zeroVal, err)
			}
			depZeroDoc := testsupport.ParseYAMLMap(t, "deployment.yaml", depZeroRaw)
			if got := testsupport.YAMLPath(depZeroDoc, "spec", "template", "spec", "terminationGracePeriodSeconds"); got != nil {
				t.Fatalf("terminationGracePeriodSeconds(%q) = %#v, want nil", zeroVal, got)
			}
		}

		// persistence.enabled=true + replicaCount > 1 (string decimal/exp) must trip
		// the RWO PVC guard consistently in BOTH deployment.yaml and pvc.yaml.
		for _, repVal := range []any{"2.0", "1e1"} {
			valsRWO := helmValues(t, map[string]any{
				"persistence":  map[string]any{"enabled": true},
				"replicaCount": repVal,
			})
			for _, tmpl := range []string{"deployment.yaml", "pvc.yaml"} {
				if _, err := renderHelmTemplateRealSA(t, "bq-otel", tmpl, valsRWO); err == nil || !strings.Contains(err.Error(), "replicaCount <= 1") {
					t.Fatalf("%s persistence + replicaCount=%q err = %v, want replicaCount <= 1 error", tmpl, repVal, err)
				}
			}
		}

		// When autoscaling.enabled=true, empty/whitespace/nil replicaCount placeholders
		// are treated as unset in both deployment.yaml and pvc.yaml, while non-empty
		// malformed replicaCount (and empty replicaCount when autoscaling is disabled)
		// still fail closed.
		for _, placeholder := range []any{"", "   ", nil} {
			valsAS := helmValues(t, map[string]any{
				"autoscaling":  map[string]any{"enabled": true},
				"replicaCount": placeholder,
			})
			depASRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "deployment.yaml", valsAS)
			if err != nil {
				t.Fatalf("deployment.yaml autoscaling.enabled=true replicaCount=%#v failed: %v", placeholder, err)
			}
			depASDoc := testsupport.ParseYAMLMap(t, "deployment.yaml", depASRaw)
			if got := testsupport.YAMLPath(depASDoc, "spec", "replicas"); got != nil {
				t.Fatalf("deployment.yaml autoscaling.enabled=true spec.replicas = %#v, want nil", got)
			}
			pvcASRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "pvc.yaml", valsAS)
			if err != nil {
				t.Fatalf("pvc.yaml autoscaling.enabled=true replicaCount=%#v failed: %v", placeholder, err)
			}
			if strings.TrimSpace(pvcASRaw) != "" {
				t.Fatalf("pvc.yaml autoscaling.enabled=true unexpectedly rendered PVC:\n%s", pvcASRaw)
			}
		}
		for _, badAS := range []any{"2.5", "02", false} {
			valsBadAS := helmValues(t, map[string]any{
				"autoscaling":  map[string]any{"enabled": true},
				"replicaCount": badAS,
			})
			for _, tmpl := range []string{"deployment.yaml", "pvc.yaml"} {
				if _, err := renderHelmTemplateRealSA(t, "bq-otel", tmpl, valsBadAS); err == nil || !strings.Contains(err.Error(), "replicaCount") {
					t.Fatalf("%s autoscaling.enabled=true replicaCount=%#v err = %v, want error naming replicaCount", tmpl, badAS, err)
				}
			}
		}

		for _, tc := range []struct {
			field     string
			tmpls     []string
			overrides map[string]any
		}{
			{field: "replicaCount", tmpls: []string{"deployment.yaml", "pvc.yaml"}, overrides: map[string]any{"replicaCount": ""}},
			{field: "replicaCount", tmpls: []string{"deployment.yaml", "pvc.yaml"}, overrides: map[string]any{"replicaCount": "2.5"}},
			{field: "replicaCount", tmpls: []string{"deployment.yaml", "pvc.yaml"}, overrides: map[string]any{"replicaCount": "02"}},
			{field: "replicaCount", tmpls: []string{"deployment.yaml", "pvc.yaml"}, overrides: map[string]any{"replicaCount": "09"}},
			{field: "replicaCount", tmpls: []string{"deployment.yaml", "pvc.yaml"}, overrides: map[string]any{"replicaCount": "   "}},
			{field: "replicaCount", tmpls: []string{"deployment.yaml", "pvc.yaml"}, overrides: map[string]any{"replicaCount": false}},
			{field: "terminationGracePeriodSeconds", tmpls: []string{"deployment.yaml"}, overrides: map[string]any{"terminationGracePeriodSeconds": "30s"}},
			{field: "terminationGracePeriodSeconds", tmpls: []string{"deployment.yaml"}, overrides: map[string]any{"terminationGracePeriodSeconds": "030"}},
			{field: "terminationGracePeriodSeconds", tmpls: []string{"deployment.yaml"}, overrides: map[string]any{"terminationGracePeriodSeconds": false}},
			{field: "terminationGracePeriodSeconds", tmpls: []string{"deployment.yaml"}, overrides: map[string]any{"terminationGracePeriodSeconds": []any{}}},
			{field: "terminationGracePeriodSeconds", tmpls: []string{"deployment.yaml"}, overrides: map[string]any{"terminationGracePeriodSeconds": map[string]any{}}},
		} {
			for _, tmpl := range tc.tmpls {
				if _, err := renderHelmTemplateRealSA(t, "bq-otel", tmpl, helmValues(t, tc.overrides)); err == nil || !strings.Contains(err.Error(), tc.field) {
					t.Fatalf("%s (%s) err = %v, want error naming %s", tmpl, tc.field, err, tc.field)
				}
			}
		}
	})

	t.Run("hpa_minReplicas_maxReplicas_and_targetCPUUtilizationPercentage", func(t *testing.T) {
		vals := helmValues(t, map[string]any{
			"autoscaling": map[string]any{
				"enabled":                        true,
				"minReplicas":                    "2.0",
				"maxReplicas":                    "1e1",
				"targetCPUUtilizationPercentage": "7e1",
				"admittedRateMetric":             map[string]any{"enabled": false},
				"queueDepthMetric":               map[string]any{"enabled": false},
				"queueAgeMetric":                 map[string]any{"enabled": false},
				"behavior": map[string]any{
					"scaleDownStabilizationWindowSeconds": "6e2",
				},
			},
		})
		hpaRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "hpa.yaml", vals)
		if err != nil {
			t.Fatalf("render hpa.yaml: %v", err)
		}
		hpaDoc := testsupport.ParseYAMLMap(t, "hpa.yaml", hpaRaw)
		if got := testsupport.YAMLPath(hpaDoc, "spec", "minReplicas"); got != 2 {
			t.Fatalf("minReplicas = %#v, want 2", got)
		}
		if got := testsupport.YAMLPath(hpaDoc, "spec", "maxReplicas"); got != 10 {
			t.Fatalf("maxReplicas = %#v, want 10", got)
		}
		if !strings.Contains(hpaRaw, "averageUtilization: 70") {
			t.Fatalf("hpa.yaml missing averageUtilization: 70:\n%s", hpaRaw)
		}
		if got := testsupport.YAMLPath(hpaDoc, "spec", "behavior", "scaleDown", "stabilizationWindowSeconds"); got != 600 {
			t.Fatalf("stabilizationWindowSeconds = %#v, want 600", got)
		}

		// scaleDown.stabilizationWindowSeconds overrides legacy field when set, falls back
		// when nil/empty, and omits stabilizationWindowSeconds when set to "0" / "0.0".
		hpaOverrideRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "hpa.yaml", helmValues(t, map[string]any{
			"autoscaling": map[string]any{
				"enabled": true,
				"behavior": map[string]any{
					"scaleDownStabilizationWindowSeconds": 600,
					"scaleDown":                           map[string]any{"stabilizationWindowSeconds": "1.2e2"},
				},
			},
		}))
		if err != nil {
			t.Fatalf("render hpa.yaml scaleDown override: %v", err)
		}
		hpaOverrideDoc := testsupport.ParseYAMLMap(t, "hpa.yaml", hpaOverrideRaw)
		if got := testsupport.YAMLPath(hpaOverrideDoc, "spec", "behavior", "scaleDown", "stabilizationWindowSeconds"); got != 120 {
			t.Fatalf("override stabilizationWindowSeconds = %#v, want 120", got)
		}

		for _, unsetVal := range []any{nil, ""} {
			hpaFallbackRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "hpa.yaml", helmValues(t, map[string]any{
				"autoscaling": map[string]any{
					"enabled": true,
					"behavior": map[string]any{
						"scaleDownStabilizationWindowSeconds": "450.0",
						"scaleDown":                           map[string]any{"stabilizationWindowSeconds": unsetVal},
					},
				},
			}))
			if err != nil {
				t.Fatalf("render hpa.yaml fallback (%#v): %v", unsetVal, err)
			}
			hpaFallbackDoc := testsupport.ParseYAMLMap(t, "hpa.yaml", hpaFallbackRaw)
			if got := testsupport.YAMLPath(hpaFallbackDoc, "spec", "behavior", "scaleDown", "stabilizationWindowSeconds"); got != 450 {
				t.Fatalf("fallback (%#v) stabilizationWindowSeconds = %#v, want 450", unsetVal, got)
			}
		}

		for _, zeroVal := range []any{0, "0", "0.0"} {
			hpaZeroRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "hpa.yaml", helmValues(t, map[string]any{
				"autoscaling": map[string]any{
					"enabled": true,
					"behavior": map[string]any{
						"scaleDownStabilizationWindowSeconds": 300,
						"scaleDown":                           map[string]any{"stabilizationWindowSeconds": zeroVal},
					},
				},
			}))
			if err != nil {
				t.Fatalf("render hpa.yaml zero (%#v): %v", zeroVal, err)
			}
			hpaZeroDoc := testsupport.ParseYAMLMap(t, "hpa.yaml", hpaZeroRaw)
			if got := testsupport.YAMLPath(hpaZeroDoc, "spec", "behavior", "scaleDown", "stabilizationWindowSeconds"); got != nil {
				t.Fatalf("zero (%#v) stabilizationWindowSeconds = %#v, want nil", zeroVal, got)
			}
		}

		for _, tc := range []struct {
			field     string
			overrides map[string]any
		}{
			{field: "autoscaling.minReplicas", overrides: map[string]any{"autoscaling": map[string]any{"enabled": true, "minReplicas": "2.5"}}},
			{field: "autoscaling.maxReplicas", overrides: map[string]any{"autoscaling": map[string]any{"enabled": true, "maxReplicas": "010"}}},
			{field: "autoscaling.targetCPUUtilizationPercentage", overrides: map[string]any{"autoscaling": map[string]any{"enabled": true, "targetCPUUtilizationPercentage": "70%"}}},
			{field: "autoscaling.targetCPUUtilizationPercentage", overrides: map[string]any{"autoscaling": map[string]any{"enabled": true, "targetCPUUtilizationPercentage": "   "}}},
			{field: "autoscaling.targetCPUUtilizationPercentage", overrides: map[string]any{"autoscaling": map[string]any{"enabled": true, "targetCPUUtilizationPercentage": false}}},
			{field: "autoscaling.behavior.scaleDownStabilizationWindowSeconds", overrides: map[string]any{"autoscaling": map[string]any{"enabled": true, "behavior": map[string]any{"scaleDownStabilizationWindowSeconds": "300s"}}}},
			{field: "autoscaling.behavior.scaleDownStabilizationWindowSeconds", overrides: map[string]any{"autoscaling": map[string]any{"enabled": true, "behavior": map[string]any{"scaleDownStabilizationWindowSeconds": "0300"}}}},
			{field: "autoscaling.behavior.scaleDownStabilizationWindowSeconds", overrides: map[string]any{"autoscaling": map[string]any{"enabled": true, "behavior": map[string]any{"scaleDownStabilizationWindowSeconds": false}}}},
			{field: "autoscaling.behavior.scaleDown.stabilizationWindowSeconds", overrides: map[string]any{"autoscaling": map[string]any{"enabled": true, "behavior": map[string]any{"scaleDown": map[string]any{"stabilizationWindowSeconds": "30.5"}}}}},
			{field: "autoscaling.behavior.scaleDown.stabilizationWindowSeconds", overrides: map[string]any{"autoscaling": map[string]any{"enabled": true, "behavior": map[string]any{"scaleDown": map[string]any{"stabilizationWindowSeconds": "   "}}}}},
			{field: "autoscaling.behavior.scaleDown.stabilizationWindowSeconds", overrides: map[string]any{"autoscaling": map[string]any{"enabled": true, "behavior": map[string]any{"scaleDown": map[string]any{"stabilizationWindowSeconds": []any{}}}}}},
		} {
			if _, err := renderHelmTemplateRealSA(t, "bq-otel", "hpa.yaml", helmValues(t, tc.overrides)); err == nil || !strings.Contains(err.Error(), tc.field) {
				t.Fatalf("hpa.yaml (%s) err = %v, want error naming %s", tc.field, err, tc.field)
			}
		}
	})
}

func TestHelmDecreaseFactorNonMapBlocksSATypeGuardsAndMinBounds(t *testing.T) {
	t.Run("decreaseFactor_omits_zeros_validates_open_unit_interval_and_blocks_yaml_injection", func(t *testing.T) {
		for _, zeroVal := range []any{0, 0.0, math.Copysign(0, -1), "0", "0.0", "-0", "0e0", "+0.00", "", nil} {
			cmRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", helmValues(t, map[string]any{
				"write": map[string]any{"backpressure": map[string]any{"enabled": nil, "decreaseFactor": zeroVal}},
			}))
			if err != nil {
				t.Fatalf("decreaseFactor=%#v unexpectedly errored: %v", zeroVal, err)
			}
			cfg, rawCfg := decodeHelmBigQueryExporterConfig(t, cmRaw)
			if strings.Contains(rawCfg, "decrease_factor:") || strings.Contains(rawCfg, "backpressure:") {
				t.Fatalf("decreaseFactor=%#v leaked backpressure/decrease_factor:\n%s", zeroVal, rawCfg)
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("decoded config with decreaseFactor=%#v failed Validate: %v", zeroVal, err)
			}
		}

		for _, tc := range []struct {
			in   any
			want float64
		}{
			{0.5, 0.5},
			{0.6, 0.6},
			{"0.5", 0.5},
			{" 5e-1 ", 0.5},
			{".25", 0.25},
			{"+0.75", 0.75},
			{"5.0e-1", 0.5},
			{"0.9999999999999999", 0.9999999999999999},
			{"1e-300", 1e-300},
		} {
			cmRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", helmValues(t, map[string]any{
				"write": map[string]any{
					"backpressure": map[string]any{
						"enabled":             true,
						"minRequestBytes":     65536,
						"minInflightRequests": 2,
						"decreaseFactor":      tc.in,
						"recoveryInterval":    "30s",
					},
				},
			}))
			if err != nil {
				t.Fatalf("decreaseFactor=%#v failed render: %v", tc.in, err)
			}
			cfg, _ := decodeHelmBigQueryExporterConfig(t, cmRaw)
			if cfg.Write.Backpressure.DecreaseFactor != tc.want {
				t.Fatalf("decreaseFactor=%#v decoded = %g, want %g", tc.in, cfg.Write.Backpressure.DecreaseFactor, tc.want)
			}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("decreaseFactor=%#v failed cfg.Validate(): %v", tc.in, err)
			}
		}

		badValues := []any{
			"0.5\n            min_inflight_requests: 999",
			1,
			1.0,
			"1",
			"1.0",
			"10e-1",
			"0.1e1",
			-0.5,
			"-0.5",
			"1.5",
			"0.99999999999999999",
			"99999999999999999e-17",
			"1e-301",
			"1e-400",
			"00.5",
			"   ",
			"NaN",
			"Inf",
			"-Inf",
			math.NaN(),
			math.Inf(1),
			math.Inf(-1),
			false,
			true,
			[]any{0.5},
			map[string]any{"v": 0.5},
		}
		for _, bad := range badValues {
			if _, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", helmValues(t, map[string]any{
				"write": map[string]any{"backpressure": map[string]any{"decreaseFactor": bad}},
			})); err == nil || !strings.Contains(err.Error(), "write.backpressure.decreaseFactor") {
				t.Fatalf("decreaseFactor=%#v err = %v, want fail-closed error naming write.backpressure.decreaseFactor", bad, err)
			}
		}
	})

	t.Run("non_map_parent_blocks_fail_closed_in_helpers_and_all_templates", func(t *testing.T) {
		for _, helper := range []struct {
			name string
			arg  func(bad any) map[string]any
		}{
			{
				name: "bigquery-otel-collector.boolFlag",
				arg: func(bad any) map[string]any {
					return map[string]any{"name": "test.enabled", "block": bad, "key": "enabled", "default": true}
				},
			},
			{
				name: "bigquery-otel-collector.optionalIntValue",
				arg: func(bad any) map[string]any {
					return map[string]any{"name": "test.count", "block": bad, "key": "count", "omitZero": true}
				},
			},
			{
				name: "bigquery-otel-collector.optionalFloatValue",
				arg: func(bad any) map[string]any {
					return map[string]any{"name": "test.factor", "block": bad, "key": "factor", "omitZero": true}
				},
			},
			{
				name: "bigquery-otel-collector.parseTCPPort",
				arg: func(bad any) map[string]any {
					return map[string]any{"name": "test.port", "block": bad, "default": 8888, "enabled": true}
				},
			},
		} {
			for _, bad := range []any{false, true, "false", 123, []any{}} {
				if _, err := renderHelmHelperCall(t, helper.name, helper.arg(bad)); err == nil || !strings.Contains(err.Error(), "must be a mapping") {
					t.Fatalf("%s with non-map block=%#v err = %v, want mapping error", helper.name, bad, err)
				}
			}
		}

		cases := []struct {
			tmpl string
			ov   map[string]any
			want string
		}{
			{"configmap.yaml", map[string]any{"telemetry": false}, "telemetry must be a mapping"},
			{"configmap.yaml", map[string]any{"telemetry": map[string]any{"metrics": false}}, "telemetry.metrics must be a mapping"},
			{"configmap.yaml", map[string]any{"healthCheck": false}, "healthCheck must be a mapping"},
			{"configmap.yaml", map[string]any{"persistentQueue": "false"}, "persistentQueue must be a mapping"},
			{"configmap.yaml", map[string]any{"persistence": "false"}, "persistence must be a mapping"},
			{"configmap.yaml", map[string]any{"offload": true}, "offload must be a mapping"},
			{"configmap.yaml", map[string]any{"quarantine": "false"}, "quarantine must be a mapping"},
			{"configmap.yaml", map[string]any{"redaction": false}, "redaction must be a mapping"},
			{"configmap.yaml", map[string]any{"limits": "false"}, "limits must be a mapping"},
			{"configmap.yaml", map[string]any{"write": "false"}, "write must be a mapping"},
			{"configmap.yaml", map[string]any{"write": map[string]any{"keepalive": false}}, "write.keepalive must be a mapping"},
			{"configmap.yaml", map[string]any{"write": map[string]any{"backpressure": "false"}}, "write.backpressure must be a mapping"},
			{"configmap.yaml", map[string]any{"sendingQueue": "false"}, "sendingQueue must be a mapping"},
			{"configmap.yaml", map[string]any{"sendingQueue": map[string]any{"batch": false}}, "sendingQueue.batch must be a mapping"},
			{"configmap.yaml", map[string]any{"bigquery": map[string]any{"traces": false}}, "bigquery.traces must be a mapping"},
			{"configmap.yaml", map[string]any{"bigquery": map[string]any{"logs": "false"}}, "bigquery.logs must be a mapping"},
			{"configmap.yaml", map[string]any{"bigquery": map[string]any{"metrics": true}}, "bigquery.metrics must be a mapping"},
			{"configmap.yaml", map[string]any{"bigquery": map[string]any{"traces": map[string]any{"searchIndex": "bad"}}}, "bigquery.traces.searchIndex must be a mapping"},
			{"configmap.yaml", map[string]any{"bigquery": map[string]any{"logs": map[string]any{"searchIndex": false}}}, "bigquery.logs.searchIndex must be a mapping"},
			{"configmap.yaml", map[string]any{"bigquery": map[string]any{"metrics": map[string]any{"searchIndex": 123}}}, "bigquery.metrics.searchIndex must be a mapping"},
			{"configmap.yaml", map[string]any{"endpoint": false}, "endpoint must be a mapping"},
			{"configmap.yaml", map[string]any{"endpoint": map[string]any{"tls": "false"}}, "endpoint.tls must be a mapping"},
			{"configmap.yaml", map[string]any{"credentials": false}, "credentials must be a mapping"},
			{"deployment.yaml", map[string]any{"persistence": "false"}, "persistence must be a mapping"},
			{"deployment.yaml", map[string]any{"persistentQueue": "false"}, "persistentQueue must be a mapping"},
			{"deployment.yaml", map[string]any{"autoscaling": "false"}, "autoscaling must be a mapping"},
			{"deployment.yaml", map[string]any{"credentials": false}, "credentials must be a mapping"},
			{"deployment.yaml", map[string]any{"endpoint": false}, "endpoint must be a mapping"},
			{"deployment.yaml", map[string]any{"endpoint": map[string]any{"tls": "false"}}, "endpoint.tls must be a mapping"},
			{"hpa.yaml", map[string]any{"autoscaling": "false"}, "autoscaling must be a mapping"},
			{"hpa.yaml", map[string]any{"persistence": "false"}, "persistence must be a mapping"},
			{"hpa.yaml", map[string]any{"persistentQueue": "false"}, "persistentQueue must be a mapping"},
			{"hpa.yaml", map[string]any{"autoscaling": map[string]any{"enabled": true, "admittedRateMetric": "false"}}, "autoscaling.admittedRateMetric must be a mapping"},
			{"hpa.yaml", map[string]any{"autoscaling": map[string]any{"enabled": true, "queueDepthMetric": false}}, "autoscaling.queueDepthMetric must be a mapping"},
			{"hpa.yaml", map[string]any{"autoscaling": map[string]any{"enabled": true, "queueAgeMetric": "false"}}, "autoscaling.queueAgeMetric must be a mapping"},
			{"hpa.yaml", map[string]any{"autoscaling": map[string]any{"enabled": true, "behavior": "false"}}, "autoscaling.behavior must be a mapping"},
			{"hpa.yaml", map[string]any{"autoscaling": map[string]any{"enabled": true, "behavior": map[string]any{"scaleDown": false}}}, "autoscaling.behavior.scaleDown must be a mapping"},
			{"pvc.yaml", map[string]any{"persistence": "false"}, "persistence must be a mapping"},
			{"pvc.yaml", map[string]any{"persistentQueue": "false"}, "persistentQueue must be a mapping"},
			{"pvc.yaml", map[string]any{"autoscaling": "false"}, "autoscaling must be a mapping"},
			{"pvc.yaml", map[string]any{"persistence": map[string]any{"enabled": true, "annotations": "not-a-map"}}, "persistence.annotations must be a mapping"},
			{"pdb.yaml", map[string]any{"podDisruptionBudget": "false"}, "podDisruptionBudget must be a mapping"},
			{"networkpolicy.yaml", map[string]any{"networkPolicy": "false"}, "networkPolicy must be a mapping"},
			{"service.yaml", map[string]any{"persistentQueue": "false"}, "persistentQueue must be a mapping"},
			{"service.yaml", map[string]any{"telemetry": false}, "telemetry must be a mapping"},
			{"service.yaml", map[string]any{"healthCheck": false}, "healthCheck must be a mapping"},
		}
		for _, tc := range cases {
			if _, err := renderHelmTemplateRealSA(t, "bq-otel", tc.tmpl, helmValues(t, tc.ov)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%s (%v) err = %v, want %q", tc.tmpl, tc.ov, err, tc.want)
			}
		}
	})

	t.Run("serviceAccount_annotations_and_name_type_guards", func(t *testing.T) {
		for _, badAnn := range []any{"not-a-map", []any{"a", "b"}, false, 123} {
			for _, create := range []bool{true, false} {
				vals := helmValues(t, map[string]any{
					"serviceAccount": map[string]any{"create": create, "annotations": badAnn},
				})
				if _, err := renderHelmTemplateRealSA(t, "bq-otel", "serviceaccount.yaml", vals); err == nil || !strings.Contains(err.Error(), "serviceAccount.annotations must be a mapping") {
					t.Fatalf("serviceaccount.yaml (create=%v, annotations=%#v) err = %v, want annotations mapping error", create, badAnn, err)
				}
			}
		}

		saGood, err := renderHelmTemplateRealSA(t, "bq-otel", "serviceaccount.yaml", helmValues(t, map[string]any{
			"serviceAccount": map[string]any{
				"create":      true,
				"annotations": map[string]any{"iam.gke.io/gcp-service-account": "otel@proj.iam.gserviceaccount.com"},
			},
		}))
		if err != nil {
			t.Fatalf("valid serviceAccount.annotations failed: %v", err)
		}
		if !strings.Contains(saGood, "iam.gke.io/gcp-service-account: otel@proj.iam.gserviceaccount.com") {
			t.Fatalf("serviceaccount.yaml missing expected annotation:\n%s", saGood)
		}

		for _, badName := range []any{false, true, 123, map[string]any{"a": 1}, []any{"a"}, "<nil>"} {
			for _, create := range []bool{true, false} {
				vals := helmValues(t, map[string]any{
					"serviceAccount": map[string]any{"create": create, "name": badName},
				})
				for _, tmpl := range []string{"serviceaccount.yaml", "deployment.yaml"} {
					if _, err := renderHelmTemplateRealSA(t, "bq-otel", tmpl, vals); err == nil || !strings.Contains(err.Error(), "serviceAccount.name") {
						t.Fatalf("%s (create=%v, name=%#v) err = %v, want serviceAccount.name error", tmpl, create, badName, err)
					}
				}
			}
		}
	})

	t.Run("non_negative_and_positive_min_bounds_fail_closed", func(t *testing.T) {
		// replicaCount: 0 remains valid on Deployment/PVC (scales to zero).
		depZero, err := renderHelmTemplateRealSA(t, "bq-otel", "deployment.yaml", helmValues(t, map[string]any{"replicaCount": 0}))
		if err != nil {
			t.Fatalf("deployment.yaml replicaCount=0 failed: %v", err)
		}
		depZeroDoc := testsupport.ParseYAMLMap(t, "deployment.yaml", depZero)
		if got := testsupport.YAMLPath(depZeroDoc, "spec", "replicas"); got != 0 {
			t.Fatalf("deployment.yaml replicaCount=0 rendered spec.replicas=%#v, want 0", got)
		}

		negCases := []struct {
			tmpl  string
			ov    map[string]any
			field string
		}{
			{"deployment.yaml", map[string]any{"replicaCount": -1}, "replicaCount"},
			{"deployment.yaml", map[string]any{"replicaCount": "-1e1"}, "replicaCount"},
			{"pvc.yaml", map[string]any{"replicaCount": -1}, "replicaCount"},
			{"deployment.yaml", map[string]any{"terminationGracePeriodSeconds": -5}, "terminationGracePeriodSeconds"},
			{"hpa.yaml", map[string]any{"autoscaling": map[string]any{"enabled": true, "minReplicas": 0}}, "autoscaling.minReplicas"},
			{"hpa.yaml", map[string]any{"autoscaling": map[string]any{"enabled": true, "minReplicas": -1}}, "autoscaling.minReplicas"},
			{"hpa.yaml", map[string]any{"autoscaling": map[string]any{"enabled": true, "maxReplicas": 0}}, "autoscaling.maxReplicas"},
			{"hpa.yaml", map[string]any{"autoscaling": map[string]any{"enabled": true, "maxReplicas": -2}}, "autoscaling.maxReplicas"},
			{"hpa.yaml", map[string]any{"autoscaling": map[string]any{"enabled": true, "targetCPUUtilizationPercentage": -10}}, "autoscaling.targetCPUUtilizationPercentage"},
			{"hpa.yaml", map[string]any{"autoscaling": map[string]any{"enabled": true, "behavior": map[string]any{"scaleDownStabilizationWindowSeconds": 600, "scaleDown": map[string]any{"stabilizationWindowSeconds": -10}}}}, "autoscaling.behavior.scaleDown.stabilizationWindowSeconds"},
			{"hpa.yaml", map[string]any{"autoscaling": map[string]any{"enabled": true, "behavior": map[string]any{"scaleDownStabilizationWindowSeconds": -10}}}, "autoscaling.behavior.scaleDownStabilizationWindowSeconds"},
			{"configmap.yaml", map[string]any{"bigquery": map[string]any{"traces": map[string]any{"partitionExpirationDays": -5}}}, "bigquery.traces.partitionExpirationDays"},
			{"configmap.yaml", map[string]any{"bigquery": map[string]any{"logs": map[string]any{"partitionExpirationDays": -5}}}, "bigquery.logs.partitionExpirationDays"},
			{"configmap.yaml", map[string]any{"bigquery": map[string]any{"metrics": map[string]any{"partitionExpirationDays": -5}}}, "bigquery.metrics.partitionExpirationDays"},
			{"configmap.yaml", map[string]any{"limits": map[string]any{"maxAttributeCount": -1}}, "limits.maxAttributeCount"},
			{"configmap.yaml", map[string]any{"offload": map[string]any{"enabled": true, "bucket": "b", "minBytes": -1}}, "offload.minBytes"},
			{"configmap.yaml", map[string]any{"offload": map[string]any{"enabled": true, "bucket": "b", "cacheSize": -1}}, "offload.cacheSize"},
			{"configmap.yaml", map[string]any{"quarantine": map[string]any{"enabled": true, "maxRawPayloadBytes": -1}}, "quarantine.maxRawPayloadBytes"},
			{"configmap.yaml", map[string]any{"quarantine": map[string]any{"enabled": true, "partitionExpirationDays": -1}}, "quarantine.partitionExpirationDays"},
			{"configmap.yaml", map[string]any{"write": map[string]any{"maxRequestBytes": -1}}, "write.maxRequestBytes"},
			{"configmap.yaml", map[string]any{"write": map[string]any{"backpressure": map[string]any{"minRequestBytes": -1}}}, "write.backpressure.minRequestBytes"},
			{"configmap.yaml", map[string]any{"sendingQueue": map[string]any{"queueSize": -1}}, "sendingQueue.queueSize"},
			{"configmap.yaml", map[string]any{"sendingQueue": map[string]any{"batch": map[string]any{"enabled": true, "minSize": -1}}}, "sendingQueue.batch.minSize"},
			{"configmap.yaml", map[string]any{"sendingQueue": map[string]any{"batch": map[string]any{"enabled": true, "maxSize": -1}}}, "sendingQueue.batch.maxSize"},
		}
		for _, tc := range negCases {
			if _, err := renderHelmTemplateRealSA(t, "bq-otel", tc.tmpl, helmValues(t, tc.ov)); err == nil || !strings.Contains(err.Error(), tc.field) || !strings.Contains(err.Error(), "must be >=") {
				t.Fatalf("%s (%s) err = %v, want min-bound error naming %s", tc.tmpl, tc.field, err, tc.field)
			}
		}
	})
}

func renderHelmHelperCallWithLookup(
	t *testing.T,
	helperName string,
	arg any,
	lookupFn func(apiVersion, kind, namespace, name string) map[string]any,
) (string, error) {
	t.Helper()
	funcMap := template.FuncMap{}
	for k, v := range helmFuncs {
		funcMap[k] = v
	}
	funcMap["default"] = func(def, val any) any {
		if val == nil || val == "" || val == false || val == 0 || val == int64(0) || val == float64(0) {
			return def
		}
		if m, ok := val.(map[string]any); ok && len(m) == 0 {
			return def
		}
		return val
	}
	if lookupFn == nil {
		lookupFn = func(string, string, string, string) map[string]any { return map[string]any{} }
	}
	funcMap["lookup"] = lookupFn
	var tmpl *template.Template
	funcMap["include"] = func(name string, data any) (string, error) {
		var buf bytes.Buffer
		if err := tmpl.ExecuteTemplate(&buf, name, data); err != nil {
			return "", err
		}
		return buf.String(), nil
	}
	tmpl = template.New("_root").Option("missingkey=zero").Funcs(funcMap)
	if _, err := tmpl.New("_helpers.tpl").Parse(testsupport.ReadRepoText(t, helmChartDir+"/templates/_helpers.tpl")); err != nil {
		return "", err
	}
	var out bytes.Buffer
	if err := tmpl.ExecuteTemplate(&out, helperName, arg); err != nil {
		return "", err
	}
	return out.String(), nil
}

func helmOwnedResource(kind, name, releaseName, releaseNS string, extraAnnotations map[string]any) map[string]any {
	annotations := map[string]any{
		"meta.helm.sh/release-name":      releaseName,
		"meta.helm.sh/release-namespace": releaseNS,
	}
	for k, v := range extraAnnotations {
		annotations[k] = v
	}
	return map[string]any{
		"apiVersion": "v1",
		"kind":       kind,
		"metadata": map[string]any{
			"name":      name,
			"namespace": releaseNS,
			"labels": map[string]any{
				"app.kubernetes.io/managed-by": "Helm",
			},
			"annotations": annotations,
		},
	}
}

func TestHelmLiveUpgradeDeletionGuards(t *testing.T) {
	t.Run("helper_releaseOwnedUnkeptResource_handles_struct_release_and_malformed_metadata", func(t *testing.T) {
		type releaseOptions struct {
			Name      string
			Namespace string
			IsUpgrade bool
		}
		owned := helmOwnedResource("PersistentVolumeClaim", "bq-otel-queue", "bq-otel", "observability", nil)

		// Helm v3 passes .Release as map[string]interface{}; this exercises
		// the kindIs "struct" branch used by Go struct test harnesses.
		got, err := renderHelmHelperCallWithLookup(t, "bigquery-otel-collector.releaseOwnedUnkeptResource", map[string]any{
			"root": map[string]any{
				"Release": releaseOptions{Name: "bq-otel", Namespace: "observability", IsUpgrade: true},
			},
			"apiVersion": "v1",
			"kind":       "PersistentVolumeClaim",
			"name":       "bq-otel-queue",
		}, func(apiVersion, kind, ns, name string) map[string]any {
			if apiVersion == "v1" && kind == "PersistentVolumeClaim" && ns == "observability" && name == "bq-otel-queue" {
				return owned
			}
			return map[string]any{}
		})
		if err != nil || got != "true" {
			t.Fatalf("struct Release IsUpgrade=true got=(%q, %v), want (\"true\", nil)", got, err)
		}

		// Empty name or non-bool/false IsUpgrade must never invoke lookup.
		for _, tc := range []struct {
			name string
			arg  map[string]any
		}{
			{
				name: "empty_name",
				arg: map[string]any{
					"root":       map[string]any{"Release": map[string]any{"Name": "bq-otel", "Namespace": "observability", "IsUpgrade": true}},
					"apiVersion": "v1",
					"kind":       "PersistentVolumeClaim",
					"name":       "",
				},
			},
			{
				name: "string_true_isUpgrade_ignored",
				arg: map[string]any{
					"root":       map[string]any{"Release": map[string]any{"Name": "bq-otel", "Namespace": "observability", "IsUpgrade": "true"}},
					"apiVersion": "v1",
					"kind":       "PersistentVolumeClaim",
					"name":       "bq-otel-queue",
				},
			},
			{
				name: "missing_isUpgrade_ignored",
				arg: map[string]any{
					"root":       map[string]any{"Release": map[string]any{"Name": "bq-otel", "Namespace": "observability"}},
					"apiVersion": "v1",
					"kind":       "PersistentVolumeClaim",
					"name":       "bq-otel-queue",
				},
			},
			{
				name: "non_map_root",
				arg: map[string]any{
					"root":       "not-a-map",
					"apiVersion": "v1",
					"kind":       "PersistentVolumeClaim",
					"name":       "bq-otel-queue",
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				called := false
				got, err := renderHelmHelperCallWithLookup(t, "bigquery-otel-collector.releaseOwnedUnkeptResource", tc.arg, func(string, string, string, string) map[string]any {
					called = true
					return owned
				})
				if err != nil || got != "false" {
					t.Fatalf("%s got=(%q, %v), want (\"false\", nil)", tc.name, got, err)
				}
				if called {
					t.Fatalf("%s unexpectedly called lookup", tc.name)
				}
			})
		}

		// Malformed/partial lookup payloads return "false" without template error.
		malformedPayloads := []struct {
			name string
			obj  map[string]any
		}{
			{name: "nil_map", obj: nil},
			{name: "empty_map", obj: map[string]any{}},
			{name: "metadata_non_map", obj: map[string]any{"metadata": "bad"}},
			{name: "labels_non_map", obj: map[string]any{"metadata": map[string]any{"labels": []any{"Helm"}, "annotations": map[string]any{}}}},
			{name: "annotations_non_map", obj: map[string]any{"metadata": map[string]any{"labels": map[string]any{"app.kubernetes.io/managed-by": "Helm"}, "annotations": "bad"}}},
			{name: "non_string_managed_by", obj: map[string]any{"metadata": map[string]any{"labels": map[string]any{"app.kubernetes.io/managed-by": true}, "annotations": map[string]any{"meta.helm.sh/release-name": "bq-otel", "meta.helm.sh/release-namespace": "observability"}}}},
			{name: "non_string_release_name", obj: map[string]any{"metadata": map[string]any{"labels": map[string]any{"app.kubernetes.io/managed-by": "Helm"}, "annotations": map[string]any{"meta.helm.sh/release-name": 123, "meta.helm.sh/release-namespace": "observability"}}}},
			{name: "non_string_release_namespace", obj: map[string]any{"metadata": map[string]any{"labels": map[string]any{"app.kubernetes.io/managed-by": "Helm"}, "annotations": map[string]any{"meta.helm.sh/release-name": "bq-otel", "meta.helm.sh/release-namespace": 42}}}},
		}
		for _, tc := range malformedPayloads {
			t.Run("malformed_"+tc.name, func(t *testing.T) {
				got, err := renderHelmHelperCallWithLookup(t, "bigquery-otel-collector.releaseOwnedUnkeptResource", map[string]any{
					"root":       map[string]any{"Release": map[string]any{"Name": "bq-otel", "Namespace": "observability", "IsUpgrade": true}},
					"apiVersion": "v1",
					"kind":       "PersistentVolumeClaim",
					"name":       "bq-otel-queue",
				}, func(string, string, string, string) map[string]any { return tc.obj })
				if err != nil || got != "false" {
					t.Fatalf("malformed %s got=(%q, %v), want (\"false\", nil)", tc.name, got, err)
				}
			})
		}

		// Non-string keep policy annotation does NOT exempt.
		gotNonStrKeep, err := renderHelmHelperCallWithLookup(t, "bigquery-otel-collector.releaseOwnedUnkeptResource", map[string]any{
			"root":       map[string]any{"Release": map[string]any{"Name": "bq-otel", "Namespace": "observability", "IsUpgrade": true}},
			"apiVersion": "v1",
			"kind":       "PersistentVolumeClaim",
			"name":       "bq-otel-queue",
		}, func(string, string, string, string) map[string]any {
			return helmOwnedResource("PersistentVolumeClaim", "bq-otel-queue", "bq-otel", "observability", map[string]any{
				"helm.sh/resource-policy": true,
			})
		})
		if err != nil || gotNonStrKeep != "true" {
			t.Fatalf("non-string resource-policy got=(%q, %v), want (\"true\", nil)", gotNonStrKeep, err)
		}

		// Non-string app.kubernetes.io/name labels remain guarded without template error.
		for _, tc := range []struct {
			name string
			val  any
		}{
			{name: "int", val: 123},
			{name: "bool", val: true},
		} {
			t.Run("non_string_app_name_"+tc.name, func(t *testing.T) {
				gotApp, err := renderHelmHelperCallWithLookup(t, "bigquery-otel-collector.releaseOwnedUnkeptResource", map[string]any{
					"root":       map[string]any{"Release": map[string]any{"Name": "bq-otel", "Namespace": "observability", "IsUpgrade": true}},
					"apiVersion": "v1",
					"kind":       "PersistentVolumeClaim",
					"name":       "bq-otel-queue",
				}, func(string, string, string, string) map[string]any {
					res := helmOwnedResource("PersistentVolumeClaim", "bq-otel-queue", "bq-otel", "observability", nil)
					res["metadata"].(map[string]any)["labels"].(map[string]any)["app.kubernetes.io/name"] = tc.val
					return res
				})
				if err != nil || gotApp != "true" {
					t.Fatalf("non-string app.kubernetes.io/name (%T=%v) got=(%q, %v), want (\"true\", nil)", tc.val, tc.val, gotApp, err)
				}
			})
		}
	})

	t.Run("pvc_upgrade_guard_triggers_and_exemptions", func(t *testing.T) {
		ownedPVC := func(extra map[string]any) func(string, string, string, string) map[string]any {
			return func(apiVersion, kind, ns, name string) map[string]any {
				if apiVersion == "v1" && kind == "PersistentVolumeClaim" && ns == "observability" && name == "bq-otel-queue" {
					return helmOwnedResource(kind, name, "bq-otel", "observability", extra)
				}
				return map[string]any{}
			}
		}

		// Trigger cases on live upgrade.
		for _, tc := range []struct {
			name      string
			overrides map[string]any
			extraAnno map[string]any
		}{
			{name: "string_false_persistence", overrides: map[string]any{"persistence": map[string]any{"enabled": "false"}}},
			{name: "bool_false_persistence", overrides: map[string]any{"persistence": map[string]any{"enabled": false}}},
			{name: "existingClaim_pointing_to_release_pvc", overrides: map[string]any{"persistence": map[string]any{"enabled": true, "existingClaim": "bq-otel-queue"}}},
			{name: "cutover_to_persistentQueue_statefulset", overrides: map[string]any{"persistence": map[string]any{"enabled": false}, "persistentQueue": map[string]any{"enabled": true}}},
			{name: "uppercase_KEEP_does_not_exempt", overrides: map[string]any{"persistence": map[string]any{"enabled": "false"}}, extraAnno: map[string]any{"helm.sh/resource-policy": "KEEP"}},
			{name: "whitespace_padded_keep_does_not_exempt", overrides: map[string]any{"persistence": map[string]any{"enabled": "false"}}, extraAnno: map[string]any{"helm.sh/resource-policy": " keep "}},
		} {
			t.Run("blocks_"+tc.name, func(t *testing.T) {
				_, err := renderHelmTemplateWithUpgradeAndLookupErr(t, "bq-otel", "pvc.yaml", true, helmValues(t, tc.overrides), ownedPVC(tc.extraAnno))
				if err == nil {
					t.Fatalf("%s unexpectedly succeeded; want PVC upgrade guard failure", tc.name)
				}
				if strings.Contains(err.Error(), "%!") || strings.Contains(err.Error(), "<no value>") {
					t.Fatalf("%s err contains malformed printf/template placeholder: %v", tc.name, err)
				}
				for _, want := range []string{
					"bq-otel-queue",
					"observability",
					"kubectl annotate pvc bq-otel-queue -n observability helm.sh/resource-policy=keep",
					"kubectl delete pvc bq-otel-queue -n observability",
					"persistence.enabled=true",
					`persistence.existingClaim="bq-otel-queue"`,
					"file-storage-<release>-<ordinal>",
					"--reuse-values --set persistence.enabled=false",
					"never bare --reuse-values alone",
					`running pods have rolled out without mounting "bq-otel-queue"`,
					"pvc-protection",
				} {
					if !strings.Contains(err.Error(), want) {
						t.Fatalf("%s err = %v, missing %q", tc.name, err, want)
					}
				}
			})
		}

		// Non-trigger cases (fresh install, active PVC, offline lookup, exact keep, unowned, wrong release/namespace).
		t.Run("allows_fresh_install_without_lookup", func(t *testing.T) {
			called := false
			out, err := renderHelmTemplateWithUpgradeAndLookupErr(t, "bq-otel", "pvc.yaml", false, helmValues(t, map[string]any{
				"persistence": map[string]any{"enabled": "false"},
			}), func(string, string, string, string) map[string]any {
				called = true
				return helmOwnedResource("PersistentVolumeClaim", "bq-otel-queue", "bq-otel", "observability", nil)
			})
			if err != nil || strings.TrimSpace(out) != "" {
				t.Fatalf("fresh install got=(%q, %v), want empty without error", out, err)
			}
			if called {
				t.Fatal("fresh install unexpectedly invoked lookup")
			}
		})

		t.Run("allows_active_pvc_upgrade_without_lookup", func(t *testing.T) {
			called := false
			out, err := renderHelmTemplateWithUpgradeAndLookupErr(t, "bq-otel", "pvc.yaml", true, helmValues(t, map[string]any{
				"persistence": map[string]any{"enabled": true},
			}), func(string, string, string, string) map[string]any {
				called = true
				return helmOwnedResource("PersistentVolumeClaim", "bq-otel-queue", "bq-otel", "observability", nil)
			})
			if err != nil || !strings.Contains(out, "kind: PersistentVolumeClaim") {
				t.Fatalf("active PVC upgrade got err=%v, out:\n%s", err, out)
			}
			if called {
				t.Fatal("active PVC upgrade unexpectedly invoked lookup")
			}
		})

		for _, tc := range []struct {
			name     string
			lookupFn func(string, string, string, string) map[string]any
		}{
			{
				name:     "offline_empty_lookup",
				lookupFn: nil,
			},
			{
				name:     "exact_keep_annotation",
				lookupFn: ownedPVC(map[string]any{"helm.sh/resource-policy": "keep"}),
			},
			{
				name: "unowned_pvc_no_managed_by_helm",
				lookupFn: func(string, string, string, string) map[string]any {
					return map[string]any{
						"apiVersion": "v1",
						"kind":       "PersistentVolumeClaim",
						"metadata": map[string]any{
							"name":      "bq-otel-queue",
							"namespace": "observability",
							"labels":    map[string]any{"app.kubernetes.io/managed-by": "Terraform"},
							"annotations": map[string]any{
								"meta.helm.sh/release-name":      "bq-otel",
								"meta.helm.sh/release-namespace": "observability",
							},
						},
					}
				},
			},
			{
				name: "wrong_release_name",
				lookupFn: func(string, string, string, string) map[string]any {
					return helmOwnedResource("PersistentVolumeClaim", "bq-otel-queue", "other-release", "observability", nil)
				},
			},
			{
				name: "wrong_release_namespace",
				lookupFn: func(string, string, string, string) map[string]any {
					return helmOwnedResource("PersistentVolumeClaim", "bq-otel-queue", "bq-otel", "other-ns", nil)
				},
			},
			{
				name: "sibling_chart_app_name_label_exempt",
				lookupFn: func(string, string, string, string) map[string]any {
					res := helmOwnedResource("PersistentVolumeClaim", "bq-otel-queue", "bq-otel", "observability", nil)
					res["metadata"].(map[string]any)["labels"].(map[string]any)["app.kubernetes.io/name"] = "platform-wrapper"
					return res
				},
			},
		} {
			t.Run("allows_"+tc.name, func(t *testing.T) {
				out, err := renderHelmTemplateWithUpgradeAndLookupErr(t, "bq-otel", "pvc.yaml", true, helmValues(t, map[string]any{
					"persistence": map[string]any{"enabled": "false"},
				}), tc.lookupFn)
				if err != nil || strings.TrimSpace(out) != "" {
					t.Fatalf("%s got=(%q, %v), want empty without error", tc.name, out, err)
				}
			})
		}

		// Explicit app.kubernetes.io/name=bigquery-otel-collector and empty app.kubernetes.io/name remain guarded.
		for _, appLabel := range []string{"bigquery-otel-collector", ""} {
			t.Run("blocks_pvc_with_app_label_"+appLabel, func(t *testing.T) {
				_, err := renderHelmTemplateWithUpgradeAndLookupErr(t, "bq-otel", "pvc.yaml", true, helmValues(t, map[string]any{
					"persistence": map[string]any{"enabled": "false"},
				}), func(string, string, string, string) map[string]any {
					res := helmOwnedResource("PersistentVolumeClaim", "bq-otel-queue", "bq-otel", "observability", nil)
					res["metadata"].(map[string]any)["labels"].(map[string]any)["app.kubernetes.io/name"] = appLabel
					return res
				})
				if err == nil || !strings.Contains(err.Error(), "bq-otel-queue") {
					t.Fatalf("pvc with app label %q err = %v, want guard error", appLabel, err)
				}
			})
		}
	})

	t.Run("serviceaccount_upgrade_guard_triggers_and_exemptions", func(t *testing.T) {
		ownedSA := func(targetName string, extra map[string]any) func(string, string, string, string) map[string]any {
			return func(apiVersion, kind, ns, name string) map[string]any {
				if apiVersion == "v1" && kind == "ServiceAccount" && ns == "observability" && name == targetName {
					return helmOwnedResource(kind, name, "bq-otel", "observability", extra)
				}
				return map[string]any{}
			}
		}

		// Trigger cases.
		for _, tc := range []struct {
			name      string
			overrides map[string]any
			saName    string
			extraAnno map[string]any
			wantSubs  []string
		}{
			{
				name:      "string_false_empty_name_blocks_default_sa_deletion",
				overrides: map[string]any{"serviceAccount": map[string]any{"create": "false", "name": ""}},
				saName:    "bq-otel-sa",
				wantSubs: []string{
					"bq-otel-sa",
					"observability",
					`"default"`,
					`serviceAccount.name="bq-otel-sa"`,
					"kubectl annotate serviceaccount bq-otel-sa -n observability helm.sh/resource-policy=keep",
					"kubectl delete serviceaccount bq-otel-sa -n observability",
					"serviceAccount.create=true",
					"--reuse-values --set serviceAccount.create=false --set serviceAccount.name=",
					"never bare --reuse-values alone",
					`both the Deployment (or StatefulSet) and its running pods now use serviceAccountName "default"`,
				},
			},
			{
				name:      "bool_false_empty_name_blocks_default_sa_deletion",
				overrides: map[string]any{"serviceAccount": map[string]any{"create": false, "name": ""}},
				saName:    "bq-otel-sa",
				wantSubs: []string{
					"bq-otel-sa",
					`"default"`,
					`serviceAccount.name="bq-otel-sa"`,
					"kubectl annotate serviceaccount bq-otel-sa -n observability helm.sh/resource-policy=keep",
					"kubectl delete serviceaccount bq-otel-sa -n observability",
					"--reuse-values --set serviceAccount.create=false --set serviceAccount.name=",
					"never bare --reuse-values alone",
					`both the Deployment (or StatefulSet) and its running pods now use serviceAccountName "default"`,
				},
			},
			{
				name:      "string_false_custom_name_blocks_custom_sa_deletion",
				overrides: map[string]any{"serviceAccount": map[string]any{"create": "false", "name": "custom-sa"}},
				saName:    "custom-sa",
				wantSubs: []string{
					"custom-sa",
					"observability",
					"serviceAccountName",
					"kubectl annotate serviceaccount custom-sa -n observability helm.sh/resource-policy=keep",
					"kubectl delete serviceaccount custom-sa -n observability",
					"serviceAccount.create=true",
					"--reuse-values --set serviceAccount.create=false --set serviceAccount.name=<replacement-sa>",
					"--reuse-values --set serviceAccount.create=false --set serviceAccount.name=",
					`selects "bq-otel-sa", not "default"`,
					"never bare --reuse-values alone",
					"update serviceAccount.name",
					"both the Deployment (or StatefulSet) and its running pods now use the new serviceAccountName",
				},
			},
			{
				name:      "string_false_whitespace_padded_custom_name_trims_before_lookup",
				overrides: map[string]any{"serviceAccount": map[string]any{"create": "false", "name": "  custom-sa  "}},
				saName:    "custom-sa",
				wantSubs: []string{
					`"custom-sa"`,
					"kubectl annotate serviceaccount custom-sa -n observability helm.sh/resource-policy=keep",
					"kubectl delete serviceaccount custom-sa -n observability",
				},
			},
			{
				name:      "bool_false_custom_name_blocks_existing_default_sa_deletion",
				overrides: map[string]any{"serviceAccount": map[string]any{"create": false, "name": "preprovisioned-sa"}},
				saName:    "bq-otel-sa",
				wantSubs: []string{
					"bq-otel-sa",
					"preprovisioned-sa",
					"kubectl annotate serviceaccount bq-otel-sa -n observability helm.sh/resource-policy=keep",
					"kubectl delete serviceaccount bq-otel-sa -n observability",
					"serviceAccount.create=true",
					`restoring serviceAccount.name=""`,
					"--reuse-values --set serviceAccount.create=false --set serviceAccount.name=preprovisioned-sa",
					"never bare --reuse-values alone",
					`both the Deployment (or StatefulSet) and its running pods now use serviceAccountName "preprovisioned-sa"`,
				},
			},
			{
				name:      "create_true_custom_rename_blocks_existing_default_sa_deletion",
				overrides: map[string]any{"serviceAccount": map[string]any{"create": true, "name": "custom-sa"}},
				saName:    "bq-otel-sa",
				wantSubs: []string{
					"bq-otel-sa",
					"custom-sa",
					"kubectl annotate serviceaccount bq-otel-sa -n observability helm.sh/resource-policy=keep",
					"kubectl delete serviceaccount bq-otel-sa -n observability",
					`restoring serviceAccount.name=""`,
					"--reuse-values --set serviceAccount.create=true --set serviceAccount.name=custom-sa",
					"never bare --reuse-values alone",
					`both the Deployment (or StatefulSet) and its running pods now use serviceAccountName "custom-sa"`,
				},
			},
			{
				name:      "uppercase_KEEP_does_not_exempt_default_sa",
				overrides: map[string]any{"serviceAccount": map[string]any{"create": "false", "name": ""}},
				saName:    "bq-otel-sa",
				extraAnno: map[string]any{"helm.sh/resource-policy": "KEEP"},
				wantSubs:  []string{"bq-otel-sa"},
			},
			{
				name:      "whitespace_padded_keep_does_not_exempt_custom_sa",
				overrides: map[string]any{"serviceAccount": map[string]any{"create": "false", "name": "custom-sa"}},
				saName:    "custom-sa",
				extraAnno: map[string]any{"helm.sh/resource-policy": " keep "},
				wantSubs:  []string{"custom-sa"},
			},
		} {
			t.Run("blocks_"+tc.name, func(t *testing.T) {
				_, err := renderHelmTemplateWithUpgradeAndLookupErr(t, "bq-otel", "serviceaccount.yaml", true, helmValues(t, tc.overrides), ownedSA(tc.saName, tc.extraAnno))
				if err == nil {
					t.Fatalf("%s unexpectedly succeeded; want ServiceAccount upgrade guard failure", tc.name)
				}
				if strings.Contains(err.Error(), "%!") || strings.Contains(err.Error(), "<no value>") {
					t.Fatalf("%s err contains malformed printf/template placeholder: %v", tc.name, err)
				}
				wantAnnotate := fmt.Sprintf("kubectl annotate serviceaccount %s -n observability helm.sh/resource-policy=keep", tc.saName)
				if got := strings.Count(err.Error(), wantAnnotate); got != 2 {
					t.Fatalf("%s err has %d occurrences of %q, want 2: %v", tc.name, got, wantAnnotate, err)
				}
				for _, want := range tc.wantSubs {
					if !strings.Contains(err.Error(), want) {
						t.Fatalf("%s err = %v, missing %q", tc.name, err, want)
					}
				}
			})
		}

		// When name == <release>-sa (including whitespace-padded) and it is kept,
		// guard trims before comparison and makes only ONE lookup (no duplicate check).
		for _, rawName := range []string{"bq-otel-sa", "  bq-otel-sa  "} {
			t.Run("explicit_default_sa_name_performs_single_lookup_"+strings.TrimSpace(rawName)+fmt.Sprintf("_len%d", len(rawName)), func(t *testing.T) {
				lookups := 0
				out, err := renderHelmTemplateWithUpgradeAndLookupErr(t, "bq-otel", "serviceaccount.yaml", true, helmValues(t, map[string]any{
					"serviceAccount": map[string]any{"create": false, "name": rawName},
				}), func(apiVersion, kind, ns, name string) map[string]any {
					lookups++
					if apiVersion != "v1" || ns != "observability" || name != "bq-otel-sa" {
						t.Errorf("unexpected lookup(%q, %q, %q, %q)", apiVersion, kind, ns, name)
					}
					return helmOwnedResource(kind, name, "bq-otel", "observability", map[string]any{
						"helm.sh/resource-policy": "keep",
					})
				})
				if err != nil || strings.TrimSpace(out) != "" {
					t.Fatalf("explicit default SA (%q) with keep got=(%q, %v), want empty without error", rawName, out, err)
				}
				if lookups != 1 {
					t.Fatalf("lookup count for %q = %d, want 1", rawName, lookups)
				}
			})
		}

		// Non-trigger cases.
		t.Run("allows_fresh_install_without_lookup", func(t *testing.T) {
			called := false
			out, err := renderHelmTemplateWithUpgradeAndLookupErr(t, "bq-otel", "serviceaccount.yaml", false, helmValues(t, map[string]any{
				"serviceAccount": map[string]any{"create": "false", "name": ""},
			}), func(string, string, string, string) map[string]any {
				called = true
				return helmOwnedResource("ServiceAccount", "bq-otel-sa", "bq-otel", "observability", nil)
			})
			if err != nil || strings.TrimSpace(out) != "" {
				t.Fatalf("fresh install got=(%q, %v), want empty without error", out, err)
			}
			if called {
				t.Fatal("fresh install unexpectedly invoked lookup")
			}
		})

		for _, nameVal := range []string{"", "bq-otel-sa", "  bq-otel-sa  "} {
			t.Run(fmt.Sprintf("allows_create_true_default_sa_without_lookup_len%d", len(nameVal)), func(t *testing.T) {
				called := false
				out, err := renderHelmTemplateWithUpgradeAndLookupErr(t, "bq-otel", "serviceaccount.yaml", true, helmValues(t, map[string]any{
					"serviceAccount": map[string]any{"create": true, "name": nameVal},
				}), func(string, string, string, string) map[string]any {
					called = true
					return helmOwnedResource("ServiceAccount", "bq-otel-sa", "bq-otel", "observability", nil)
				})
				if err != nil || !strings.Contains(out, "kind: ServiceAccount") {
					t.Fatalf("create=true (name=%q) upgrade err=%v, out:\n%s", nameVal, err, out)
				}
				if called {
					t.Fatalf("create=true (name=%q) upgrade unexpectedly invoked lookup", nameVal)
				}
			})
		}

		for _, tc := range []struct {
			name      string
			overrides map[string]any
			lookupFn  func(string, string, string, string) map[string]any
		}{
			{
				name:      "offline_empty_lookup",
				overrides: map[string]any{"serviceAccount": map[string]any{"create": "false", "name": ""}},
				lookupFn:  nil,
			},
			{
				name:      "exact_keep_on_default_sa",
				overrides: map[string]any{"serviceAccount": map[string]any{"create": "false", "name": ""}},
				lookupFn:  ownedSA("bq-otel-sa", map[string]any{"helm.sh/resource-policy": "keep"}),
			},
			{
				name:      "exact_keep_on_custom_sa",
				overrides: map[string]any{"serviceAccount": map[string]any{"create": "false", "name": "custom-sa"}},
				lookupFn:  ownedSA("custom-sa", map[string]any{"helm.sh/resource-policy": "keep"}),
			},
			{
				name:      "unowned_custom_sa",
				overrides: map[string]any{"serviceAccount": map[string]any{"create": "false", "name": "custom-sa"}},
				lookupFn: func(string, string, string, string) map[string]any {
					return map[string]any{
						"apiVersion": "v1",
						"kind":       "ServiceAccount",
						"metadata": map[string]any{
							"name":      "custom-sa",
							"namespace": "observability",
						},
					}
				},
			},
			{
				name:      "wrong_release_name",
				overrides: map[string]any{"serviceAccount": map[string]any{"create": "false", "name": ""}},
				lookupFn: func(string, string, string, string) map[string]any {
					return helmOwnedResource("ServiceAccount", "bq-otel-sa", "other-release", "observability", nil)
				},
			},
			{
				name:      "wrong_release_namespace",
				overrides: map[string]any{"serviceAccount": map[string]any{"create": "false", "name": ""}},
				lookupFn: func(string, string, string, string) map[string]any {
					return helmOwnedResource("ServiceAccount", "bq-otel-sa", "bq-otel", "other-ns", nil)
				},
			},
			{
				name:      "sibling_chart_app_name_label_exempt",
				overrides: map[string]any{"serviceAccount": map[string]any{"create": "false", "name": ""}},
				lookupFn: func(string, string, string, string) map[string]any {
					res := helmOwnedResource("ServiceAccount", "bq-otel-sa", "bq-otel", "observability", nil)
					res["metadata"].(map[string]any)["labels"].(map[string]any)["app.kubernetes.io/name"] = "platform-wrapper"
					return res
				},
			},
		} {
			t.Run("allows_"+tc.name, func(t *testing.T) {
				out, err := renderHelmTemplateWithUpgradeAndLookupErr(t, "bq-otel", "serviceaccount.yaml", true, helmValues(t, tc.overrides), tc.lookupFn)
				if err != nil || strings.TrimSpace(out) != "" {
					t.Fatalf("%s got=(%q, %v), want empty without error", tc.name, out, err)
				}
			})
		}

		// Explicit app.kubernetes.io/name=bigquery-otel-collector and empty app.kubernetes.io/name remain guarded on SA too.
		for _, appLabel := range []string{"bigquery-otel-collector", ""} {
			t.Run("blocks_sa_with_app_label_"+appLabel, func(t *testing.T) {
				_, err := renderHelmTemplateWithUpgradeAndLookupErr(t, "bq-otel", "serviceaccount.yaml", true, helmValues(t, map[string]any{
					"serviceAccount": map[string]any{"create": "false", "name": ""},
				}), func(string, string, string, string) map[string]any {
					res := helmOwnedResource("ServiceAccount", "bq-otel-sa", "bq-otel", "observability", nil)
					res["metadata"].(map[string]any)["labels"].(map[string]any)["app.kubernetes.io/name"] = appLabel
					return res
				})
				if err == nil || !strings.Contains(err.Error(), "bq-otel-sa") {
					t.Fatalf("SA with app label %q err = %v, want guard error", appLabel, err)
				}
			})
		}

		// Verify BOTH rendered ServiceAccount manifest and Deployment pod serviceAccountName
		// across each documented retry path.
		t.Run("documented_retry_paths_preserve_serviceaccount_and_pod_identity", func(t *testing.T) {
			// (a) Legacy custom SA ("gke-identity"): retrying with preserved values
			// (serviceAccount.create=true + serviceAccount.name="gke-identity") renders
			// ServiceAccount/gke-identity AND sets Pod serviceAccountName to "gke-identity".
			valsPreserved := helmValues(t, map[string]any{
				"serviceAccount": map[string]any{"create": true, "name": "gke-identity"},
			})
			saPreserved, err := renderHelmTemplateWithUpgradeAndLookupErr(t, "bq-otel", "serviceaccount.yaml", true, valsPreserved, ownedSA("gke-identity", nil))
			if err != nil {
				t.Fatalf("preserved custom SA render failed: %v", err)
			}
			saPreservedDoc := testsupport.ParseYAMLMap(t, "serviceaccount.yaml", saPreserved)
			if got := testsupport.YAMLPath(saPreservedDoc, "metadata", "name"); got != "gke-identity" {
				t.Fatalf("preserved custom SA metadata.name = %v, want gke-identity", got)
			}
			depPreserved, err := renderHelmTemplateWithUpgradeAndLookupErr(t, "bq-otel", "deployment.yaml", true, valsPreserved, ownedSA("gke-identity", nil))
			if err != nil {
				t.Fatalf("preserved custom SA deployment render failed: %v", err)
			}
			depPreservedDoc := testsupport.ParseYAMLMap(t, "deployment.yaml", depPreserved)
			if got := testsupport.YAMLPath(depPreservedDoc, "spec", "template", "spec", "serviceAccountName"); got != "gke-identity" {
				t.Fatalf("preserved custom SA pod serviceAccountName = %v, want gke-identity", got)
			}

			// Contrast: a bare single `--set serviceAccount.create=true` without
			// preserving serviceAccount.name resets to "<release>-sa" and drops "gke-identity".
			valsBareSet := helmValues(t, map[string]any{
				"serviceAccount": map[string]any{"create": true},
			})
			saBare, err := renderHelmTemplateWithUpgradeAndLookupErr(t, "bq-otel", "serviceaccount.yaml", true, valsBareSet, ownedSA("gke-identity", nil))
			if err != nil {
				t.Fatalf("bare set SA render failed: %v", err)
			}
			saBareDoc := testsupport.ParseYAMLMap(t, "serviceaccount.yaml", saBare)
			if got := testsupport.YAMLPath(saBareDoc, "metadata", "name"); got != "bq-otel-sa" {
				t.Fatalf("bare set SA metadata.name = %v, want bq-otel-sa (demonstrating why --reuse-values / -f is required)", got)
			}
			depBare, err := renderHelmTemplateWithUpgradeAndLookupErr(t, "bq-otel", "deployment.yaml", true, valsBareSet, ownedSA("gke-identity", nil))
			if err != nil {
				t.Fatalf("bare set deployment render failed: %v", err)
			}
			depBareDoc := testsupport.ParseYAMLMap(t, "deployment.yaml", depBare)
			if got := testsupport.YAMLPath(depBareDoc, "spec", "template", "spec", "serviceAccountName"); got != "bq-otel-sa" {
				t.Fatalf("bare set pod serviceAccountName = %v, want bq-otel-sa", got)
			}

			// (b-i) Switching custom SA when <release>-sa exists: restoring
			// serviceAccount.create=true AND serviceAccount.name="" (or "<release>-sa")
			// renders ServiceAccount/bq-otel-sa and keeps Pod serviceAccountName="bq-otel-sa".
			for _, restoreName := range []string{"", "bq-otel-sa"} {
				valsRestore := helmValues(t, map[string]any{
					"serviceAccount": map[string]any{"create": true, "name": restoreName},
				})
				saRestore, err := renderHelmTemplateWithUpgradeAndLookupErr(t, "bq-otel", "serviceaccount.yaml", true, valsRestore, ownedSA("bq-otel-sa", nil))
				if err != nil {
					t.Fatalf("restore default SA (name=%q) render failed: %v", restoreName, err)
				}
				saRestoreDoc := testsupport.ParseYAMLMap(t, "serviceaccount.yaml", saRestore)
				if got := testsupport.YAMLPath(saRestoreDoc, "metadata", "name"); got != "bq-otel-sa" {
					t.Fatalf("restore default SA (name=%q) metadata.name = %v, want bq-otel-sa", restoreName, got)
				}
				depRestore, err := renderHelmTemplateWithUpgradeAndLookupErr(t, "bq-otel", "deployment.yaml", true, valsRestore, ownedSA("bq-otel-sa", nil))
				if err != nil {
					t.Fatalf("restore default SA (name=%q) deployment render failed: %v", restoreName, err)
				}
				depRestoreDoc := testsupport.ParseYAMLMap(t, "deployment.yaml", depRestore)
				if got := testsupport.YAMLPath(depRestoreDoc, "spec", "template", "spec", "serviceAccountName"); got != "bq-otel-sa" {
					t.Fatalf("restore default SA (name=%q) pod serviceAccountName = %v, want bq-otel-sa", restoreName, got)
				}
			}

			// (b-ii) Annotating <release>-sa with helm.sh/resource-policy: keep while
			// setting serviceAccount.create=false and serviceAccount.name="preprovisioned-sa"
			// passes without deleting <release>-sa and switches Pod serviceAccountName to "preprovisioned-sa".
			valsSwitch := helmValues(t, map[string]any{
				"serviceAccount": map[string]any{"create": false, "name": "preprovisioned-sa"},
			})
			keptDefaultLookup := ownedSA("bq-otel-sa", map[string]any{"helm.sh/resource-policy": "keep"})
			saSwitch, err := renderHelmTemplateWithUpgradeAndLookupErr(t, "bq-otel", "serviceaccount.yaml", true, valsSwitch, keptDefaultLookup)
			if err != nil || strings.TrimSpace(saSwitch) != "" {
				t.Fatalf("kept default SA switch got=(%q, %v), want empty without error", saSwitch, err)
			}
			depSwitch, err := renderHelmTemplateWithUpgradeAndLookupErr(t, "bq-otel", "deployment.yaml", true, valsSwitch, keptDefaultLookup)
			if err != nil {
				t.Fatalf("kept default SA switch deployment render failed: %v", err)
			}
			depSwitchDoc := testsupport.ParseYAMLMap(t, "deployment.yaml", depSwitch)
			if got := testsupport.YAMLPath(depSwitchDoc, "spec", "template", "spec", "serviceAccountName"); got != "preprovisioned-sa" {
				t.Fatalf("kept default SA switch pod serviceAccountName = %v, want preprovisioned-sa", got)
			}

			// (c) Direct create=true rename away from release-owned <release>-sa:
			// annotating <release>-sa with helm.sh/resource-policy: keep allows
			// creating ServiceAccount/custom-sa and switches Pod serviceAccountName to "custom-sa".
			valsCreateRename := helmValues(t, map[string]any{
				"serviceAccount": map[string]any{"create": true, "name": "custom-sa"},
			})
			saRename, err := renderHelmTemplateWithUpgradeAndLookupErr(t, "bq-otel", "serviceaccount.yaml", true, valsCreateRename, keptDefaultLookup)
			if err != nil {
				t.Fatalf("create=true rename with keep render failed: %v", err)
			}
			saRenameDoc := testsupport.ParseYAMLMap(t, "serviceaccount.yaml", saRename)
			if got := testsupport.YAMLPath(saRenameDoc, "metadata", "name"); got != "custom-sa" {
				t.Fatalf("create=true rename SA metadata.name = %v, want custom-sa", got)
			}
			depRename, err := renderHelmTemplateWithUpgradeAndLookupErr(t, "bq-otel", "deployment.yaml", true, valsCreateRename, keptDefaultLookup)
			if err != nil {
				t.Fatalf("create=true rename deployment render failed: %v", err)
			}
			depRenameDoc := testsupport.ParseYAMLMap(t, "deployment.yaml", depRename)
			if got := testsupport.YAMLPath(depRenameDoc, "spec", "template", "spec", "serviceAccountName"); got != "custom-sa" {
				t.Fatalf("create=true rename pod serviceAccountName = %v, want custom-sa", got)
			}
			// (d) Saved release with serviceAccount.create=true (default or custom)
			// and persistence.enabled=true: verify kept cutover renders omit the
			// old resource and update Deployment serviceAccountName / PVC volumes.
			valsCutoverDefault := helmValues(t, map[string]any{
				"serviceAccount": map[string]any{"create": false, "name": ""},
			})
			saDefaultCutover, err := renderHelmTemplateWithUpgradeAndLookupErr(t, "bq-otel", "serviceaccount.yaml", true, valsCutoverDefault, keptDefaultLookup)
			if err != nil || strings.TrimSpace(saDefaultCutover) != "" {
				t.Fatalf("kept cutover to default SA got=(%q, %v), want empty without error", saDefaultCutover, err)
			}
			depDefaultCutover, err := renderHelmTemplateWithUpgradeAndLookupErr(t, "bq-otel", "deployment.yaml", true, valsCutoverDefault, keptDefaultLookup)
			if err != nil {
				t.Fatalf("kept cutover to default SA deployment render failed: %v", err)
			}
			depDefaultCutoverDoc := testsupport.ParseYAMLMap(t, "deployment.yaml", depDefaultCutover)
			if got := testsupport.YAMLPath(depDefaultCutoverDoc, "spec", "template", "spec", "serviceAccountName"); got != "default" {
				t.Fatalf("kept cutover to default SA pod serviceAccountName = %v, want default", got)
			}

			keptPVCLookup := func(apiVersion, kind, ns, name string) map[string]any {
				if apiVersion == "v1" && kind == "PersistentVolumeClaim" && ns == "observability" && name == "bq-otel-queue" {
					return helmOwnedResource(kind, name, "bq-otel", "observability", map[string]any{"helm.sh/resource-policy": "keep"})
				}
				return map[string]any{}
			}
			valsDisablePVC := helmValues(t, map[string]any{
				"persistence": map[string]any{"enabled": false},
			})
			pvcCutover, err := renderHelmTemplateWithUpgradeAndLookupErr(t, "bq-otel", "pvc.yaml", true, valsDisablePVC, keptPVCLookup)
			if err != nil || strings.TrimSpace(pvcCutover) != "" {
				t.Fatalf("kept PVC disable cutover got=(%q, %v), want empty without error", pvcCutover, err)
			}
			depPVCCutover, err := renderHelmTemplateWithUpgradeAndLookupErr(t, "bq-otel", "deployment.yaml", true, valsDisablePVC, keptPVCLookup)
			if err != nil {
				t.Fatalf("kept PVC disable cutover deployment render failed: %v", err)
			}
			if strings.Contains(depPVCCutover, "bq-otel-queue") || strings.Contains(depPVCCutover, "persistentVolumeClaim:") {
				t.Fatalf("kept PVC disable cutover deployment still mounts PVC:\n%s", depPVCCutover)
			}
		})
	})
}

func TestHelmCLISavedReleaseCutoverOverrides(t *testing.T) {
	helmBin, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm not found in PATH")
	}
	root := testsupport.RepoRoot(t)
	chartPath := filepath.Join(root, helmChartDir)
	privateKubeconfig := writeKubeconfigWithMode(t, "private-kubeconfig-saved-cutover", 0o600)
	env := cleanHelmCLIEnv(os.Environ(), privateKubeconfig)

	tmpDir := t.TempDir()
	savedDefaultSAAndPVC := filepath.Join(tmpDir, "saved-default-sa-pvc.yaml")
	if err := os.WriteFile(savedDefaultSAAndPVC, []byte(
		"serviceAccount:\n  create: true\n  name: \"\"\npersistence:\n  enabled: true\n  accessModes:\n    - ReadWriteOnce\n  size: 20Gi\n",
	), 0o600); err != nil {
		t.Fatalf("write saved-default-sa-pvc.yaml: %v", err)
	}
	savedCustomSA := filepath.Join(tmpDir, "saved-custom-sa.yaml")
	if err := os.WriteFile(savedCustomSA, []byte(
		"serviceAccount:\n  create: true\n  name: gke-identity\n",
	), 0o600); err != nil {
		t.Fatalf("write saved-custom-sa.yaml: %v", err)
	}

	deploymentHasPVCClaim := func(dep map[string]any, wantClaim string) bool {
		vols, _ := testsupport.YAMLPath(dep, "spec", "template", "spec", "volumes").([]any)
		for _, raw := range vols {
			vol, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			if testsupport.YAMLPath(vol, "persistentVolumeClaim", "claimName") == wantClaim {
				return true
			}
		}
		return false
	}

	for _, tc := range []struct {
		name               string
		savedFile          string
		extraSetArgs       []string
		wantSANameRendered string // "" means ServiceAccount manifest must be omitted
		wantDepSAName      string
		wantPVCClaim       string // "" means PVC manifest and Deployment claim must be omitted
	}{
		{
			name:               "bare_saved_default_sa_and_pvc_keeps_both_active",
			savedFile:          savedDefaultSAAndPVC,
			wantSANameRendered: "bq-otel-sa",
			wantDepSAName:      "bq-otel-sa",
			wantPVCClaim:       "bq-otel-queue",
		},
		{
			name:               "bare_saved_custom_sa_keeps_custom_sa_active",
			savedFile:          savedCustomSA,
			wantSANameRendered: "gke-identity",
			wantDepSAName:      "gke-identity",
		},
		{
			name:               "clearing_only_custom_sa_name_while_create_true_selects_release_sa_not_default",
			savedFile:          savedCustomSA,
			extraSetArgs:       []string{"--set", "serviceAccount.name="},
			wantSANameRendered: "bq-otel-sa",
			wantDepSAName:      "bq-otel-sa",
		},
		{
			name:               "saved_default_sa_cutover_to_k8s_default",
			savedFile:          savedDefaultSAAndPVC,
			extraSetArgs:       []string{"--set", "serviceAccount.create=false", "--set", "serviceAccount.name="},
			wantSANameRendered: "",
			wantDepSAName:      "default",
			wantPVCClaim:       "bq-otel-queue",
		},
		{
			name:               "saved_custom_sa_cutover_to_k8s_default",
			savedFile:          savedCustomSA,
			extraSetArgs:       []string{"--set", "serviceAccount.create=false", "--set", "serviceAccount.name="},
			wantSANameRendered: "",
			wantDepSAName:      "default",
		},
		{
			name:               "saved_default_sa_cutover_to_replacement_sa",
			savedFile:          savedDefaultSAAndPVC,
			extraSetArgs:       []string{"--set", "serviceAccount.create=false", "--set", "serviceAccount.name=replacement-sa"},
			wantSANameRendered: "",
			wantDepSAName:      "replacement-sa",
			wantPVCClaim:       "bq-otel-queue",
		},
		{
			name:               "saved_custom_sa_cutover_to_replacement_sa",
			savedFile:          savedCustomSA,
			extraSetArgs:       []string{"--set", "serviceAccount.create=false", "--set", "serviceAccount.name=replacement-sa"},
			wantSANameRendered: "",
			wantDepSAName:      "replacement-sa",
		},
		{
			name:               "saved_default_sa_rename_while_create_true",
			savedFile:          savedDefaultSAAndPVC,
			extraSetArgs:       []string{"--set", "serviceAccount.create=true", "--set", "serviceAccount.name=new-sa"},
			wantSANameRendered: "new-sa",
			wantDepSAName:      "new-sa",
			wantPVCClaim:       "bq-otel-queue",
		},
		{
			name:               "saved_pvc_cutover_disable_persistence_unmounts_queue",
			savedFile:          savedDefaultSAAndPVC,
			extraSetArgs:       []string{"--set", "persistence.enabled=false"},
			wantSANameRendered: "bq-otel-sa",
			wantDepSAName:      "bq-otel-sa",
			wantPVCClaim:       "",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			args := append([]string{"template", "bq-otel", chartPath, "--is-upgrade", "-f", tc.savedFile}, tc.extraSetArgs...)
			stdout, stderr, err := runHelmCLICommand(ctx, t, helmBin, env, args...)
			if err != nil {
				t.Fatalf("helm %v failed: %v\nstdout:\n%s\nstderr:\n%s", args, err, stdout, stderr)
			}
			docs := parseMultiDocYAML(t, tc.name, stdout)
			var renderedSA, renderedPVC string
			var depDoc map[string]any
			for _, doc := range docs {
				switch testsupport.YAMLPath(doc, "kind") {
				case "ServiceAccount":
					renderedSA, _ = testsupport.YAMLPath(doc, "metadata", "name").(string)
				case "PersistentVolumeClaim":
					renderedPVC, _ = testsupport.YAMLPath(doc, "metadata", "name").(string)
				case "Deployment":
					depDoc = doc
				}
			}
			if depDoc == nil {
				t.Fatalf("%s missing Deployment manifest", tc.name)
			}
			if renderedSA != tc.wantSANameRendered {
				t.Fatalf("%s rendered ServiceAccount = %q, want %q", tc.name, renderedSA, tc.wantSANameRendered)
			}
			if got := testsupport.YAMLPath(depDoc, "spec", "template", "spec", "serviceAccountName"); got != tc.wantDepSAName {
				t.Fatalf("%s Deployment serviceAccountName = %v, want %q", tc.name, got, tc.wantDepSAName)
			}
			if renderedPVC != tc.wantPVCClaim {
				t.Fatalf("%s rendered PVC = %q, want %q", tc.name, renderedPVC, tc.wantPVCClaim)
			}
			if tc.wantPVCClaim == "" {
				if deploymentHasPVCClaim(depDoc, "bq-otel-queue") {
					t.Fatalf("%s Deployment still mounts bq-otel-queue PVC", tc.name)
				}
			} else if !deploymentHasPVCClaim(depDoc, tc.wantPVCClaim) {
				t.Fatalf("%s Deployment missing PVC claim %q", tc.name, tc.wantPVCClaim)
			}
		})
	}
}

func TestHelmCLIIsUpgradeGuardRendering(t *testing.T) {
	helmBin, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm not found in PATH")
	}
	root := testsupport.RepoRoot(t)
	chartPath := filepath.Join(root, helmChartDir)
	privateKubeconfig := writeKubeconfigWithMode(t, "private-kubeconfig-is-upgrade", 0o600)

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	stdout, stderr, err := runHelmCLICommand(
		ctx,
		t,
		helmBin,
		cleanHelmCLIEnv(os.Environ(), privateKubeconfig),
		"template", "bq-otel", chartPath,
		"--is-upgrade",
		"--set", "serviceAccount.create=false",
		"--set-string", "persistence.enabled=false",
	)
	if err != nil {
		t.Fatalf("helm template --is-upgrade failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
	}
	docs := parseMultiDocYAML(t, "helm template --is-upgrade", stdout)
	if len(docs) == 0 {
		t.Fatalf("helm template --is-upgrade decoded 0 YAML documents (stderr=%s)", stderr)
	}
	sawDeployment := false
	for _, doc := range docs {
		switch testsupport.YAMLPath(doc, "kind") {
		case "PersistentVolumeClaim", "ServiceAccount":
			t.Fatalf("helm template --is-upgrade unexpectedly rendered %v", testsupport.YAMLPath(doc, "kind"))
		case "Deployment":
			sawDeployment = true
			if got := testsupport.YAMLPath(doc, "spec", "template", "spec", "serviceAccountName"); got != "default" {
				t.Fatalf("helm template --is-upgrade Deployment serviceAccountName = %v, want default", got)
			}
		}
	}
	if !sawDeployment {
		t.Fatal("helm template --is-upgrade missing Deployment manifest")
	}
}
