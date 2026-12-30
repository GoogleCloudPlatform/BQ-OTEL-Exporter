// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"text/template"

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
	templatesToLoad := map[string]string{
		"_helpers.tpl":        helmChartDir + "/templates/_helpers.tpl",
		"serviceaccount.yaml": helmChartDir + "/templates/serviceaccount.yaml",
		helmChartDir + "/templates/configmap.yaml": helmChartDir + "/templates/configmap.yaml",
	}
	if _, exists := templatesToLoad[templateName]; !exists {
		templatesToLoad[templateName] = helmChartDir + "/templates/" + templateName
	}
	for name, path := range templatesToLoad {
		if _, err := tmpl.New(name).Parse(testsupport.ReadRepoText(t, path)); err != nil {
			return "", fmt.Errorf("parsing %s: %w", path, err)
		}
	}

	var out bytes.Buffer
	data := map[string]any{
		"Release":  map[string]any{"Name": releaseName, "Namespace": "observability"},
		"Chart":    map[string]any{"AppVersion": "0.2.0"},
		"Template": map[string]any{"BasePath": helmChartDir + "/templates"},
		"Values":   values,
	}
	if err := tmpl.ExecuteTemplate(&out, templateName, data); err != nil {
		return "", err
	}
	return out.String(), nil
}

func decodeHelmBigQueryExporterConfig(t *testing.T, cmManifest string) (*bigqueryexporter.Config, string) {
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

	t.Run("deployment_image_nil_and_bigquery_nil_render_cleanly", func(t *testing.T) {
		for _, block := range []string{"image", "bigquery"} {
			t.Run(block+"_nil", func(t *testing.T) {
				vals := helmValues(t, nil)
				vals[block] = nil
				depRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "deployment.yaml", vals)
				if err != nil {
					t.Fatalf("render deployment.yaml (%s=nil): %v", block, err)
				}
				if strings.Contains(depRaw, "<no value>") {
					t.Fatalf("deployment.yaml (%s=nil) contains <no value>:\n%s", block, depRaw)
				}
				depDoc := testsupport.ParseYAMLMap(t, "deployment.yaml", depRaw)
				if got := testsupport.YAMLPath(depDoc, "kind"); got != "Deployment" {
					t.Fatalf("deployment.yaml kind = %v, want Deployment", got)
				}
				if block == "bigquery" {
					cmRaw, err := renderHelmTemplateRealSA(t, "bq-otel", "configmap.yaml", vals)
					if err != nil {
						t.Fatalf("render configmap.yaml (bigquery=nil): %v", err)
					}
					if strings.Contains(cmRaw, "<no value>") {
						t.Fatalf("configmap.yaml (bigquery=nil) contains <no value>:\n%s", cmRaw)
					}
					cfg, _ := decodeHelmBigQueryExporterConfig(t, cmRaw)
					if cfg.AutoCreate.Dataset {
						t.Fatalf("expected AutoCreate.Dataset=false when bigquery=nil")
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
		cfg, rawCfg := decodeHelmBigQueryExporterConfig(t, cmRaw)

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
			"offload":    map[string]any{"enabled": true, "bucket": "b", "cacheSize": float64(0)},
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
			"offload":    map[string]any{"enabled": true, "bucket": "b", "cacheSize": nil},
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
