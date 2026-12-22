// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/collector/confmap"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cliauth"
)

func TestLoadCollectorConfigSingleExporterFullFidelity(t *testing.T) {
	yamlCfg := `
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: "${env:UNSET_RECEIVER_VAR}"
exporters:
  bigquery/prod:
    project: my-prod-project
    dataset: prod_otel
    traces:
      table: custom_spans
    logs:
      table: custom_logs
      log_name_attribute: app.log_name
      insert_id_attribute: app.insert_id
      synthesize_insert_id: false
    metrics:
      table: custom_metrics
    credentials:
      impersonate_service_account: writer@my-prod-project.iam.gserviceaccount.com
      impersonate_delegates:
        - hop1@my-prod-project.iam.gserviceaccount.com
      quota_project: billing-proj
      universe_domain: googleapis.com
      sts_audience: //iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/p/providers/k
    endpoint:
      url: http://127.0.0.1:19999
      insecure: true
      without_authentication: true
    write:
      stream_pool_size: 4
    redaction:
      enabled: true
      blocked_keys:
        - x-secret
        - x-token
      disable_default_keys: true
      blocked_value_patterns:
        - 'tok-[0-9]+'
      mask_replacement: "<SCRUBBED>"
      redact_log_body: true
    limits:
      max_attribute_count: 64
      max_event_count: 32
      max_link_count: 16
      max_nesting_depth: 8
      max_collection_size: 128
      max_attribute_key_bytes: 256
      max_value_bytes: 4096
`
	path := filepath.Join(t.TempDir(), "collector.yaml")
	if err := os.WriteFile(path, []byte(yamlCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	loaded, err := LoadCollectorConfig(path, "")
	if err != nil {
		t.Fatalf("LoadCollectorConfig: %v", err)
	}
	if loaded.ExporterID != "bigquery/prod" {
		t.Errorf("ExporterID = %q, want bigquery/prod", loaded.ExporterID)
	}
	exp := loaded.Exporter
	if exp.Project != "my-prod-project" || exp.Dataset != "prod_otel" {
		t.Errorf("project/dataset = %q/%q", exp.Project, exp.Dataset)
	}
	if exp.Traces.Table != "custom_spans" || exp.Logs.Table != "custom_logs" || exp.Metrics.Table != "custom_metrics" {
		t.Errorf("tables = %q/%q/%q", exp.Traces.Table, exp.Logs.Table, exp.Metrics.Table)
	}
	if exp.Logs.LogNameAttribute != "app.log_name" || exp.Logs.InsertIDAttribute != "app.insert_id" || exp.Logs.SynthesizeInsertID {
		t.Errorf("logs = %+v", exp.Logs)
	}
	if exp.Credentials.ImpersonateServiceAccount != "writer@my-prod-project.iam.gserviceaccount.com" ||
		!slices.Equal(exp.Credentials.ImpersonateDelegates, []string{"hop1@my-prod-project.iam.gserviceaccount.com"}) ||
		exp.Credentials.QuotaProject != "billing-proj" ||
		exp.Credentials.UniverseDomain != "googleapis.com" ||
		exp.Credentials.STSAudience == "" {
		t.Errorf("credentials = %+v", exp.Credentials)
	}
	if exp.Endpoint.URL != "http://127.0.0.1:19999" || !exp.Endpoint.Insecure || !exp.Endpoint.WithoutAuthentication {
		t.Errorf("endpoint = %+v", exp.Endpoint)
	}
	if exp.Write.StreamPoolSize != 4 {
		t.Errorf("write.stream_pool_size = %d, want 4", exp.Write.StreamPoolSize)
	}
	if !exp.Redaction.Enabled || !exp.Redaction.DisableDefaultKeys || !exp.Redaction.RedactLogBody ||
		exp.Redaction.MaskReplacement != "<SCRUBBED>" ||
		!slices.Equal(exp.Redaction.BlockedKeys, []string{"x-secret", "x-token"}) ||
		!slices.Equal(exp.Redaction.BlockedValuePatterns, []string{"tok-[0-9]+"}) {
		t.Errorf("redaction = %+v", exp.Redaction)
	}
	if exp.Limits.MaxAttributeCount != 64 || exp.Limits.MaxValueBytes != 4096 || exp.Limits.MaxNestingDepth != 8 {
		t.Errorf("limits = %+v", exp.Limits)
	}
}

func TestLoadCollectorConfigMultiExporterAndSelection(t *testing.T) {
	yamlCfg := `
exporters:
  bigquery/prod:
    project: proj-prod
    dataset: ds_prod
  bigquery/staging:
    project: proj-staging
    dataset: ds_staging
`
	// Without -exporter, must fail listing both exporters.
	if _, err := LoadCollectorConfigReader(strings.NewReader(yamlCfg), "test.yaml", ""); err == nil {
		t.Fatalf("expected error with multiple bigquery exporters and empty exporterID")
	} else if !strings.Contains(err.Error(), "bigquery/prod") || !strings.Contains(err.Error(), "bigquery/staging") {
		t.Errorf("error = %q, want both exporter IDs listed", err)
	}

	// Selecting bigquery/staging succeeds.
	loaded, err := LoadCollectorConfigReader(strings.NewReader(yamlCfg), "test.yaml", "bigquery/staging")
	if err != nil {
		t.Fatalf("LoadCollectorConfigReader(bigquery/staging): %v", err)
	}
	if loaded.ExporterID != "bigquery/staging" || loaded.Exporter.Project != "proj-staging" {
		t.Errorf("got %q / %q", loaded.ExporterID, loaded.Exporter.Project)
	}

	// Unknown exporter ID fails cleanly.
	if _, err := LoadCollectorConfigReader(strings.NewReader(yamlCfg), "test.yaml", "bigquery/missing"); err == nil {
		t.Fatalf("expected error for missing exporter")
	}

	// Invalid component IDs rejected.
	for _, badID := range []string{"otlp", "bigquery/", "bigquery/a/b", "bigquery/has space"} {
		if _, err := LoadCollectorConfigReader(strings.NewReader(yamlCfg), "test.yaml", badID); err == nil {
			t.Errorf("exporterID %q: expected error, got nil", badID)
		}
	}
}

func TestLoadCollectorConfigEnvExpansionAndSecurity(t *testing.T) {
	t.Setenv("TEST_BQ_PROJECT", "123456") // numeric string must stay string for project
	t.Setenv("TEST_BQ_DATASET", "otel_env")
	t.Setenv("TEST_BQ_REDACT", "true")
	t.Setenv("TEST_BQ_SYNTH", "false")
	t.Setenv("TEST_BQ_MAX_VAL", "2048")
	t.Setenv("TEST_BQ_MASK", "lit$$dollar")

	yamlCfg := `
exporters:
  bigquery:
    project: ${env:TEST_BQ_PROJECT}
    dataset: ${TEST_BQ_DATASET}
    traces:
      table: ${env:TEST_UNSET_WITH_DEFAULT:-spans_fallback}
    logs:
      synthesize_insert_id: ${env:TEST_BQ_SYNTH}
    redaction:
      enabled: ${env:TEST_BQ_REDACT}
      mask_replacement: "${env:TEST_BQ_MASK} $$keep"
    limits:
      max_value_bytes: ${env:TEST_BQ_MAX_VAL}
`
	loaded, err := LoadCollectorConfigReader(strings.NewReader(yamlCfg), "env.yaml", "")
	if err != nil {
		t.Fatalf("LoadCollectorConfigReader: %v", err)
	}
	exp := loaded.Exporter
	if exp.Project != "123456" {
		t.Errorf("project = %q, want 123456", exp.Project)
	}
	if exp.Dataset != "otel_env" {
		t.Errorf("dataset = %q, want otel_env", exp.Dataset)
	}
	if exp.Traces.Table != "spans_fallback" {
		t.Errorf("traces.table = %q, want spans_fallback", exp.Traces.Table)
	}
	if exp.Logs.SynthesizeInsertID {
		t.Errorf("logs.synthesize_insert_id = true, want false")
	}
	if !exp.Redaction.Enabled {
		t.Errorf("redaction.enabled = false, want true")
	}
	if exp.Redaction.MaskReplacement != "lit$$dollar $keep" {
		t.Errorf("redaction.mask_replacement = %q, want %q", exp.Redaction.MaskReplacement, "lit$$dollar $keep")
	}
	if exp.Limits.MaxValueBytes != 2048 {
		t.Errorf("limits.max_value_bytes = %d, want 2048", exp.Limits.MaxValueBytes)
	}

	// Unset env var without default must error naming only the var name.
	unsetYAML := "exporters:\n  bigquery:\n    project: ${env:DEFINITELY_UNSET_BQ_VAR_XYZ}\n    dataset: otel\n"
	if _, err := LoadCollectorConfigReader(strings.NewReader(unsetYAML), "unset.yaml", ""); err == nil {
		t.Fatalf("expected error on unset env var")
	} else if !strings.Contains(err.Error(), "DEFINITELY_UNSET_BQ_VAR_XYZ") {
		t.Errorf("error %q should name unset env var", err)
	}

	// Match Collector confmap: ${env:VAR:-default} applies default ONLY when
	// VAR is unset; a set-but-empty value resolves to "".
	t.Setenv("TEST_EMPTY_ENV_VAR", "")
	emptyDefaultYAML := `
exporters:
  bigquery:
    project: ${env:TEST_EMPTY_ENV_VAR:-empty-fallback-proj}
    dataset: otel_ds
`
	loadedEmpty, err := LoadCollectorConfigReader(strings.NewReader(emptyDefaultYAML), "empty-default.yaml", "")
	if err != nil {
		t.Fatalf("empty env default: %v", err)
	}
	if loadedEmpty.Exporter.Project != "" {
		t.Errorf("project = %q, want empty string when env var is set to empty string", loadedEmpty.Exporter.Project)
	}

	// Non-env provider must error without echoing the opaque secret/path.
	const secretToken = "super-secret-path-token-9999"
	providerYAML := "exporters:\n  bigquery:\n    project: my-proj\n    credentials:\n      json: ${secret:" + secretToken + "}\n"
	if _, err := LoadCollectorConfigReader(strings.NewReader(providerYAML), "prov.yaml", ""); err == nil {
		t.Fatalf("expected error on non-env provider")
	} else {
		if !strings.Contains(err.Error(), "secret") {
			t.Errorf("error %q should mention provider scheme", err)
		}
		if strings.Contains(err.Error(), secretToken) {
			t.Errorf("error %q leaked secret provider argument!", err)
		}
	}
}

func TestLoadCollectorConfigBoundedReadAndErrorRedaction(t *testing.T) {
	// Over 4 MiB rejected cleanly via both reader and file path.
	oversizedBytes := []byte(strings.Repeat("a", (4<<20)+10))
	if _, err := LoadCollectorConfigReader(strings.NewReader(string(oversizedBytes)), "/dev/stdin", ""); err == nil {
		t.Fatalf("expected error on > 4 MiB reader input")
	}
	oversizedFile := filepath.Join(t.TempDir(), "oversized.yaml")
	if err := os.WriteFile(oversizedFile, oversizedBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCollectorConfig(oversizedFile, ""); err == nil || !strings.Contains(err.Error(), "maximum size") {
		t.Fatalf("oversized file err = %v, want maximum size error", err)
	}

	// Secret value in malformed credentials.json decode error must never be echoed.
	const secretKey = "PRIVATE_KEY_DO_NOT_LEAK_ABC123"
	badTypeYAML := `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    credentials:
      json:
        nested_wrong_type: "` + secretKey + `"
`
	if _, err := LoadCollectorConfigReader(strings.NewReader(badTypeYAML), "bad.yaml", ""); err == nil {
		t.Fatalf("expected decode error for map assigned to credentials.json")
	} else if strings.Contains(err.Error(), secretKey) {
		t.Errorf("decode error leaked secret value: %q", err)
	}
}

func TestLoadCollectorConfigAliasCycleAndBillionLaughsRejected(t *testing.T) {
	// Circular self-alias must fail cleanly without stack overflow.
	cyclicYAML := `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    redaction:
      enabled: true
      blocked_keys: &x [a, *x]
`
	if _, err := LoadCollectorConfigReader(strings.NewReader(cyclicYAML), "cyclic.yaml", ""); err == nil {
		t.Fatalf("expected error for circular YAML alias")
	} else if !strings.Contains(strings.ToLower(err.Error()), "circular") {
		t.Errorf("circular alias error = %q, want mention of circular alias", err)
	}

	// Exponential billion-laughs alias chain must fail within node budget.
	billionLaughsYAML := `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    redaction:
      enabled: true
      blocked_keys:
        - &a0 ["k", "k", "k", "k", "k", "k", "k", "k", "k", "k"]
        - &a1 [*a0, *a0, *a0, *a0, *a0, *a0, *a0, *a0, *a0, *a0]
        - &a2 [*a1, *a1, *a1, *a1, *a1, *a1, *a1, *a1, *a1, *a1]
        - &a3 [*a2, *a2, *a2, *a2, *a2, *a2, *a2, *a2, *a2, *a2]
        - &a4 [*a3, *a3, *a3, *a3, *a3, *a3, *a3, *a3, *a3, *a3]
        - &a5 [*a4, *a4, *a4, *a4, *a4, *a4, *a4, *a4, *a4, *a4]
`
	if _, err := LoadCollectorConfigReader(strings.NewReader(billionLaughsYAML), "bomb.yaml", ""); err == nil {
		t.Fatalf("expected error for billion-laughs alias expansion")
	} else if !strings.Contains(err.Error(), "node limit") {
		t.Errorf("billion-laughs error = %q, want node limit error", err)
	}
}

func TestLoadCollectorConfigDuplicateKeysAndInt64Coercion(t *testing.T) {
	// Duplicate keys inside the exporter block must be rejected.
	dupKeyYAML := `
exporters:
  bigquery:
    project: proj-one
    project: proj-two
    dataset: my_ds
`
	if _, err := LoadCollectorConfigReader(strings.NewReader(dupKeyYAML), "dup.yaml", ""); err == nil {
		t.Fatalf("expected error on duplicate key in exporter block")
	} else if !strings.Contains(err.Error(), "duplicate key") {
		t.Errorf("duplicate key error = %q, want duplicate key", err)
	}

	nestedDupYAML := `
exporters:
  bigquery:
    project: proj-one
    dataset: my_ds
    redaction:
      enabled: true
      enabled: false
`
	if _, err := LoadCollectorConfigReader(strings.NewReader(nestedDupYAML), "dup-nested.yaml", ""); err == nil {
		t.Fatalf("expected error on duplicate nested key in exporter block")
	} else if !strings.Contains(err.Error(), "duplicate key") {
		t.Errorf("nested duplicate key error = %q, want duplicate key", err)
	}

	// coerceExpandedForType must preserve full 64-bit int64 without int narrowing.
	got, err := coerceExpandedForType(expandedString("9000000000"), reflect.TypeFor[int64](), "test.int64")
	if err != nil {
		t.Fatalf("coerceExpandedForType(int64): %v", err)
	}
	v, ok := got.(int64)
	if !ok || v != 9000000000 {
		t.Errorf("coerceExpandedForType(int64) = %T(%v), want int64(9000000000)", got, got)
	}
}

type staticConfmapProvider struct {
	scheme   string
	retrieve func(opaque string) (*confmap.Retrieved, error)
}

func (p staticConfmapProvider) Scheme() string { return p.scheme }

func (p staticConfmapProvider) Shutdown(context.Context) error { return nil }

func (p staticConfmapProvider) Retrieve(_ context.Context, uri string, _ confmap.WatcherFunc) (*confmap.Retrieved, error) {
	_, opaque, _ := strings.Cut(uri, ":")
	return p.retrieve(opaque)
}

func resolveWithLiveConfmap(t *testing.T, cfgYAML string, env map[string]string) (string, error) {
	t.Helper()
	resolver, err := confmap.NewResolver(confmap.ResolverSettings{
		URIs:          []string{"yaml:config"},
		DefaultScheme: "env",
		ProviderFactories: []confmap.ProviderFactory{
			confmap.NewProviderFactory(func(confmap.ProviderSettings) confmap.Provider {
				return staticConfmapProvider{
					scheme: "yaml",
					retrieve: func(string) (*confmap.Retrieved, error) {
						return confmap.NewRetrievedFromYAML([]byte(cfgYAML))
					},
				}
			}),
			confmap.NewProviderFactory(func(confmap.ProviderSettings) confmap.Provider {
				return staticConfmapProvider{
					scheme: "env",
					retrieve: func(opaque string) (*confmap.Retrieved, error) {
						name, fallback, hasFallback := strings.Cut(opaque, ":-")
						if v, exists := env[name]; exists {
							return confmap.NewRetrievedFromYAML([]byte(v))
						}
						if hasFallback {
							return confmap.NewRetrievedFromYAML([]byte(fallback))
						}
						return confmap.NewRetrieved(nil)
					},
				}
			}),
		},
	})
	if err != nil {
		return "", err
	}
	resolved, err := resolver.Resolve(context.Background())
	if err != nil {
		return "", err
	}
	got, _ := resolved.Get("exporters::bigquery::traces::table").(string)
	return got, nil
}

// TestCollectorConfigExpansionMatchesConfmap runs LoadCollectorConfigReader
// side-by-side against go.opentelemetry.io/collector/confmap.Resolver to pin
// parity on ${env:NAME}, ${env:NAME:-default}, ${NAME}, set-but-empty defaults,
// $$ escaping, and scheme-less ${NAME:-default} rejection.
func TestCollectorConfigExpansionMatchesConfmap(t *testing.T) {
	env := map[string]string{
		"TEST_CM_A":         "alpha",
		"TEST_CM_B":         "beta",
		"TEST_CM_FOO":       "bar",
		"TEST_CM_BAR":       "secret",
		"TEST_CM_FOO_REF":   "{env:TEST_CM_BAR}",
		"TEST_CM_NAME_OF_A": "TEST_CM_A",
		"TEST_CM_EMPTY":     "",
	}
	for k, v := range env {
		t.Setenv(k, v)
	}

	inputs := []string{
		"plain",
		"${env:TEST_CM_A}",
		"${TEST_CM_A}",
		"cost$$",
		"$${env:TEST_CM_A}",
		"$$${env:TEST_CM_A}",
		"$$$${env:TEST_CM_A}",
		"$$${env:TEST_CM_FOO_REF}",
		"${env:${env:TEST_CM_NAME_OF_A}}",
		"${env:TEST_CM_UNSET:-fallback}",
		"${env:TEST_CM_UNSET:-}",
		"${env:TEST_CM_UNSET:-a:-b}",
		"${env:TEST_CM_A:-fallback}",
		"${env:TEST_CM_EMPTY:-fallback}",
		"${env:TEST_CM_A",
		"$A and $B",
		"} ${env:TEST_CM_A}",
	}
	for _, value := range inputs {
		t.Run(value, func(t *testing.T) {
			cfgYAML := "exporters:\n  bigquery:\n    project: my-proj\n    dataset: my_ds\n    traces:\n      table: '" + value + "'\n"
			loaded, err := LoadCollectorConfigReader(strings.NewReader(cfgYAML), "parity.yaml", "")
			if err != nil {
				t.Fatalf("LoadCollectorConfigReader(%q): %v", value, err)
			}
			want, err := resolveWithLiveConfmap(t, cfgYAML, env)
			if err != nil {
				t.Fatalf("confmap.Resolve(%q): %v", value, err)
			}
			if got := loaded.Exporter.Traces.Table; got != want {
				t.Errorf("expand(%q) = %q, Collector confmap resolved %q", value, got, want)
			}
		})
	}

	// Scheme-less ${NAME:-default} must be rejected just as in Collector confmap.
	for _, badExpr := range []string{"${TEST_CM_A:-fallback}", "${TEST_CM_UNSET:-fallback}", "${FOO:-fallback}"} {
		t.Run("reject_schemeless_"+badExpr, func(t *testing.T) {
			cfgYAML := "exporters:\n  bigquery:\n    project: my-proj\n    dataset: my_ds\n    traces:\n      table: '" + badExpr + "'\n"
			if _, err := LoadCollectorConfigReader(strings.NewReader(cfgYAML), "schemeless.yaml", ""); err == nil {
				t.Errorf("LoadCollectorConfigReader(%q): expected error, got nil", badExpr)
			}
			if _, err := resolveWithLiveConfmap(t, cfgYAML, env); err == nil {
				t.Errorf("confmap.Resolve(%q): expected error, got nil", badExpr)
			}
		})
	}
}

func TestCollectorConfigNestedBracesAndEscapedFallbacks(t *testing.T) {
	t.Run("env-injected closing brace in nested fallback does not corrupt outer expression", func(t *testing.T) {
		t.Setenv("PROBE_OUTER", "override")
		t.Setenv("PROBE_INNER", "foo}bar")
		cfgYAML := `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    traces:
      table: "${env:PROBE_OUTER:-${env:PROBE_INNER}}"
`
		loaded, err := LoadCollectorConfigReader(strings.NewReader(cfgYAML), "repro1.yaml", "")
		if err != nil {
			t.Fatalf("LoadCollectorConfigReader: %v", err)
		}
		if got := loaded.Exporter.Traces.Table; got != "override" {
			t.Errorf("table = %q, want %q", got, "override")
		}
	})

	t.Run("unset outer with env-injected closing brace in nested fallback preserves inner value verbatim", func(t *testing.T) {
		t.Setenv("PROBE_INNER", "foo}bar")
		cfgYAML := `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    traces:
      table: "${env:PROBE_OUTER_UNSET:-${env:PROBE_INNER}}"
`
		loaded, err := LoadCollectorConfigReader(strings.NewReader(cfgYAML), "repro1-unset.yaml", "")
		if err != nil {
			t.Fatalf("LoadCollectorConfigReader: %v", err)
		}
		if got := loaded.Exporter.Traces.Table; got != "foo}bar" {
			t.Errorf("table = %q, want %q", got, "foo}bar")
		}
	})

	t.Run("escaped inner reference inside fallback does not corrupt outer expression", func(t *testing.T) {
		t.Setenv("PROBE_OUTER", "override")
		t.Setenv("B", "should-not-expand")
		cfgYAML := `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    traces:
      table: "${env:PROBE_OUTER:-pre$${B}post}"
`
		loaded, err := LoadCollectorConfigReader(strings.NewReader(cfgYAML), "repro2.yaml", "")
		if err != nil {
			t.Fatalf("LoadCollectorConfigReader: %v", err)
		}
		if got := loaded.Exporter.Traces.Table; got != "override" {
			t.Errorf("table = %q, want %q", got, "override")
		}
	})

	t.Run("unset outer with escaped inner reference in fallback unescapes template $$ cleanly", func(t *testing.T) {
		t.Setenv("B", "should-not-expand")
		cfgYAML := `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    traces:
      table: "${env:PROBE_OUTER_UNSET:-pre$${B}post}"
`
		loaded, err := LoadCollectorConfigReader(strings.NewReader(cfgYAML), "repro2-unset.yaml", "")
		if err != nil {
			t.Fatalf("LoadCollectorConfigReader: %v", err)
		}
		if got := loaded.Exporter.Traces.Table; got != "pre${B}post" {
			t.Errorf("table = %q, want %q", got, "pre${B}post")
		}
	})

	t.Run("env values are neither re-expanded nor dollar-unescaped", func(t *testing.T) {
		t.Setenv("TEST_CHAIN_A", "${env:TEST_TARGET}")
		t.Setenv("TEST_TARGET", "leaked")
		t.Setenv("TEST_TRAILING", "foo$")
		t.Setenv("TEST_DOLLARS", "a$$b")
		cfgYAML := `
exporters:
  bigquery:
    project: "${env:TEST_CHAIN_A}"
    dataset: "${env:TEST_TRAILING}{env:TEST_TARGET}"
    traces:
      table: "${env:TEST_DOLLARS}"
`
		loaded, err := LoadCollectorConfigReader(strings.NewReader(cfgYAML), "verbatim.yaml", "")
		if err != nil {
			t.Fatalf("LoadCollectorConfigReader: %v", err)
		}
		if loaded.Exporter.Project != "${env:TEST_TARGET}" {
			t.Errorf("project = %q, want verbatim ${env:TEST_TARGET}", loaded.Exporter.Project)
		}
		if loaded.Exporter.Dataset != "foo${env:TEST_TARGET}" {
			t.Errorf("dataset = %q, want foo${env:TEST_TARGET}", loaded.Exporter.Dataset)
		}
		if loaded.Exporter.Traces.Table != "a$$b" {
			t.Errorf("table = %q, want a$$b", loaded.Exporter.Traces.Table)
		}
	})

	t.Run("escaped sibling stays literal when identical unescaped ref appears in same scalar", func(t *testing.T) {
		t.Setenv("TEST_SIB_A", "alpha")
		t.Setenv("TEST_SIB_REF", "{env:TEST_SIB_SECRET}")
		t.Setenv("TEST_SIB_SECRET", "leaked")
		cfgYAML := `
exporters:
  bigquery:
    project: "$${env:TEST_SIB_A} ${env:TEST_SIB_A}"
    dataset: "${env:TEST_SIB_A}_$${env:TEST_SIB_A}"
    traces:
      table: "$${env:TEST_SIB_REF}_${env:TEST_SIB_REF}"
`
		loaded, err := LoadCollectorConfigReader(strings.NewReader(cfgYAML), "sibling.yaml", "")
		if err != nil {
			t.Fatalf("LoadCollectorConfigReader: %v", err)
		}
		if loaded.Exporter.Project != "${env:TEST_SIB_A} alpha" {
			t.Errorf("project = %q, want %q", loaded.Exporter.Project, "${env:TEST_SIB_A} alpha")
		}
		if loaded.Exporter.Dataset != "alpha_${env:TEST_SIB_A}" {
			t.Errorf("dataset = %q, want %q", loaded.Exporter.Dataset, "alpha_${env:TEST_SIB_A}")
		}
		if loaded.Exporter.Traces.Table != "${env:TEST_SIB_REF}_{env:TEST_SIB_SECRET}" {
			t.Errorf("table = %q, want %q", loaded.Exporter.Traces.Table, "${env:TEST_SIB_REF}_{env:TEST_SIB_SECRET}")
		}
	})

	t.Run("overlong unknown provider scheme is not echoed", func(t *testing.T) {
		longScheme := strings.Repeat("s", 48)
		cfgYAML := "exporters:\n  bigquery:\n    project: my-proj\n    dataset: my_ds\n    traces:\n      table: '${" + longScheme + ":secret-opaque}'\n"
		_, err := LoadCollectorConfigReader(strings.NewReader(cfgYAML), "long-scheme.yaml", "")
		if err == nil {
			t.Fatalf("expected error for overlong provider scheme")
		}
		if strings.Contains(err.Error(), longScheme) || strings.Contains(err.Error(), "secret-opaque") {
			t.Errorf("error leaked overlong scheme or opaque value: %q", err)
		}
	})
}

func resolveExporterWithLiveConfmap(t *testing.T, cfgYAML string, env map[string]string) (*bigqueryexporter.Config, error) {
	t.Helper()
	resolver, err := confmap.NewResolver(confmap.ResolverSettings{
		URIs:          []string{"yaml:config"},
		DefaultScheme: "env",
		ProviderFactories: []confmap.ProviderFactory{
			confmap.NewProviderFactory(func(confmap.ProviderSettings) confmap.Provider {
				return staticConfmapProvider{
					scheme: "yaml",
					retrieve: func(string) (*confmap.Retrieved, error) {
						return confmap.NewRetrievedFromYAML([]byte(cfgYAML))
					},
				}
			}),
			confmap.NewProviderFactory(func(confmap.ProviderSettings) confmap.Provider {
				return staticConfmapProvider{
					scheme: "env",
					retrieve: func(opaque string) (*confmap.Retrieved, error) {
						name, fallback, hasFallback := strings.Cut(opaque, ":-")
						if v, exists := env[name]; exists {
							return confmap.NewRetrievedFromYAML([]byte(v))
						}
						if hasFallback {
							return confmap.NewRetrievedFromYAML([]byte(fallback))
						}
						return confmap.NewRetrieved(nil)
					},
				}
			}),
		},
	})
	if err != nil {
		return nil, err
	}
	resolved, err := resolver.Resolve(context.Background())
	if err != nil {
		return nil, err
	}
	sub, err := resolved.Sub("exporters::bigquery")
	if err != nil {
		return nil, err
	}
	expCfg, ok := bigqueryexporter.NewFactory().CreateDefaultConfig().(*bigqueryexporter.Config)
	if !ok {
		t.Fatal("unexpected default config type")
	}
	if err := sub.Unmarshal(expCfg); err != nil {
		return nil, err
	}
	return expCfg, nil
}

func TestCollectorConfigEnvYAMLStructuredAndTypedParity(t *testing.T) {
	t.Run("flow and block YAML lists for redaction blocked_keys and blocked_value_patterns match confmap", func(t *testing.T) {
		cases := []struct {
			name         string
			blockedKeys  string
			valuePats    string
			wantKeys     []string
			wantPatterns []string
		}{
			{
				name:         "flow lists",
				blockedKeys:  `[x-session, x-tenant-key]`,
				valuePats:    `["tok-[0-9]{1,4}", "key-[a-z]{2,5}"]`,
				wantKeys:     []string{"x-session", "x-tenant-key"},
				wantPatterns: []string{"tok-[0-9]{1,4}", "key-[a-z]{2,5}"},
			},
			{
				name:         "block lists",
				blockedKeys:  "- x-session\n- x-tenant-key",
				valuePats:    "- 'tok-[0-9]{1,4}'\n- 'key-[a-z]{2,5}'",
				wantKeys:     []string{"x-session", "x-tenant-key"},
				wantPatterns: []string{"tok-[0-9]{1,4}", "key-[a-z]{2,5}"},
			},
			{
				name:         "empty flow list",
				blockedKeys:  `[]`,
				valuePats:    `[]`,
				wantKeys:     []string{},
				wantPatterns: []string{},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				env := map[string]string{
					"TEST_BLOCKED_KEYS": tc.blockedKeys,
					"TEST_VALUE_PATS":   tc.valuePats,
					"TEST_LABELS":       "env: prod\nteam: data",
					"TEST_INSECURE":     "true",
					"TEST_PROJECT":      "0012345",
				}
				for k, v := range env {
					t.Setenv(k, v)
				}
				cfgYAML := `
exporters:
  bigquery:
    project: "${env:TEST_PROJECT}"
    dataset: my_ds
    labels: "${env:TEST_LABELS}"
    endpoint:
      insecure: "${env:TEST_INSECURE}"
    redaction:
      enabled: true
      blocked_keys: "${env:TEST_BLOCKED_KEYS}"
      blocked_value_patterns: "${env:TEST_VALUE_PATS}"
`
				loaded, err := LoadCollectorConfigReader(strings.NewReader(cfgYAML), "lists.yaml", "")
				if err != nil {
					t.Fatalf("LoadCollectorConfigReader: %v", err)
				}
				wantCfg, err := resolveExporterWithLiveConfmap(t, cfgYAML, env)
				if err != nil {
					t.Fatalf("resolveExporterWithLiveConfmap: %v", err)
				}
				if !slices.Equal(loaded.Exporter.Redaction.BlockedKeys, tc.wantKeys) {
					t.Errorf("blocked_keys = %q, want %q", loaded.Exporter.Redaction.BlockedKeys, tc.wantKeys)
				}
				if !slices.Equal(loaded.Exporter.Redaction.BlockedKeys, wantCfg.Redaction.BlockedKeys) {
					t.Errorf("blocked_keys = %q, confmap resolved %q", loaded.Exporter.Redaction.BlockedKeys, wantCfg.Redaction.BlockedKeys)
				}
				if !slices.Equal(loaded.Exporter.Redaction.BlockedValuePatterns, tc.wantPatterns) {
					t.Errorf("blocked_value_patterns = %q, want %q", loaded.Exporter.Redaction.BlockedValuePatterns, tc.wantPatterns)
				}
				if !slices.Equal(loaded.Exporter.Redaction.BlockedValuePatterns, wantCfg.Redaction.BlockedValuePatterns) {
					t.Errorf("blocked_value_patterns = %q, confmap resolved %q", loaded.Exporter.Redaction.BlockedValuePatterns, wantCfg.Redaction.BlockedValuePatterns)
				}
				if loaded.Exporter.Labels != nil {
					t.Errorf("unused labels field should not be decoded, got %#v", loaded.Exporter.Labels)
				}
				coercedLabels, err := coerceExpandedForType(expandedString(env["TEST_LABELS"]), reflect.TypeFor[map[string]string](), "bigquery.labels")
				if err != nil {
					t.Fatalf("coerceExpandedForType(map[string]string): %v", err)
				}
				if !reflect.DeepEqual(coercedLabels, map[string]any{"env": "prod", "team": "data"}) {
					t.Errorf("coercedLabels = %#v, want env=prod team=data", coercedLabels)
				}
				if loaded.Exporter.Endpoint.Insecure != wantCfg.Endpoint.Insecure || !loaded.Exporter.Endpoint.Insecure {
					t.Errorf("endpoint.insecure = %v, confmap resolved %v", loaded.Exporter.Endpoint.Insecure, wantCfg.Endpoint.Insecure)
				}
				if loaded.Exporter.Project != "0012345" || loaded.Exporter.Project != wantCfg.Project {
					t.Errorf("project = %q, confmap resolved %q (want verbatim 0012345)", loaded.Exporter.Project, wantCfg.Project)
				}
			})
		}
	})

	t.Run("strict YAML 1.2 bool coercion rejects 1, 0, t, T, yes matching confmap", func(t *testing.T) {
		for _, badBool := range []string{"1", "0", "t", "T", "yes"} {
			t.Run("bool_"+badBool, func(t *testing.T) {
				env := map[string]string{"TEST_BAD_BOOL": badBool}
				t.Setenv("TEST_BAD_BOOL", badBool)
				cfgYAML := `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    endpoint:
      insecure: "${env:TEST_BAD_BOOL}"
`
				if _, err := LoadCollectorConfigReader(strings.NewReader(cfgYAML), "bad-bool.yaml", ""); err == nil {
					t.Errorf("LoadCollectorConfigReader accepted %q for bool field, want error", badBool)
				}
				if _, err := resolveExporterWithLiveConfmap(t, cfgYAML, env); err == nil {
					t.Errorf("confmap accepted %q for bool field, expected rejection for parity", badBool)
				}
			})
		}
	})

	t.Run("YAML-incompatible types and malformed YAML in env fail closed without echoing secret", func(t *testing.T) {
		const secret = "SECRET_ENV_VALUE_999"
		badCases := []struct {
			name string
			val  string
		}{
			{name: "map assigned to blocked_keys", val: "{key: " + secret + "}"},
			{name: "int assigned to blocked_keys", val: "12345"},
			{name: "unclosed flow list", val: "[x-session, " + secret},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("TEST_BAD_LIST", tc.val)
				cfgYAML := `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    redaction:
      enabled: true
      blocked_keys: "${env:TEST_BAD_LIST}"
`
				_, err := LoadCollectorConfigReader(strings.NewReader(cfgYAML), "bad-list.yaml", "")
				if err == nil {
					t.Fatalf("expected error for %s, got nil", tc.name)
				}
				if strings.Contains(err.Error(), secret) {
					t.Errorf("error leaked secret env value: %q", err)
				}
			})
		}
	})

	t.Run("whole-struct YAML block in env expands into redaction config", func(t *testing.T) {
		env := map[string]string{
			"TEST_REDACT_BLOCK": "enabled: true\nblocked_keys:\n  - x-session\nmask_replacement: '<ENV_MASK>'",
		}
		t.Setenv("TEST_REDACT_BLOCK", env["TEST_REDACT_BLOCK"])
		cfgYAML := `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    redaction: "${env:TEST_REDACT_BLOCK}"
`
		loaded, err := LoadCollectorConfigReader(strings.NewReader(cfgYAML), "struct-env.yaml", "")
		if err != nil {
			t.Fatalf("LoadCollectorConfigReader: %v", err)
		}
		wantCfg, err := resolveExporterWithLiveConfmap(t, cfgYAML, env)
		if err != nil {
			t.Fatalf("resolveExporterWithLiveConfmap: %v", err)
		}
		if !loaded.Exporter.Redaction.Enabled ||
			!slices.Equal(loaded.Exporter.Redaction.BlockedKeys, []string{"x-session"}) ||
			loaded.Exporter.Redaction.MaskReplacement != "<ENV_MASK>" {
			t.Errorf("redaction = %+v, want enabled with [x-session] and <ENV_MASK>", loaded.Exporter.Redaction)
		}
		if !reflect.DeepEqual(loaded.Exporter.Redaction, wantCfg.Redaction) {
			t.Errorf("redaction = %+v, confmap resolved %+v", loaded.Exporter.Redaction, wantCfg.Redaction)
		}
	})
}

func TestSanitizeConfmapErrorStripsMultilineValues(t *testing.T) {
	t.Run("structured multi-error strips multiline values including star-prefixed secret lines", func(t *testing.T) {
		err1 := errors.New("error decoding 'credentials.json': expected type 'string', got unconvertible type 'map[string]interface {}', value: map[key:-----BEGIN PRIVATE KEY-----\n" +
			"SUPER_SECRET_PEM_LINE_2\n" +
			"  * api_key=SECRET_AFTER_BULLET\n" +
			"decoding failed: SECRET_AFTER_DECODING_FAILED\n" +
			"-----END PRIVATE KEY-----]")
		err2 := errors.New("error decoding 'dataset': expected type 'string', got unconvertible type 'int', value: 42")

		got := sanitizeConfmapError(errors.Join(err1, err2))
		if !strings.Contains(got, "error decoding 'credentials.json'") || !strings.Contains(got, "error decoding 'dataset'") {
			t.Errorf("sanitized error dropped expected field context:\n%s", got)
		}
		for _, secret := range []string{
			"BEGIN PRIVATE KEY",
			"SUPER_SECRET_PEM_LINE_2",
			"SECRET_AFTER_BULLET",
			"SECRET_AFTER_DECODING_FAILED",
			"END PRIVATE KEY",
			", value:",
			"42",
		} {
			if strings.Contains(got, secret) {
				t.Errorf("sanitized error leaked %q:\n%s", secret, got)
			}
		}
	})

	t.Run("flattened error drops everything after value with zero prefix-based resumption", func(t *testing.T) {
		raw := errors.New("error decoding 'credentials.json': expected type 'string', value: line1\n" +
			"  * api_key=MULTILINE_SECRET_BULLET\n" +
			"decoding failed: MULTILINE_SECRET_DECODING")
		got := sanitizeConfmapError(raw)
		if !strings.Contains(got, "error decoding 'credentials.json'") {
			t.Errorf("sanitized error dropped field name: %q", got)
		}
		for _, secret := range []string{"line1", "MULTILINE_SECRET_BULLET", "MULTILINE_SECRET_DECODING", ", value:"} {
			if strings.Contains(got, secret) {
				t.Errorf("flattened sanitized error leaked %q:\n%s", secret, got)
			}
		}
	})
}

func TestLoadCollectorConfigRealDecodeErrorsNeverLeakSecrets(t *testing.T) {
	const secretBullet = "API_KEY_BULLET_SECRET_777"
	const secretDur = "DURATION_TOKEN_SECRET_888"
	const secretBool = "BOOL_TOKEN_SECRET_999"
	const secretInt = "INT_TOKEN_SECRET_111"

	cfgYAML := "exporters:\n" +
		"  bigquery:\n" +
		"    project: my-proj\n" +
		"    dataset: my_ds\n" +
		"    endpoint:\n" +
		"      insecure: \"" + secretBool + "\\n  * api_key=" + secretBullet + "\"\n" +
		"    limits:\n" +
		"      max_value_bytes: \"" + secretInt + "\\n  * api_key=" + secretBullet + "\"\n" +
		"    credentials:\n" +
		"      json:\n" +
		"        nested: \"line1\\n  * api_key=" + secretBullet + "\"\n"

	_, err := LoadCollectorConfigReader(strings.NewReader(cfgYAML), "real-decode-secrets.yaml", "")
	if err == nil {
		t.Fatalf("expected decode error for invalid typed fields")
	}
	msg := err.Error()
	for _, secret := range []string{secretBullet, secretBool, secretInt} {
		if strings.Contains(msg, secret) {
			t.Errorf("real confmap decode error leaked %q:\n%s", secret, msg)
		}
	}
	// Field context should still be preserved for operators.
	for _, field := range []string{"endpoint.insecure", "limits.max_value_bytes", "credentials.json"} {
		if !strings.Contains(msg, field) {
			t.Errorf("real confmap decode error dropped field %q:\n%s", field, msg)
		}
	}

	// Verify real confmap/mapstructure duration-parse error redaction directly.
	var durTarget struct {
		Timeout time.Duration `mapstructure:"timeout"`
	}
	durErr := confmap.NewFromStringMap(map[string]any{
		"timeout": "bad " + secretDur + "\n  * api_key=" + secretBullet,
	}).Unmarshal(&durTarget)
	if durErr == nil {
		t.Fatalf("expected duration decode error")
	}
	sanitizedDur := sanitizeConfmapError(durErr)
	if !strings.Contains(sanitizedDur, "timeout") {
		t.Errorf("sanitized duration error dropped field name: %q", sanitizedDur)
	}
	for _, secret := range []string{secretDur, secretBullet} {
		if strings.Contains(sanitizedDur, secret) {
			t.Errorf("sanitized duration error leaked %q: %q", secret, sanitizedDur)
		}
	}
}

func TestLoadCollectorConfigYAMLAliasEnvRedactsSecret(t *testing.T) {
	const aliasSecret = "s3cr3t"
	t.Setenv("TEST_YAML_ALIAS_SECRET", "*"+aliasSecret)

	cases := []struct {
		name    string
		cfgYAML string
	}{
		{
			name: "list field redaction.blocked_keys",
			cfgYAML: `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    redaction:
      enabled: true
      blocked_keys: "${env:TEST_YAML_ALIAS_SECRET}"
`,
		},
		{
			name: "bool field endpoint.insecure",
			cfgYAML: `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    endpoint:
      insecure: "${env:TEST_YAML_ALIAS_SECRET}"
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadCollectorConfigReader(strings.NewReader(tc.cfgYAML), "alias-secret.yaml", "")
			if err == nil {
				t.Fatalf("expected error for unresolved YAML alias %q", "*"+aliasSecret)
			}
			if strings.Contains(err.Error(), aliasSecret) {
				t.Errorf("YAML alias error leaked secret anchor name %q: %q", aliasSecret, err)
			}
		})
	}
}

func unsetEnvForTest(t *testing.T, keys ...string) {
	t.Helper()
	for _, k := range keys {
		t.Setenv(k, "")
		if err := os.Unsetenv(k); err != nil {
			t.Fatalf("os.Unsetenv(%q): %v", k, err)
		}
	}
}

func TestLoadCollectorConfigSkipsUnusedSectionsAndProviders(t *testing.T) {
	unsetEnvForTest(t,
		"UNSET_LOCATION",
		"UNSET_KMS",
		"UNSET_LABEL",
		"UNSET_TIMEOUT",
		"UNSET_OFFLOAD_ENABLED",
		"UNSET_OFFLOAD_BUCKET",
		"UNSET_QUARANTINE_ENABLED",
		"UNSET_QUEUE_SIZE",
		"UNSET_RETRY_MAX",
		"UNSET_AUTO_CREATE",
		"UNSET_ADMIN_URL",
		"UNSET_MAX_REQ",
		"UNSET_TRACES_KMS",
		"UNSET_LOGS_TTL",
		"UNSET_METRICS_STALENESS",
	)

	cfgYAML := `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    location: "${env:UNSET_LOCATION}"
    kms_key_name: "${file:/nonexistent/kms-key}"
    labels:
      env: "${env:UNSET_LABEL}"
    timeout: "${env:UNSET_TIMEOUT}"
    auto_create:
      dataset: "${env:UNSET_AUTO_CREATE}"
      tables: "${file:/nonexistent/auto-create}"
    offload:
      enabled: "${env:UNSET_OFFLOAD_ENABLED}"
      bucket: "${env:UNSET_OFFLOAD_BUCKET}"
      authorizer: "${file:/nonexistent/offload-auth}"
    quarantine:
      enabled: "${env:UNSET_QUARANTINE_ENABLED}"
      table: "${file:/nonexistent/quarantine-table}"
    sending_queue:
      enabled: true
      queue_size: "${env:UNSET_QUEUE_SIZE}"
      storage: "${file:/nonexistent/storage-ext}"
    retry_on_failure:
      enabled: true
      max_elapsed_time: "${env:UNSET_RETRY_MAX}"
    traces:
      table: custom_spans
      kms_key_name: "${env:UNSET_TRACES_KMS}"
    logs:
      table: custom_logs
      partition_expiration_days: "${env:UNSET_LOGS_TTL}"
      synthesize_insert_id: false
    metrics:
      table: custom_metrics
      max_staleness: "${env:UNSET_METRICS_STALENESS}"
    endpoint:
      url: https://bigquerystorage.googleapis.com:443
      admin_url: "${env:UNSET_ADMIN_URL}"
    write:
      stream_pool_size: 4
      max_request_bytes: "${env:UNSET_MAX_REQ}"
      compression: "${file:/nonexistent/compression}"
`
	loaded, err := LoadCollectorConfigReader(strings.NewReader(cfgYAML), "unused-sections.yaml", "")
	if err != nil {
		t.Fatalf("LoadCollectorConfigReader failed on unused Collector sections: %v", err)
	}
	if loaded.Exporter.Project != "my-proj" || loaded.Exporter.Dataset != "my_ds" {
		t.Errorf("project/dataset = %q/%q, want my-proj/my_ds", loaded.Exporter.Project, loaded.Exporter.Dataset)
	}
	if loaded.Exporter.Traces.Table != "custom_spans" || loaded.Exporter.Logs.Table != "custom_logs" || loaded.Exporter.Metrics.Table != "custom_metrics" {
		t.Errorf("tables = %q/%q/%q", loaded.Exporter.Traces.Table, loaded.Exporter.Logs.Table, loaded.Exporter.Metrics.Table)
	}
	if loaded.Exporter.Logs.SynthesizeInsertID {
		t.Errorf("logs.synthesize_insert_id = true, want false")
	}
	if loaded.Exporter.Write.StreamPoolSize != 4 {
		t.Errorf("write.stream_pool_size = %d, want 4", loaded.Exporter.Write.StreamPoolSize)
	}
	if loaded.Exporter.Endpoint.URL != "https://bigquerystorage.googleapis.com:443" {
		t.Errorf("endpoint.url = %q", loaded.Exporter.Endpoint.URL)
	}
}

func TestLoadCollectorConfigWithOptionsScopedOverridesAndUnknownKeys(t *testing.T) {
	t.Run("every CLI-overridable field skips expansion when overridden and fails closed when not overridden", func(t *testing.T) {
		cases := []struct {
			name        string
			flagName    string
			yamlSnippet string
			unsetVar    string
		}{
			{
				name:        "project",
				flagName:    "project",
				yamlSnippet: "    project: \"${env:UNSET_OV_PROJECT}\"\n    dataset: my_ds\n",
				unsetVar:    "UNSET_OV_PROJECT",
			},
			{
				name:        "dataset",
				flagName:    "dataset",
				yamlSnippet: "    project: my-proj\n    dataset: \"${env:UNSET_OV_DATASET}\"\n",
				unsetVar:    "UNSET_OV_DATASET",
			},
			{
				name:        "traces.table",
				flagName:    "traces-table",
				yamlSnippet: "    project: my-proj\n    dataset: my_ds\n    traces:\n      table: \"${env:UNSET_OV_TRACES_TBL}\"\n",
				unsetVar:    "UNSET_OV_TRACES_TBL",
			},
			{
				name:        "logs.table",
				flagName:    "logs-table",
				yamlSnippet: "    project: my-proj\n    dataset: my_ds\n    logs:\n      table: \"${env:UNSET_OV_LOGS_TBL}\"\n",
				unsetVar:    "UNSET_OV_LOGS_TBL",
			},
			{
				name:        "logs.log_name_attribute",
				flagName:    "log-name-attribute",
				yamlSnippet: "    project: my-proj\n    dataset: my_ds\n    logs:\n      log_name_attribute: \"${env:UNSET_OV_LOG_NAME}\"\n",
				unsetVar:    "UNSET_OV_LOG_NAME",
			},
			{
				name:        "logs.insert_id_attribute",
				flagName:    "insert-id-attribute",
				yamlSnippet: "    project: my-proj\n    dataset: my_ds\n    logs:\n      insert_id_attribute: \"${env:UNSET_OV_INSERT_ID}\"\n",
				unsetVar:    "UNSET_OV_INSERT_ID",
			},
			{
				name:        "metrics.table",
				flagName:    "metrics-table",
				yamlSnippet: "    project: my-proj\n    dataset: my_ds\n    metrics:\n      table: \"${env:UNSET_OV_METRICS_TBL}\"\n",
				unsetVar:    "UNSET_OV_METRICS_TBL",
			},
			{
				name:        "write.stream_pool_size",
				flagName:    "stream-pool-size",
				yamlSnippet: "    project: my-proj\n    dataset: my_ds\n    write:\n      stream_pool_size: \"${env:UNSET_OV_POOL_SIZE}\"\n",
				unsetVar:    "UNSET_OV_POOL_SIZE",
			},
			{
				name:        "redaction.enabled",
				flagName:    "redact",
				yamlSnippet: "    project: my-proj\n    dataset: my_ds\n    redaction:\n      enabled: \"${env:UNSET_OV_REDACT_EN}\"\n",
				unsetVar:    "UNSET_OV_REDACT_EN",
			},
			{
				name:        "redaction.blocked_keys",
				flagName:    "redact-keys",
				yamlSnippet: "    project: my-proj\n    dataset: my_ds\n    redaction:\n      enabled: \"${env:UNSET_OV_REDACT_EN_IMP}\"\n      blocked_keys: \"${env:UNSET_OV_REDACT_KEYS}\"\n",
				unsetVar:    "UNSET_OV_REDACT_EN_IMP",
			},
			{
				name:        "redaction.disable_default_keys",
				flagName:    "redact-disable-default-keys",
				yamlSnippet: "    project: my-proj\n    dataset: my_ds\n    redaction:\n      enabled: true\n      disable_default_keys: \"${env:UNSET_OV_DISABLE_DEF}\"\n",
				unsetVar:    "UNSET_OV_DISABLE_DEF",
			},
			{
				name:        "redaction.blocked_value_patterns",
				flagName:    "redact-value-pattern",
				yamlSnippet: "    project: my-proj\n    dataset: my_ds\n    redaction:\n      enabled: true\n      blocked_value_patterns: \"${env:UNSET_OV_VAL_PATS}\"\n",
				unsetVar:    "UNSET_OV_VAL_PATS",
			},
			{
				name:        "redaction.mask_replacement",
				flagName:    "redact-mask-replacement",
				yamlSnippet: "    project: my-proj\n    dataset: my_ds\n    redaction:\n      enabled: true\n      mask_replacement: \"${env:UNSET_OV_MASK_REPL}\"\n",
				unsetVar:    "UNSET_OV_MASK_REPL",
			},
			{
				name:        "redaction.redact_log_body",
				flagName:    "redact-log-body",
				yamlSnippet: "    project: my-proj\n    dataset: my_ds\n    redaction:\n      enabled: true\n      redact_log_body: \"${env:UNSET_OV_LOG_BODY}\"\n",
				unsetVar:    "UNSET_OV_LOG_BODY",
			},
			{
				name:        "credentials.quota_project",
				flagName:    "quota-project",
				yamlSnippet: "    project: my-proj\n    dataset: my_ds\n    credentials:\n      quota_project: \"${env:UNSET_OV_QUOTA_PROJ}\"\n",
				unsetVar:    "UNSET_OV_QUOTA_PROJ",
			},
			{
				name:        "credentials.universe_domain",
				flagName:    "universe-domain",
				yamlSnippet: "    project: my-proj\n    dataset: my_ds\n    credentials:\n      universe_domain: \"${env:UNSET_OV_UNIV_DOM}\"\n",
				unsetVar:    "UNSET_OV_UNIV_DOM",
			},
			{
				name:        "credentials auth sources via credentials-file",
				flagName:    "credentials-file",
				yamlSnippet: "    project: my-proj\n    dataset: my_ds\n    credentials:\n      file: \"${file:/nonexistent/sa.json}\"\n      json: \"${env:UNSET_OV_CRED_JSON}\"\n      impersonate_service_account: \"${env:UNSET_OV_IMP_SA}\"\n      impersonate_delegates: \"${env:UNSET_OV_IMP_DEL}\"\n",
				unsetVar:    "unsupported config provider",
			},
			{
				name:        "credentials auth sources via impersonate-service-account",
				flagName:    "impersonate-service-account",
				yamlSnippet: "    project: my-proj\n    dataset: my_ds\n    credentials:\n      file: \"${env:UNSET_OV_CRED_FILE}\"\n      json: \"${env:UNSET_OV_CRED_JSON}\"\n      impersonate_service_account: \"${env:UNSET_OV_IMP_SA}\"\n      impersonate_delegates: \"${env:UNSET_OV_IMP_DEL}\"\n",
				unsetVar:    "UNSET_OV_CRED_FILE",
			},
			{
				name:        "endpoint via bigquery-endpoint",
				flagName:    "bigquery-endpoint",
				yamlSnippet: "    project: my-proj\n    dataset: my_ds\n    endpoint:\n      url: \"${env:UNSET_OV_EP_URL}\"\n      admin_url: \"${file:/nonexistent/admin}\"\n      insecure: \"${env:UNSET_OV_EP_INSEC}\"\n      without_authentication: \"${env:UNSET_OV_EP_NOAUTH}\"\n",
				unsetVar:    "UNSET_OV_EP_URL",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if !strings.Contains(tc.unsetVar, " ") {
					unsetEnvForTest(t, tc.unsetVar)
				}
				fullYAML := "exporters:\n  bigquery:\n" + tc.yamlSnippet

				// When overridden by CLI flag, loading succeeds without expanding the overridden field.
				if _, err := LoadCollectorConfigReaderWithOptions(
					strings.NewReader(fullYAML),
					"override.yaml",
					"",
					LoadCollectorConfigOptions{OverriddenFlags: map[string]bool{tc.flagName: true}},
				); err != nil {
					t.Fatalf("with -%s override, expected success, got: %v", tc.flagName, err)
				}

				// Without CLI override, loading must fail closed.
				_, err := LoadCollectorConfigReaderWithOptions(
					strings.NewReader(fullYAML),
					"no-override.yaml",
					"",
					LoadCollectorConfigOptions{},
				)
				if err == nil {
					t.Fatalf("without -%s override, expected fail-closed error, got nil", tc.flagName)
				}
				if !strings.Contains(err.Error(), tc.unsetVar) {
					t.Errorf("without -%s override, err = %q, want substring %q", tc.flagName, err, tc.unsetVar)
				}
			})
		}
	})

	t.Run("partial subtree override preserves sibling expansion and non-overridable fields fail closed", func(t *testing.T) {
		unsetEnvForTest(t, "UNSET_STS_AUD", "UNSET_LIMITS_DEPTH")
		t.Setenv("SET_QUOTA_PROJ", "billing-proj-1")
		cfgYAML := `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    credentials:
      file: "${file:/nonexistent/ignored-when-overridden}"
      quota_project: "${env:SET_QUOTA_PROJ}"
      sts_audience: "${env:UNSET_STS_AUD}"
`
		// Overriding credentials-file skips credentials.file, still expands quota_project, and fails closed on sts_audience.
		_, err := LoadCollectorConfigReaderWithOptions(
			strings.NewReader(cfgYAML),
			"partial-creds.yaml",
			"",
			LoadCollectorConfigOptions{OverriddenFlags: map[string]bool{"credentials-file": true}},
		)
		if err == nil || !strings.Contains(err.Error(), "UNSET_STS_AUD") {
			t.Fatalf("err = %v, want UNSET_STS_AUD error", err)
		}

		t.Setenv("UNSET_STS_AUD", "https://sts.partner.example")
		loaded, err := LoadCollectorConfigReaderWithOptions(
			strings.NewReader(cfgYAML),
			"partial-creds-ok.yaml",
			"",
			LoadCollectorConfigOptions{OverriddenFlags: map[string]bool{"credentials-file": true}},
		)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if loaded.Exporter.Credentials.QuotaProject != "billing-proj-1" ||
			loaded.Exporter.Credentials.STSAudience != "https://sts.partner.example" ||
			loaded.Exporter.Credentials.File != "" {
			t.Errorf("credentials = %+v", loaded.Exporter.Credentials)
		}

		// limits.* has no CLI flag override and must always fail closed on unset env.
		limitsYAML := "exporters:\n  bigquery:\n    project: my-proj\n    dataset: my_ds\n    limits:\n      max_nesting_depth: \"${env:UNSET_LIMITS_DEPTH}\"\n"
		if _, err := LoadCollectorConfigReader(strings.NewReader(limitsYAML), "limits.yaml", ""); err == nil || !strings.Contains(err.Error(), "UNSET_LIMITS_DEPTH") {
			t.Fatalf("limits unset env err = %v, want UNSET_LIMITS_DEPTH", err)
		}
	})

	t.Run("unknown typo keys are still rejected without expanding secrets", func(t *testing.T) {
		const secret = "UNKNOWN_KEY_SECRET_DO_NOT_LEAK"
		typoYAML := `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    projct_typo: "${file:/secret/` + secret + `}"
`
		_, err := LoadCollectorConfigReader(strings.NewReader(typoYAML), "typo.yaml", "")
		if err == nil {
			t.Fatalf("expected unknown key error for typo")
		}
		if !strings.Contains(err.Error(), "projct_typo") {
			t.Errorf("err = %q, want invalid key projct_typo", err)
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("err leaked secret from unknown key: %q", err)
		}
	})
}

func TestLoadCollectorConfigDelimitedKeysAndRedactionEnabledFalseAndMergeKeys(t *testing.T) {
	t.Run("confmap ::-delimited consumed keys decode and expand without silent wiping", func(t *testing.T) {
		t.Setenv("TEST_DELIM_BLOCKED_KEYS", "[x-session, x-api-secret]")
		t.Setenv("TEST_DELIM_VALUE_PATS", `["tok-[0-9]{4}"]`)
		t.Setenv("TEST_DELIM_MASK", "<DELIM_MASK>")
		t.Setenv("TEST_DELIM_LOG_NAME", "app.delim.log")
		t.Setenv("TEST_DELIM_DEPTH", "22")
		unsetEnvForTest(t, "UNSET_DELIM_QUEUE", "UNSET_DELIM_OFFLOAD")

		cfgYAML := `
exporters:
  bigquery:
    project: delim-proj
    dataset: delim_ds
    redaction::enabled: true
    redaction::blocked_keys: "${env:TEST_DELIM_BLOCKED_KEYS}"
    redaction::blocked_value_patterns: "${env:TEST_DELIM_VALUE_PATS}"
    redaction::mask_replacement: "${env:TEST_DELIM_MASK}"
    logs::log_name_attribute: "${env:TEST_DELIM_LOG_NAME}"
    limits::max_nesting_depth: "${env:TEST_DELIM_DEPTH}"
    sending_queue::queue_size: "${env:UNSET_DELIM_QUEUE}"
    offload::bucket: "${env:UNSET_DELIM_OFFLOAD}"
    offload::authorizer: "${file:/nonexistent/delim-auth}"
`
		loaded, err := LoadCollectorConfigReader(strings.NewReader(cfgYAML), "delim.yaml", "")
		if err != nil {
			t.Fatalf("LoadCollectorConfigReader(delim): %v", err)
		}
		exp := loaded.Exporter
		if !exp.Redaction.Enabled {
			t.Errorf("redaction.enabled = false, want true")
		}
		if !slices.Equal(exp.Redaction.BlockedKeys, []string{"x-session", "x-api-secret"}) {
			t.Errorf("redaction.blocked_keys = %q, want [x-session x-api-secret]", exp.Redaction.BlockedKeys)
		}
		if !slices.Equal(exp.Redaction.BlockedValuePatterns, []string{"tok-[0-9]{4}"}) {
			t.Errorf("redaction.blocked_value_patterns = %q, want [tok-[0-9]{4}]", exp.Redaction.BlockedValuePatterns)
		}
		if exp.Redaction.MaskReplacement != "<DELIM_MASK>" {
			t.Errorf("redaction.mask_replacement = %q, want <DELIM_MASK>", exp.Redaction.MaskReplacement)
		}
		if exp.Logs.LogNameAttribute != "app.delim.log" {
			t.Errorf("logs.log_name_attribute = %q, want app.delim.log", exp.Logs.LogNameAttribute)
		}
		if exp.Limits.MaxNestingDepth != 22 {
			t.Errorf("limits.max_nesting_depth = %d, want 22", exp.Limits.MaxNestingDepth)
		}
	})

	t.Run("unknown ::-delimited typo key fails closed without expanding or leaking secret", func(t *testing.T) {
		const secret = "DELIM_TYPO_SECRET_999"
		cfgYAML := `
exporters:
  bigquery:
    project: delim-proj
    dataset: delim_ds
    redaction::enabled: true
    redaction::bogus_key: "${file:/secret/` + secret + `}"
`
		_, err := LoadCollectorConfigReader(strings.NewReader(cfgYAML), "delim-typo.yaml", "")
		if err == nil {
			t.Fatalf("expected error for unknown redaction::bogus_key")
		}
		if !strings.Contains(err.Error(), "bogus_key") {
			t.Errorf("err = %q, want mention of bogus_key", err)
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("err leaked secret from unknown ::-delimited key: %q", err)
		}
	})

	t.Run("YAML redaction.enabled false skips sibling redaction keys with unset env", func(t *testing.T) {
		unsetEnvForTest(t, "UNSET_REDACT_SIB_KEYS", "UNSET_REDACT_SIB_PATS", "UNSET_REDACT_SIB_MASK")
		t.Setenv("TEST_REDACT_ENABLED_FALSE", "false")

		cases := []struct {
			name    string
			cfgYAML string
		}{
			{
				name: "literal enabled false",
				cfgYAML: `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    redaction:
      enabled: false
      blocked_keys: "${env:UNSET_REDACT_SIB_KEYS}"
      blocked_value_patterns: "${env:UNSET_REDACT_SIB_PATS}"
      mask_replacement: "${env:UNSET_REDACT_SIB_MASK}"
      redact_log_body: "${file:/nonexistent/log-body}"
`,
			},
			{
				name: "env enabled false",
				cfgYAML: `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    redaction:
      enabled: "${env:TEST_REDACT_ENABLED_FALSE}"
      blocked_keys: "${env:UNSET_REDACT_SIB_KEYS}"
`,
			},
			{
				name: "delimited enabled false",
				cfgYAML: `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    redaction::enabled: false
    redaction::blocked_keys: "${env:UNSET_REDACT_SIB_KEYS}"
`,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				loaded, err := LoadCollectorConfigReader(strings.NewReader(tc.cfgYAML), "redact-off.yaml", "")
				if err != nil {
					t.Fatalf("expected success when YAML redaction.enabled is false, got: %v", err)
				}
				if loaded.Exporter.Redaction.Enabled {
					t.Errorf("redaction.enabled = true, want false")
				}
			})
		}
	})

	t.Run("YAML 1.1 merge keys (<<: *anchor and <<: [*a, *b]) merge before scoping", func(t *testing.T) {
		unsetEnvForTest(t, "UNSET_MERGED_LOC", "UNSET_MERGED_OFFLOAD")
		cfgYAML := `
x-base-a: &base_a
  project: from-a
  dataset: ds_from_a
  location: "${env:UNSET_MERGED_LOC}"
  traces:
    table: spans_from_a
x-base-b: &base_b
  project: from-b
  metrics:
    table: metrics_from_b
  offload:
    bucket: "${env:UNSET_MERGED_OFFLOAD}"
exporters:
  bigquery:
    <<: [*base_a, *base_b]
    dataset: ds_explicit
`
		loaded, err := LoadCollectorConfigReader(strings.NewReader(cfgYAML), "merge.yaml", "")
		if err != nil {
			t.Fatalf("LoadCollectorConfigReader(merge): %v", err)
		}
		if loaded.Exporter.Project != "from-a" {
			t.Errorf("project = %q, want from-a (first merge item wins)", loaded.Exporter.Project)
		}
		if loaded.Exporter.Dataset != "ds_explicit" {
			t.Errorf("dataset = %q, want ds_explicit (explicit key wins)", loaded.Exporter.Dataset)
		}
		if loaded.Exporter.Traces.Table != "spans_from_a" || loaded.Exporter.Metrics.Table != "metrics_from_b" {
			t.Errorf("tables = %q / %q", loaded.Exporter.Traces.Table, loaded.Exporter.Metrics.Table)
		}
	})

	t.Run("whole-block env value scopes out unused and overridden sub-keys while rejecting typos", func(t *testing.T) {
		t.Setenv("TEST_WRITE_BLOCK", "stream_pool_size: 6\nmax_request_bytes: not-an-int-unused\ncompression: unused")
		cfgYAML := `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    write: "${env:TEST_WRITE_BLOCK}"
`
		loaded, err := LoadCollectorConfigReader(strings.NewReader(cfgYAML), "whole-block.yaml", "")
		if err != nil {
			t.Fatalf("LoadCollectorConfigReader(whole-block): %v", err)
		}
		if loaded.Exporter.Write.StreamPoolSize != 6 {
			t.Errorf("write.stream_pool_size = %d, want 6", loaded.Exporter.Write.StreamPoolSize)
		}

		t.Setenv("TEST_WRITE_TYPO", "stream_pool_size: 4\nbogus_write_field: x")
		typoYAML := `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    write: "${env:TEST_WRITE_TYPO}"
`
		if _, err := LoadCollectorConfigReader(strings.NewReader(typoYAML), "whole-block-typo.yaml", ""); err == nil || !strings.Contains(err.Error(), "bogus_write_field") {
			t.Fatalf("expected bogus_write_field error, got %v", err)
		}
	})

	t.Run("endpoint.tls fails closed unless -bigquery-endpoint overrides endpoint block", func(t *testing.T) {
		rejected := []struct {
			name    string
			cfgYAML string
		}{
			{
				name: "tls_insecure_true",
				cfgYAML: `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    endpoint:
      url: 127.0.0.1:9050
      tls:
        insecure: true
`,
			},
			{
				name: "custom_ca_file",
				cfgYAML: `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    endpoint:
      url: psc.example.internal:443
      tls:
        ca_file: /etc/ssl/private-ca.pem
`,
			},
			{
				name: "delimited_tls_key",
				cfgYAML: `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    endpoint::tls::ca_file: /etc/ssl/private-ca.pem
`,
			},
			{
				name: "unset_pod_env_var_in_nested_tls",
				cfgYAML: `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    endpoint:
      url: psc.example.internal:443
      tls:
        ca_file: "${env:BQ_BACKFILL_UNSET_POD_CA_FILE}"
        key_pem: "${env:BQ_BACKFILL_UNSET_POD_TLS_KEY}"
`,
			},
			{
				name: "unset_pod_env_var_in_delimited_tls",
				cfgYAML: `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    endpoint::tls::ca_file: "${env:BQ_BACKFILL_UNSET_POD_CA_FILE}"
`,
			},
			{
				name: "delimited_nested_under_endpoint_with_unset_env",
				cfgYAML: `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    endpoint:
      url: psc.example.internal:443
      tls::key_pem: "${env:BQ_BACKFILL_UNSET_POD_TLS_KEY}"
`,
			},
			{
				name: "external_provider_ref_in_tls_not_expanded",
				cfgYAML: `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    endpoint:
      tls:
        ca_file: "${file:/run/secrets/private-ca.pem}"
`,
			},
			{
				name: "yaml_alias_tls_with_unset_env",
				cfgYAML: `
x-tls: &pod_tls
  ca_file: "${env:BQ_BACKFILL_UNSET_POD_CA_FILE}"
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    endpoint:
      tls: *pod_tls
`,
			},
			{
				name: "delimited_tls_mapping_block",
				cfgYAML: `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    endpoint::tls:
      ca_file: "${env:BQ_BACKFILL_UNSET_POD_CA_FILE}"
`,
			},
			{
				name: "yaml_alias_under_delimited_tls",
				cfgYAML: `
x-tls: &pod_tls
  ca_file: "${env:BQ_BACKFILL_UNSET_POD_CA_FILE}"
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    endpoint::tls: *pod_tls
`,
			},
			{
				name: "yaml_alias_endpoint_mapping_with_tls",
				cfgYAML: `
x-ep: &pod_ep
  url: psc.example.internal:443
  tls:
    ca_file: "${env:BQ_BACKFILL_UNSET_POD_CA_FILE}"
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    endpoint: *pod_ep
`,
			},
		}
		for _, tc := range rejected {
			t.Run(tc.name, func(t *testing.T) {
				_, err := LoadCollectorConfigReader(strings.NewReader(tc.cfgYAML), "tls.yaml", "")
				if err == nil || !strings.Contains(err.Error(), "endpoint.tls") {
					t.Fatalf("LoadCollectorConfigReader() error = %v, want endpoint.tls fail-closed error", err)
				}
				if strings.Contains(err.Error(), "BQ_BACKFILL_UNSET_POD") || strings.Contains(err.Error(), "unsupported config provider") {
					t.Fatalf("LoadCollectorConfigReader() expanded endpoint.tls before rejecting: %v", err)
				}
				// When -bigquery-endpoint overrides the whole endpoint block, endpoint.tls is ignored.
				loaded, err := LoadCollectorConfigReaderWithOptions(
					strings.NewReader(tc.cfgYAML),
					"tls.yaml",
					"",
					LoadCollectorConfigOptions{OverriddenFlags: map[string]bool{"bigquery-endpoint": true}},
				)
				if err != nil {
					t.Fatalf("LoadCollectorConfigReaderWithOptions(bigquery-endpoint override) error = %v", err)
				}
				if loaded.Exporter.Endpoint.HasTLSConfig() {
					t.Errorf("expected endpoint.tls not to be decoded when -bigquery-endpoint overrides endpoint")
				}
			})
		}

		// Set secret env var referenced by endpoint.tls is never read or echoed.
		t.Run("secret_env_in_tls_not_leaked", func(t *testing.T) {
			const secretMarker = "BACKFILL_TLS_SECRET_PEM_MATERIAL"
			t.Setenv("BQ_BACKFILL_TLS_SECRET", secretMarker)
			secretYAML := `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    endpoint::tls::key_pem: "${env:BQ_BACKFILL_TLS_SECRET}"
`
			_, err := LoadCollectorConfigReader(strings.NewReader(secretYAML), "tls-secret.yaml", "")
			if err == nil || !strings.Contains(err.Error(), "endpoint.tls") {
				t.Fatalf("LoadCollectorConfigReader() error = %v, want endpoint.tls fail-closed error", err)
			}
			if strings.Contains(err.Error(), secretMarker) {
				t.Fatalf("LoadCollectorConfigReader() leaked secret env value in error: %v", err)
			}
		})

		// Empty / zero-default endpoint.tls is accepted.
		zeroYAML := `
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    endpoint:
      tls:
        insecure: false
        reload_interval: 0s
`
		if _, err := LoadCollectorConfigReader(strings.NewReader(zeroYAML), "tls-zero.yaml", ""); err != nil {
			t.Fatalf("LoadCollectorConfigReader(zero endpoint.tls) error = %v, want nil", err)
		}

		// Defense-in-depth check in applyYAMLAuthAndEndpoint directly.
		exp := bigqueryexporter.NewFactory().CreateDefaultConfig().(*bigqueryexporter.Config)
		exp.Endpoint.TLS.CAFile = "/etc/ssl/private-ca.pem"
		var authFlags cliauth.Config
		if _, err := applyYAMLAuthAndEndpoint(exp, &authFlags, map[string]bool{}); err == nil || !strings.Contains(err.Error(), "endpoint.tls") {
			t.Fatalf("applyYAMLAuthAndEndpoint(endpoint.tls) error = %v, want endpoint.tls fail-closed error", err)
		}
		if _, err := applyYAMLAuthAndEndpoint(exp, &authFlags, map[string]bool{"bigquery-endpoint": true}); err != nil {
			t.Fatalf("applyYAMLAuthAndEndpoint(with bigquery-endpoint override) error = %v, want nil", err)
		}
	})
}

// TestBackfillConsumesEveryRedactionSetting fails when the exporter gains a
// redaction setting that -config does not read. Such a setting is skipped
// without a word, so the backfill writes rows the exporter never would, such
// as cleartext values that the exporter pseudonymizes. Read the new setting
// in backfillConsumedScope, pass it to backfill.Config in run, and list it
// here.
func TestBackfillConsumesEveryRedactionSetting(t *testing.T) {
	consumed := []string{
		"enabled",
		"blocked_keys",
		"disable_default_keys",
		"blocked_value_patterns",
		"mask_replacement",
		"redact_log_body",
		"hmac_key",
		"hmac_key_id",
		"pseudonymize_keys",
		"parse_json_strings",
		"max_json_parse_bytes",
		"max_json_parse_depth",
	}
	rt := reflect.TypeFor[bigqueryexporter.RedactionConfig]()
	if got := rt.NumField(); got != len(consumed) {
		t.Fatalf("RedactionConfig has %d fields, bq-otel-backfill consumes %d: %v", got, len(consumed), consumed)
	}
	scope := backfillConsumedScope(LoadCollectorConfigOptions{}, true).children["redaction"]
	for i := range rt.NumField() {
		key, _, _ := strings.Cut(rt.Field(i).Tag.Get("mapstructure"), ",")
		if !slices.Contains(consumed, key) {
			t.Errorf("redaction.%s is not listed as consumed", key)
		}
		if _, ok := scope.children[key]; !ok {
			t.Errorf("backfillConsumedScope does not read redaction.%s when redaction is enabled", key)
		}
	}
	// A flag that overrides a setting stops -config from reading it; no flag
	// overrides the pseudonymization or JSON-string scrubbing settings.
	cliScope := backfillConsumedScope(LoadCollectorConfigOptions{OverriddenFlags: map[string]bool{"redact": true}}, false).children["redaction"]
	for _, key := range []string{
		"hmac_key", "hmac_key_id", "pseudonymize_keys",
		"parse_json_strings", "max_json_parse_bytes", "max_json_parse_depth",
	} {
		if _, ok := cliScope.children[key]; !ok {
			t.Errorf("backfillConsumedScope does not read redaction.%s when -redact enables redaction", key)
		}
	}
	if disabled := backfillConsumedScope(LoadCollectorConfigOptions{DisableRedaction: true}, true); len(disabled.children["redaction"].children) != 0 {
		t.Errorf("-redact=false still reads redaction settings: %v", disabled.children["redaction"].children)
	}
}

func TestBackfillLimitsConsumedScopeParity(t *testing.T) {
	consumed := []string{
		"max_attribute_count",
		"max_event_count",
		"max_link_count",
		"max_nesting_depth",
		"max_collection_size",
		"max_attribute_key_bytes",
		"max_value_bytes",
		"on_oversize",
	}
	rt := reflect.TypeFor[bigqueryexporter.LimitsConfig]()
	if got := rt.NumField(); got != len(consumed) {
		t.Fatalf("LimitsConfig has %d fields, bq-otel-backfill consumes %d: %v", got, len(consumed), consumed)
	}
	scope := backfillConsumedScope(LoadCollectorConfigOptions{}, false).children["limits"]
	for i := range rt.NumField() {
		key, _, _ := strings.Cut(rt.Field(i).Tag.Get("mapstructure"), ",")
		if !slices.Contains(consumed, key) {
			t.Errorf("limits.%s is not listed as consumed", key)
		}
		if _, ok := scope.children[key]; !ok {
			t.Errorf("backfillConsumedScope does not read limits.%s", key)
		}
	}
}

func TestLoadCollectorConfigLimitsOnOversize(t *testing.T) {
	yamlText := `
exporters:
  bigquery:
    project: proj-a
    dataset: otel_ds
    limits:
      max_value_bytes: 512
      on_oversize: truncate
`
	loaded, err := LoadCollectorConfigReaderWithOptions(strings.NewReader(yamlText), "config.yaml", "", LoadCollectorConfigOptions{})
	if err != nil {
		t.Fatalf("LoadCollectorConfigReaderWithOptions() = %v", err)
	}
	if loaded.Exporter.Limits.OnOversize != "truncate" || loaded.Exporter.Limits.MaxValueBytes != 512 {
		t.Fatalf("Limits = %+v, want on_oversize=truncate max_value_bytes=512", loaded.Exporter.Limits)
	}
}

func TestLoadCollectorConfigRejectsDynamicRouting(t *testing.T) {
	rejectCases := []struct {
		name       string
		exporterID string
		yaml       string
		wantSubstr string
	}{
		{
			name:       "nested_routing_block",
			wantSubstr: "routing",
			yaml: `
exporters:
  bigquery:
    project: static-proj
    dataset: static_ds
    routing:
      from_resource_attribute: tenant.id
      allowed_destinations:
        - alias: tenant-a
          project: prod-tenant-a
          dataset: otel_a
`,
		},
		{
			name:       "delimited_from_resource_attribute",
			wantSubstr: "routing",
			yaml: `
exporters:
  bigquery:
    project: static-proj
    dataset: static_ds
    "routing::from_resource_attribute": tenant.id
`,
		},
		{
			name:       "delimited_allowed_destinations_only",
			wantSubstr: "routing",
			yaml: `
exporters:
  bigquery:
    project: static-proj
    dataset: static_ds
    "routing::allowed_destinations":
      - project: prod-tenant-a
        dataset: otel_a
`,
		},
		{
			name:       "allowed_destinations_only",
			wantSubstr: "routing",
			yaml: `
exporters:
  bigquery:
    project: static-proj
    dataset: static_ds
    routing:
      allowed_destinations:
        - project: prod-tenant-a
          dataset: otel_a
`,
		},
		{
			name:       "env_placeholder_from_resource_attribute",
			wantSubstr: "routing",
			yaml: `
exporters:
  bigquery:
    project: static-proj
    dataset: static_ds
    routing:
      from_resource_attribute: "${env:UNSET_ROUTING_ATTR}"
`,
		},
		{
			name:       "exporters_sibling_delimited_from_resource_attribute",
			wantSubstr: "::",
			yaml: `
exporters:
  bigquery:
    project: static-proj
    dataset: static_ds
  "bigquery::routing::from_resource_attribute": tenant.id
`,
		},
		{
			name:       "exporters_sibling_delimited_allowed_destinations",
			wantSubstr: "::",
			yaml: `
exporters:
  bigquery:
    project: static-proj
    dataset: static_ds
  "bigquery::routing::allowed_destinations":
    - project: prod-tenant-a
      dataset: otel_a
`,
		},
		{
			name:       "exporters_named_sibling_delimited_from_resource_attribute",
			exporterID: "bigquery/x",
			wantSubstr: "::",
			yaml: `
exporters:
  bigquery/x:
    project: static-proj
    dataset: static_ds
  "bigquery/x::routing::from_resource_attribute": tenant.id
`,
		},
		{
			name:       "root_delimited_exporters_routing_from_resource_attribute",
			wantSubstr: "::",
			yaml: `
exporters:
  bigquery:
    project: static-proj
    dataset: static_ds
"exporters::bigquery::routing::from_resource_attribute": tenant.id
`,
		},
		{
			name:       "root_delimited_exporters_named_bigquery_routing",
			exporterID: "bigquery/prod",
			wantSubstr: "::",
			yaml: `
exporters:
  bigquery/prod:
    project: static-proj
    dataset: static_ds
"exporters::bigquery/prod::routing::from_resource_attribute": tenant.id
`,
		},
		{
			name:       "selected_exporter_deep_delimited_routing_key",
			wantSubstr: "routing",
			yaml: `
exporters:
  bigquery:
    project: static-proj
    dataset: static_ds
    "routing::allowed_destinations::0::project": prod-tenant-a
`,
		},
		{
			name:       "exporters_merged_delimited_routing_key",
			wantSubstr: "::",
			yaml: `
x_overrides: &ovr
  "bigquery::routing::from_resource_attribute": tenant.id
exporters:
  <<: *ovr
  bigquery:
    project: static-proj
    dataset: static_ds
`,
		},
		{
			name:       "root_bare_exporters_delimiter_key",
			wantSubstr: "::",
			yaml: `
"exporters::":
  routing:
    from_resource_attribute: tenant.id
exporters:
  bigquery:
    project: static-proj
    dataset: static_ds
`,
		},
		{
			name:       "root_delimited_exporters_extra_bigquery_auto_select_ambiguous",
			wantSubstr: "::",
			yaml: `
"exporters::bigquery/extra::project": other-proj
exporters:
  bigquery:
    project: static-proj
    dataset: static_ds
`,
		},
		{
			name:       "root_delimited_exporters_custom_named_routing",
			exporterID: "bigquery/custom",
			wantSubstr: "::",
			yaml: `
"exporters::bigquery/custom::routing::from_resource_attribute": tenant.id
exporters:
  bigquery/custom:
    project: static-proj
    dataset: static_ds
`,
		},
		{
			name:       "exporters_binary_tag_smuggling_key",
			wantSubstr: "unsupported YAML key tag",
			yaml: `
exporters:
  !!binary YmlncXVlcnk6OnJvdXRpbmc6OmZyb21fcmVzb3VyY2VfYXR0cmlidXRl: tenant.id
  bigquery:
    project: static-proj
    dataset: static_ds
`,
		},
		{
			name:       "root_binary_tag_smuggling_key",
			wantSubstr: "unsupported YAML key tag",
			yaml: `
!!binary ZXhwb3J0ZXJzOjpiaWdxdWVyeTo6cm91dGluZzo6ZnJvbV9yZXNvdXJjZV9hdHRyaWJ1dGU=: tenant.id
exporters:
  bigquery:
    project: static-proj
    dataset: static_ds
`,
		},
		{
			name:       "root_whitespace_padded_bigquery_extra_delimiter",
			wantSubstr: "::",
			yaml: `
"exporters:: bigquery/extra ::project": other-proj
exporters:
  bigquery:
    project: static-proj
    dataset: static_ds
`,
		},
		{
			name:       "root_whitespace_around_slash_bigquery_routing_delimiter",
			exporterID: "bigquery/prod",
			wantSubstr: "::",
			yaml: `
"exporters:: bigquery / prod ::routing::from_resource_attribute": tenant.id
exporters:
  bigquery/prod:
    project: static-proj
    dataset: static_ds
`,
		},
		{
			name:       "exporters_whitespace_padded_bigquery_routing_delimiter",
			wantSubstr: "::",
			yaml: `
exporters:
  " bigquery ::routing::from_resource_attribute": tenant.id
  bigquery:
    project: static-proj
    dataset: static_ds
`,
		},
		{
			name:       "exporters_whitespace_padded_second_bigquery_exporter",
			wantSubstr: "multiple bigquery exporters",
			yaml: `
exporters:
  bigquery:
    project: static-proj
    dataset: static_ds
  " bigquery / extra ":
    project: other-proj
    dataset: other_ds
`,
		},
		{
			name:       "exporters_merge_key_hiding_second_bigquery_exporter",
			wantSubstr: "multiple bigquery exporters",
			yaml: `
x_shared_exporters: &shared_exporters
  bigquery/extra:
    project: other-proj
    dataset: other_ds
exporters:
  <<: *shared_exporters
  bigquery:
    project: static-proj
    dataset: static_ds
`,
		},
		{
			name:       "exporters_merge_key_defining_routed_bigquery_exporter",
			wantSubstr: "routing",
			yaml: `
x_shared_exporters: &shared_exporters
  bigquery:
    project: static-proj
    dataset: static_ds
    routing:
      from_resource_attribute: tenant.id
      allowed_destinations:
        - project: prod-a
          dataset: otel_a
exporters:
  <<: *shared_exporters
`,
		},
	}

	for _, tc := range rejectCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			_, err := LoadCollectorConfigReaderWithOptions(strings.NewReader(tc.yaml), "config.yaml", tc.exporterID, LoadCollectorConfigOptions{})
			if err == nil {
				t.Fatalf("LoadCollectorConfigReaderWithOptions(%s) succeeded, want rejection error containing %q", tc.name, tc.wantSubstr)
			}
			if !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Fatalf("error = %q, want message containing %q", err.Error(), tc.wantSubstr)
			}
		})
	}

	allowCases := []struct {
		name       string
		exporterID string
		yaml       string
	}{
		{
			name: "absent_routing",
			yaml: `
exporters:
  bigquery:
    project: static-proj
    dataset: static_ds
`,
		},
		{
			name: "unrelated_root_confmap_delimiter_keys",
			yaml: `
"receivers::otlp::protocols::grpc::endpoint": 0.0.0.0:4317
"processors::batch::timeout": 5s
"service::telemetry::logs::level": info
"exporters::debug::verbosity": detailed
exporters:
  bigquery:
    project: static-proj
    dataset: static_ds
`,
		},
		{
			name:       "unrelated_other_bigquery_root_delimiter_when_explicit_exporter_selected",
			exporterID: "bigquery/custom",
			yaml: `
"exporters::debug::verbosity": detailed
"exporters::bigquery/other::routing::from_resource_attribute": tenant.id
exporters:
  bigquery/custom:
    project: static-proj
    dataset: static_ds
`,
		},
		{
			name: "unrelated_exporters_confmap_delimiter_keys",
			yaml: `
exporters:
  "debug::verbosity": detailed
  "otlp::endpoint": 127.0.0.1:4317
  bigquery:
    project: static-proj
    dataset: static_ds
`,
		},
		{
			name: "empty_routing_map",
			yaml: `
exporters:
  bigquery:
    project: static-proj
    dataset: static_ds
    routing: {}
`,
		},
		{
			name: "blank_routing_value",
			yaml: `
exporters:
  bigquery:
    project: static-proj
    dataset: static_ds
    routing:
`,
		},
		{
			name: "null_routing_value",
			yaml: `
exporters:
  bigquery:
    project: static-proj
    dataset: static_ds
    routing: null
`,
		},
		{
			name: "tilde_null_routing_value",
			yaml: `
exporters:
  bigquery:
    project: static-proj
    dataset: static_ds
    routing: ~
`,
		},
		{
			name: "explicitly_disabled_routing",
			yaml: `
exporters:
  bigquery:
    project: static-proj
    dataset: static_ds
    routing:
      from_resource_attribute: ""
      allowed_destinations: []
`,
		},
		{
			name: "flat_delimited_routing_pool_tuning_only",
			yaml: `
exporters:
  bigquery:
    project: static-proj
    dataset: static_ds
    "routing::max_destinations": 32
    "routing::idle_ttl": 10m
`,
		},
		{
			name: "flat_delimited_routing_disabled_with_pool_tuning",
			yaml: `
exporters:
  bigquery:
    project: static-proj
    dataset: static_ds
    "routing::from_resource_attribute": ""
    "routing::allowed_destinations": []
    "routing::max_destinations": 32
    "routing::idle_ttl": 10m
`,
		},
	}

	for _, tc := range allowCases {
		t.Run("allow_"+tc.name, func(t *testing.T) {
			loaded, err := LoadCollectorConfigReaderWithOptions(strings.NewReader(tc.yaml), "config.yaml", tc.exporterID, LoadCollectorConfigOptions{})
			if err != nil {
				t.Fatalf("LoadCollectorConfigReaderWithOptions(%s) unexpected error: %v", tc.name, err)
			}
			if loaded.Exporter.Project != "static-proj" || loaded.Exporter.Dataset != "static_ds" {
				t.Fatalf("loaded destination = %s.%s, want static-proj.static_ds", loaded.Exporter.Project, loaded.Exporter.Dataset)
			}
		})
	}
}

func TestLoadCollectorConfigJSONScrubbing(t *testing.T) {
	yamlText := `
exporters:
  bigquery:
    project: proj-a
    dataset: otel_ds
    redaction:
      enabled: true
      parse_json_strings: true
      max_json_parse_bytes: 4096
      max_json_parse_depth: 8
`
	loaded, err := LoadCollectorConfigReaderWithOptions(strings.NewReader(yamlText), "config.yaml", "", LoadCollectorConfigOptions{})
	if err != nil {
		t.Fatalf("LoadCollectorConfigReaderWithOptions() = %v", err)
	}
	r := loaded.Exporter.Redaction
	if !r.Enabled || !r.ParseJSONStrings || r.MaxJSONParseBytes != 4096 || r.MaxJSONParseDepth != 8 {
		t.Fatalf("Redaction = %+v, want enabled=true parse_json_strings=true bytes=4096 depth=8", r)
	}
}
