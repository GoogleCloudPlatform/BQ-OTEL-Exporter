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

	"go.opentelemetry.io/collector/confmap"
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
	got := coerceExpandedForType(expandedString("9000000000"), reflect.TypeFor[int64]())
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

func TestSanitizeConfmapErrorStripsMultilineValues(t *testing.T) {
	raw := errors.New("2 error(s) decoding:\n\n" +
		"* error decoding 'credentials.json': expected type 'string', got unconvertible type 'map[string]interface {}', value: map[key:-----BEGIN PRIVATE KEY-----\n" +
		"SUPER_SECRET_PEM_LINE_2\n" +
		"\n" +
		"-----END PRIVATE KEY-----]\n" +
		"* error decoding 'dataset': expected type 'string', got unconvertible type 'int', value: 42")

	got := sanitizeConfmapError(raw)
	if !strings.Contains(got, "* error decoding 'credentials.json'") || !strings.Contains(got, "* error decoding 'dataset'") {
		t.Errorf("sanitized error dropped expected field context:\n%s", got)
	}
	for _, secret := range []string{"BEGIN PRIVATE KEY", "SUPER_SECRET_PEM_LINE_2", "END PRIVATE KEY", ", value:", "42"} {
		if strings.Contains(got, secret) {
			t.Errorf("sanitized error leaked %q:\n%s", secret, got)
		}
	}
}
