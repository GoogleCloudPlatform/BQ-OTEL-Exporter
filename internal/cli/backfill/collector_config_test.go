// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package backfill

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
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

	// ${env:VAR:-default} must also fall back to default when VAR is set to "".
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
	if loadedEmpty.Exporter.Project != "empty-fallback-proj" {
		t.Errorf("project = %q, want empty-fallback-proj when env var is set to empty string", loadedEmpty.Exporter.Project)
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

func TestLimitsAndSynthesizeInsertIDInBackfill(t *testing.T) {
	e := newTestEnv(t)

	// One span with a 100-byte attribute value and one with a 10-byte attribute value.
	td, spans := newSpans(2, "lim", spanStart)
	spans.At(0).Attributes().PutStr("k", strings.Repeat("x", 100))
	spans.At(1).Attributes().PutStr("k", "short")

	// One ID-less log record.
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "checkout")
	lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	lr.SetTimestamp(pcommon.NewTimestampFromTime(logTime))
	lr.Body().SetStr("no-id-log")

	e.gcs.put("exports/data.jsonl", jsonl(tracesJSON(t, td), logsJSON(t, ld)))

	limits := transform.DefaultLimits()
	limits.MaxValueBytes = 32
	synth := false

	cfg := e.config()
	cfg.Limits = &limits
	cfg.SynthesizeInsertID = &synth
	rep := mustRun(t, cfg)

	// Span 0 rejected by value_size limit; span 1 appended.
	if rep.Signals[0].Appended != 1 || rep.Signals[0].Rejected[string(transform.ReasonValueSize)] != 1 {
		t.Fatalf("traces signal report = %+v, want 1 appended and 1 value_size rejected", rep.Signals[0])
	}
	// Log record has NULL insert_id when SynthesizeInsertID is false.
	logRows := e.bq.Rows("otel_logs")
	if len(logRows) != 1 {
		t.Fatalf("otel_logs rows = %d, want 1", len(logRows))
	}
	if v, ok := logRows[0]["insert_id"]; ok && v != nil && v != "" {
		t.Errorf("insert_id = %#v, want nil/empty when SynthesizeInsertID=false", v)
	}
}
