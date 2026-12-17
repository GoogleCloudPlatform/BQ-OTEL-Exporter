// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCLICheckpointResumeAndDryRun(t *testing.T) {
	e := startEnv(t)
	e.gcs.put("exports/01.jsonl", jsonl(spansLine))
	e.gcs.put("exports/02.jsonl", jsonl(logsLine))

	cpPath := filepath.Join(t.TempDir(), "cp.json")

	// Dry run before checkpoint exists must not create it.
	code, stdout, stderr := runCommand(t, withRequired("-dry-run", "-checkpoint-file="+cpPath)...)
	if code != 0 {
		t.Fatalf("dry-run exit %d, stderr=%q, stdout:\n%s", code, stderr, stdout)
	}
	if _, err := os.Stat(cpPath); !os.IsNotExist(err) {
		t.Fatalf("dry-run created checkpoint file, stat err=%v", err)
	}

	// Real run creates checkpoint and appends all rows.
	code, stdout, stderr = runCommand(t, withRequired("-checkpoint-file="+cpPath)...)
	if code != 0 {
		t.Fatalf("run 1 exit %d, stderr=%q, stdout:\n%s", code, stderr, stdout)
	}
	if got := e.bq.RowCount("otel_spans"); got != 2 {
		t.Fatalf("otel_spans = %d, want 2", got)
	}
	if got := e.bq.RowCount("otel_logs"); got != 1 {
		t.Fatalf("otel_logs = %d, want 1", got)
	}

	// Add object 03 and resume; 01 and 02 are skipped via checkpoint.
	e.gcs.put("exports/03.jsonl", jsonl(metricsLine))
	code, stdout, stderr = runCommand(t, withRequired("-checkpoint-file="+cpPath)...)
	if code != 0 {
		t.Fatalf("run 2 exit %d, stderr=%q, stdout:\n%s", code, stderr, stdout)
	}
	if !strings.Contains(stdout, "2 checkpointed skipped") {
		t.Errorf("stdout missing checkpointed skipped count:\n%s", stdout)
	}
	if got := e.bq.RowCount("otel_spans"); got != 2 {
		t.Errorf("otel_spans = %d, want 2 (no re-append)", got)
	}
	if got := e.bq.RowCount("otel_metrics"); got != 1 {
		t.Errorf("otel_metrics = %d, want 1", got)
	}
}

func TestCLITimeWindowFlags(t *testing.T) {
	// Invalid RFC3339 and start >= end must exit 2.
	for _, args := range [][]string{
		withRequired("-start-time=not-rfc3339"),
		withRequired("-end-time=2025-03-14"),
		withRequired("-start-time=2025-03-14T10:00:00Z", "-end-time=2025-03-14T10:00:00Z"),
		withRequired("-start-time=2025-03-14T11:00:00Z", "-end-time=2025-03-14T10:00:00Z"),
	} {
		code, _, stderr := runCommand(t, args...)
		if code != 2 {
			t.Errorf("args %q: exit=%d, want 2 (stderr=%q)", args, code, stderr)
		}
	}

	e := startEnv(t)
	// spansLine has spans at 1741944413000000000 (2025-03-14T09:26:53Z) and
	// 1741944413100000000 (2025-03-14T09:26:53.1Z).
	// logsLine has log at 1742022000000000000 (2025-03-15T07:00:00Z).
	e.gcs.put("exports/mixed.jsonl", jsonl(spansLine, logsLine))

	// Window [2025-03-14T09:26:53.05Z, 2025-03-15T07:00:00Z) keeps only the
	// second span and excludes the first span and the log (exclusive end).
	code, stdout, stderr := runCommand(t, withRequired(
		"-start-time=2025-03-14T09:26:53.05Z",
		"-end-time=2025-03-15T07:00:00Z",
	)...)
	if code != 0 {
		t.Fatalf("exit %d, stderr=%q, stdout:\n%s", code, stderr, stdout)
	}
	if !strings.Contains(stdout, "2 spans, 1 filtered, 1 appended") {
		t.Errorf("stdout missing filtered span count:\n%s", stdout)
	}
	if !strings.Contains(stdout, "1 log records, 1 filtered, 0 appended") {
		t.Errorf("stdout missing filtered log count:\n%s", stdout)
	}
	if got := e.bq.RowCount("otel_spans"); got != 1 {
		t.Errorf("otel_spans = %d, want 1", got)
	}
	if got := e.bq.RowCount("otel_logs"); got != 0 {
		t.Errorf("otel_logs = %d, want 0", got)
	}
}

func TestCLIConfigAndExporterFlagsAndOverrides(t *testing.T) {
	// -exporter without -config must exit 2.
	code, _, stderr := runCommand(t, withRequired("-exporter=bigquery")...)
	if code != 2 {
		t.Fatalf("-exporter without -config exit=%d, want 2 (stderr=%q)", code, stderr)
	}

	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "collector.yaml")
	yamlContent := `
exporters:
  bigquery/prod:
    project: yaml-project
    dataset: yaml_dataset
    traces:
      table: yaml_spans
    logs:
      table: yaml_logs
      log_name_attribute: app.log
      insert_id_attribute: app.record_id
      synthesize_insert_id: false
    metrics:
      table: yaml_metrics
    write:
      stream_pool_size: 2
    redaction:
      enabled: true
      blocked_keys:
        - x-session
      mask_replacement: "<YAML_MASK>"
    limits:
      max_value_bytes: 28
  bigquery/other:
    project: other-project
    dataset: other_dataset
`
	if err := os.WriteFile(yamlPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}

	// Multiple exporters without -exporter must exit 2.
	code, _, stderr = runCommand(t, "-source-gcs-prefix="+testSource, "-config="+yamlPath)
	if code != 2 {
		t.Fatalf("ambiguous exporters exit=%d, want 2 (stderr=%q)", code, stderr)
	}

	// Selecting -exporter=bigquery/prod supplies project, dataset, tables, redaction, log identity, and limits without CLI flags.
	e := startEnv(t)
	e.gcs.put("exports/data.jsonl", jsonl(spansLine, logsLine, metricsLine))
	var stdout string
	code, stdout, stderr = runCommand(t,
		"-source-gcs-prefix="+testSource,
		"-config="+yamlPath,
		"-exporter=bigquery/prod",
	)
	if code != 0 {
		t.Fatalf("config run exit %d, stderr=%q, stdout:\n%s", code, stderr, stdout)
	}
	if !strings.Contains(stdout, "-> yaml-project.yaml_dataset\n") {
		t.Errorf("stdout did not use YAML project/dataset:\n%s", stdout)
	}
	// Span 0 has attribute "card 4111-1111-1111-1111 on file" (32 bytes > 28), so limits.max_value_bytes: 28 rejects span 0.
	// Span 1 ("SELECT cart") is <= 28 bytes and appends to yaml_spans.
	if got := e.bq.RowCount("yaml_spans"); got != 1 {
		t.Errorf("yaml_spans = %d, want 1 (other span rejected by YAML limits.max_value_bytes=28)", got)
	}
	if !strings.Contains(stdout, "value_size 1") {
		t.Errorf("stdout missing YAML limits value_size rejection:\n%s", stdout)
	}
	// Log body "login token hunter2-body accepted" is 33 bytes (> 28), so rejected by YAML limits too.
	// Metric name "http.server.request.count" is 25 bytes (<= 28), so it appends cleanly.
	if got := e.bq.RowCount("yaml_metrics"); got != 1 {
		t.Errorf("yaml_metrics = %d, want 1", got)
	}

	// Now verify YAML redaction + log identity on a config with default limits, AND explicit CLI overrides beating YAML!
	yamlPath2 := filepath.Join(dir, "collector2.yaml")
	yamlContent2 := `
exporters:
  bigquery:
    project: yaml-project
    dataset: yaml_dataset
    traces:
      table: yaml_spans
    logs:
      table: yaml_logs
      log_name_attribute: app.log
      insert_id_attribute: app.record_id
    metrics:
      table: yaml_metrics
    redaction:
      enabled: true
      blocked_keys:
        - x-session
      mask_replacement: "<YAML_MASK>"
`
	if err := os.WriteFile(yamlPath2, []byte(yamlContent2), 0o600); err != nil {
		t.Fatal(err)
	}

	// Run with YAML defaults applied.
	e2 := startEnv(t)
	e2.gcs.put("exports/data.jsonl", jsonl(spansLine, logsLine))
	code, stdout, stderr = runCommand(t, "-source-gcs-prefix="+testSource, "-config="+yamlPath2)
	if code != 0 {
		t.Fatalf("yaml2 run exit %d, stderr=%q, stdout:\n%s", code, stderr, stdout)
	}
	if spansDump := strings.Join(column(e2.bq.Rows("yaml_spans"), "attributes"), " "); strings.Contains(spansDump, "session-cleartext") || !strings.Contains(spansDump, "<YAML_MASK>") {
		t.Errorf("YAML redaction not applied: %s", spansDump)
	}
	if got := column(e2.bq.Rows("yaml_logs"), "log_name"); !slices.Equal(got, []string{"audit"}) {
		t.Errorf("YAML log_name = %q, want [audit]", got)
	}
	if got := column(e2.bq.Rows("yaml_logs"), "insert_id"); !slices.Equal(got, []string{"rec-42"}) {
		t.Errorf("YAML insert_id = %q, want [rec-42]", got)
	}

	// Run with explicit CLI overrides: CLI must win over YAML on project, dataset, tables, and -redact=false.
	e3 := startEnv(t)
	e3.gcs.put("exports/data.jsonl", jsonl(spansLine, logsLine))
	code, stdout, stderr = runCommand(t,
		"-source-gcs-prefix="+testSource,
		"-config="+yamlPath2,
		"-project=cli-project",
		"-dataset=cli_dataset",
		"-traces-table=cli_spans",
		"-logs-table=cli_logs",
		"-redact=false",
	)
	if code != 0 {
		t.Fatalf("override run exit %d, stderr=%q, stdout:\n%s", code, stderr, stdout)
	}
	if !strings.Contains(stdout, "-> cli-project.cli_dataset\n") {
		t.Errorf("CLI project/dataset override did not win:\n%s", stdout)
	}
	if got := e3.bq.RowCount("cli_spans"); got != 2 {
		t.Errorf("cli_spans = %d, want 2", got)
	}
	if got := e3.bq.RowCount("cli_logs"); got != 1 {
		t.Errorf("cli_logs = %d, want 1", got)
	}
	if spansDump := strings.Join(column(e3.bq.Rows("cli_spans"), "attributes"), " "); !strings.Contains(spansDump, "session-cleartext") {
		t.Errorf("CLI -redact=false did not override YAML redaction.enabled=true: %s", spansDump)
	}
}

func TestCLIConfigAuthAndEndpointValidation(t *testing.T) {
	dir := t.TempDir()

	// Mutually exclusive credentials in YAML must fail with exit 2.
	mutExclPath := filepath.Join(dir, "mut-excl.yaml")
	if err := os.WriteFile(mutExclPath, []byte(`
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    credentials:
      file: /tmp/does-not-matter.json
      impersonate_service_account: writer@my-proj.iam.gserviceaccount.com
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runCommand(t, "-source-gcs-prefix="+testSource, "-config="+mutExclPath); code != 2 {
		t.Errorf("mutually exclusive YAML creds exit=%d, want 2 (stderr=%q)", code, stderr)
	}

	// Non-loopback endpoint.insecure in YAML must fail with exit 2.
	nonLoopbackPath := filepath.Join(dir, "non-loopback.yaml")
	if err := os.WriteFile(nonLoopbackPath, []byte(`
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    endpoint:
      url: https://bigquerystorage.googleapis.com:443
      insecure: true
`), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runCommand(t, "-source-gcs-prefix="+testSource, "-config="+nonLoopbackPath); code != 2 {
		t.Errorf("non-loopback insecure endpoint exit=%d, want 2 (stderr=%q)", code, stderr)
	}

	// Valid YAML credentials.file + credentials.quota_project + loopback endpoint.* works under -dry-run and sends real auth + quota headers to GCS.
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"yaml-cred-token","token_type":"Bearer","expires_in":3600}`)
	}))
	defer tokenSrv.Close()
	credFile := writeBackfillExtCreds(t, tokenSrv.URL, "")
	credBytes, err := os.ReadFile(credFile)
	if err != nil {
		t.Fatal(err)
	}

	validAuthPath := filepath.Join(dir, "valid-auth.yaml")
	if err := os.WriteFile(validAuthPath, []byte(`
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    credentials:
      file: `+credFile+`
      quota_project: yaml-quota-proj
    endpoint:
      url: 127.0.0.1:19999
      insecure: true
      without_authentication: true
`), 0o600); err != nil {
		t.Fatal(err)
	}
	gcs1 := &fakeGCS{objects: map[string][]byte{}}
	gcs1.put("exports/a.jsonl", jsonl(spansLine))
	gcsSrv1 := httptest.NewServer(gcs1)
	defer gcsSrv1.Close()

	code, stdout, stderr := runCommand(t,
		"-source-gcs-prefix="+testSource,
		"-config="+validAuthPath,
		"-storage-endpoint="+gcsSrv1.URL,
		"-dry-run",
	)
	if code != 0 {
		t.Fatalf("valid auth dry-run exit=%d, stderr=%q, stdout:\n%s", code, stderr, stdout)
	}
	if !slices.Contains(gcs1.authHeaders, "Bearer yaml-cred-token") || !slices.Contains(gcs1.quotaProjects, "yaml-quota-proj") {
		t.Errorf("GCS headers = (auth=%q, quota=%q), want Bearer yaml-cred-token & yaml-quota-proj", gcs1.authHeaders, gcs1.quotaProjects)
	}

	// Inline credentials.json in YAML + explicit CLI -quota-project override.
	inlineAuthPath := filepath.Join(dir, "inline-auth.yaml")
	t.Setenv("TEST_INLINE_CREDS_JSON", string(credBytes))
	if err := os.WriteFile(inlineAuthPath, []byte(`
exporters:
  bigquery:
    project: my-proj
    dataset: my_ds
    credentials:
      json: ${env:TEST_INLINE_CREDS_JSON}
      quota_project: yaml-quota-proj
`), 0o600); err != nil {
		t.Fatal(err)
	}
	gcs2 := &fakeGCS{objects: map[string][]byte{}}
	gcs2.put("exports/a.jsonl", jsonl(spansLine))
	gcsSrv2 := httptest.NewServer(gcs2)
	defer gcsSrv2.Close()

	code, stdout, stderr = runCommand(t,
		"-source-gcs-prefix="+testSource,
		"-config="+inlineAuthPath,
		"-storage-endpoint="+gcsSrv2.URL,
		"-quota-project=cli-quota-proj",
		"-dry-run",
	)
	if code != 0 {
		t.Fatalf("inline creds + cli quota override dry-run exit=%d, stderr=%q, stdout:\n%s", code, stderr, stdout)
	}
	if !slices.Contains(gcs2.authHeaders, "Bearer yaml-cred-token") || !slices.Contains(gcs2.quotaProjects, "cli-quota-proj") {
		t.Errorf("GCS headers = (auth=%q, quota=%q), want Bearer yaml-cred-token & cli-quota-proj", gcs2.authHeaders, gcs2.quotaProjects)
	}
}
