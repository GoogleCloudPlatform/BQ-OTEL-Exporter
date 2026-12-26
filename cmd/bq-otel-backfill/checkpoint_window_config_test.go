// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cliauth"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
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
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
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

func startLoopbackWriteGRPC(t *testing.T) (*bqfake.Server, string, func() ([]string, []string)) {
	t.Helper()
	bq := bqfake.NewServer(t)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var auths, quotas []string
	recordMD := func(ctx context.Context) {
		if md, ok := metadata.FromIncomingContext(ctx); ok {
			mu.Lock()
			auths = append(auths, md.Get("authorization")...)
			quotas = append(quotas, md.Get("x-goog-user-project")...)
			mu.Unlock()
		}
	}
	srv := grpc.NewServer(
		grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
			recordMD(ctx)
			return h(ctx, req)
		}),
		grpc.StreamInterceptor(func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, h grpc.StreamHandler) error {
			recordMD(ss.Context())
			return h(srv, ss)
		}),
	)
	storagepb.RegisterBigQueryWriteServer(srv, bq)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(lis)
	}()
	t.Cleanup(func() {
		srv.Stop()
		<-done
	})
	return bq, lis.Addr().String(), func() ([]string, []string) {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(auths), slices.Clone(quotas)
	}
}

func TestCLICheckpointScopeMismatchExitsTwo(t *testing.T) {
	e := startEnv(t)
	e.gcs.put("exports/01.jsonl", jsonl(spansLine, logsLine))
	cpPath := filepath.Join(t.TempDir(), "cp.json")

	code, stdout, stderr := runCommand(t, withRequired(
		"-checkpoint-file="+cpPath,
		"-signal=traces",
		"-start-time=2025-03-14T09:00:00Z",
		"-end-time=2025-03-14T10:00:00Z",
	)...)
	if code != 0 {
		t.Fatalf("initial run exit %d, stderr=%q, stdout:\n%s", code, stderr, stdout)
	}

	// Reusing checkpoint with a shifted time window, different signal, or
	// different table must exit 2 instead of silently skipping objects.
	for _, extra := range [][]string{
		{"-checkpoint-file=" + cpPath, "-signal=traces", "-start-time=2025-03-14T10:00:00Z", "-end-time=2025-03-14T11:00:00Z"},
		{"-checkpoint-file=" + cpPath, "-signal=logs", "-start-time=2025-03-14T09:00:00Z", "-end-time=2025-03-14T10:00:00Z"},
		{"-checkpoint-file=" + cpPath, "-signal=traces", "-traces-table=other_spans", "-start-time=2025-03-14T09:00:00Z", "-end-time=2025-03-14T10:00:00Z"},
	} {
		code, _, stderr = runCommand(t, withRequired(extra...)...)
		if code != 2 {
			t.Errorf("args %q: exit=%d, want 2 (stderr=%q)", extra, code, stderr)
		}
		if !strings.Contains(stderr, "checkpoint scope mismatch") {
			t.Errorf("args %q: stderr=%q, want checkpoint scope mismatch", extra, stderr)
		}
	}
}

func TestCLICustomAuthEndpointOverridesAndInsecureLoopbackCredentials(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"custom-auth-token","token_type":"Bearer","expires_in":3600}`)
	}))
	defer tokenSrv.Close()
	credFile := writeBackfillExtCreds(t, tokenSrv.URL, "")
	credBytes, err := os.ReadFile(credFile)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("credentials.json with explicit CLI -bigquery-endpoint", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("TEST_JSON_EP_CREDS", string(credBytes))
		cfgPath := filepath.Join(dir, "inline.yaml")
		if err := os.WriteFile(cfgPath, []byte(`
exporters:
  bigquery:
    project: test-project
    dataset: telemetry
    credentials:
      json: ${env:TEST_JSON_EP_CREDS}
      quota_project: inline-quota
`), 0o600); err != nil {
			t.Fatal(err)
		}

		gcs := &fakeGCS{objects: map[string][]byte{}}
		gcs.put("exports/a.jsonl", jsonl(spansLine))
		gcsSrv := httptest.NewServer(gcs)
		defer gcsSrv.Close()

		bq, addr, snapGRPC := startLoopbackWriteGRPC(t)

		code, stdout, stderr := runCommand(t,
			"-source-gcs-prefix="+testSource,
			"-config="+cfgPath,
			"-storage-endpoint="+gcsSrv.URL,
			"-bigquery-endpoint=http://"+addr,
			"-progress=false",
		)
		if code != 0 {
			t.Fatalf("exit=%d, stderr=%q, stdout:\n%s", code, stderr, stdout)
		}
		if bq.RowCount("otel_spans") != 2 {
			t.Fatalf("otel_spans = %d, want 2", bq.RowCount("otel_spans"))
		}
		auths, quotas := snapGRPC()
		if !slices.Contains(auths, "Bearer custom-auth-token") || !slices.Contains(quotas, "inline-quota") {
			t.Errorf("gRPC metadata = (auth=%q, quota=%q), want Bearer custom-auth-token and inline-quota", auths, quotas)
		}
	})

	t.Run("bare host:port -storage-endpoint normalized on custom auth path", func(t *testing.T) {
		ep, err := parseBackfillEndpoint("-storage-endpoint", "storage.private.example:8443")
		if err != nil {
			t.Fatalf("parseBackfillEndpoint: %v", err)
		}
		if ep.storageURL != "https://storage.private.example:8443" {
			t.Fatalf("storageURL = %q, want https://storage.private.example:8443", ep.storageURL)
		}

		authFlags := &cliauth.Config{
			StorageEndpoint: "127.0.0.1:18443",
		}
		extras := &yamlAuthExtras{
			inlineCredsJSON:       credBytes,
			useCustomAuthForStore: true,
		}
		opts, cleanup, err := resolveStorageClientOptions(context.Background(), authFlags, extras)
		if err != nil {
			t.Fatalf("resolveStorageClientOptions: %v", err)
		}
		defer cleanup()

		// Confirm the emitted option carries the normalized https:// endpoint.
		found := false
		for _, o := range opts {
			if strings.Contains(optionString(o), "https://127.0.0.1:18443") {
				found = true
			}
		}
		if !found {
			t.Errorf("normalized https://127.0.0.1:18443 endpoint option not found in %v", opts)
		}
	})

	t.Run("loopback endpoint.insecure preserves credentials.file and CLI -credentials-file", func(t *testing.T) {
		for _, mode := range []string{"yaml_file", "cli_file"} {
			t.Run(mode, func(t *testing.T) {
				bq, addr, snapGRPC := startLoopbackWriteGRPC(t)
				gcs := &fakeGCS{objects: map[string][]byte{}}
				gcs.put("exports/a.jsonl", jsonl(spansLine))
				gcsSrv := httptest.NewServer(gcs)
				defer gcsSrv.Close()

				dir := t.TempDir()
				cfgPath := filepath.Join(dir, "insecure.yaml")
				credsBlock := ""
				if mode == "yaml_file" {
					credsBlock = "    credentials:\n      file: " + credFile + "\n"
				}
				if err := os.WriteFile(cfgPath, []byte(`
exporters:
  bigquery:
    project: test-project
    dataset: telemetry
`+credsBlock+`    endpoint:
      url: `+addr+`
      insecure: true
`), 0o600); err != nil {
					t.Fatal(err)
				}

				args := []string{
					"-source-gcs-prefix=" + testSource,
					"-config=" + cfgPath,
					"-storage-endpoint=" + gcsSrv.URL,
					"-progress=false",
				}
				if mode == "cli_file" {
					args = append(args, "-credentials-file="+credFile)
				}
				code, stdout, stderr := runCommand(t, args...)
				if code != 0 {
					t.Fatalf("exit=%d, stderr=%q, stdout:\n%s", code, stderr, stdout)
				}
				if bq.RowCount("otel_spans") != 2 {
					t.Fatalf("otel_spans = %d, want 2", bq.RowCount("otel_spans"))
				}
				auths, _ := snapGRPC()
				if !slices.Contains(auths, "Bearer custom-auth-token") {
					t.Errorf("loopback insecure write dropped credentials: auth=%q", auths)
				}
			})
		}
	})

	t.Run("loopback endpoint.insecure preserves -impersonate-service-account", func(t *testing.T) {
		var mu sync.Mutex
		var iamPaths []string
		iamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			iamPaths = append(iamPaths, r.URL.Path)
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"accessToken":"imp-loopback-token","expireTime":"2099-01-01T00:00:00Z"}`)
		}))
		defer iamSrv.Close()
		iamURL, err := url.Parse(iamSrv.URL)
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credFile)
		restore := cliauth.SetImpersonationHTTPTransport(func(http.RoundTripper) http.RoundTripper {
			return rewriteBackfillTransport{base: iamSrv.Client().Transport, target: iamURL}
		})
		defer restore()

		bq, addr, snapGRPC := startLoopbackWriteGRPC(t)
		gcs := &fakeGCS{objects: map[string][]byte{}}
		gcs.put("exports/a.jsonl", jsonl(spansLine))
		gcsSrv := httptest.NewServer(gcs)
		defer gcsSrv.Close()

		cfgPath := filepath.Join(t.TempDir(), "insecure-imp.yaml")
		if err := os.WriteFile(cfgPath, []byte(`
exporters:
  bigquery:
    project: test-project
    dataset: telemetry
    endpoint:
      url: `+addr+`
      insecure: true
`), 0o600); err != nil {
			t.Fatal(err)
		}

		code, stdout, stderr := runCommand(t,
			"-source-gcs-prefix="+testSource,
			"-config="+cfgPath,
			"-impersonate-service-account=writer@test-project.iam.gserviceaccount.com",
			"-storage-endpoint="+gcsSrv.URL,
			"-progress=false",
		)
		if code != 0 {
			t.Fatalf("exit=%d, stderr=%q, stdout:\n%s", code, stderr, stdout)
		}
		if bq.RowCount("otel_spans") != 2 {
			t.Fatalf("otel_spans = %d, want 2", bq.RowCount("otel_spans"))
		}
		auths, _ := snapGRPC()
		if !slices.Contains(auths, "Bearer imp-loopback-token") {
			t.Errorf("loopback insecure write dropped impersonated credentials: auth=%q", auths)
		}
		mu.Lock()
		gotIAM := slices.Clone(iamPaths)
		mu.Unlock()
		if len(gotIAM) == 0 {
			t.Errorf("expected IAM generateAccessToken call, got none")
		}
	})
}

func optionString(o option.ClientOption) string {
	type stringer interface{ String() string }
	if s, ok := o.(stringer); ok {
		return s.String()
	}
	b, _ := json.Marshal(o)
	return string(b)
}

func TestCLISovereignUniverseAndCredentialsParity(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")

	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"sov-token","token_type":"Bearer","expires_in":3600}`)
	}))
	defer tokenSrv.Close()

	defaultCredFile := writeBackfillExtCreds(t, tokenSrv.URL, "")
	defaultCredBytes, err := os.ReadFile(defaultCredFile)
	if err != nil {
		t.Fatal(err)
	}
	sovCredFile := writeBackfillExtCreds(t, tokenSrv.URL, "partner.example")
	sovCredBytes, err := os.ReadFile(sovCredFile)
	if err != nil {
		t.Fatal(err)
	}

	gdchJSON := `{"type":"gdch_service_account","project":"test-project","private_key_id":"kid","private_key":"-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n-----END PRIVATE KEY-----\n","name":"sa","token_uri":"https://sts.gdch.example/token","ca_cert_path":""}`
	gdchFile := filepath.Join(t.TempDir(), "gdch.json")
	if err := os.WriteFile(gdchFile, []byte(gdchJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	oversizedCredFile := filepath.Join(t.TempDir(), "oversized-cred.json")
	if err := os.WriteFile(oversizedCredFile, []byte(strings.Repeat(" ", (1<<20)+16)), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name     string
		envUniv  string
		envCreds string
		yamlBody string
		wantErr  string
	}{
		{
			name:     "credentials.json lacking universe_domain fails closed against non-default YAML universe",
			envCreds: string(defaultCredBytes),
			yamlBody: `
exporters:
  bigquery:
    project: test-project
    dataset: telemetry
    credentials:
      json: ${env:TEST_PARITY_CREDS}
      universe_domain: partner.example
`,
			wantErr: "conflicts with universe_domain",
		},
		{
			name:     "YAML credentials.universe_domain conflicts with GOOGLE_CLOUD_UNIVERSE_DOMAIN",
			envUniv:  "other.example",
			envCreds: string(sovCredBytes),
			yamlBody: `
exporters:
  bigquery:
    project: test-project
    dataset: telemetry
    credentials:
      json: ${env:TEST_PARITY_CREDS}
      universe_domain: partner.example
`,
			wantErr: "GOOGLE_CLOUD_UNIVERSE_DOMAIN",
		},
		{
			name: "invalid impersonate_delegates email rejected",
			yamlBody: `
exporters:
  bigquery:
    project: test-project
    dataset: telemetry
    credentials:
      impersonate_service_account: writer@test-project.iam.gserviceaccount.com
      impersonate_delegates:
        - not-an-email
`,
			wantErr: "impersonate_delegates",
		},
		{
			name:     "gdch_service_account inline JSON without sts_audience rejected",
			envCreds: gdchJSON,
			yamlBody: `
exporters:
  bigquery:
    project: test-project
    dataset: telemetry
    credentials:
      json: ${env:TEST_PARITY_CREDS}
`,
			wantErr: "sts_audience",
		},
		{
			name: "gdch_service_account credentials.file without sts_audience rejected",
			yamlBody: `
exporters:
  bigquery:
    project: test-project
    dataset: telemetry
    credentials:
      file: ` + gdchFile + `
`,
			wantErr: "sts_audience",
		},
		{
			name: "oversized >1 MiB credentials.file rejected",
			yamlBody: `
exporters:
  bigquery:
    project: test-project
    dataset: telemetry
    credentials:
      file: ` + oversizedCredFile + `
`,
			wantErr: "exceeds maximum size",
		},
		{
			name:     "mutually exclusive credentials.file and credentials.json rejected",
			envCreds: string(defaultCredBytes),
			yamlBody: `
exporters:
  bigquery:
    project: test-project
    dataset: telemetry
    credentials:
      file: ` + defaultCredFile + `
      json: ${env:TEST_PARITY_CREDS}
`,
			wantErr: "mutually exclusive",
		},
		{
			name:     "mutually exclusive credentials.json and impersonate_service_account rejected",
			envCreds: string(defaultCredBytes),
			yamlBody: `
exporters:
  bigquery:
    project: test-project
    dataset: telemetry
    credentials:
      json: ${env:TEST_PARITY_CREDS}
      impersonate_service_account: writer@test-project.iam.gserviceaccount.com
`,
			wantErr: "mutually exclusive",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", tc.envUniv)
			if tc.envCreds != "" {
				t.Setenv("TEST_PARITY_CREDS", tc.envCreds)
			}
			p := filepath.Join(t.TempDir(), "parity.yaml")
			if err := os.WriteFile(p, []byte(tc.yamlBody), 0o600); err != nil {
				t.Fatal(err)
			}
			code, _, stderr := runCommand(t, "-source-gcs-prefix="+testSource, "-config="+p, "-dry-run")
			if code != 2 {
				t.Fatalf("exit=%d, want 2 (stderr=%q)", code, stderr)
			}
			if !strings.Contains(stderr, tc.wantErr) {
				t.Errorf("stderr=%q, want substring %q", stderr, tc.wantErr)
			}
		})
	}

	t.Run("embedded universe_domain in credentials.json selects sovereign default endpoints", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		extras := &yamlAuthExtras{
			inlineCredsJSON:       sovCredBytes,
			inlineCredsUniverse:   "partner.example",
			useCustomAuthForStore: true,
			useCustomAuthForWrite: true,
		}
		writeOpts, closeWrite, err := resolveWriteClientOptions(context.Background(), &cliauth.Config{}, extras)
		if err != nil {
			t.Fatalf("resolveWriteClientOptions: %v", err)
		}
		defer closeWrite()
		hasBQEndpoint := false
		for _, o := range writeOpts {
			if strings.Contains(optionString(o), "bigquerystorage.partner.example:443") {
				hasBQEndpoint = true
			}
		}
		if !hasBQEndpoint {
			t.Errorf("sovereign write options missing bigquerystorage.partner.example:443: %v", writeOpts)
		}

		storeOpts, closeStore, err := resolveStorageClientOptions(context.Background(), &cliauth.Config{}, extras)
		if err != nil {
			t.Fatalf("resolveStorageClientOptions: %v", err)
		}
		defer closeStore()
		hasGCSEndpoint := false
		for _, o := range storeOpts {
			if strings.Contains(optionString(o), "https://storage.partner.example") {
				hasGCSEndpoint = true
			}
		}
		if !hasGCSEndpoint {
			t.Errorf("sovereign storage options missing https://storage.partner.example: %v", storeOpts)
		}
	})

	t.Run("sts_audience wired for ambient ADC and single-hop impersonation", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", defaultCredFile)

		// Ambient ADC with credentials.sts_audience uses custom auth path and loads cleanly.
		cfgADC := filepath.Join(t.TempDir(), "sts-adc.yaml")
		if err := os.WriteFile(cfgADC, []byte(`
exporters:
  bigquery:
    project: test-project
    dataset: telemetry
    credentials:
      sts_audience: https://bigquerystorage.partner.example
`), 0o600); err != nil {
			t.Fatal(err)
		}
		gcs := &fakeGCS{objects: map[string][]byte{}}
		gcs.put("exports/a.jsonl", jsonl(spansLine))
		gcsSrv := httptest.NewServer(gcs)
		defer gcsSrv.Close()

		code, stdout, stderr := runCommand(t,
			"-source-gcs-prefix="+testSource,
			"-config="+cfgADC,
			"-storage-endpoint="+gcsSrv.URL,
			"-dry-run",
		)
		if code != 0 {
			t.Fatalf("sts_audience ADC dry-run exit=%d, stderr=%q, stdout:\n%s", code, stderr, stdout)
		}
		if !slices.Contains(gcs.authHeaders, "Bearer sov-token") {
			t.Errorf("sts_audience ADC auth headers = %q, want Bearer sov-token", gcs.authHeaders)
		}

		// Single-hop impersonation with credentials.sts_audience also resolves through custom auth path.
		iamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"accessToken":"sts-imp-token","expireTime":"2099-01-01T00:00:00Z"}`)
		}))
		defer iamSrv.Close()
		iamURL, err := url.Parse(iamSrv.URL)
		if err != nil {
			t.Fatal(err)
		}
		prevHook := customImpersonationTransport
		customImpersonationTransport = func() http.RoundTripper {
			return rewriteBackfillTransport{base: iamSrv.Client().Transport, target: iamURL}
		}
		t.Cleanup(func() { customImpersonationTransport = prevHook })

		cfgImp := filepath.Join(t.TempDir(), "sts-imp.yaml")
		if err := os.WriteFile(cfgImp, []byte(`
exporters:
  bigquery:
    project: test-project
    dataset: telemetry
    credentials:
      impersonate_service_account: writer@test-project.iam.gserviceaccount.com
      sts_audience: https://bigquerystorage.partner.example
`), 0o600); err != nil {
			t.Fatal(err)
		}
		gcs2 := &fakeGCS{objects: map[string][]byte{}}
		gcs2.put("exports/a.jsonl", jsonl(spansLine))
		gcsSrv2 := httptest.NewServer(gcs2)
		defer gcsSrv2.Close()

		code, stdout, stderr = runCommand(t,
			"-source-gcs-prefix="+testSource,
			"-config="+cfgImp,
			"-storage-endpoint="+gcsSrv2.URL,
			"-dry-run",
		)
		if code != 0 {
			t.Fatalf("sts_audience impersonation dry-run exit=%d, stderr=%q, stdout:\n%s", code, stderr, stdout)
		}
		if !slices.Contains(gcs2.authHeaders, "Bearer sts-imp-token") {
			t.Errorf("sts_audience impersonation auth headers = %q, want Bearer sts-imp-token", gcs2.authHeaders)
		}
	})
}

func TestCLIStrictYAMLValidationAndBigQueryIdentifiers(t *testing.T) {
	cases := []struct {
		name     string
		yamlBody string
		extra    []string
		wantErr  string
	}{
		{
			name: "YAML write.stream_pool_size zero rejected",
			yamlBody: `
exporters:
  bigquery:
    project: test-project
    dataset: telemetry
    write:
      stream_pool_size: 0
`,
			wantErr: "invalid write.stream_pool_size 0",
		},
		{
			name: "YAML write.stream_pool_size negative rejected",
			yamlBody: `
exporters:
  bigquery:
    project: test-project
    dataset: telemetry
    write:
      stream_pool_size: -2
`,
			wantErr: "invalid write.stream_pool_size -2",
		},
		{
			name: "YAML empty traces.table rejected",
			yamlBody: `
exporters:
  bigquery:
    project: test-project
    dataset: telemetry
    traces:
      table: ""
`,
			wantErr: "invalid traces.table: must not be empty",
		},
		{
			name: "invalid project identifier rejected",
			yamlBody: `
exporters:
  bigquery:
    project: INVALID_PROJ!
    dataset: telemetry
`,
			wantErr: "invalid project",
		},
		{
			name: "invalid dataset identifier rejected",
			yamlBody: `
exporters:
  bigquery:
    project: test-project
    dataset: bad-dataset-dash
`,
			wantErr: "invalid dataset",
		},
		{
			name: "invalid table identifier rejected",
			yamlBody: `
exporters:
  bigquery:
    project: test-project
    dataset: telemetry
    metrics:
      table: "bad-table-name"
`,
			wantErr: "invalid metrics.table",
		},
		{
			name: "case-insensitive signal table collision rejected",
			yamlBody: `
exporters:
  bigquery:
    project: test-project
    dataset: telemetry
    traces:
      table: shared_events
    logs:
      table: SHARED_EVENTS
`,
			wantErr: "collides with",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "strict.yaml")
			if err := os.WriteFile(p, []byte(tc.yamlBody), 0o600); err != nil {
				t.Fatal(err)
			}
			args := append([]string{"-source-gcs-prefix=" + testSource, "-config=" + p, "-dry-run"}, tc.extra...)
			code, _, stderr := runCommand(t, args...)
			if code != 2 {
				t.Fatalf("exit=%d, want 2 (stderr=%q)", code, stderr)
			}
			if !strings.Contains(stderr, tc.wantErr) {
				t.Errorf("stderr=%q, want substring %q", stderr, tc.wantErr)
			}
		})
	}
}

func TestCLINestedSourceCredentialsFailClosedAndCLIOverridesYAMLAuth(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	// Build a depth-10 impersonated_service_account chain whose leaf carries
	// an untrusted universe_domain; inspection must fail closed on max depth.
	buildDeepChain := func(depth int, leaf string) string {
		cur := leaf
		for range depth {
			cur = `{"type":"impersonated_service_account","service_account_impersonation_url":"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken","source_credentials":` + cur + `}`
		}
		return cur
	}
	deepChainJSON := buildDeepChain(10, `{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":"rt","universe_domain":"evil.example.com"}`)
	deepChainFile := filepath.Join(t.TempDir(), "deep-chain.json")
	if err := os.WriteFile(deepChainFile, []byte(deepChainJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	const nestedSecret = "NESTED_SECRET_VALUE_DO_NOT_ECHO_777"
	malformedNestedJSON := `{"type":"impersonated_service_account","service_account_impersonation_url":"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken","source_credentials":"` + nestedSecret + `"}`
	unsupportedNestedJSON := `{"type":"impersonated_service_account","service_account_impersonation_url":"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken","source_credentials":{"type":"unsupported_custom_cred","universe_domain":"googleapis.com"}}`
	missingTypeNestedJSON := `{"type":"impersonated_service_account","service_account_impersonation_url":"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken","source_credentials":{"universe_domain":"googleapis.com"}}`

	failCases := []struct {
		name      string
		envCreds  string
		yamlCreds string
		wantErr   string
		forbid    string
	}{
		{
			name:      "depth-10 inline credentials.json rejected",
			envCreds:  deepChainJSON,
			yamlCreds: "      json: ${env:TEST_NESTED_CREDS}\n",
			wantErr:   "maximum depth",
		},
		{
			name:      "depth-10 credentials.file rejected",
			yamlCreds: "      file: " + deepChainFile + "\n",
			wantErr:   "maximum depth",
		},
		{
			name:      "malformed nested source_credentials rejected with redacted error",
			envCreds:  malformedNestedJSON,
			yamlCreds: "      json: ${env:TEST_NESTED_CREDS}\n",
			wantErr:   "source_credentials must be a valid JSON object",
			forbid:    nestedSecret,
		},
		{
			name:      "unsupported nested source_credentials type rejected",
			envCreds:  unsupportedNestedJSON,
			yamlCreds: "      json: ${env:TEST_NESTED_CREDS}\n",
			wantErr:   "unsupported source_credentials type",
		},
		{
			name:      "missing nested source_credentials type rejected",
			envCreds:  missingTypeNestedJSON,
			yamlCreds: "      json: ${env:TEST_NESTED_CREDS}\n",
			wantErr:   `missing required "type" field`,
		},
	}

	for _, tc := range failCases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.envCreds != "" {
				t.Setenv("TEST_NESTED_CREDS", tc.envCreds)
			}
			p := filepath.Join(t.TempDir(), "nested.yaml")
			yamlBody := "exporters:\n  bigquery:\n    project: test-project\n    dataset: telemetry\n    credentials:\n" + tc.yamlCreds
			if err := os.WriteFile(p, []byte(yamlBody), 0o600); err != nil {
				t.Fatal(err)
			}
			code, _, stderr := runCommand(t, "-source-gcs-prefix="+testSource, "-config="+p, "-dry-run")
			if code != 2 {
				t.Fatalf("exit=%d, want 2 (stderr=%q)", code, stderr)
			}
			if !strings.Contains(stderr, tc.wantErr) {
				t.Errorf("stderr=%q, want substring %q", stderr, tc.wantErr)
			}
			if tc.forbid != "" && strings.Contains(stderr, tc.forbid) {
				t.Errorf("stderr leaked %q: %q", tc.forbid, stderr)
			}
		})
	}

	// Explicit CLI -credentials-file / -impersonate-service-account cleanly
	// override conflicting YAML credential sources.
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"cli-override-token","token_type":"Bearer","expires_in":3600}`)
	}))
	defer tokenSrv.Close()
	cliCredFile := writeBackfillExtCreds(t, tokenSrv.URL, "")

	t.Run("CLI -credentials-file overrides conflicting YAML credentials", func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "yaml-conflict-auth.yaml")
		if err := os.WriteFile(p, []byte(`
exporters:
  bigquery:
    project: test-project
    dataset: telemetry
    credentials:
      file: /nonexistent/yaml-cred.json
      impersonate_service_account: yaml-sa@test-project.iam.gserviceaccount.com
`), 0o600); err != nil {
			t.Fatal(err)
		}
		gcs := &fakeGCS{objects: map[string][]byte{}}
		gcs.put("exports/a.jsonl", jsonl(spansLine))
		gcsSrv := httptest.NewServer(gcs)
		defer gcsSrv.Close()

		code, stdout, stderr := runCommand(t,
			"-source-gcs-prefix="+testSource,
			"-config="+p,
			"-credentials-file="+cliCredFile,
			"-storage-endpoint="+gcsSrv.URL,
			"-dry-run",
		)
		if code != 0 {
			t.Fatalf("exit=%d, stderr=%q, stdout:\n%s", code, stderr, stdout)
		}
		if !slices.Contains(gcs.authHeaders, "Bearer cli-override-token") {
			t.Errorf("GCS auth headers = %q, want Bearer cli-override-token", gcs.authHeaders)
		}
	})

	t.Run("CLI -impersonate-service-account overrides conflicting YAML credentials", func(t *testing.T) {
		iamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"accessToken":"cli-imp-override-token","expireTime":"2099-01-01T00:00:00Z"}`)
		}))
		defer iamSrv.Close()
		iamURL, err := url.Parse(iamSrv.URL)
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", cliCredFile)
		restore := cliauth.SetImpersonationHTTPTransport(func(http.RoundTripper) http.RoundTripper {
			return rewriteBackfillTransport{base: iamSrv.Client().Transport, target: iamURL}
		})
		defer restore()

		p := filepath.Join(t.TempDir(), "yaml-file-auth.yaml")
		if err := os.WriteFile(p, []byte(`
exporters:
  bigquery:
    project: test-project
    dataset: telemetry
    credentials:
      file: /nonexistent/yaml-cred.json
`), 0o600); err != nil {
			t.Fatal(err)
		}
		gcs := &fakeGCS{objects: map[string][]byte{}}
		gcs.put("exports/a.jsonl", jsonl(spansLine))
		gcsSrv := httptest.NewServer(gcs)
		defer gcsSrv.Close()

		code, stdout, stderr := runCommand(t,
			"-source-gcs-prefix="+testSource,
			"-config="+p,
			"-impersonate-service-account=cli-writer@test-project.iam.gserviceaccount.com",
			"-storage-endpoint="+gcsSrv.URL,
			"-dry-run",
		)
		if code != 0 {
			t.Fatalf("exit=%d, stderr=%q, stdout:\n%s", code, stderr, stdout)
		}
		if !slices.Contains(gcs.authHeaders, "Bearer cli-imp-override-token") {
			t.Errorf("GCS auth headers = %q, want Bearer cli-imp-override-token", gcs.authHeaders)
		}
	})
}

func TestCLICheckpointSaveFailureExitsOne(t *testing.T) {
	cpPath := filepath.Join(t.TempDir(), "cp.jsonl")
	gcs := &fakeGCS{objects: map[string][]byte{}}
	gcs.put("exports/01.jsonl", jsonl(spansLine))

	var once sync.Once
	gcsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("alt") == "media" {
			// Replace the initialized checkpoint file with a directory mid-run
			// so the subsequent append fails on every OS regardless of process
			// privileges.
			once.Do(func() {
				_ = os.Remove(cpPath)
				_ = os.Mkdir(cpPath, 0o700)
			})
		}
		gcs.ServeHTTP(w, r)
	}))
	defer gcsSrv.Close()

	_, addr, _ := startLoopbackWriteGRPC(t)
	prevStorage := storageClientOptions
	prevWrite := writeClientOptions
	storageClientOptions = func() []option.ClientOption {
		return []option.ClientOption{option.WithEndpoint(gcsSrv.URL), option.WithoutAuthentication()}
	}
	writeClientOptions = func() []option.ClientOption {
		return []option.ClientOption{
			option.WithEndpoint(addr),
			option.WithoutAuthentication(),
			option.WithGRPCDialOption(grpc.WithTransportCredentials(insecure.NewCredentials())),
		}
	}
	t.Cleanup(func() {
		storageClientOptions = prevStorage
		writeClientOptions = prevWrite
	})

	code, _, stderr := runCommand(t, withRequired("-checkpoint-file="+cpPath)...)
	if code != 1 {
		t.Fatalf("checkpoint save failure exit=%d, want 1 (stderr=%q)", code, stderr)
	}
	if !strings.Contains(stderr, "saving checkpoint") {
		t.Errorf("stderr=%q, want saving checkpoint error", stderr)
	}
}

func TestNestedSourceCredentialsDepthBoundary(t *testing.T) {
	buildChain := func(depth int, leaf string) string {
		cur := leaf
		for range depth {
			cur = `{"type":"impersonated_service_account","service_account_impersonation_url":"https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/sa@p.iam.gserviceaccount.com:generateAccessToken","source_credentials":` + cur + `}`
		}
		return cur
	}
	leaf := `{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":"rt","universe_domain":"partner.example"}`

	// Depth 8 (exactly maxNestedCredentialDepth nested source_credentials levels)
	// must be accepted and propagate the leaf universe_domain.
	depth8 := []byte(buildChain(8, leaf))
	inspected, err := inspectAndValidateCredentialsJSON(depth8, "credentials.json", true, "partner.example", "-universe-domain", "")
	if err != nil {
		t.Fatalf("depth 8 nested credentials unexpectedly rejected: %v", err)
	}
	if inspected.effectiveUniverse != "partner.example" {
		t.Errorf("depth 8 effectiveUniverse = %q, want partner.example", inspected.effectiveUniverse)
	}

	// Depth 9 (one level beyond maxNestedCredentialDepth) must fail closed.
	depth9 := []byte(buildChain(9, leaf))
	if _, err := inspectAndValidateCredentialsJSON(depth9, "credentials.json", true, "partner.example", "-universe-domain", ""); err == nil || !strings.Contains(err.Error(), "maximum depth") {
		t.Fatalf("depth 9 nested credentials err = %v, want maximum depth error", err)
	}
}

func TestCLIConfigEnvSourcedBlockedKeysRedactsSecrets(t *testing.T) {
	cases := []struct {
		name string
		env  string
	}{
		{name: "flow YAML list", env: "[x-session, x-tenant-key]"},
		{name: "block YAML list", env: "- x-session\n- x-tenant-key"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("TEST_BACKFILL_BLOCKED_KEYS", tc.env)
			yamlPath := filepath.Join(t.TempDir(), "collector.yaml")
			yamlContent := `
exporters:
  bigquery:
    project: yaml-project
    dataset: yaml_dataset
    traces:
      table: yaml_spans
    redaction:
      enabled: true
      blocked_keys: "${env:TEST_BACKFILL_BLOCKED_KEYS}"
      mask_replacement: "<YAML_MASK>"
`
			if err := os.WriteFile(yamlPath, []byte(yamlContent), 0o600); err != nil {
				t.Fatal(err)
			}

			e := startEnv(t)
			e.gcs.put("exports/data.jsonl", jsonl(spansLine))
			code, stdout, stderr := runCommand(t,
				"-source-gcs-prefix="+testSource,
				"-config="+yamlPath,
			)
			if code != 0 {
				t.Fatalf("exit=%d, stderr=%q, stdout:\n%s", code, stderr, stdout)
			}
			rows := e.bq.Rows("yaml_spans")
			if len(rows) != 2 {
				t.Fatalf("yaml_spans rows = %d, want 2", len(rows))
			}
			attrsDump := strings.Join(column(rows, "attributes"), " ")
			if strings.Contains(attrsDump, "session-cleartext") {
				t.Errorf("cleartext x-session secret leaked to BigQuery: %s", attrsDump)
			}
			if !strings.Contains(attrsDump, "<YAML_MASK>") {
				t.Errorf("expected <YAML_MASK> redaction marker in BigQuery rows: %s", attrsDump)
			}
		})
	}
}

func TestCLIConfigRepoExamplesWithOverridesAndUnsetEnv(t *testing.T) {
	for _, relPath := range []string{
		filepath.Join("..", "..", "example", "otel-collector-config.yml"),
		filepath.Join("..", "..", "example", "otel-collector-high-volume-logs.yaml"),
	} {
		t.Run(filepath.Base(relPath)+"_cli_overrides_unset_env", func(t *testing.T) {
			unsetEnvForTest(t, "BQ_PROJECT", "BQ_DATASET", "BQ_LOCATION")
			e := startEnv(t)
			e.gcs.put("exports/a.jsonl", jsonl(spansLine, logsLine))

			code, stdout, stderr := runCommand(t,
				"-source-gcs-prefix="+testSource,
				"-config="+relPath,
				"-project=cli-override-proj",
				"-dataset=cli_override_ds",
				"-dry-run",
			)
			if code != 0 {
				t.Fatalf("exit=%d, want 0 (stderr=%q, stdout:\n%s)", code, stderr, stdout)
			}
			if !strings.Contains(stdout, "cli-override-proj.cli_override_ds") {
				t.Errorf("stdout missing overridden destination:\n%s", stdout)
			}
		})

		t.Run(filepath.Base(relPath)+"_env_project_dataset_unset_location", func(t *testing.T) {
			unsetEnvForTest(t, "BQ_LOCATION")
			t.Setenv("BQ_PROJECT", "env-example-proj")
			t.Setenv("BQ_DATASET", "env_example_ds")
			e := startEnv(t)
			e.gcs.put("exports/a.jsonl", jsonl(spansLine, logsLine))

			code, stdout, stderr := runCommand(t,
				"-source-gcs-prefix="+testSource,
				"-config="+relPath,
				"-dry-run",
			)
			if code != 0 {
				t.Fatalf("exit=%d, want 0 (stderr=%q, stdout:\n%s)", code, stderr, stdout)
			}
			if !strings.Contains(stdout, "env-example-proj.env_example_ds") {
				t.Errorf("stdout missing env destination:\n%s", stdout)
			}
		})

		t.Run(filepath.Base(relPath)+"_unset_project_without_override_fails_closed", func(t *testing.T) {
			unsetEnvForTest(t, "BQ_PROJECT", "BQ_LOCATION")
			t.Setenv("BQ_DATASET", "env_example_ds")

			code, _, stderr := runCommand(t,
				"-source-gcs-prefix="+testSource,
				"-config="+relPath,
				"-dry-run",
			)
			if code != 2 {
				t.Fatalf("exit=%d, want 2 (stderr=%q)", code, stderr)
			}
			if !strings.Contains(stderr, "BQ_PROJECT") {
				t.Errorf("stderr=%q, want unset BQ_PROJECT error", stderr)
			}
		})
	}
}

func TestCLIConfigLimitsMaxNestingDepthPreservesDeepAttributeWithRedaction(t *testing.T) {
	// Build a depth-18 nested kvlistValue attribute inside an OTLP traces JSONL line.
	const deepVal = "deep-cli-value-18"
	nestedVal := `{"stringValue":"` + deepVal + `"}`
	for range 17 {
		nestedVal = `{"kvlistValue":{"values":[{"key":"n","value":` + nestedVal + `}]}}`
	}
	deepSpanLine := `{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"checkout"}}]},"scopeSpans":[{"spans":[{"traceId":"0102030405060708090a0b0c0d0e0f10","spanId":"0102030405060708","name":"deep-op","startTimeUnixNano":"1741944413589793000","endTimeUnixNano":"1741944413689793000","attributes":[{"key":"authorization","value":{"stringValue":"Bearer cli-secret"}},{"key":"nested","value":` + nestedVal + `}]}]}]}]}`

	yamlPath := filepath.Join(t.TempDir(), "deep-limits.yaml")
	if err := os.WriteFile(yamlPath, []byte(`
exporters:
  bigquery:
    project: yaml-project
    dataset: yaml_dataset
    redaction:
      enabled: true
    limits:
      max_nesting_depth: 20
`), 0o600); err != nil {
		t.Fatal(err)
	}

	e := startEnv(t)
	e.gcs.put("exports/deep.jsonl", jsonl(deepSpanLine))
	code, stdout, stderr := runCommand(t,
		"-source-gcs-prefix="+testSource,
		"-config="+yamlPath,
	)
	if code != 0 {
		t.Fatalf("exit=%d, stderr=%q, stdout:\n%s", code, stderr, stdout)
	}
	rows := e.bq.Rows("otel_spans")
	if len(rows) != 1 {
		t.Fatalf("otel_spans rows = %d, want 1", len(rows))
	}
	attrsDump := strings.Join(column(rows, "attributes"), " ")
	if !strings.Contains(attrsDump, deepVal) {
		t.Errorf("depth-18 attribute value was silently redacted: %s", attrsDump)
	}
	if strings.Contains(attrsDump, "Bearer cli-secret") {
		t.Errorf("authorization secret leaked to BigQuery: %s", attrsDump)
	}
}

func TestCLIConfigOverriddenFieldsAndIgnoredSectionsEndToEnd(t *testing.T) {
	unsetEnvForTest(t,
		"UNSET_CLI_PROJECT",
		"UNSET_CLI_DATASET",
		"UNSET_CLI_LOCATION",
		"UNSET_CLI_TRACES",
		"UNSET_CLI_LOGS",
		"UNSET_CLI_METRICS",
		"UNSET_CLI_POOL",
		"UNSET_CLI_LOG_NAME",
		"UNSET_CLI_INSERT_ID",
		"UNSET_CLI_REDACT_EN",
		"UNSET_CLI_REDACT_KEYS",
		"UNSET_CLI_QUOTA",
		"UNSET_CLI_UNIVERSE",
		"UNSET_CLI_EP_URL",
		"UNSET_CLI_EP_INSEC",
		"UNSET_CLI_CRED_JSON",
		"UNSET_CLI_OFFLOAD_BUCKET",
		"UNSET_CLI_QUARANTINE_TBL",
	)

	yamlPath := filepath.Join(t.TempDir(), "all-overridden.yaml")
	if err := os.WriteFile(yamlPath, []byte(`
exporters:
  bigquery:
    project: "${env:UNSET_CLI_PROJECT}"
    dataset: "${env:UNSET_CLI_DATASET}"
    location: "${env:UNSET_CLI_LOCATION}"
    offload:
      enabled: true
      bucket: "${env:UNSET_CLI_OFFLOAD_BUCKET}"
    quarantine:
      enabled: true
      table: "${env:UNSET_CLI_QUARANTINE_TBL}"
    sending_queue:
      enabled: true
      storage: "${file:/nonexistent/queue-ext}"
    traces:
      table: "${env:UNSET_CLI_TRACES}"
    logs:
      table: "${env:UNSET_CLI_LOGS}"
      log_name_attribute: "${env:UNSET_CLI_LOG_NAME}"
      insert_id_attribute: "${env:UNSET_CLI_INSERT_ID}"
    metrics:
      table: "${env:UNSET_CLI_METRICS}"
    write:
      stream_pool_size: "${env:UNSET_CLI_POOL}"
    redaction:
      enabled: "${env:UNSET_CLI_REDACT_EN}"
      blocked_keys: "${env:UNSET_CLI_REDACT_KEYS}"
    credentials:
      file: "${file:/nonexistent/collector-sa.json}"
      json: "${env:UNSET_CLI_CRED_JSON}"
      quota_project: "${env:UNSET_CLI_QUOTA}"
      universe_domain: "${env:UNSET_CLI_UNIVERSE}"
    endpoint:
      url: "${env:UNSET_CLI_EP_URL}"
      insecure: "${env:UNSET_CLI_EP_INSEC}"
`), 0o600); err != nil {
		t.Fatal(err)
	}

	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"access_token":"scoped-cli-token","token_type":"Bearer","expires_in":3600}`)
	}))
	defer tokenSrv.Close()
	cliCredFile := writeBackfillExtCreds(t, tokenSrv.URL, "")

	gcs := &fakeGCS{objects: map[string][]byte{}}
	gcs.put("exports/a.jsonl", jsonl(spansLine, logsLine))
	gcsSrv := httptest.NewServer(gcs)
	defer gcsSrv.Close()

	code, stdout, stderr := runCommand(t,
		"-source-gcs-prefix="+testSource,
		"-config="+yamlPath,
		"-project=cli-proj",
		"-dataset=cli_ds",
		"-traces-table=cli_spans",
		"-logs-table=cli_logs",
		"-metrics-table=cli_metrics",
		"-stream-pool-size=2",
		"-log-name-attribute=cli.log_name",
		"-insert-id-attribute=cli.insert_id",
		"-redact=false",
		"-redact-keys=x-cli-key",
		"-quota-project=cli-quota-proj",
		"-universe-domain=googleapis.com",
		"-credentials-file="+cliCredFile,
		"-bigquery-endpoint=https://bigquerystorage.googleapis.com:443",
		"-storage-endpoint="+gcsSrv.URL,
		"-dry-run",
	)
	if code != 0 {
		t.Fatalf("exit=%d, want 0 (stderr=%q, stdout:\n%s)", code, stderr, stdout)
	}
	if !strings.Contains(stdout, "cli-proj.cli_ds") {
		t.Errorf("stdout missing overridden destination:\n%s", stdout)
	}
}

func TestCLIConfigRedactFalseAndSingleSignalAndDelimitedRedaction(t *testing.T) {
	t.Run("CLI -redact=false alone skips unset YAML redaction.* keys", func(t *testing.T) {
		unsetEnvForTest(t, "UNSET_RF_ENABLED", "UNSET_RF_KEYS", "UNSET_RF_PATS")
		yamlPath := filepath.Join(t.TempDir(), "redact-false.yaml")
		if err := os.WriteFile(yamlPath, []byte(`
exporters:
  bigquery:
    project: cli-proj
    dataset: cli_ds
    redaction:
      enabled: "${env:UNSET_RF_ENABLED}"
      blocked_keys: "${env:UNSET_RF_KEYS}"
      blocked_value_patterns: "${env:UNSET_RF_PATS}"
      mask_replacement: "${file:/nonexistent/mask}"
`), 0o600); err != nil {
			t.Fatal(err)
		}
		e := startEnv(t)
		e.gcs.put("exports/a.jsonl", jsonl(spansLine))
		code, stdout, stderr := runCommand(t,
			"-source-gcs-prefix="+testSource,
			"-config="+yamlPath,
			"-redact=false",
			"-dry-run",
		)
		if code != 0 {
			t.Fatalf("exit=%d, want 0 (stderr=%q, stdout:\n%s)", code, stderr, stdout)
		}
	})

	t.Run("single -signal=traces skips unset logs.* and metrics.* YAML keys", func(t *testing.T) {
		unsetEnvForTest(t, "UNSET_SIG_LOGS_TBL", "UNSET_SIG_LOG_NAME", "UNSET_SIG_INSERT_ID", "UNSET_SIG_SYNTH", "UNSET_SIG_METRICS_TBL")
		yamlPath := filepath.Join(t.TempDir(), "single-signal.yaml")
		if err := os.WriteFile(yamlPath, []byte(`
exporters:
  bigquery:
    project: cli-proj
    dataset: cli_ds
    traces:
      table: custom_spans
    logs:
      table: "${env:UNSET_SIG_LOGS_TBL}"
      log_name_attribute: "${env:UNSET_SIG_LOG_NAME}"
      insert_id_attribute: "${env:UNSET_SIG_INSERT_ID}"
      synthesize_insert_id: "${env:UNSET_SIG_SYNTH}"
    metrics:
      table: "${env:UNSET_SIG_METRICS_TBL}"
`), 0o600); err != nil {
			t.Fatal(err)
		}
		e := startEnv(t)
		e.gcs.put("exports/a.jsonl", jsonl(spansLine))
		code, stdout, stderr := runCommand(t,
			"-source-gcs-prefix="+testSource,
			"-config="+yamlPath,
			"-signal=traces",
			"-dry-run",
		)
		if code != 0 {
			t.Fatalf("exit=%d, want 0 (stderr=%q, stdout:\n%s)", code, stderr, stdout)
		}
		if !strings.Contains(stdout, "custom_spans") {
			t.Errorf("stdout missing custom_spans:\n%s", stdout)
		}
	})

	t.Run("confmap ::-delimited redaction::blocked_keys redacts secrets end-to-end", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			yaml string
		}{
			{
				name: "all delimited",
				yaml: `
exporters:
  bigquery:
    project: yaml-project
    dataset: yaml_dataset
    redaction::enabled: true
    redaction::blocked_keys:
      - x-session
    redaction::mask_replacement: "<DELIM_E2E>"
`,
			},
			{
				name: "nested enabled with flat delimited blocked_keys",
				yaml: `
exporters:
  bigquery:
    project: yaml-project
    dataset: yaml_dataset
    redaction:
      enabled: true
    redaction::blocked_keys:
      - x-session
    redaction::mask_replacement: "<DELIM_E2E>"
`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				yamlPath := filepath.Join(t.TempDir(), "delim-redact.yaml")
				if err := os.WriteFile(yamlPath, []byte(tc.yaml), 0o600); err != nil {
					t.Fatal(err)
				}
				e := startEnv(t)
				e.gcs.put("exports/a.jsonl", jsonl(spansLine))
				code, stdout, stderr := runCommand(t,
					"-source-gcs-prefix="+testSource,
					"-config="+yamlPath,
				)
				if code != 0 {
					t.Fatalf("exit=%d, stderr=%q, stdout:\n%s", code, stderr, stdout)
				}
				rows := e.bq.Rows("otel_spans")
				if len(rows) != 2 {
					t.Fatalf("otel_spans rows = %d, want 2", len(rows))
				}
				attrsDump := strings.Join(column(rows, "attributes"), " ")
				if strings.Contains(attrsDump, "session-cleartext") {
					t.Errorf("cleartext x-session leaked when configured via redaction::blocked_keys: %s", attrsDump)
				}
				if !strings.Contains(attrsDump, "<DELIM_E2E>") {
					t.Errorf("missing <DELIM_E2E> redaction marker: %s", attrsDump)
				}
			})
		}
	})
}

// TestCLIConfigPseudonymizesKeys runs -config with the exporter's
// pseudonymization settings: a pseudonymized value reaches BigQuery only as
// the pseudonym the exporter writes, an invalid setting stops the run before
// anything is appended, and hmac_key never appears in the output.
func TestCLIConfigPseudonymizesKeys(t *testing.T) {
	// Test data, not a credential.
	const hmacKey = "backfill-cli-hmac-key-0123"
	t.Setenv("TEST_BACKFILL_HMAC_KEY", hmacKey)
	mac := hmac.New(sha256.New, []byte(hmacKey))
	mac.Write([]byte("session-cleartext"))
	pseudonym := "hmac-sha256:k2026:" + hex.EncodeToString(mac.Sum(nil))

	writeConfig := func(t *testing.T, body string) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "collector.yaml")
		yamlContent := "exporters:\n  bigquery:\n    project: yaml-project\n    dataset: yaml_dataset\n" + body
		if err := os.WriteFile(path, []byte(yamlContent), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	checkNoKey := func(t *testing.T, key, stdout, stderr string) {
		t.Helper()
		if strings.Contains(stdout, key) || strings.Contains(stderr, key) {
			t.Error("the output includes hmac_key")
		}
	}

	t.Run("pseudonymizes", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body string
			args []string
		}{
			{
				name: "alongside the built-in keys",
				body: `    redaction:
      enabled: true
      hmac_key: "${env:TEST_BACKFILL_HMAC_KEY}"
      hmac_key_id: k2026
      pseudonymize_keys: [x-session]
`,
			},
			{
				name: "with disable_default_keys and only pseudonymize_keys",
				body: `    redaction:
      enabled: true
      disable_default_keys: true
      hmac_key: "${env:TEST_BACKFILL_HMAC_KEY}"
      hmac_key_id: k2026
      pseudonymize_keys: [X-Session]
`,
			},
			{
				name: "with ::-delimited keys",
				body: `    redaction::enabled: true
    redaction::hmac_key: "${env:TEST_BACKFILL_HMAC_KEY}"
    redaction::hmac_key_id: k2026
    redaction::pseudonymize_keys: [x-session]
`,
			},
			{
				name: "when -redact enables redaction",
				body: `    redaction:
      enabled: false
      hmac_key: "${env:TEST_BACKFILL_HMAC_KEY}"
      hmac_key_id: k2026
      pseudonymize_keys: [x-session]
`,
				args: []string{"-redact"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := startEnv(t)
				e.gcs.put("exports/data.jsonl", jsonl(spansLine))
				args := append([]string{"-source-gcs-prefix=" + testSource, "-config=" + writeConfig(t, tc.body)}, tc.args...)
				code, stdout, stderr := runCommand(t, args...)
				if code != 0 {
					t.Fatalf("exit=%d, stderr=%q, stdout:\n%s", code, stderr, stdout)
				}
				checkNoKey(t, hmacKey, stdout, stderr)
				rows := e.bq.Rows("otel_spans")
				if len(rows) != 2 {
					t.Fatalf("otel_spans rows = %d, want 2", len(rows))
				}
				attrs := strings.Join(column(rows, "attributes"), " ")
				if strings.Contains(attrs, "session-cleartext") {
					t.Errorf("cleartext x-session reached BigQuery: %s", attrs)
				}
				if !strings.Contains(attrs, pseudonym) {
					t.Errorf("x-session is not the pseudonym %q: %s", pseudonym, attrs)
				}
			})
		}
	})

	t.Run("rejects", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			key  string
			body string
			want string
		}{
			{
				name: "short hmac_key",
				key:  "short-hmac-key",
				body: `    redaction:
      enabled: true
      hmac_key: short-hmac-key
      pseudonymize_keys: [x-session]
`,
				want: "hmac_key must be at least 16 bytes",
			},
			{
				name: "missing hmac_key",
				key:  hmacKey,
				body: `    redaction:
      enabled: true
      pseudonymize_keys: [x-session]
`,
				want: "hmac_key must be at least 16 bytes when pseudonymize_keys is set",
			},
			{
				name: "invalid hmac_key_id",
				key:  hmacKey,
				body: `    redaction:
      enabled: true
      hmac_key: "${env:TEST_BACKFILL_HMAC_KEY}"
      hmac_key_id: "k:2026"
      pseudonymize_keys: [x-session]
`,
				want: "hmac_key_id must be 1 to 32 ASCII letters, digits, '_', or '-'",
			},
			{
				name: "pseudonymize_keys overlaps a built-in blocked key",
				key:  hmacKey,
				body: `    redaction:
      enabled: true
      hmac_key: "${env:TEST_BACKFILL_HMAC_KEY}"
      pseudonymize_keys: [x-session, authorization]
`,
				want: `pseudonymize_keys[1] "authorization" overlaps blocked key "authorization"`,
			},
			{
				name: "log_name_attribute is pseudonymized",
				key:  hmacKey,
				body: `    logs:
      log_name_attribute: x-session
    redaction:
      enabled: true
      hmac_key: "${env:TEST_BACKFILL_HMAC_KEY}"
      pseudonymize_keys: [x-session]
`,
				want: `log_name_attribute "x-session" matches pseudonymize_keys and would be replaced by a pseudonym on every record`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := startEnv(t)
				e.gcs.put("exports/data.jsonl", jsonl(spansLine))
				code, stdout, stderr := runCommand(t, "-source-gcs-prefix="+testSource, "-config="+writeConfig(t, tc.body))
				if code != 2 || !strings.Contains(stderr, tc.want) {
					t.Fatalf("exit=%d, stderr=%q, want exit 2 and %q", code, stderr, tc.want)
				}
				checkNoKey(t, tc.key, stdout, stderr)
				if got := e.bq.RowCount("otel_spans"); got != 0 {
					t.Errorf("otel_spans holds %d rows after a rejected redaction config, want 0", got)
				}
			})
		}
	})

	t.Run("skips the settings when redaction is off", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			enabled string
			args    []string
		}{
			{name: "-redact=false", enabled: "true", args: []string{"-redact=false"}},
			{name: "redaction.enabled false", enabled: "false"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				body := `    redaction:
      enabled: ` + tc.enabled + `
      hmac_key: "${file:/nonexistent/hmac-key}"
      hmac_key_id: "${file:/nonexistent/hmac-key-id}"
      pseudonymize_keys: "${file:/nonexistent/pseudonymize-keys}"
`
				e := startEnv(t)
				e.gcs.put("exports/data.jsonl", jsonl(spansLine))
				args := append([]string{"-source-gcs-prefix=" + testSource, "-config=" + writeConfig(t, body)}, tc.args...)
				code, stdout, stderr := runCommand(t, args...)
				if code != 0 {
					t.Fatalf("exit=%d, stderr=%q, stdout:\n%s", code, stderr, stdout)
				}
				if attrs := strings.Join(column(e.bq.Rows("otel_spans"), "attributes"), " "); !strings.Contains(attrs, "session-cleartext") {
					t.Errorf("x-session was redacted although redaction is off: %s", attrs)
				}
			})
		}
	})

	t.Run("warns when a fallback log identity attribute is pseudonymized", func(t *testing.T) {
		e := startEnv(t)
		e.gcs.put("exports/logs.jsonl", jsonl(logsLine))
		body := `    redaction:
      enabled: true
      hmac_key: "${env:TEST_BACKFILL_HMAC_KEY}"
      pseudonymize_keys: [log.iostream]
`
		code, stdout, stderr := runCommand(t, "-source-gcs-prefix="+testSource, "-config="+writeConfig(t, body), "-signal=logs", "-progress=false")
		if code != 0 {
			t.Fatalf("exit=%d, stderr=%q, stdout:\n%s", code, stderr, stdout)
		}
		checkNoKey(t, hmacKey, stdout, stderr)
		for _, want := range []string{
			"bq-otel-backfill: warning: redaction.pseudonymize_keys matches built-in fallback log_name attribute(s)",
			"may use a pseudonymized fallback for log_name",
			"matched_attributes=log.iostream",
			"pseudonymized_attributes=log.iostream",
		} {
			if !strings.Contains(stderr, want) {
				t.Errorf("stderr does not contain %q:\n%s", want, stderr)
			}
		}
	})
}
