// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"fmt"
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
	"time"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	bigqueryapi "google.golang.org/api/bigquery/v2"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/validate"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cliauth"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
)

// writeCollectorConfig writes text as a Collector configuration file and
// returns its path.
func writeCollectorConfig(t *testing.T, text string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "collector.yaml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// bigqueryExporterConfig returns a Collector configuration whose only
// bigquery exporter has the given settings, one per line.
func bigqueryExporterConfig(settings ...string) string {
	var b strings.Builder
	b.WriteString("receivers:\n  otlp:\n    protocols:\n      grpc:\nexporters:\n  debug:\n  bigquery:\n")
	for _, line := range settings {
		b.WriteString("    " + line + "\n")
	}
	b.WriteString("service:\n  pipelines:\n    logs:\n      receivers: [otlp]\n      exporters: [debug, bigquery]\n")
	return b.String()
}

// unsetEnv makes sure name is unset for the test, and restores it afterwards.
func unsetEnv(t *testing.T, name string) {
	t.Helper()
	t.Setenv(name, "")
	if err := os.Unsetenv(name); err != nil {
		t.Fatal(err)
	}
}

func TestConfigSuppliesDestination(t *testing.T) {
	f := startFake(t)
	f.edit(func() {
		for from, to := range map[string]string{
			"otel_spans": "spans_v2", "otel_logs": "logs_v2", "otel_metrics": "metrics_v2", "otel_quarantine": "dlq_v2",
		} {
			f.objects[to] = f.objects[from]
			delete(f.objects, from)
		}
	})
	config := writeCollectorConfig(t, bigqueryExporterConfig(
		"project: "+testProject,
		"dataset: "+testDataset,
		"location: EU",
		"traces:",
		"  table: spans_v2",
		"  partition_granularity: HOUR",
		"logs:",
		"  table: logs_v2",
		"metrics:",
		"  table: metrics_v2",
		"quarantine:",
		"  enabled: true",
		"  table: dlq_v2",
		"auto_create:",
		"  tables: false",
	))
	code, stdout, stderr := runCommand(t, "-config="+config, "-checks=schema")
	if code != 0 || stderr != "" {
		t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}
	for _, want := range []string{
		"bq-otel-validate: project test-project, dataset telemetry, schema " + schema.Version + "\n",
		"traces table (test-project.telemetry.spans_v2): matches schema",
		"logs table (test-project.telemetry.logs_v2): matches schema",
		"metrics table (test-project.telemetry.metrics_v2): matches schema",
		"quarantine table (test-project.telemetry.dlq_v2): matches schema",
		"\nCONFORMANT: 5 passed, 0 warnings, 0 failed, 0 skipped\n",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout does not contain %q:\n%s", want, stdout)
		}
	}
	f.verify(t, 0)
}

// TestConfigDoesNotSupplyLocation checks that the exporter's location, which
// the exporter itself uses only to create a dataset, does not become
// -location: the dry runs run where the dataset is.
func TestConfigDoesNotSupplyLocation(t *testing.T) {
	config := writeCollectorConfig(t, bigqueryExporterConfig("project: "+testProject, "dataset: "+testDataset, "location: asia-northeast1"))
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, "EU"},
		{[]string{"-location=europe-west1"}, "europe-west1"},
	} {
		f := startFake(t)
		f.edit(func() { f.datasetLocation = "EU" })
		code, stdout, stderr := runCommand(t, append([]string{"-config=" + config, "-checks=views", "-signals=traces"}, tc.args...)...)
		if code != 0 || stderr != "" {
			t.Fatalf("%v: exit %d, stderr %q, stdout:\n%s", tc.args, code, stderr, stdout)
		}
		f.mu.Lock()
		locations := slices.Clone(f.jobLocations)
		f.mu.Unlock()
		if len(locations) == 0 || slices.ContainsFunc(locations, func(l string) bool { return l != tc.want }) {
			t.Errorf("%v: dry-run job locations = %v, want only %s", tc.args, locations, tc.want)
		}
	}
}

// TestConfigQuarantineFollowsExporter checks that, with -config, the
// quarantine table is checked only when the exporter enables quarantine,
// unless -quarantine says otherwise.
func TestConfigQuarantineFollowsExporter(t *testing.T) {
	const (
		withQuarantine    = "\nCONFORMANT: 5 passed, 0 warnings, 0 failed, 0 skipped\n"
		withoutQuarantine = "\nCONFORMANT: 4 passed, 0 warnings, 0 failed, 0 skipped\n"
		missingQuarantine = "FAIL  schema         quarantine table (test-project.telemetry.otel_quarantine): table not found\n"
	)
	destination := []string{"project: " + testProject, "dataset: " + testDataset}
	for _, tc := range []struct {
		name           string
		settings       []string
		args           []string
		dropQuarantine bool
		wantCode       int
		want           string
	}{
		{name: "exporter leaves quarantine off", dropQuarantine: true, want: withoutQuarantine},
		{name: "exporter disables quarantine", settings: []string{"quarantine:", "  enabled: false", "  table: dlq"}, dropQuarantine: true, want: withoutQuarantine},
		{name: "the table of a disabled quarantine is not read", settings: []string{"quarantine:", "  table: ${env:BQ_OTEL_VALIDATE_TEST_UNSET_DLQ}"}, dropQuarantine: true, want: withoutQuarantine},
		{name: "-quarantine=false leaves the quarantine table unread", settings: []string{"quarantine:", "  enabled: true", `  table: ""`}, args: []string{"-quarantine=false"}, dropQuarantine: true, want: withoutQuarantine},
		{name: "exporter enables quarantine", settings: []string{"quarantine:", "  enabled: true"}, want: withQuarantine},
		{name: "exporter enables quarantine on a missing table", settings: []string{"quarantine:", "  enabled: true"}, dropQuarantine: true, wantCode: 1, want: missingQuarantine},
		{name: "-quarantine overrides an exporter that leaves it off", args: []string{"-quarantine"}, dropQuarantine: true, wantCode: 1, want: missingQuarantine},
		{name: "-quarantine-table alone follows exporter quarantine.enabled=false", settings: []string{"quarantine:", "  enabled: false"}, args: []string{"-quarantine-table=custom_dlq"}, dropQuarantine: true, want: withoutQuarantine},
		{name: "-quarantine with -quarantine-table overrides disabled quarantine", settings: []string{"quarantine:", "  enabled: false"}, args: []string{"-quarantine", "-quarantine-table=custom_dlq"}, dropQuarantine: true, wantCode: 1, want: "FAIL  schema         quarantine table (test-project.telemetry.custom_dlq): table not found\n"},
		{name: "-quarantine=false overrides an exporter that enables it", settings: []string{"quarantine:", "  enabled: true"}, args: []string{"-quarantine=false"}, dropQuarantine: true, want: withoutQuarantine},
	} {
		t.Run(tc.name, func(t *testing.T) {
			unsetEnv(t, "BQ_OTEL_VALIDATE_TEST_UNSET_DLQ")
			f := startFake(t)
			if tc.dropQuarantine {
				f.edit(func() { delete(f.objects, "otel_quarantine") })
			}
			config := writeCollectorConfig(t, bigqueryExporterConfig(append(slices.Clone(destination), tc.settings...)...))
			code, stdout, stderr := runCommand(t, append([]string{"-config=" + config, "-checks=schema"}, tc.args...)...)
			if code != tc.wantCode || stderr != "" || !strings.Contains(stdout, tc.want) {
				t.Errorf("exit %d, stderr %q; want exit %d and stdout containing %q:\n%s", code, stderr, tc.wantCode, tc.want, stdout)
			}
			if got := strings.Contains(stdout, "quarantine table"); got != (tc.want != withoutQuarantine) {
				t.Errorf("stdout mentions the quarantine table = %v:\n%s", got, stdout)
			}
			f.verify(t, 0)
		})
	}
}

// TestConfigExplicitFlagsOverride gives each destination setting a value in
// the exporter block that makes the dataset non-conforming. Without the
// matching flag the run reports that value; with it, the flag's value is
// checked instead and the dataset conforms.
func TestConfigExplicitFlagsOverride(t *testing.T) {
	block := func(replace ...string) []string {
		settings := map[string]string{
			"project": testProject, "dataset": testDataset,
			"traces": "otel_spans", "logs": "otel_logs", "metrics": "otel_metrics", "quarantine": "otel_quarantine",
		}
		for i := 0; i < len(replace); i += 2 {
			settings[replace[i]] = replace[i+1]
		}
		return []string{
			"project: " + settings["project"],
			"dataset: " + settings["dataset"],
			"traces:", "  table: " + settings["traces"],
			"logs:", "  table: " + settings["logs"],
			"metrics:", "  table: " + settings["metrics"],
			"quarantine:", "  enabled: true", "  table: " + settings["quarantine"],
		}
	}
	for _, tc := range []struct {
		flag         string
		settings     []string
		fromExporter string // what the report says while the exporter's value is in use
	}{
		{"-project=" + testProject, block("project", "other-project"), "bq-otel-validate: project other-project, dataset telemetry,"},
		{"-dataset=" + testDataset, block("dataset", "other_dataset"), "bq-otel-validate: project test-project, dataset other_dataset,"},
		{"-traces-table=otel_spans", block("traces", "other_spans"), "traces table (test-project.telemetry.other_spans): table not found"},
		{"-logs-table=otel_logs", block("logs", "other_logs"), "logs table (test-project.telemetry.other_logs): table not found"},
		{"-metrics-table=otel_metrics", block("metrics", "other_metrics"), "metrics table (test-project.telemetry.other_metrics): table not found"},
		{"-quarantine-table=otel_quarantine", block("quarantine", "other_dlq"), "quarantine table (test-project.telemetry.other_dlq): table not found"},
		{"-quarantine=false", block("quarantine", "other_dlq"), "quarantine table (test-project.telemetry.other_dlq): table not found"},
	} {
		t.Run(tc.flag, func(t *testing.T) {
			config := writeCollectorConfig(t, bigqueryExporterConfig(tc.settings...))

			startFake(t)
			code, stdout, stderr := runCommand(t, "-config="+config, "-checks=schema")
			if code != 1 || stderr != "" || !strings.Contains(stdout, tc.fromExporter) {
				t.Fatalf("without %s: exit %d, stderr %q; want exit 1 and stdout containing %q:\n%s", tc.flag, code, stderr, tc.fromExporter, stdout)
			}

			f := startFake(t)
			code, stdout, stderr = runCommand(t, "-config="+config, "-checks=schema", tc.flag)
			if code != 0 || stderr != "" || !strings.Contains(stdout, "\nCONFORMANT: ") || strings.Contains(stdout, "other") {
				t.Fatalf("with %s: exit %d, stderr %q; want a conformant report that names no exporter value:\n%s", tc.flag, code, stderr, stdout)
			}
			f.verify(t, 0)
		})
	}
}

// grpcWriteFake serves a bqfake Storage Write API on its own loopback
// listener and records the credentials each call carries.
type grpcWriteFake struct {
	addr string

	mu    sync.Mutex
	auth  []string
	quota []string
}

func startGRPCWriteFake(t *testing.T, write *bqfake.Server) *grpcWriteFake {
	t.Helper()
	g := &grpcWriteFake{}
	srv := grpc.NewServer(grpc.UnaryInterceptor(func(
		ctx context.Context,
		req any,
		_ *grpc.UnaryServerInfo,
		handler grpc.UnaryHandler,
	) (any, error) {
		if md, ok := metadata.FromIncomingContext(ctx); ok {
			g.mu.Lock()
			g.auth = append(g.auth, md.Get("authorization")...)
			g.quota = append(g.quota, md.Get("x-goog-user-project")...)
			g.mu.Unlock()
		}
		return handler(ctx, req)
	}))
	storagepb.RegisterBigQueryWriteServer(srv, write)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g.addr = lis.Addr().String()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(lis)
	}()
	t.Cleanup(func() {
		srv.Stop()
		<-done
	})
	return g
}

func (g *grpcWriteFake) seen() (auth, quota []string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.auth), slices.Clone(g.quota)
}

func startTokenServer(t *testing.T, token string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"Bearer","expires_in":3600}`, token)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestConfigSuppliesCredentialsAndEndpoints runs every check from a
// configuration file alone. The exporter block names a credentials file, a
// quota project, a REST endpoint with a URL path, and a separate plaintext
// loopback Storage Write endpoint, which one -bigquery-endpoint value cannot
// express.
func TestConfigSuppliesCredentialsAndEndpoints(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	credFile := writeValidateExtCreds(t, startTokenServer(t, "config-cred-token").URL, "")
	write := bqfake.NewServer(t)
	f := newConformantFakeBigQuery(t, write)
	restSrv := httptest.NewServer(f)
	t.Cleanup(restSrv.Close)
	grpcFake := startGRPCWriteFake(t, write)

	config := writeCollectorConfig(t, bigqueryExporterConfig(
		"project: "+testProject,
		"dataset: "+testDataset,
		"quarantine:",
		"  enabled: true",
		"credentials:",
		fmt.Sprintf("  file: %q", credFile),
		"  quota_project: config-billing-proj",
		"endpoint:",
		"  url: "+grpcFake.addr,
		"  admin_url: "+restSrv.URL+"/bigquery/v2/",
		"  insecure: true",
	))

	assertCredentials := func(t *testing.T, wantQuota string) {
		t.Helper()
		f.mu.Lock()
		restAuth, restQuota := slices.Clone(f.authHeaders), slices.Clone(f.quotaProjects)
		f.mu.Unlock()
		grpcAuth, grpcQuota := grpcFake.seen()
		for api, got := range map[string][]string{"REST": restAuth, "gRPC": grpcAuth} {
			if len(got) == 0 || slices.ContainsFunc(got, func(h string) bool { return h != "Bearer config-cred-token" }) {
				t.Errorf("%s authorization = %v, want only Bearer config-cred-token", api, got)
			}
		}
		for api, got := range map[string][]string{"REST": restQuota, "gRPC": grpcQuota} {
			if len(got) == 0 || slices.ContainsFunc(got, func(h string) bool { return h != wantQuota }) {
				t.Errorf("%s quota project = %v, want only %s", api, got, wantQuota)
			}
		}
	}

	code, stdout, stderr := runCommand(t, "-config="+config)
	if code != 0 || stderr != "" {
		t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}
	if !strings.Contains(stdout, "\nCONFORMANT: 30 passed, 0 warnings, 0 failed, 0 skipped\n") {
		t.Errorf("unexpected stdout:\n%s", stdout)
	}
	f.verify(t, 1+3+len(viewNames))
	assertCredentials(t, "config-billing-proj")

	t.Run("-quota-project overrides credentials.quota_project", func(t *testing.T) {
		f.edit(func() { f.authHeaders, f.quotaProjects = nil, nil })
		grpcFake.mu.Lock()
		grpcFake.auth, grpcFake.quota = nil, nil
		grpcFake.mu.Unlock()
		code, stdout, stderr := runCommand(t, "-config="+config, "-quota-project=flag-billing-proj")
		if code != 0 || stderr != "" {
			t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
		}
		assertCredentials(t, "flag-billing-proj")
	})
}

// TestConfigExplicitEndpointReplacesEndpointBlock checks that
// -bigquery-endpoint replaces the exporter's whole endpoint block, including
// the settings no flag expresses.
func TestConfigExplicitEndpointReplacesEndpointBlock(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	credFile := writeValidateExtCreds(t, startTokenServer(t, "endpoint-flag-token").URL, "")
	f := newConformantFakeBigQuery(t, bqfake.NewServer(t))
	restSrv := httptest.NewServer(f)
	t.Cleanup(restSrv.Close)

	config := writeCollectorConfig(t, bigqueryExporterConfig(
		"project: "+testProject,
		"dataset: "+testDataset,
		"endpoint:",
		"  url: dns:///emulator.invalid:9050",
		"  admin_url: http://127.0.0.1:1/bigquery/v2/",
		"  without_authentication: true",
	))
	args := []string{"-config=" + config, "-checks=schema,iam", "-signals=traces", "-credentials-file=" + credFile}

	code, stdout, stderr := runCommand(t, args...)
	if code != 2 || stdout != "" || !strings.Contains(stderr, "exporters::bigquery::endpoint::without_authentication") || !strings.Contains(stderr, "-bigquery-endpoint") {
		t.Fatalf("exit %d, stdout %q, stderr %q; want exit 2 naming endpoint::without_authentication and -bigquery-endpoint", code, stdout, stderr)
	}

	code, stdout, stderr = runCommand(t, append(args, "-bigquery-endpoint="+restSrv.URL)...)
	if code != 0 || stderr != "" || !strings.Contains(stdout, "\nCONFORMANT: ") {
		t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}
	f.verify(t, 0)
}

func TestConfigSuppliesImpersonationAndUniverseDomain(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	const (
		universe = "sovereign.example"
		targetSA = "validator@sovereign-proj.iam.gserviceaccount.com"
	)
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", writeValidateExtCreds(t, startTokenServer(t, "ambient-config-token").URL, universe))

	var (
		iamMu      sync.Mutex
		gotIAMHost string
		gotIAMPath string
	)
	iamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		iamMu.Lock()
		gotIAMPath = r.URL.Path
		iamMu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
		_, _ = fmt.Fprintf(w, `{"accessToken":"impersonated-config-token","expireTime":%q}`, exp)
	}))
	defer iamSrv.Close()
	iamURL, err := url.Parse(iamSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	restore := cliauth.SetImpersonationHTTPTransport(func(base http.RoundTripper) http.RoundTripper {
		return rewriteValidateTransport{
			base:   base,
			target: iamURL,
			onRound: func(req *http.Request) {
				iamMu.Lock()
				gotIAMHost = req.URL.Host
				iamMu.Unlock()
			},
		}
	})
	defer restore()

	f := newConformantFakeBigQuery(t, bqfake.NewServer(t))
	restSrv := httptest.NewServer(f)
	defer restSrv.Close()

	config := writeCollectorConfig(t, bigqueryExporterConfig(
		"project: "+testProject,
		"dataset: "+testDataset,
		"credentials:",
		"  impersonate_service_account: "+targetSA,
		"  universe_domain: "+universe,
		"endpoint:",
		"  admin_url: "+restSrv.URL+"/bigquery/v2/",
	))
	code, stdout, stderr := runCommand(t, "-config="+config, "-checks=schema,iam", "-signals=traces")
	if code != 0 || stderr != "" {
		t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}
	iamMu.Lock()
	iamHost, iamPath := gotIAMHost, gotIAMPath
	iamMu.Unlock()
	if iamHost != "iamcredentials."+universe || !strings.Contains(iamPath, targetSA+":generateAccessToken") {
		t.Errorf("IAM request = (host=%q, path=%q), want iamcredentials.%s and %s", iamHost, iamPath, universe, targetSA)
	}
	f.mu.Lock()
	restAuth := slices.Clone(f.authHeaders)
	f.mu.Unlock()
	if !slices.Contains(restAuth, "Bearer impersonated-config-token") {
		t.Errorf("REST Authorization = %v, want Bearer impersonated-config-token", restAuth)
	}
	f.verify(t, 0)
}

// suppliedByConfig returns the flags that the "-config supplied" line of
// stderr says took the exporter's value.
func suppliedByConfig(stderr string) []string {
	for _, line := range strings.Split(stderr, "\n") {
		if rest, ok := strings.CutPrefix(line, "bq-otel-validate: -config supplied "); ok {
			list, _, _ := strings.Cut(rest, " from exporter ")
			return strings.Split(list, ", ")
		}
	}
	return nil
}

// TestConfigCredentialFlagsOverride checks the precedence of the credential
// flags over the exporter's credentials block. Every case ends before a
// credential is used: either in flag validation, or against the fake that
// takes unauthenticated calls.
func TestConfigCredentialFlagsOverride(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	const secret = "CONFIG_INLINE_KEY_SECRET_4417"
	credentialFlags := []string{"-credentials-file", "-impersonate-service-account", "-quota-project", "-universe-domain"}
	missing := filepath.Join(t.TempDir(), "collector-only-creds.json")
	missingFlag := filepath.Join(t.TempDir(), "flag-creds.json")
	destination := []string{"project: " + testProject, "dataset: " + testDataset}
	for _, tc := range []struct {
		name     string
		settings []string
		args     []string
		wantCode int
		want     []string // stderr contains each
		wantNot  []string // stderr contains none
		supplied string   // the one credential flag that takes the exporter's value
	}{
		{
			name:     "credentials.file is used",
			settings: []string{"credentials:", fmt.Sprintf("  file: %q", missing)},
			wantCode: 2,
			want:     []string{"reading -credentials-file", "collector-only-creds.json"},
			supplied: "-credentials-file",
		},
		{
			name:     "an empty -credentials-file selects application default credentials",
			settings: []string{"credentials:", fmt.Sprintf("  file: %q", missing)},
			args:     []string{"-credentials-file="},
		},
		{
			name:     "-credentials-file replaces credentials.file",
			settings: []string{"credentials:", fmt.Sprintf("  file: %q", missing)},
			args:     []string{"-credentials-file=" + missingFlag},
			wantCode: 2,
			want:     []string{"reading -credentials-file", "flag-creds.json"},
			wantNot:  []string{"collector-only-creds.json"},
		},
		{
			name:     "-impersonate-service-account replaces credentials.file",
			settings: []string{"credentials:", fmt.Sprintf("  file: %q", missing)},
			args:     []string{"-impersonate-service-account=not-an-email"},
			wantCode: 2,
			want:     []string{`invalid -impersonate-service-account "not-an-email"`},
			wantNot:  []string{"mutually exclusive", "collector-only-creds.json"},
		},
		{
			name:     "-credentials-file replaces credentials.impersonate_service_account",
			settings: []string{"credentials:", "  impersonate_service_account: collector@test-project.iam.gserviceaccount.com"},
			args:     []string{"-credentials-file=" + missingFlag},
			wantCode: 2,
			want:     []string{"reading -credentials-file", "flag-creds.json"},
			wantNot:  []string{"mutually exclusive"},
		},
		{
			name:     "credentials.impersonate_service_account is used",
			settings: []string{"credentials:", "  impersonate_service_account: not-an-email"},
			wantCode: 2,
			want:     []string{`invalid -impersonate-service-account "not-an-email"`},
			supplied: "-impersonate-service-account",
		},
		{
			name:     "credentials.file and credentials.impersonate_service_account",
			settings: []string{"credentials:", fmt.Sprintf("  file: %q", missing), "  impersonate_service_account: collector@test-project.iam.gserviceaccount.com"},
			wantCode: 2,
			want: []string{
				"exporters::bigquery::credentials::file and exporters::bigquery::credentials::impersonate_service_account are mutually exclusive",
				"; fix it or pass -credentials-file or -impersonate-service-account",
			},
			wantNot: []string{"collector-only-creds.json"},
		},
		{
			name:     "credentials.quota_project is used",
			settings: []string{"credentials:", "  quota_project: Bad Quota"},
			wantCode: 2,
			want:     []string{`invalid -quota-project "Bad Quota"`},
			supplied: "-quota-project",
		},
		{
			name:     "-quota-project replaces credentials.quota_project",
			settings: []string{"credentials:", "  quota_project: Bad Quota"},
			args:     []string{"-quota-project=flag-billing-proj"},
		},
		{
			name:     "credentials.universe_domain is used",
			settings: []string{"credentials:", "  universe_domain: bad domain"},
			wantCode: 2,
			want:     []string{`invalid -universe-domain "bad domain"`},
			supplied: "-universe-domain",
		},
		{
			name:     "-universe-domain replaces credentials.universe_domain",
			settings: []string{"credentials:", "  universe_domain: bad domain"},
			args:     []string{"-universe-domain=googleapis.com"},
		},
		{
			name:     "credentials.json is refused without echoing it",
			settings: []string{"credentials:", `  json: '{"type":"service_account","private_key":"` + secret + `"}'`},
			wantCode: 2,
			want:     []string{"exporters::bigquery::credentials::json holds inline credentials", "; fix it or pass -credentials-file or -impersonate-service-account"},
		},
		{
			name:     "an explicit credential flag replaces credentials.json",
			settings: []string{"credentials:", `  json: '{"type":"service_account","private_key":"` + secret + `"}'`},
			args:     []string{"-credentials-file="},
		},
		{
			name:     "credentials.impersonate_delegates is refused",
			settings: []string{"credentials:", "  impersonate_service_account: collector@test-project.iam.gserviceaccount.com", "  impersonate_delegates: [hop@test-project.iam.gserviceaccount.com]"},
			wantCode: 2,
			want:     []string{"exporters::bigquery::credentials::impersonate_delegates sets a delegation chain"},
		},
		{
			name:     "credentials.sts_audience is refused",
			settings: []string{"credentials:", "  sts_audience: https://bigquery.gdch.example"},
			wantCode: 2,
			want:     []string{"exporters::bigquery::credentials::sts_audience sets an STS audience"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := startFake(t)
			config := writeCollectorConfig(t, bigqueryExporterConfig(append(slices.Clone(destination), tc.settings...)...))
			code, stdout, stderr := runCommand(t, append([]string{"-config=" + config, "-checks=schema", "-signals=traces"}, tc.args...)...)
			if code != tc.wantCode {
				t.Fatalf("exit %d, want %d; stderr %q, stdout:\n%s", code, tc.wantCode, stderr, stdout)
			}
			f.verify(t, 0)
			if tc.wantCode == 0 && (stderr != "" || !strings.Contains(stdout, "\nCONFORMANT: ")) {
				t.Errorf("stderr %q, want a conformant report:\n%s", stderr, stdout)
			}
			if tc.wantCode == 2 && stdout != "" {
				t.Errorf("stdout %q, want none", stdout)
			}
			for _, want := range tc.want {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr does not contain %q:\n%s", want, stderr)
				}
			}
			for _, wantNot := range append(tc.wantNot, secret) {
				if strings.Contains(stderr+stdout, wantNot) {
					t.Errorf("output contains %q:\n%s%s", wantNot, stderr, stdout)
				}
			}
			supplied := suppliedByConfig(stderr)
			for _, flagName := range credentialFlags {
				if got, want := slices.Contains(supplied, flagName), flagName == tc.supplied; got != want {
					t.Errorf("stderr says -config supplied %v; %s in it = %v, want %v", supplied, flagName, got, want)
				}
			}
		})
	}
}

func TestConfigExpandsEnvironmentVariables(t *testing.T) {
	const (
		projectVar = "BQ_OTEL_VALIDATE_TEST_PROJECT"
		datasetVar = "BQ_OTEL_VALIDATE_TEST_DATASET"
		suffixVar  = "BQ_OTEL_VALIDATE_TEST_SUFFIX"
		unsetVar   = "BQ_OTEL_VALIDATE_TEST_UNSET"
	)
	config := writeCollectorConfig(t, bigqueryExporterConfig(
		"project: ${env:"+projectVar+"}",
		"dataset: ${"+datasetVar+"}",
		"traces:",
		"  table: ${env:"+unsetVar+":-otel_spans}",
		"logs:",
		"  table: otel_${env:"+suffixVar+"}",
	))
	t.Setenv(datasetVar, testDataset)
	t.Setenv(suffixVar, "logs")
	unsetEnv(t, unsetVar)

	t.Run("set variables are expanded", func(t *testing.T) {
		t.Setenv(projectVar, testProject)
		f := startFake(t)
		code, stdout, stderr := runCommand(t, "-config="+config, "-checks=schema")
		if code != 0 || stderr != "" {
			t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
		}
		for _, want := range []string{
			"bq-otel-validate: project test-project, dataset telemetry,",
			"traces table (test-project.telemetry.otel_spans): matches schema",
			"logs table (test-project.telemetry.otel_logs): matches schema",
			"\nCONFORMANT: 4 passed, 0 warnings, 0 failed, 0 skipped\n",
		} {
			if !strings.Contains(stdout, want) {
				t.Errorf("stdout does not contain %q:\n%s", want, stdout)
			}
		}
		f.verify(t, 0)
	})

	t.Run("an unset variable fails the run", func(t *testing.T) {
		unsetEnv(t, projectVar)
		f := startFake(t)
		code, stdout, stderr := runCommand(t, "-config="+config, "-checks=schema")
		want := "exporters::bigquery::project references environment variable " + projectVar + ", which is not set; fix it or pass -project"
		if code != 2 || stdout != "" || !strings.Contains(stderr, want) {
			t.Errorf("exit %d, stdout %q, stderr %q; want exit 2 and %q", code, stdout, stderr, want)
		}
		f.verify(t, 0)
	})

	t.Run("an explicit flag makes the unset variable irrelevant", func(t *testing.T) {
		unsetEnv(t, projectVar)
		f := startFake(t)
		code, stdout, stderr := runCommand(t, "-config="+config, "-checks=schema", "-project="+testProject)
		if code != 0 || stderr != "" || !strings.Contains(stdout, "\nCONFORMANT: 4 passed") {
			t.Errorf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
		}
		f.verify(t, 0)
	})

	t.Run("a table that is not checked is not resolved", func(t *testing.T) {
		t.Setenv(projectVar, testProject)
		unsetEnv(t, suffixVar)
		f := startFake(t)
		code, stdout, stderr := runCommand(t, "-config="+config, "-checks=schema", "-signals=traces,metrics")
		if code != 0 || stderr != "" || !strings.Contains(stdout, "\nCONFORMANT: 3 passed") {
			t.Errorf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
		}
		f.verify(t, 0)

		code, stdout, stderr = runCommand(t, "-config="+config, "-checks=schema")
		want := "exporters::bigquery::logs::table references environment variable " + suffixVar + ", which is not set; fix it or pass -logs-table"
		if code != 2 || stdout != "" || !strings.Contains(stderr, want) {
			t.Errorf("exit %d, stdout %q, stderr %q; want exit 2 and %q", code, stdout, stderr, want)
		}
	})
}

// TestConfigEndpointSettings checks the endpoint settings that end a run in
// flag validation, before any credential is loaded or any request is sent.
func TestConfigEndpointSettings(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	const supplied = "bq-otel-validate: -config supplied -project, -dataset, -quarantine, -bigquery-endpoint from exporter \"bigquery\"; an explicit flag overrides it\n"
	for _, tc := range []struct {
		name     string
		endpoint []string
		checks   string
		wantCode int
		want     []string
	}{
		{
			name:     "plaintext REST endpoint off the loopback",
			endpoint: []string{"admin_url: http://bigquery.example/bigquery/v2/"},
			checks:   "schema",
			wantCode: 2,
			want:     []string{"invalid -bigquery-endpoint: plain http:// is only allowed for loopback endpoints\n", supplied},
		},
		{
			name:     "insecure write endpoint off the loopback",
			endpoint: []string{"url: bigquerystorage.example:443", "insecure: true"},
			checks:   "storage-write",
			wantCode: 2,
			want:     []string{"invalid -bigquery-endpoint: plain http:// is only allowed for loopback endpoints\n", supplied},
		},
		{
			name:     "write endpoint with a URL path",
			endpoint: []string{"url: https://proxy.example/storage"},
			checks:   "storage-write",
			wantCode: 2,
			want:     []string{"Storage Write API gRPC endpoint must not include a URL path", supplied},
		},
		{
			name:     "write endpoint with a gRPC resolver scheme",
			endpoint: []string{"url: dns:///bigquerystorage.example:443"},
			checks:   "storage-write",
			wantCode: 2,
			want:     []string{"exporters::bigquery::endpoint::url uses a gRPC resolver scheme, which bq-otel-validate cannot dial; fix it or pass -bigquery-endpoint\n"},
		},
		{
			name:     "a write endpoint that the run does not need is not read",
			endpoint: []string{"url: dns:///bigquerystorage.example:443"},
			checks:   "schema",
		},
		{
			name:     "a REST endpoint that the run does not need is not read",
			endpoint: []string{"admin_url: ${env:BQ_OTEL_VALIDATE_TEST_UNSET_ADMIN_URL}", "url: https://proxy.example/storage"},
			checks:   "storage-write",
			wantCode: 2,
			want:     []string{"Storage Write API gRPC endpoint must not include a URL path"},
		},
		{
			name:     "REST endpoint in an unset variable",
			endpoint: []string{"admin_url: ${env:BQ_OTEL_VALIDATE_TEST_UNSET_ADMIN_URL}"},
			checks:   "schema",
			wantCode: 2,
			want:     []string{"exporters::bigquery::endpoint::admin_url references environment variable BQ_OTEL_VALIDATE_TEST_UNSET_ADMIN_URL, which is not set; fix it or pass -bigquery-endpoint\n"},
		},
		{
			name:     "REST endpoint without path",
			endpoint: []string{"admin_url: https://psc.example.com"},
			checks:   "schema",
			wantCode: 2,
			want:     []string{"exporters::bigquery::endpoint::admin_url must include an explicit trailing-slash path (for example, /bigquery/v2/)", "; fix it or pass -bigquery-endpoint\n"},
		},
		{
			name:     "REST endpoint with root slash only",
			endpoint: []string{"admin_url: https://psc.example.com/"},
			checks:   "schema",
			wantCode: 2,
			want:     []string{"exporters::bigquery::endpoint::admin_url must include an explicit trailing-slash path (for example, /bigquery/v2/)", "; fix it or pass -bigquery-endpoint\n"},
		},
		{
			name:     "REST endpoint without trailing slash",
			endpoint: []string{"admin_url: https://psc.example.com/bigquery/v2"},
			checks:   "schema",
			wantCode: 2,
			want:     []string{"exporters::bigquery::endpoint::admin_url must include an explicit trailing-slash path (for example, /bigquery/v2/)", "; fix it or pass -bigquery-endpoint\n"},
		},
		{
			name:     "REST endpoint with percent-encoded path segment",
			endpoint: []string{"admin_url: https://psc.example.com/a%2Fb/"},
			checks:   "schema",
			wantCode: 2,
			want:     []string{"exporters::bigquery::endpoint::admin_url uses percent-encoded path segments that bq-otel-validate cannot preserve verbatim", "; fix it or pass -bigquery-endpoint\n"},
		},
		{
			name:     "REST endpoint with trailing slash and embedded credentials does not echo secret",
			endpoint: []string{"admin_url: https://user:ADMIN_URL_SECRET_8821@psc.example.com/bigquery/v2/?token=ADMIN_URL_SECRET_8821"},
			checks:   "schema",
			wantCode: 2,
			want:     []string{"invalid -bigquery-endpoint: userinfo is not permitted in endpoint URL\n", supplied},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			unsetEnv(t, "BQ_OTEL_VALIDATE_TEST_UNSET_ADMIN_URL")
			f := startFake(t)
			settings := []string{"project: " + testProject, "dataset: " + testDataset, "endpoint:"}
			for _, line := range tc.endpoint {
				settings = append(settings, "  "+line)
			}
			config := writeCollectorConfig(t, bigqueryExporterConfig(settings...))
			code, stdout, stderr := runCommand(t, "-config="+config, "-signals=traces", "-checks="+tc.checks)
			if code != tc.wantCode || (tc.wantCode == 2) != (stdout == "") || (tc.wantCode == 0) != (stderr == "") {
				t.Fatalf("exit %d, want %d; stderr %q, stdout:\n%s", code, tc.wantCode, stderr, stdout)
			}
			for _, want := range tc.want {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr does not contain %q:\n%s", want, stderr)
				}
			}
			if strings.Contains(stderr, "psc.example.com") || strings.Contains(stderr, "ADMIN_URL_SECRET_8821") {
				t.Errorf("stderr echoed endpoint.admin_url value or credentials:\n%s", stderr)
			}
			f.verify(t, 0)
		})
	}
}

// TestConfigSuppliedNote checks that the list of flags that took the
// exporter's value follows only an invalid value, which may be the exporter's.
func TestConfigSuppliedNote(t *testing.T) {
	config := writeCollectorConfig(t, bigqueryExporterConfig("project: "+testProject, "dataset: "+testDataset))
	for _, args := range [][]string{
		{"-format=yaml"},
		{"-signals=profiles"},
		{"-checks=quota"},
		{"-timeout=0s"},
		{"extra"},
	} {
		code, stdout, stderr := runCommand(t, append([]string{"-config=" + config}, args...)...)
		if code != 2 || stdout != "" || strings.Count(stderr, "\n") != 1 || strings.Contains(stderr, "-config supplied") {
			t.Errorf("%v: exit %d, stdout %q, stderr %q; want exit 2 and one line about the flag", args, code, stdout, stderr)
		}
	}
	code, stdout, stderr := runCommand(t, "-config="+config, "-logs-table=a.b")
	want := "bq-otel-validate: invalid BigQuery table ID \"a.b\"\n" +
		"bq-otel-validate: -config supplied -project, -dataset, -quarantine from exporter \"bigquery\"; an explicit flag overrides it\n"
	if code != 2 || stdout != "" || stderr != want {
		t.Errorf("exit %d, stdout %q, stderr %q; want exit 2 and %q", code, stdout, stderr, want)
	}
}

func TestConfigExporterSelection(t *testing.T) {
	several := writeCollectorConfig(t, `
exporters:
  otlp:
    endpoint: collector.example:4317
  bigquery/us:
    project: us-project
    dataset: us_dataset
  bigquery:
    project: default-project
    dataset: default_dataset
  bigquery/eu:
    project: `+testProject+`
    dataset: `+testDataset+`
`)
	one := writeCollectorConfig(t, `
exporters:
  otlp:
    endpoint: collector.example:4317
  bigquery/only:
    project: `+testProject+`
    dataset: `+testDataset+`
`)
	for _, tc := range []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{
			name:       "several exporters need -exporter",
			args:       []string{"-config=" + several},
			wantCode:   2,
			wantStderr: `exporters defines 3 bigquery exporters (bigquery, bigquery/eu, bigquery/us); select one with -exporter`,
		},
		{
			name:       "-exporter selects a named exporter",
			args:       []string{"-config=" + several, "-exporter=bigquery/eu"},
			wantStdout: "bq-otel-validate: project test-project, dataset telemetry,",
		},
		{
			name:       "-exporter selects the unnamed exporter",
			args:       []string{"-config=" + several, "-exporter=bigquery"},
			wantCode:   1,
			wantStdout: "bq-otel-validate: project default-project, dataset default_dataset,",
		},
		{
			name:       "-exporter names an exporter the file does not define",
			args:       []string{"-config=" + several, "-exporter=bigquery/asia"},
			wantCode:   2,
			wantStderr: `-exporter "bigquery/asia" is not defined: exporters defines bigquery, bigquery/eu, bigquery/us`,
		},
		{
			name:       "-exporter names another component type",
			args:       []string{"-config=" + several, "-exporter=otlp"},
			wantCode:   2,
			wantStderr: `-exporter "otlp" is not a bigquery exporter: want bigquery or bigquery/<name>`,
		},
		{
			name:       "one named exporter needs no -exporter",
			args:       []string{"-config=" + one},
			wantStdout: "bq-otel-validate: project test-project, dataset telemetry,",
		},
		{
			name:       "-exporter without -config",
			args:       []string{"-project=" + testProject, "-dataset=" + testDataset, "-exporter=bigquery/eu"},
			wantCode:   2,
			wantStderr: "-exporter requires -config",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			startFake(t)
			code, stdout, stderr := runCommand(t, append(tc.args, "-checks=schema")...)
			if code != tc.wantCode || !strings.Contains(stdout, tc.wantStdout) || !strings.Contains(stderr, tc.wantStderr) {
				t.Errorf("exit %d, stdout %q, stderr %q; want exit %d, stdout containing %q, stderr containing %q",
					code, stdout, stderr, tc.wantCode, tc.wantStdout, tc.wantStderr)
			}
			if (tc.wantStderr == "") != (stderr == "") || (tc.wantStdout == "") != (stdout == "") {
				t.Errorf("stdout %q, stderr %q; want output only on the expected stream", stdout, stderr)
			}
		})
	}
}

func TestConfigUsageErrors(t *testing.T) {
	const secret = "CONFIG_FILE_SECRET_9026"
	dir := t.TempDir()
	for _, tc := range []struct {
		name   string
		config string // file content; empty means the path in args is used as is
		args   []string
		want   string
	}{
		{name: "missing file", args: []string{"-config=" + filepath.Join(dir, "absent.yaml")}, want: "absent.yaml"},
		{name: "directory", args: []string{"-config=" + dir}, want: "is a directory"},
		{
			name:   "malformed YAML",
			config: "exporters:\n  bigquery:\n    project: p\n   dataset: [" + secret + "\n",
			want:   "invalid YAML at line ",
		},
		{
			name:   "duplicate exporter",
			config: "exporters:\n  bigquery:\n    project: first-project\n    dataset: " + secret + "\n  bigquery:\n    project: second-project\n",
			want:   "duplicate mapping key at line 5",
		},
		{name: "no exporters section", config: "receivers:\n  otlp:\n# " + secret + "\n", want: "no exporters section"},
		{name: "no bigquery exporter", config: "exporters:\n  otlp:\n    endpoint: " + secret + ":4317\n", want: "exporters defines no bigquery exporter"},
		{name: "exporter block is not a mapping", config: "exporters:\n  bigquery: " + secret + "\n", want: "exporters::bigquery is not a mapping"},
		{
			name:   "project is not a string",
			config: bigqueryExporterConfig("project: 20261216", "dataset: "+testDataset),
			want:   "exporters::bigquery::project is not a string: quote the value; fix it or pass -project",
		},
		{
			name:   "section is not a mapping",
			config: bigqueryExporterConfig("project: "+testProject, "dataset: "+testDataset, "traces: "+secret),
			want:   "exporters::bigquery::traces is not a mapping; fix it or pass -traces-table",
		},
		{
			name:   "empty table name",
			config: bigqueryExporterConfig("project: "+testProject, "dataset: "+testDataset, "logs:", `  table: ""`),
			want:   "exporters::bigquery::logs::table is empty; fix it or pass -logs-table",
		},
		{
			name:   "unsupported configuration provider",
			config: bigqueryExporterConfig("project: "+testProject, "dataset: ${file:/etc/otelcol/"+secret+"}"),
			want:   "exporters::bigquery::dataset uses the ${file:...} configuration provider, which bq-otel-validate does not resolve; fix it or pass -dataset",
		},
		{
			name:   "exporter sets no destination",
			config: bigqueryExporterConfig("traces:", "  table: otel_spans"),
			want:   "bq-otel-validate: -project and -dataset are required: pass them, or set project and dataset in exporter \"bigquery\"\n",
		},
		{
			name:   "exporter sets no dataset",
			config: bigqueryExporterConfig("project: " + testProject),
			want:   "bq-otel-validate: -project and -dataset are required: pass them, or set project and dataset in exporter \"bigquery\"\n",
		},
		{
			name:   "exporter sets no project",
			config: bigqueryExporterConfig("dataset: " + testDataset),
			want:   "bq-otel-validate: -project and -dataset are required: pass them, or set project and dataset in exporter \"bigquery\"\n",
		},
		{
			name:   "invalid value from the exporter names its source",
			config: bigqueryExporterConfig("project: "+testProject, "dataset: bad.dataset"),
			want:   "invalid BigQuery dataset ID \"bad.dataset\"\nbq-otel-validate: -config supplied -project, -dataset, -quarantine from exporter \"bigquery\"; an explicit flag overrides it\n",
		},
		{
			name:   "endpoint.tls rejected with single -bigquery-endpoint hint",
			config: bigqueryExporterConfig("project: "+testProject, "dataset: "+testDataset, "endpoint:", "  tls:", "    ca_file: /etc/ssl/private-ca.pem"),
			want:   "exporters::bigquery::endpoint::tls is set, which bq-otel-validate does not support; fix it or pass -bigquery-endpoint",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := startFake(t)
			args := tc.args
			if tc.config != "" {
				args = []string{"-config=" + writeCollectorConfig(t, tc.config)}
			}
			code, stdout, stderr := runCommand(t, append(args, "-checks=schema")...)
			if code != 2 || stdout != "" || !strings.Contains(stderr, tc.want) {
				t.Errorf("exit %d, stdout %q, stderr %q; want exit 2 and %q", code, stdout, stderr, tc.want)
			}
			if tc.name == "endpoint.tls rejected with single -bigquery-endpoint hint" && strings.Count(stderr, "-bigquery-endpoint") != 1 {
				t.Errorf("stderr %q mentions -bigquery-endpoint %d times, want 1", stderr, strings.Count(stderr, "-bigquery-endpoint"))
			}
			if !strings.HasPrefix(stderr, "bq-otel-validate: ") {
				t.Errorf("stderr %q does not start with the command name", stderr)
			}
			if strings.Contains(stderr, secret) {
				t.Errorf("stderr echoes file content %q: %q", secret, stderr)
			}
			f.verify(t, 0)
		})
	}
}

func TestConfigFlagsInHelp(t *testing.T) {
	var errOut strings.Builder
	if code := run(context.Background(), []string{"-h"}, io.Discard, &errOut); code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{"  -config string\n", "  -exporter string\n"} {
		if !strings.Contains(errOut.String(), want) {
			t.Errorf("usage does not contain %q:\n%s", want, errOut.String())
		}
	}
}

func TestConfigDoubleColonConfmapEnforcement(t *testing.T) {
	t.Run("credentials::json rejected with exit 2 without secret echo", func(t *testing.T) {
		const secret = "PRIVATE_KEY_DO_NOT_ECHO_4242"
		_ = startFake(t)
		config := writeCollectorConfig(t, bigqueryExporterConfig(
			"project: "+testProject,
			"dataset: "+testDataset,
			`credentials::json: '{"type":"service_account","private_key":"`+secret+`"}'`,
		))
		code, stdout, stderr := runCommand(t, "-config="+config)
		if code != 2 || stdout != "" || !strings.Contains(stderr, "credentials::json holds inline credentials") {
			t.Fatalf("exit %d, stdout %q, stderr %q; want exit 2 rejecting credentials::json", code, stdout, stderr)
		}
		if strings.Contains(stderr, secret) {
			t.Fatalf("stderr leaked inline credential secret: %q", stderr)
		}
	})

	t.Run("endpoint::without_authentication rejected with exit 2", func(t *testing.T) {
		_ = startFake(t)
		config := writeCollectorConfig(t, bigqueryExporterConfig(
			"project: "+testProject,
			"dataset: "+testDataset,
			"endpoint::url: 127.0.0.1:9050",
			"endpoint::without_authentication: true",
		))
		code, stdout, stderr := runCommand(t, "-config="+config)
		if code != 2 || stdout != "" || !strings.Contains(stderr, "endpoint::without_authentication is set") {
			t.Fatalf("exit %d, stdout %q, stderr %q; want exit 2 rejecting endpoint::without_authentication", code, stdout, stderr)
		}
	})

	t.Run("limits::on_oversize truncate enforces v1.1.0 is_truncated", func(t *testing.T) {
		_ = startFake(t)
		config := writeCollectorConfig(t, bigqueryExporterConfig(
			"project: "+testProject,
			"dataset: "+testDataset,
			"limits::on_oversize: truncate",
		))
		code, stdout, stderr := runCommand(t, "-config="+config, "-checks=schema")
		if code != 1 || stderr != "" {
			t.Fatalf("exit %d, stderr %q, stdout:\n%s; want exit 1 on v1.0.0 tables", code, stderr, stdout)
		}
		if !strings.Contains(stdout, "schema "+schema.VersionV1_1) || !strings.Contains(stdout, "is_truncated is missing") {
			t.Fatalf("stdout did not enforce v1.1.0 is_truncated:\n%s", stdout)
		}
	})

	t.Run("top-level exporters::bigquery::credentials::json rejected", func(t *testing.T) {
		_ = startFake(t)
		config := writeCollectorConfig(t, "exporters::bigquery::project: "+testProject+"\nexporters::bigquery::dataset: "+testDataset+"\nexporters::bigquery::credentials::json: '{\"type\":\"service_account\"}'\n")
		code, stdout, stderr := runCommand(t, "-config="+config)
		if code != 2 || stdout != "" || !strings.Contains(stderr, "credentials::json holds inline credentials") {
			t.Fatalf("exit %d, stdout %q, stderr %q; want exit 2", code, stdout, stderr)
		}
	})
}

type multiDatasetFake struct {
	mu       sync.Mutex
	datasets map[string]map[string]*bigqueryapi.Table
	write    *bqfake.Server
}

func startMultiDatasetFake(t *testing.T) *multiDatasetFake {
	t.Helper()
	m := &multiDatasetFake{
		datasets: map[string]map[string]*bigqueryapi.Table{},
		write:    bqfake.NewServer(t),
	}
	srv := httptest.NewServer(m)
	t.Cleanup(srv.Close)

	oldBigQuery, oldWrite := bigQueryClientOptions, writeClientOptions
	bigQueryClientOptions = func() []option.ClientOption {
		return []option.ClientOption{option.WithEndpoint(srv.URL + "/bigquery/v2/"), option.WithoutAuthentication()}
	}
	writeClientOptions = m.write.WriteClientOptions
	t.Cleanup(func() { bigQueryClientOptions, writeClientOptions = oldBigQuery, oldWrite })
	return m
}

func (m *multiDatasetFake) seedTable(t *testing.T, project, dataset, id string, ts *storagepb.TableSchema, quarantine bool) {
	t.Helper()
	if err := m.write.SeedTable(project, dataset, id, ts); err != nil {
		t.Fatal(err)
	}
	tbl, ok := m.write.Table(project, dataset, id)
	if !ok {
		t.Fatalf("bqfake missing %s.%s.%s", project, dataset, id)
	}
	md, _, err := schema.DestinationMetadata(ts, project, dataset, id)
	if quarantine {
		md, err = schema.QuarantineDestinationMetadata()
	}
	if err != nil {
		t.Fatal(err)
	}
	if md.TimePartitioning != nil {
		tbl.TimePartitioning = &bigqueryapi.TimePartitioning{
			Type: string(md.TimePartitioning.Type), Field: md.TimePartitioning.Field,
		}
	}
	if md.Clustering != nil {
		tbl.Clustering = &bigqueryapi.Clustering{Fields: md.Clustering.Fields}
	}
	tbl.Labels = md.Labels
	m.mu.Lock()
	defer m.mu.Unlock()
	key := project + "." + dataset
	if _, ok := m.datasets[key]; !ok {
		m.datasets[key] = map[string]*bigqueryapi.Table{}
	}
	m.datasets[key][id] = tbl
}

func (m *multiDatasetFake) seedDedupView(project, dataset, table string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := project + "." + dataset
	if _, ok := m.datasets[key]; !ok {
		m.datasets[key] = map[string]*bigqueryapi.Table{}
	}
	m.datasets[key][table+"_dedup"] = &bigqueryapi.Table{
		Type: "VIEW",
		View: &bigqueryapi.ViewDefinition{Query: "SELECT 1"},
	}
}

func (m *multiDatasetFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/bigquery/v2/projects/")
	parts := strings.Split(path, "/")
	if len(parts) < 2 {
		writeError(w, http.StatusNotFound, "notFound", "not found")
		return
	}
	project := parts[0]
	if parts[1] == "serviceAccount" && len(parts) == 2 && r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, map[string]string{
			"email": "bq-" + project + "@bigquery-encryption.iam.gserviceaccount.com",
		})
		return
	}
	if parts[1] == "jobs" && r.Method == http.MethodPost {
		var job bigqueryapi.Job
		_ = json.NewDecoder(r.Body).Decode(&job)
		job.Status = &bigqueryapi.JobStatus{State: "DONE"}
		writeJSON(w, http.StatusOK, &job)
		return
	}
	if parts[1] == "datasets" && len(parts) >= 3 {
		dataset := parts[2]
		objs, ok := m.datasets[project+"."+dataset]
		if !ok {
			writeError(w, http.StatusNotFound, "notFound", "Not found: Dataset "+project+":"+dataset)
			return
		}
		if len(parts) == 3 && r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, &bigqueryapi.Dataset{
				DatasetReference: &bigqueryapi.DatasetReference{ProjectId: project, DatasetId: dataset},
				Location:         "US",
			})
			return
		}
		if len(parts) == 5 && parts[3] == "tables" {
			rawTbl := parts[4]
			if strings.HasSuffix(rawTbl, ":testIamPermissions") && r.Method == http.MethodPost {
				var req bigqueryapi.TestIamPermissionsRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				writeJSON(w, http.StatusOK, &bigqueryapi.TestIamPermissionsResponse{Permissions: req.Permissions})
				return
			}
			tbl, exists := objs[rawTbl]
			if !exists {
				writeError(w, http.StatusNotFound, "notFound", "Not found: Table "+rawTbl)
				return
			}
			writeJSON(w, http.StatusOK, tbl)
			return
		}
	}
	writeError(w, http.StatusNotFound, "notFound", "not found")
}

func TestConfigDynamicRoutingValidation(t *testing.T) {
	seedRoutedTenant := func(t *testing.T, f *multiDatasetFake, project, dataset, spansTbl, logsTbl, metricsTbl string) {
		t.Helper()
		f.seedTable(t, project, dataset, spansTbl, schema.SpansTableSchema(), false)
		f.seedTable(t, project, dataset, logsTbl, schema.LogsTableSchema(), false)
		f.seedTable(t, project, dataset, metricsTbl, schema.MetricsTableSchema(), false)
		f.seedDedupView(project, dataset, spansTbl)
		f.seedDedupView(project, dataset, logsTbl)
		f.seedDedupView(project, dataset, metricsTbl)
	}

	for _, syntax := range []struct {
		name string
		cfg  func(quarantine bool, dests []string) string
	}{
		{
			name: "nested_yaml",
			cfg: func(quarantine bool, dests []string) string {
				lines := []string{
					"project: " + testProject,
					"dataset: " + testDataset,
					fmt.Sprintf("quarantine:\n      enabled: %v", quarantine),
					"routing:",
					"  from_resource_attribute: tenant.id",
					"  allowed_destinations:",
				}
				lines = append(lines, dests...)
				return bigqueryExporterConfig(lines...)
			},
		},
		{
			name: "double_colon_confmap",
			cfg: func(quarantine bool, dests []string) string {
				lines := []string{
					"project: " + testProject,
					"dataset: " + testDataset,
					fmt.Sprintf("quarantine::enabled: %v", quarantine),
					"routing::from_resource_attribute: tenant.id",
					"routing::allowed_destinations:",
				}
				for _, d := range dests {
					lines = append(lines, strings.TrimPrefix(d, "  "))
				}
				return bigqueryExporterConfig(lines...)
			},
		},
	} {
		t.Run(syntax.name+"/quarantine_only_static_dataset_and_valid_routed_tenants_pass", func(t *testing.T) {
			f := startMultiDatasetFake(t)
			// Static dataset has ONLY otel_quarantine (no static signal tables or companion views).
			f.seedTable(t, testProject, testDataset, "otel_quarantine", schema.QuarantineTableSchema(), true)
			seedRoutedTenant(t, f, testProject, "tenant_a", "otel_spans", "otel_logs", "otel_metrics")
			seedRoutedTenant(t, f, "tenant-b-project", "tenant_b", "custom_b_spans", "otel_logs", "otel_metrics")

			cfgText := syntax.cfg(true, []string{
				"    - alias: tenant-a",
				"      project: " + testProject,
				"      dataset: tenant_a",
				"    - alias: tenant-b",
				"      project: tenant-b-project",
				"      dataset: tenant_b",
				"      traces_table: custom_b_spans",
			})
			config := writeCollectorConfig(t, cfgText)
			code, stdout, stderr := runCommand(t, "-config="+config)
			if code != 0 || stderr != "" {
				t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
			}
			for _, want := range []string{
				"Routed destinations: test-project.tenant_a, tenant-b-project.tenant_b",
				"PASS  schema         quarantine table (test-project.telemetry.otel_quarantine)",
				"PASS  schema         traces table (test-project.tenant_a.otel_spans)",
				"PASS  schema         traces table (tenant-b-project.tenant_b.custom_b_spans)",
				"PASS  views          custom_b_spans_dedup (tenant-b-project.tenant_b.custom_b_spans_dedup)",
				"CONFORMANT:",
			} {
				if !strings.Contains(stdout, want) {
					t.Errorf("stdout missing %q:\n%s", want, stdout)
				}
			}
			if strings.Contains(stdout, "test-project.telemetry.otel_spans") {
				t.Errorf("stdout unexpectedly checked unused static signal table:\n%s", stdout)
			}

			// Verify JSON report also includes routed_destinations and conforms=true.
			codeJSON, stdoutJSON, stderrJSON := runCommand(t, "-config="+config, "-format=json")
			if codeJSON != 0 || stderrJSON != "" {
				t.Fatalf("json exit %d, stderr %q, stdout:\n%s", codeJSON, stderrJSON, stdoutJSON)
			}
			var rep struct {
				Conforms           bool     `json:"conforms"`
				RoutedDestinations []string `json:"routed_destinations"`
			}
			if err := json.Unmarshal([]byte(stdoutJSON), &rep); err != nil {
				t.Fatalf("unmarshal json: %v\n%s", err, stdoutJSON)
			}
			if !rep.Conforms || len(rep.RoutedDestinations) != 2 {
				t.Errorf("json report = %+v, want conforms=true and 2 routed_destinations", rep)
			}
		})

		t.Run(syntax.name+"/missing_routed_destination_fails_even_when_static_dataset_conforms", func(t *testing.T) {
			f := startMultiDatasetFake(t)
			// Static dataset is fully conformant, but routed tenant_broken does not exist.
			seedRoutedTenant(t, f, testProject, testDataset, "otel_spans", "otel_logs", "otel_metrics")
			f.seedTable(t, testProject, testDataset, "otel_quarantine", schema.QuarantineTableSchema(), true)

			cfgText := syntax.cfg(true, []string{
				"    - alias: broken",
				"      project: " + testProject,
				"      dataset: tenant_broken",
			})
			config := writeCollectorConfig(t, cfgText)
			code, stdout, stderr := runCommand(t, "-config="+config)
			if code != 1 || stderr != "" {
				t.Fatalf("exit %d, stderr %q, stdout:\n%s; want exit 1", code, stderr, stdout)
			}
			if !strings.Contains(stdout, "FAIL  schema         dataset (test-project.tenant_broken): dataset not found") {
				t.Errorf("stdout did not report missing routed dataset:\n%s", stdout)
			}
			if !strings.Contains(stdout, "NOT CONFORMANT:") {
				t.Errorf("stdout missing NOT CONFORMANT:\n%s", stdout)
			}
		})

		t.Run(syntax.name+"/quarantine_disabled_skips_missing_static_dataset", func(t *testing.T) {
			f := startMultiDatasetFake(t)
			// Static dataset test-project.telemetry is NOT created at all.
			seedRoutedTenant(t, f, testProject, "tenant_only", "otel_spans", "otel_logs", "otel_metrics")

			cfgText := syntax.cfg(false, []string{
				"    - alias: only",
				"      project: " + testProject,
				"      dataset: tenant_only",
			})
			config := writeCollectorConfig(t, cfgText)
			code, stdout, stderr := runCommand(t, "-config="+config)
			if code != 0 || stderr != "" {
				t.Fatalf("exit %d, stderr %q, stdout:\n%s; want exit 0", code, stderr, stdout)
			}
			if strings.Contains(stdout, "test-project.telemetry") {
				t.Errorf("stdout unexpectedly probed unused static dataset when quarantine is disabled:\n%s", stdout)
			}
		})
	}

	t.Run("explicit_cli_project_and_dataset_override_routed_config", func(t *testing.T) {
		f := startMultiDatasetFake(t)
		// Routed tenant exists and conforms, but explicit CLI destination does NOT exist.
		seedRoutedTenant(t, f, testProject, "tenant_a", "otel_spans", "otel_logs", "otel_metrics")

		cfgText := bigqueryExporterConfig(
			"project: "+testProject,
			"dataset: "+testDataset,
			"quarantine:",
			"  enabled: false",
			"routing:",
			"  from_resource_attribute: tenant.id",
			"  allowed_destinations:",
			"    - alias: tenant-a",
			"      project: "+testProject,
			"      dataset: tenant_a",
		)
		config := writeCollectorConfig(t, cfgText)
		code, stdout, stderr := runCommand(t, "-config="+config, "-project=missing-cli-proj", "-dataset=missing_cli_ds")
		wantNote := `bq-otel-validate: note: passing -project and -dataset skips exporter "bigquery" routing.allowed_destinations; validating only missing-cli-proj.missing_cli_ds`
		if code != 1 || !strings.Contains(stderr, wantNote) {
			t.Fatalf("exit %d, stderr %q, stdout:\n%s; want exit 1 with stderr note %q", code, stderr, stdout, wantNote)
		}
		if !strings.Contains(stdout, "FAIL  schema         dataset (missing-cli-proj.missing_cli_ds): dataset not found") {
			t.Errorf("stdout did not probe explicit CLI destination:\n%s", stdout)
		}
		if strings.Contains(stdout, "Routed destinations:") || strings.Contains(stdout, "tenant_a") {
			t.Errorf("stdout unexpectedly validated routed destinations when -project/-dataset overrode them:\n%s", stdout)
		}
	})

	t.Run("explicit_cli_destination_ignores_unset_env_in_overridden_routing", func(t *testing.T) {
		unsetEnv(t, "UNSET_TENANT_PROJ")
		f := startMultiDatasetFake(t)
		seedRoutedTenant(t, f, testProject, testDataset, "otel_spans", "otel_logs", "otel_metrics")

		cfgText := bigqueryExporterConfig(
			"project: "+testProject,
			"dataset: "+testDataset,
			"quarantine:",
			"  enabled: false",
			"routing:",
			"  from_resource_attribute: tenant.id",
			"  allowed_destinations:",
			"    - alias: tenant-a",
			"      project: ${env:UNSET_TENANT_PROJ}",
			"      dataset: tenant_a",
		)
		config := writeCollectorConfig(t, cfgText)
		code, stdout, stderr := runCommand(t, "-config="+config, "-project="+testProject, "-dataset="+testDataset, "-checks=schema")
		wantNote := `bq-otel-validate: note: passing -project and -dataset skips exporter "bigquery" routing.allowed_destinations; validating only test-project.telemetry`
		if code != 0 || !strings.Contains(stderr, wantNote) {
			t.Fatalf("exit %d, stderr %q, stdout:\n%s; want exit 0 with stderr note %q", code, stderr, stdout, wantNote)
		}
		if !strings.Contains(stdout, "PASS  schema         traces table (test-project.telemetry.otel_spans)") || !strings.Contains(stdout, "CONFORMANT:") {
			t.Errorf("stdout did not validate explicit CLI destination:\n%s", stdout)
		}

		// Verify -format=json keeps stdout valid JSON while printing the routing-override note to stderr.
		codeJSON, stdoutJSON, stderrJSON := runCommand(t, "-config="+config, "-project="+testProject, "-checks=schema", "-format=json")
		wantSingleNote := `bq-otel-validate: note: passing -project skips exporter "bigquery" routing.allowed_destinations; validating only test-project.telemetry`
		if codeJSON != 0 || !strings.Contains(stderrJSON, wantSingleNote) {
			t.Fatalf("json exit %d, stderr %q, stdout:\n%s; want exit 0 with stderr note %q", codeJSON, stderrJSON, stdoutJSON, wantSingleNote)
		}
		var rep validate.Report
		if err := json.Unmarshal([]byte(stdoutJSON), &rep); err != nil {
			t.Fatalf("stdout is not valid JSON when override note is emitted: %v\n%s", err, stdoutJSON)
		}
		if !rep.Conforms || len(rep.RoutedDestinations) != 0 {
			t.Errorf("JSON report = %+v, want Conforms=true and empty RoutedDestinations", rep)
		}
	})

	t.Run("routed_auto_create_tables_rejects_dedup_view_collision", func(t *testing.T) {
		_ = startMultiDatasetFake(t)
		cfgText := bigqueryExporterConfig(
			"project: "+testProject,
			"dataset: "+testDataset,
			"auto_create:",
			"  tables: true",
			"routing:",
			"  from_resource_attribute: tenant.id",
			"  allowed_destinations:",
			"    - alias: collide",
			"      project: tenant-proj",
			"      dataset: tenant_ds",
			"      traces_table: foo",
			"      logs_table: foo_dedup",
		)
		config := writeCollectorConfig(t, cfgText)
		code, stdout, stderr := runCommand(t, "-config="+config, "-checks=schema")
		if code != 2 || stdout != "" || !strings.Contains(stderr, "auto-created dedup view") {
			t.Fatalf("exit %d, stdout %q, stderr %q; want exit 2 with dedup collision error", code, stdout, stderr)
		}
	})

	t.Run("routed_config_scopes_signal_and_quarantine_kms_keys_per_project", func(t *testing.T) {
		const (
			keySignal     = "projects/kms-proj/locations/us/keyRings/r/cryptoKeys/sig-key"
			keyQuarantine = "projects/kms-proj/locations/us/keyRings/r/cryptoKeys/quar-key"
		)
		_ = startMultiDatasetFake(t)
		kmsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			keyPath := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/"), ":getIamPolicy")
			var member string
			switch keyPath {
			case keyQuarantine:
				member = "serviceAccount:bq-" + testProject + "@bigquery-encryption.iam.gserviceaccount.com"
			case keySignal:
				member = "serviceAccount:bq-tenant-b-project@bigquery-encryption.iam.gserviceaccount.com"
			default:
				http.NotFound(w, r)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"bindings": []map[string]any{{
					"role":    "roles/cloudkms.cryptoKeyEncrypterDecrypter",
					"members": []string{member},
				}},
			})
		}))
		t.Cleanup(kmsSrv.Close)
		oldKMS := kmsClientOptions
		kmsClientOptions = func() []option.ClientOption {
			return []option.ClientOption{option.WithEndpoint(kmsSrv.URL), option.WithoutAuthentication()}
		}
		t.Cleanup(func() { kmsClientOptions = oldKMS })

		cfgText := bigqueryExporterConfig(
			"project: "+testProject,
			"dataset: "+testDataset,
			"traces:",
			"  kms_key_name: "+keySignal,
			"quarantine:",
			"  enabled: true",
			"  kms_key_name: "+keyQuarantine,
			"routing:",
			"  from_resource_attribute: tenant.id",
			"  allowed_destinations:",
			"    - alias: tenant-b",
			"      project: tenant-b-project",
			"      dataset: tenant_b",
		)
		config := writeCollectorConfig(t, cfgText)
		code, stdout, stderr := runCommand(t, "-config="+config, "-signals=traces", "-checks=cmek")
		if code != 0 || stderr != "" {
			t.Fatalf("exit %d, stderr %q, stdout:\n%s; want exit 0", code, stderr, stdout)
		}
		if !strings.Contains(stdout, "CONFORMANT: 2 passed, 0 warnings, 0 failed, 0 skipped") {
			t.Errorf("expected 2 passed and 0 warnings for role-scoped CMEK, got:\n%s", stdout)
		}
	})

	t.Run("routed_case_only_default_destination_collision_rejected", func(t *testing.T) {
		_ = startMultiDatasetFake(t)
		cfgText := bigqueryExporterConfig(
			"project: "+testProject,
			"dataset: "+testDataset,
			"quarantine:",
			"  enabled: false",
			"routing:",
			"  from_resource_attribute: tenant.id",
			"  allowed_destinations:",
			"    - alias: case-collide-table",
			"      project: "+testProject,
			"      dataset: "+testDataset,
			"      traces_table: OTEL_SPANS",
		)
		config := writeCollectorConfig(t, cfgText)
		code, stdout, stderr := runCommand(t, "-config="+config, "-signals=traces", "-checks=schema")
		if code != 2 || stdout != "" || !strings.Contains(stderr, "differs only by case from default traces destination") {
			t.Fatalf("exit %d, stdout %q, stderr %q; want exit 2 with default-destination case-only error", code, stdout, stderr)
		}

		cfgDatasetCase := bigqueryExporterConfig(
			"project: "+testProject,
			"dataset: "+testDataset,
			"quarantine:",
			"  enabled: false",
			"routing:",
			"  from_resource_attribute: tenant.id",
			"  allowed_destinations:",
			"    - alias: case-collide-ds",
			"      project: "+testProject,
			"      dataset: "+strings.ToUpper(testDataset),
		)
		configDS := writeCollectorConfig(t, cfgDatasetCase)
		code, stdout, stderr = runCommand(t, "-config="+configDS, "-signals=traces", "-checks=schema")
		if code != 2 || stdout != "" || !strings.Contains(stderr, "differs only by case from default traces destination") {
			t.Fatalf("exit %d, stdout %q, stderr %q; want exit 2 with default-destination dataset case-only error", code, stdout, stderr)
		}
	})

	t.Run("routed_exact_case_default_destination_allowed", func(t *testing.T) {
		f := startMultiDatasetFake(t)
		seedRoutedTenant(t, f, testProject, testDataset, "otel_spans", "otel_logs", "otel_metrics")
		cfgText := bigqueryExporterConfig(
			"project: "+testProject,
			"dataset: "+testDataset,
			"quarantine:",
			"  enabled: false",
			"routing:",
			"  from_resource_attribute: tenant.id",
			"  allowed_destinations:",
			"    - alias: exact-default",
			"      project: "+testProject,
			"      dataset: "+testDataset,
		)
		config := writeCollectorConfig(t, cfgText)
		code, stdout, stderr := runCommand(t, "-config="+config, "-signals=traces", "-checks=schema")
		if code != 0 || stderr != "" {
			t.Fatalf("exit %d, stderr %q, stdout:\n%s; want exit 0", code, stderr, stdout)
		}
		if !strings.Contains(stdout, "PASS  schema         traces table (test-project.telemetry.otel_spans)") || !strings.Contains(stdout, "CONFORMANT:") {
			t.Errorf("stdout did not validate exact-case default routed destination:\n%s", stdout)
		}
	})

	t.Run("routed_signals_subset_loads_unselected_tables_for_collision_validation", func(t *testing.T) {
		t.Run("valid_swapped_traces_and_logs_tables_pass_under_signals_logs", func(t *testing.T) {
			f := startMultiDatasetFake(t)
			seedRoutedTenant(t, f, "tenant-a-proj", "tenant_a", "custom_spans", "otel_spans", "otel_metrics")
			cfgText := bigqueryExporterConfig(
				"project: "+testProject,
				"dataset: "+testDataset,
				"traces:",
				"  table: custom_spans",
				"logs:",
				"  table: otel_spans",
				"quarantine:",
				"  enabled: false",
				"routing:",
				"  from_resource_attribute: tenant.id",
				"  allowed_destinations:",
				"    - alias: tenant-a",
				"      project: tenant-a-proj",
				"      dataset: tenant_a",
			)
			config := writeCollectorConfig(t, cfgText)
			code, stdout, stderr := runCommand(t, "-config="+config, "-signals=logs", "-checks=schema")
			if code != 0 || stderr != "" {
				t.Fatalf("exit %d, stderr %q, stdout:\n%s; want exit 0", code, stderr, stdout)
			}
			if !strings.Contains(stdout, "PASS  schema         logs table (tenant-a-proj.tenant_a.otel_spans)") || !strings.Contains(stdout, "CONFORMANT:") {
				t.Errorf("stdout did not validate logs table on routed tenant:\n%s", stdout)
			}
		})

		t.Run("colliding_unselected_default_tables_rejected_under_signals_logs", func(t *testing.T) {
			_ = startMultiDatasetFake(t)
			cfgText := bigqueryExporterConfig(
				"project: "+testProject,
				"dataset: "+testDataset,
				"traces:",
				"  table: dup_default",
				"metrics:",
				"  table: DUP_DEFAULT",
				"quarantine:",
				"  enabled: false",
				"routing:",
				"  from_resource_attribute: tenant.id",
				"  allowed_destinations:",
				"    - alias: tenant-a",
				"      project: tenant-a-proj",
				"      dataset: tenant_a",
			)
			config := writeCollectorConfig(t, cfgText)
			code, stdout, stderr := runCommand(t, "-config="+config, "-signals=logs", "-checks=schema")
			if code != 2 || stdout != "" || !strings.Contains(stderr, "must differ case-insensitively") {
				t.Fatalf("exit %d, stdout %q, stderr %q; want exit 2 with duplicate table error", code, stdout, stderr)
			}
		})

		t.Run("inherited_unselected_traces_table_auto_create_dedup_collision_rejected_under_signals_logs", func(t *testing.T) {
			_ = startMultiDatasetFake(t)
			cfgText := bigqueryExporterConfig(
				"project: "+testProject,
				"dataset: "+testDataset,
				"traces:",
				"  table: foo",
				"auto_create:",
				"  tables: true",
				"quarantine:",
				"  enabled: false",
				"routing:",
				"  from_resource_attribute: tenant.id",
				"  allowed_destinations:",
				"    - alias: tenant-a",
				"      project: tenant-a-proj",
				"      dataset: tenant_a",
				"      logs_table: foo_dedup",
			)
			config := writeCollectorConfig(t, cfgText)
			code, stdout, stderr := runCommand(t, "-config="+config, "-signals=logs", "-checks=schema")
			if code != 2 || stdout != "" || !strings.Contains(stderr, "auto-created dedup view") {
				t.Fatalf("exit %d, stdout %q, stderr %q; want exit 2 with dedup view collision error", code, stdout, stderr)
			}
		})
	})

	t.Run("invalid_kms_key_name_scalars_rejected_in_non_routed_config_without_echoing_secret", func(t *testing.T) {
		const (
			validKey1     = "projects/kms-proj/locations/us/keyRings/r/cryptoKeys/k1"
			validKey2     = "projects/kms-proj/locations/us/keyRings/r/cryptoKeys/k2"
			secretInvalid = "SUPER_SECRET_INVALID_KMS_KEY_9942"
		)
		cases := []struct {
			name        string
			extraLines  []string
			wantKeyPath string
		}{
			{
				name:        "whitespace_only_default_kms_key_name",
				extraLines:  []string{`kms_key_name: "   "`},
				wantKeyPath: "exporters::bigquery::kms_key_name",
			},
			{
				name:        "comma_separated_default_kms_key_name",
				extraLines:  []string{"kms_key_name: " + validKey1 + "," + validKey2},
				wantKeyPath: "exporters::bigquery::kms_key_name",
			},
			{
				name:        "whitespace_traces_kms_key_name_with_valid_logs_key",
				extraLines:  []string{"traces:", `  kms_key_name: "   "`, "logs:", "  kms_key_name: " + validKey1},
				wantKeyPath: "exporters::bigquery::traces::kms_key_name",
			},
			{
				name:        "malformed_secret_kms_key_name_not_echoed",
				extraLines:  []string{"kms_key_name: " + secretInvalid},
				wantKeyPath: "exporters::bigquery::kms_key_name",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_ = startFake(t)
				lines := append([]string{
					"project: " + testProject,
					"dataset: " + testDataset,
					"quarantine:",
					"  enabled: false",
				}, tc.extraLines...)
				config := writeCollectorConfig(t, bigqueryExporterConfig(lines...))
				for _, extraArg := range []string{"", "-checks=schema,cmek"} {
					args := []string{"-config=" + config}
					if extraArg != "" {
						args = append(args, extraArg)
					}
					code, stdout, stderr := runCommand(t, args...)
					if code != 2 || stdout != "" {
						t.Fatalf("args=%v: exit %d, stdout %q, stderr %q; want exit 2", args, code, stdout, stderr)
					}
					if !strings.Contains(stderr, tc.wantKeyPath) {
						t.Errorf("args=%v: stderr = %q, want key path %q", args, stderr, tc.wantKeyPath)
					}
					if strings.Contains(stderr, secretInvalid) {
						t.Errorf("args=%v: stderr leaked raw YAML scalar %q: %q", args, secretInvalid, stderr)
					}
				}
			})
		}
	})
}
