// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	bigqueryapi "google.golang.org/api/bigquery/v2"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cliauth"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
)

const (
	testProject = "test-project"
	testDataset = "telemetry"
)

var viewNames = []string{
	schema.SpansAsAllSpansViewName, schema.GenAISpansViewName, schema.GenAIModelCostsViewName,
	schema.GenAISessionsViewName, schema.GenAIToolUsageViewName, schema.GenAIAgentTrajectoryViewName,
	schema.MCPSpansViewName, schema.MCPToolUsageViewName,
	schema.ServiceSpansViewName, schema.HTTPRequestsViewName, schema.ErrorSummaryViewName,
	schema.LogsAsAllLogsViewName, schema.GenAILogsViewName,
	schema.GenAIMetricsViewName, schema.GenAIMetricExemplarsViewName,
}

// fakeBigQuery answers the metadata, permission, and dry-run calls the
// command makes, for a dataset that holds objects. Every permission asked
// for is granted, and every dry run compiles.
type fakeBigQuery struct {
	mu              sync.Mutex
	datasetLocation string
	objects         map[string]*bigqueryapi.Table
	dryRuns         int
	jobLocations    []string
	authHeaders     []string
	quotaProjects   []string
	unexpected      []string
}

func newConformantFakeBigQuery(t *testing.T, write *bqfake.Server) *fakeBigQuery {
	t.Helper()
	f := &fakeBigQuery{objects: map[string]*bigqueryapi.Table{}}
	for id, ts := range map[string]*storagepb.TableSchema{
		"otel_spans":      schema.SpansTableSchema(),
		"otel_logs":       schema.LogsTableSchema(),
		"otel_metrics":    schema.MetricsTableSchema(),
		"otel_quarantine": schema.QuarantineTableSchema(),
	} {
		if err := write.SeedTable(testProject, testDataset, id, ts); err != nil {
			t.Fatal(err)
		}
		tbl, ok := write.Table(testProject, testDataset, id)
		if !ok {
			t.Fatalf("bqfake has no table %s", id)
		}
		md, _, err := schema.DestinationMetadata(ts, testProject, testDataset, id)
		if id == "otel_quarantine" {
			md, err = schema.QuarantineDestinationMetadata()
		}
		if err != nil {
			t.Fatal(err)
		}
		if md.TimePartitioning != nil {
			tbl.TimePartitioning = &bigqueryapi.TimePartitioning{
				Type:  string(md.TimePartitioning.Type),
				Field: md.TimePartitioning.Field,
			}
		}
		if md.Clustering != nil {
			tbl.Clustering = &bigqueryapi.Clustering{Fields: md.Clustering.Fields}
		}
		if len(md.Labels) > 0 {
			tbl.Labels = md.Labels
		}
		f.objects[id] = tbl
	}
	for _, v := range append([]string{"otel_spans_dedup", "otel_logs_dedup", "otel_metrics_dedup"}, viewNames...) {
		f.objects[v] = &bigqueryapi.Table{Type: "VIEW", View: &bigqueryapi.ViewDefinition{Query: "SELECT 1"}}
	}
	return f
}

// startFake starts a fake of a conformant dataset and points the command's
// client seams at it and at a bqfake Storage Write API server.
func startFake(t *testing.T) *fakeBigQuery {
	t.Helper()
	write := bqfake.NewServer(t)
	f := newConformantFakeBigQuery(t, write)
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)

	oldBigQuery, oldWrite := bigQueryClientOptions, writeClientOptions
	bigQueryClientOptions = func() []option.ClientOption {
		return []option.ClientOption{option.WithEndpoint(srv.URL + "/bigquery/v2/"), option.WithoutAuthentication()}
	}
	writeClientOptions = write.WriteClientOptions
	t.Cleanup(func() { bigQueryClientOptions, writeClientOptions = oldBigQuery, oldWrite })
	return f
}

func (f *fakeBigQuery) edit(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

// verify checks that the fake saw only the calls it serves, and the
// expected number of dry runs.
func (f *fakeBigQuery) verify(t *testing.T, wantDryRuns int) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.unexpected) > 0 {
		t.Errorf("unexpected calls: %q", f.unexpected)
	}
	if f.dryRuns != wantDryRuns {
		t.Errorf("dry runs = %d, want %d", f.dryRuns, wantDryRuns)
	}
}

func (f *fakeBigQuery) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if auth := r.Header.Get("Authorization"); auth != "" {
		f.authHeaders = append(f.authHeaders, auth)
	}
	if qp := r.Header.Get("X-Goog-User-Project"); qp != "" {
		f.quotaProjects = append(f.quotaProjects, qp)
	}
	const (
		datasetPath  = "/bigquery/v2/projects/" + testProject + "/datasets/" + testDataset
		tablesPath   = datasetPath + "/tables/"
		routinesPath = datasetPath + "/routines/"
	)
	path := r.URL.Path
	switch {
	case r.Method == http.MethodGet && path == datasetPath:
		writeJSON(w, http.StatusOK, &bigqueryapi.Dataset{
			DatasetReference: &bigqueryapi.DatasetReference{ProjectId: testProject, DatasetId: testDataset},
			Location:         f.datasetLocation,
		})
	case r.Method == http.MethodPost && strings.HasPrefix(path, tablesPath) && strings.HasSuffix(path, ":testIamPermissions"):
		var req bigqueryapi.TestIamPermissionsRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			f.unexpected = append(f.unexpected, "undecodable testIamPermissions body")
		}
		writeJSON(w, http.StatusOK, &bigqueryapi.TestIamPermissionsResponse{Permissions: req.Permissions})
	case r.Method == http.MethodGet && strings.HasPrefix(path, tablesPath):
		tbl, ok := f.objects[strings.TrimPrefix(path, tablesPath)]
		if !ok {
			writeError(w, http.StatusNotFound, "notFound", "Not found: Table "+strings.TrimPrefix(path, tablesPath))
			return
		}
		writeJSON(w, http.StatusOK, tbl)
	case r.Method == http.MethodGet && strings.HasPrefix(path, routinesPath):
		writeError(w, http.StatusNotFound, "notFound", "Not found: Routine "+strings.TrimPrefix(path, routinesPath))
	case r.Method == http.MethodPost && path == "/bigquery/v2/projects/"+testProject+"/jobs":
		var job bigqueryapi.Job
		if err := json.NewDecoder(r.Body).Decode(&job); err != nil || job.Configuration == nil || !job.Configuration.DryRun {
			f.unexpected = append(f.unexpected, "a job that is not a dry run")
			writeError(w, http.StatusBadRequest, "invalid", "only dry runs are expected")
			return
		}
		f.dryRuns++
		loc := ""
		if job.JobReference != nil {
			loc = job.JobReference.Location
		}
		f.jobLocations = append(f.jobLocations, loc)
		job.Status = &bigqueryapi.JobStatus{State: "DONE"}
		writeJSON(w, http.StatusOK, &job)
	default:
		f.unexpected = append(f.unexpected, r.Method+" "+path)
		writeError(w, http.StatusBadRequest, "invalid", "unexpected request")
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, reason, message string) {
	writeJSON(w, code, map[string]any{"error": map[string]any{
		"code":    code,
		"message": message,
		"errors":  []map[string]string{{"reason": reason, "message": message}},
	}})
}

func runCommand(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(context.Background(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestConformantDataset(t *testing.T) {
	f := startFake(t)
	code, stdout, stderr := runCommand(t, "--project="+testProject, "--dataset="+testDataset)
	if code != 0 || stderr != "" {
		t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}
	for _, want := range []string{
		"bq-otel-validate: project test-project, dataset telemetry, schema " + schema.Version + "\n",
		"PASS  schema         traces table (test-project.telemetry.otel_spans): matches schema " + schema.Version + "\n",
		"PASS  views          v_gen_ai_sessions (test-project.telemetry.v_gen_ai_sessions): dry run with a filter on session_start_date compiles",
		"PASS  iam            traces table permissions (test-project.telemetry.otel_spans): has bigquery.tables.get and bigquery.tables.updateData\n",
		"PASS  storage_write  default stream (test-project.telemetry.otel_spans): GetWriteStream answered",
		"\nCONFORMANT: 30 passed, 0 warnings, 0 failed, 0 skipped\n",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout does not contain %q:\n%s", want, stdout)
		}
	}
	// The jobs.create probe and one dry run per view (3 dedup + companion views).
	f.verify(t, 1+3+len(viewNames))
}

func TestJSONReport(t *testing.T) {
	f := startFake(t)
	code, stdout, stderr := runCommand(t, "-project", testProject, "-dataset", testDataset,
		"-format=json", "-signals=traces", "-quarantine=false")
	if code != 0 || stderr != "" {
		t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}
	var report struct {
		Conforms bool `json:"conforms"`
		Summary  struct {
			Pass int `json:"pass"`
			Skip int `json:"skip"`
		} `json:"summary"`
		Checks []struct {
			Category string `json:"category"`
			Name     string `json:"name"`
			Status   string `json:"status"`
		} `json:"checks"`
	}
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("stdout is not a JSON report: %v\n%s", err, stdout)
	}
	// dataset and traces table, 12 trace views (otel_spans_dedup + 11 companion; 6 views/dedup read logs or
	// metrics and are skipped), datasets.get, jobs.create, and traces
	// table permissions, and the write probe.
	if !report.Conforms || report.Summary.Pass != 18 || report.Summary.Skip != 6 {
		t.Errorf("report = %+v, want a conformant report of 18 passes and 6 skips", report)
	}
	for _, c := range report.Checks {
		if c.Name == "logs table" || c.Name == "metrics table" || c.Name == "quarantine table" {
			t.Errorf("traces-only run without quarantine checked the %s", c.Name)
		}
	}
	f.verify(t, 1+12)
}

func TestNonConformantDataset(t *testing.T) {
	f := startFake(t)
	f.edit(func() { delete(f.objects, "otel_logs") })
	code, stdout, stderr := runCommand(t, "-project="+testProject, "-dataset="+testDataset, "-checks=schema,iam")
	if code != 1 || stderr != "" {
		t.Fatalf("exit %d, stderr %q, want exit 1 with the failures on stdout:\n%s", code, stderr, stdout)
	}
	for _, want := range []string{
		"FAIL  schema         logs table (test-project.telemetry.otel_logs): table not found\n",
		"      fix: Create the table before routing traffic",
		"SKIP  iam            logs table permissions (test-project.telemetry.otel_logs): not checked: table not found\n",
		"\nNOT CONFORMANT: 8 passed, 0 warnings, 1 failed, 1 skipped\n",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout does not contain %q:\n%s", want, stdout)
		}
	}
	f.verify(t, 0)

	// An IAM-only run when tables do not exist must fail (exit 1, conforms=false)
	// rather than reporting conformant with skipped checks.
	f.edit(func() {
		for _, id := range []string{"otel_spans", "otel_logs", "otel_metrics", "otel_quarantine"} {
			delete(f.objects, id)
		}
	})
	code, stdout, stderr = runCommand(t, "-project="+testProject, "-dataset="+testDataset, "-checks=iam", "-format=json")
	if code != 1 || stderr != "" {
		t.Fatalf("IAM-only missing tables: exit %d, stderr %q, want exit 1:\n%s", code, stderr, stdout)
	}
	var iamReport struct {
		Conforms bool `json:"conforms"`
		Summary  struct {
			Pass int `json:"pass"`
			Fail int `json:"fail"`
			Skip int `json:"skip"`
		} `json:"summary"`
	}
	if err := json.Unmarshal([]byte(stdout), &iamReport); err != nil {
		t.Fatalf("IAM-only JSON decode: %v\n%s", err, stdout)
	}
	if iamReport.Conforms || iamReport.Summary.Fail != 4 || iamReport.Summary.Skip != 0 {
		t.Errorf("IAM-only report = %+v, want conforms=false fail=4 skip=0", iamReport)
	}
}

func TestCustomTableNames(t *testing.T) {
	f := startFake(t)
	f.edit(func() {
		f.objects["spans_v2"] = f.objects["otel_spans"]
		delete(f.objects, "otel_spans")
	})
	code, stdout, stderr := runCommand(t, "-project="+testProject, "-dataset="+testDataset,
		"-traces-table=spans_v2", "-signals=traces", "-quarantine=false", "-checks=schema")
	if code != 0 || stderr != "" {
		t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}
	for _, want := range []string{
		"traces table (test-project.telemetry.spans_v2): matches schema",
		"\nCONFORMANT: 2 passed, 0 warnings, 0 failed, 0 skipped\n",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout does not contain %q:\n%s", want, stdout)
		}
	}
	f.verify(t, 0)
}

func TestRunThatDoesNotFinish(t *testing.T) {
	startFake(t)
	code, stdout, stderr := runCommand(t, "-project="+testProject, "-dataset="+testDataset, "-timeout=1ns")
	if code != 1 || !strings.Contains(stderr, "the run did not finish") || !strings.Contains(stderr, "deadline exceeded") {
		t.Errorf("exit %d, stderr %q, want exit 1 and the deadline", code, stderr)
	}
	if !strings.Contains(stdout, "NOT CONFORMANT") {
		t.Errorf("stdout does not report the checks made so far:\n%s", stdout)
	}
}

func TestUsageErrors(t *testing.T) {
	missingCreds := filepath.Join(t.TempDir(), "missing-creds.json")
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"no flags", nil, "-project and -dataset are required"},
		{"no dataset", []string{"-project=p"}, "-project and -dataset are required"},
		{"stray argument", []string{"-project=p", "-dataset=d", "extra"}, `unexpected arguments ["extra"]`},
		{"unknown flag", []string{"-bogus"}, "flag provided but not defined: -bogus"},
		{"signals", []string{"-project=p", "-dataset=d", "-signals=profiles"}, `invalid -signals: unknown signal "profiles"`},
		{"checks", []string{"-project=p", "-dataset=d", "-checks=quota"}, `invalid -checks: unknown check "quota"`},
		{"format", []string{"-project=p", "-dataset=d", "-format=yaml"}, `invalid -format "yaml": want text or json`},
		{"timeout", []string{"-project=p", "-dataset=d", "-timeout=0s"}, "invalid -timeout 0s"},
		{"probe timeout", []string{"-project=p", "-dataset=d", "-probe-timeout=-1s"}, "invalid -probe-timeout -1s"},
		{"project ID", []string{"-project=Bad Project", "-dataset=d"}, `invalid BigQuery project ID "Bad Project"`},
		{"table ID", []string{"-project=p", "-dataset=d", "-logs-table=a.b"}, `invalid BigQuery table ID "a.b"`},
		{"whitespace-only table ID", []string{"-project=p", "-dataset=d", "-logs-table=   "}, `invalid BigQuery table ID "   "`},
		{
			"whitespace-only table ID fails before credentials loading",
			[]string{"-project=" + testProject, "-dataset=" + testDataset, "-logs-table=   ", "-credentials-file=" + missingCreds},
			`invalid BigQuery table ID "   "`,
		},
		{"colliding tables", []string{"-project=p", "-dataset=d", "-logs-table=OTEL_SPANS"}, `traces table "otel_spans" and logs table "OTEL_SPANS" must differ case-insensitively`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := startFake(t)
			code, stdout, stderr := runCommand(t, tc.args...)
			if code != 2 || stdout != "" || !strings.Contains(stderr, tc.want) {
				t.Errorf("exit %d, stdout %q, stderr %q; want exit 2 and %q", code, stdout, stderr, tc.want)
			}
			if strings.Contains(stderr, "missing-creds.json") {
				t.Errorf("stderr %q unexpectedly reached credentials file loading", stderr)
			}
			f.verify(t, 0)
		})
	}
}

func TestHelpExitZero(t *testing.T) {
	for _, flagName := range []string{"-h", "-help"} {
		t.Run(flagName, func(t *testing.T) {
			code, stdout, stderr := runCommand(t, flagName)
			if code != 0 || stdout != "" || !strings.Contains(stderr, "-location") {
				t.Errorf("%s: exit %d, stdout %q, stderr %q; want exit 0, empty stdout, and usage mentioning -location", flagName, code, stdout, stderr)
			}
		})
	}
}

func TestLocationFlagPropagation(t *testing.T) {
	assertLocations := func(t *testing.T, f *fakeBigQuery, want string) {
		t.Helper()
		f.mu.Lock()
		locs := append([]string(nil), f.jobLocations...)
		f.mu.Unlock()
		if len(locs) == 0 {
			t.Fatal("expected dry-run jobs to be recorded")
		}
		for i, got := range locs {
			if got != want {
				t.Errorf("jobLocations[%d] = %q, want %q", i, got, want)
			}
		}
	}

	t.Run("auto-detects dataset location when -location is omitted", func(t *testing.T) {
		f := startFake(t)
		f.edit(func() { f.datasetLocation = "EU" })
		code, stdout, stderr := runCommand(t, "-project="+testProject, "-dataset="+testDataset, "-checks=views")
		if code != 0 || stderr != "" {
			t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
		}
		assertLocations(t, f, "EU")
	})

	t.Run("explicit -location overrides dataset metadata location", func(t *testing.T) {
		f := startFake(t)
		f.edit(func() { f.datasetLocation = "EU" })
		code, stdout, stderr := runCommand(t, "-project="+testProject, "-dataset="+testDataset, "-location=europe-west1", "-checks=views")
		if code != 0 || stderr != "" {
			t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
		}
		assertLocations(t, f, "europe-west1")
	})
}

func TestCustomLogsLayoutExitCodes(t *testing.T) {
	t.Run("HOUR partitioning and custom clustering on otel_logs exits 0 with warning", func(t *testing.T) {
		f := startFake(t)
		f.edit(func() {
			tbl := f.objects["otel_logs"]
			tbl.TimePartitioning = &bigqueryapi.TimePartitioning{Type: "HOUR", Field: "timestamp"}
			tbl.Clustering = &bigqueryapi.Clustering{Fields: []string{"log_name", "service_name"}}
		})
		code, stdout, stderr := runCommand(t, "-project="+testProject, "-dataset="+testDataset, "-signals=logs", "-quarantine=false", "-checks=schema")
		if code != 0 || stderr != "" {
			t.Fatalf("exit %d, stderr %q, want exit 0:\n%s", code, stderr, stdout)
		}
		if !strings.Contains(stdout, "WARN  schema         logs table") || !strings.Contains(stdout, "CONFORMANT: 1 passed, 1 warnings, 0 failed, 0 skipped") {
			t.Fatalf("unexpected stdout:\n%s", stdout)
		}
	})

	t.Run("missing time partitioning on otel_logs exits 1", func(t *testing.T) {
		f := startFake(t)
		f.edit(func() {
			tbl := f.objects["otel_logs"]
			tbl.TimePartitioning = nil
			tbl.Clustering = &bigqueryapi.Clustering{Fields: []string{"log_name", "service_name"}}
		})
		code, stdout, stderr := runCommand(t, "-project="+testProject, "-dataset="+testDataset, "-signals=logs", "-quarantine=false", "-checks=schema")
		if code != 1 || stderr != "" {
			t.Fatalf("exit %d, stderr %q, want exit 1:\n%s", code, stderr, stdout)
		}
		if !strings.Contains(stdout, "FAIL  schema         logs table") || !strings.Contains(stdout, "NOT CONFORMANT:") {
			t.Fatalf("unexpected stdout:\n%s", stdout)
		}
	})
}

type rewriteValidateTransport struct {
	base    http.RoundTripper
	target  *url.URL
	onRound func(*http.Request)
}

func (rt rewriteValidateTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if rt.onRound != nil {
		rt.onRound(req)
	}
	cloned := req.Clone(req.Context())
	u := *req.URL
	u.Scheme = rt.target.Scheme
	u.Host = rt.target.Host
	cloned.URL = &u
	return rt.base.RoundTrip(cloned)
}

func writeValidateExtCreds(t *testing.T, tokenURL, universe string) string {
	t.Helper()
	dir := t.TempDir()
	subj := filepath.Join(dir, "subj.jwt")
	if err := os.WriteFile(subj, []byte("subject-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := map[string]any{
		"type":               "external_account",
		"audience":           "//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/p/providers/pr",
		"subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
		"token_url":          tokenURL,
		"credential_source":  map[string]any{"file": subj},
	}
	if universe != "" {
		m["universe_domain"] = universe
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "creds.json")
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestEnterpriseAuthAndEndpointFlags(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	t.Run("credentials-file, quota-project, and unified REST+gRPC loopback -bigquery-endpoint", func(t *testing.T) {
		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"validate-cred-token","token_type":"Bearer","expires_in":3600}`)
		}))
		defer tokenSrv.Close()
		credFile := writeValidateExtCreds(t, tokenSrv.URL, "")

		write := bqfake.NewServer(t)
		f := newConformantFakeBigQuery(t, write)

		var grpcMu sync.Mutex
		var grpcAuth, grpcQuota []string
		grpcSrv := grpc.NewServer(grpc.UnaryInterceptor(func(
			ctx context.Context,
			req any,
			_ *grpc.UnaryServerInfo,
			handler grpc.UnaryHandler,
		) (any, error) {
			if md, ok := metadata.FromIncomingContext(ctx); ok {
				grpcMu.Lock()
				grpcAuth = append(grpcAuth, md.Get("authorization")...)
				grpcQuota = append(grpcQuota, md.Get("x-goog-user-project")...)
				grpcMu.Unlock()
			}
			return handler(ctx, req)
		}))
		storagepb.RegisterBigQueryWriteServer(grpcSrv, write)
		defer grpcSrv.Stop()

		muxSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ProtoMajor == 2 && strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
				grpcSrv.ServeHTTP(w, r)
				return
			}
			f.ServeHTTP(w, r)
		}))
		var protocols http.Protocols
		protocols.SetHTTP1(true)
		protocols.SetUnencryptedHTTP2(true)
		muxSrv.Config.Protocols = &protocols
		muxSrv.Start()
		defer muxSrv.Close()

		code, stdout, stderr := runCommand(t,
			"-project="+testProject,
			"-dataset="+testDataset,
			"-credentials-file="+credFile,
			"-quota-project=validate-billing-proj",
			"-bigquery-endpoint="+muxSrv.URL,
		)
		if code != 0 || stderr != "" {
			t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
		}
		if !strings.Contains(stdout, "CONFORMANT: 30 passed") {
			t.Errorf("unexpected stdout:\n%s", stdout)
		}
		f.verify(t, 1+3+len(viewNames))

		f.mu.Lock()
		restAuth := slices.Clone(f.authHeaders)
		restQuota := slices.Clone(f.quotaProjects)
		f.mu.Unlock()
		if !slices.Contains(restAuth, "Bearer validate-cred-token") {
			t.Errorf("REST Authorization headers = %v, want Bearer validate-cred-token", restAuth)
		}
		if !slices.Contains(restQuota, "validate-billing-proj") {
			t.Errorf("REST X-Goog-User-Project headers = %v, want validate-billing-proj", restQuota)
		}

		grpcMu.Lock()
		gotGRPCAuth := slices.Clone(grpcAuth)
		gotGRPCQuota := slices.Clone(grpcQuota)
		grpcMu.Unlock()
		if !slices.Contains(gotGRPCAuth, "Bearer validate-cred-token") {
			t.Errorf("gRPC authorization metadata = %v, want Bearer validate-cred-token", gotGRPCAuth)
		}
		if !slices.Contains(gotGRPCQuota, "validate-billing-proj") {
			t.Errorf("gRPC x-goog-user-project metadata = %v, want validate-billing-proj", gotGRPCQuota)
		}
	})

	t.Run("impersonate-service-account and universe-domain", func(t *testing.T) {
		const universe = "sovereign.example"
		const targetSA = "validator@sovereign-proj.iam.gserviceaccount.com"

		srcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"ambient-validate-token","token_type":"Bearer","expires_in":3600}`)
		}))
		defer srcSrv.Close()
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", writeValidateExtCreds(t, srcSrv.URL, universe))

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
			_, _ = fmt.Fprintf(w, `{"accessToken":"impersonated-validate-token","expireTime":%q}`, exp)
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

		write := bqfake.NewServer(t)
		f := newConformantFakeBigQuery(t, write)
		restSrv := httptest.NewServer(f)
		defer restSrv.Close()

		code, stdout, stderr := runCommand(t,
			"-project="+testProject,
			"-dataset="+testDataset,
			"-checks=schema,iam",
			"-signals=traces",
			"-quarantine=false",
			"-impersonate-service-account="+targetSA,
			"-universe-domain="+universe,
			"-bigquery-endpoint="+restSrv.URL,
		)
		if code != 0 || stderr != "" {
			t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
		}
		iamMu.Lock()
		iamHostSnap, iamPathSnap := gotIAMHost, gotIAMPath
		iamMu.Unlock()
		if iamHostSnap != "iamcredentials."+universe || !strings.Contains(iamPathSnap, targetSA+":generateAccessToken") {
			t.Errorf("IAM request = (host=%q, path=%q), want iamcredentials.%s & %s", iamHostSnap, iamPathSnap, universe, targetSA)
		}
		f.mu.Lock()
		restAuth := slices.Clone(f.authHeaders)
		f.mu.Unlock()
		if !slices.Contains(restAuth, "Bearer impersonated-validate-token") {
			t.Errorf("REST Authorization = %v, want Bearer impersonated-validate-token", restAuth)
		}
	})

	t.Run("non-loopback http endpoints and conflicting auth flags exit 2", func(t *testing.T) {
		credFile := writeValidateExtCreds(t, "https://sts.googleapis.com/v1/token", "")
		for _, tc := range []struct {
			name string
			args []string
			want string
		}{
			{
				name: "non-loopback http bigquery-endpoint",
				args: []string{"-project=p", "-dataset=d", "-bigquery-endpoint=http://bigquery.example.com"},
				want: "plain http:// is only allowed for loopback",
			},
			{
				name: "non-loopback http storage-endpoint",
				args: []string{"-project=p", "-dataset=d", "-storage-endpoint=http://10.1.2.3:8080"},
				want: "plain http:// is only allowed for loopback",
			},
			{
				name: "conflicting credentials-file and impersonate-service-account",
				args: []string{"-project=p", "-dataset=d", "-credentials-file=" + credFile, "-impersonate-service-account=sa@proj.iam.gserviceaccount.com"},
				want: "mutually exclusive",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				code, stdout, stderr := runCommand(t, tc.args...)
				if code != 2 || stdout != "" || !strings.Contains(stderr, tc.want) {
					t.Errorf("exit %d, stdout %q, stderr %q; want exit 2 containing %q", code, stdout, stderr, tc.want)
				}
			})
		}
	})

	t.Run("split PSC -checks=storage-write against gRPC-only host skips REST datasets.get", func(t *testing.T) {
		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"storage-write-only-token","token_type":"Bearer","expires_in":3600}`)
		}))
		defer tokenSrv.Close()
		credFile := writeValidateExtCreds(t, tokenSrv.URL, "")

		write := bqfake.NewServer(t)
		if err := write.SeedTable(testProject, testDataset, "otel_spans", schema.SpansTableSchema()); err != nil {
			t.Fatal(err)
		}
		var grpcMu sync.Mutex
		var grpcAuth, grpcQuota []string
		grpcSrv := grpc.NewServer(grpc.UnaryInterceptor(func(
			ctx context.Context,
			req any,
			_ *grpc.UnaryServerInfo,
			handler grpc.UnaryHandler,
		) (any, error) {
			if md, ok := metadata.FromIncomingContext(ctx); ok {
				grpcMu.Lock()
				grpcAuth = append(grpcAuth, md.Get("authorization")...)
				grpcQuota = append(grpcQuota, md.Get("x-goog-user-project")...)
				grpcMu.Unlock()
			}
			return handler(ctx, req)
		}))
		storagepb.RegisterBigQueryWriteServer(grpcSrv, write)
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			_ = grpcSrv.Serve(lis)
		}()
		defer func() {
			grpcSrv.Stop()
			<-done
		}()

		code, stdout, stderr := runCommand(t,
			"-project="+testProject,
			"-dataset="+testDataset,
			"-checks=storage-write",
			"-credentials-file="+credFile,
			"-quota-project=psc-write-billing",
			"-bigquery-endpoint=http://"+lis.Addr().String(),
		)
		if code != 0 || stderr != "" {
			t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
		}
		if !strings.Contains(stdout, "CONFORMANT: 1 passed") {
			t.Errorf("unexpected stdout:\n%s", stdout)
		}
		grpcMu.Lock()
		gotAuth := slices.Clone(grpcAuth)
		gotQuota := slices.Clone(grpcQuota)
		grpcMu.Unlock()
		if !slices.Contains(gotAuth, "Bearer storage-write-only-token") {
			t.Errorf("gRPC authorization metadata = %v, want Bearer storage-write-only-token", gotAuth)
		}
		if !slices.Contains(gotQuota, "psc-write-billing") {
			t.Errorf("gRPC x-goog-user-project metadata = %v, want psc-write-billing", gotQuota)
		}
	})

	t.Run("REST-only checks allow -bigquery-endpoint path while storage-write rejects it", func(t *testing.T) {
		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"rest-prefix-token","token_type":"Bearer","expires_in":3600}`)
		}))
		defer tokenSrv.Close()
		credFile := writeValidateExtCreds(t, tokenSrv.URL, "")

		write := bqfake.NewServer(t)
		f := newConformantFakeBigQuery(t, write)
		prefixSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			const prefix = "/custom-prefix"
			if !strings.HasPrefix(r.URL.Path, prefix+"/") {
				http.Error(w, "missing expected prefix: "+r.URL.Path, http.StatusNotFound)
				return
			}
			r2 := r.Clone(r.Context())
			r2.URL.Path = "/bigquery/v2" + strings.TrimPrefix(r.URL.Path, prefix)
			f.ServeHTTP(w, r2)
		}))
		defer prefixSrv.Close()

		code, stdout, stderr := runCommand(t,
			"-project="+testProject,
			"-dataset="+testDataset,
			"-checks=schema,iam",
			"-signals=traces",
			"-quarantine=false",
			"-credentials-file="+credFile,
			"-bigquery-endpoint="+prefixSrv.URL+"/custom-prefix",
		)
		if code != 0 || stderr != "" {
			t.Fatalf("REST-only with path prefix failed: exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
		}

		code, stdout, stderr = runCommand(t,
			"-project="+testProject,
			"-dataset="+testDataset,
			"-checks=storage-write",
			"-credentials-file="+credFile,
			"-bigquery-endpoint="+prefixSrv.URL+"/custom-prefix",
		)
		if code != 2 || stdout != "" || !strings.Contains(stderr, "must not include a URL path") {
			t.Errorf("storage-write with path prefix: exit %d, stdout %q, stderr %q; want exit 2 with URL path error", code, stdout, stderr)
		}
	})

	t.Run("bigquery_endpoint_with_url_path_exits_2_before_auth_setup", func(t *testing.T) {
		const secretSentinel = "VALIDATE_ENDPOINT_PATH_SECRET_7731"
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filepath.Join(t.TempDir(), "missing-adc.json"))

		origBigQuery, origWrite := bigQueryClientOptions, writeClientOptions
		restCalled, writeCalled := false, false
		bigQueryClientOptions = func() []option.ClientOption {
			restCalled = true
			return nil
		}
		writeClientOptions = func() []option.ClientOption {
			writeCalled = true
			return nil
		}
		t.Cleanup(func() { bigQueryClientOptions, writeClientOptions = origBigQuery, origWrite })

		for _, checks := range []string{"", "storage-write", "schema,storage-write"} {
			for _, ep := range []string{
				"https://proxy.example.com/v1",
				"https://proxy.example.com/bigquery/v2/",
				"http://127.0.0.1:8080/prefix",
				"https://proxy.example.com/prefix/" + secretSentinel,
			} {
				args := []string{
					"-project=" + testProject,
					"-dataset=" + testDataset,
					"-bigquery-endpoint=" + ep,
				}
				if checks != "" {
					args = append(args, "-checks="+checks)
				}
				code, stdout, stderr := runCommand(t, args...)
				if code != 2 || stdout != "" || !strings.Contains(stderr, "must not include a URL path") {
					t.Errorf("checks=%q endpoint=%q: got exit %d, stdout %q, stderr %q; want exit 2 with URL path error", checks, ep, code, stdout, stderr)
				}
				if strings.Contains(stderr, secretSentinel) {
					t.Fatalf("checks=%q endpoint=%q: stderr leaked secret sentinel: %q", checks, ep, stderr)
				}
				if restCalled || writeCalled {
					t.Fatalf("checks=%q endpoint=%q: client option hooks called (rest=%v, write=%v) before write endpoint validation", checks, ep, restCalled, writeCalled)
				}
			}
		}
	})

	t.Run("bigquery_endpoint_with_url_path_rejects_before_reading_credentials_file", func(t *testing.T) {
		missingCreds := filepath.Join(t.TempDir(), "does-not-exist-creds.json")
		for _, checks := range []string{"", "storage-write", "schema,storage-write"} {
			args := []string{
				"-project=" + testProject,
				"-dataset=" + testDataset,
				"-credentials-file=" + missingCreds,
				"-bigquery-endpoint=https://proxy.example.com/v1",
			}
			if checks != "" {
				args = append(args, "-checks="+checks)
			}
			code, stdout, stderr := runCommand(t, args...)
			if code != 2 || stdout != "" || !strings.Contains(stderr, "must not include a URL path") {
				t.Errorf("checks=%q: exit %d, stdout %q, stderr %q; want exit 2 with URL path error before reading -credentials-file", checks, code, stdout, stderr)
			}
			if strings.Contains(stderr, "does-not-exist-creds.json") {
				t.Errorf("checks=%q: stderr mentioned credentials file before endpoint-path check: %q", checks, stderr)
			}
		}
	})

	t.Run("valid_storage_write_endpoints_pass_early_validation", func(t *testing.T) {
		for _, ep := range []string{
			"",
			"https://bigquerystorage.googleapis.com",
			"https://bigquerystorage.googleapis.com/",
			"https://bigquerystorage.example.com:8443",
			"bigquerystorage.example.com:443",
			"http://127.0.0.1:8080",
		} {
			cfg := cliauth.Config{BigQueryEndpoint: ep}
			if err := cfg.ValidateBigQueryWriteEndpoint(); err != nil {
				t.Errorf("ValidateBigQueryWriteEndpoint(%q) = %v, want nil", ep, err)
			}
		}
	})
}

func TestConfigLimitsOnOversizeSelectsContractV1_1(t *testing.T) {
	write := bqfake.NewServer(t)
	rest := newConformantFakeBigQuery(t, write)
	srv := httptest.NewServer(rest)
	defer srv.Close()

	origBQ := bigQueryClientOptions
	origWrite := writeClientOptions
	bigQueryClientOptions = func() []option.ClientOption {
		return []option.ClientOption{option.WithEndpoint(srv.URL + "/bigquery/v2/"), option.WithoutAuthentication()}
	}
	writeClientOptions = func() []option.ClientOption {
		return write.WriteClientOptions()
	}
	t.Cleanup(func() {
		bigQueryClientOptions = origBQ
		writeClientOptions = origWrite
	})

	cfgFile := filepath.Join(t.TempDir(), "collector.yaml")
	yamlBody := fmt.Sprintf(`
exporters:
  bigquery:
    project: %s
    dataset: %s
    limits:
      on_oversize: truncate
`, testProject, testDataset)
	if err := os.WriteFile(cfgFile, []byte(yamlBody), 0o600); err != nil {
		t.Fatal(err)
	}

	// Against v1.0.0 tables (missing is_truncated), -config with limits.on_oversize: truncate must fail preflight.
	code, stdout, stderr := runCommand(t, "-config="+cfgFile, "-checks=schema", "-format=json")
	if code != 1 {
		t.Fatalf("v1.0.0 tables: exit=%d, want 1; stdout=%s stderr=%s", code, stdout, stderr)
	}
	var rep struct {
		SchemaVersion string `json:"schema_version"`
		Conforms      bool   `json:"conforms"`
	}
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("unmarshal report: %v\nstdout=%s", err, stdout)
	}
	if rep.Conforms || rep.SchemaVersion != schema.VersionV1_1 {
		t.Fatalf("v1.0.0 tables: conforms=%v schema_version=%q, want false / %q", rep.Conforms, rep.SchemaVersion, schema.VersionV1_1)
	}
	if !strings.Contains(stdout, "is_truncated") {
		t.Errorf("report missing is_truncated diagnostic: %s", stdout)
	}

	// Upgrade fake tables to v1.1.0 and verify preflight passes with v1.1.0.
	for id, ts := range map[string]*storagepb.TableSchema{
		"otel_spans":      schema.SpansTableSchemaForContract(schema.ContractV1_1),
		"otel_logs":       schema.LogsTableSchemaForContract(schema.ContractV1_1),
		"otel_metrics":    schema.MetricsTableSchemaForContract(schema.ContractV1_1),
		"otel_quarantine": schema.QuarantineTableSchemaForContract(schema.ContractV1_1),
	} {
		if err := write.SeedTable(testProject, testDataset, id, ts); err != nil {
			t.Fatal(err)
		}
		tbl, ok := write.Table(testProject, testDataset, id)
		if !ok {
			t.Fatalf("missing table %s", id)
		}
		md, _, err := schema.DestinationMetadataForContract(schema.ContractV1_1, ts, testProject, testDataset, id, schema.DestinationOptions{})
		if id == "otel_quarantine" {
			md, err = schema.QuarantineDestinationMetadataForContract(schema.ContractV1_1, schema.DestinationOptions{
				PartitionExpirationDays: schema.DefaultQuarantinePartitionExpirationDays,
			})
		}
		if err != nil {
			t.Fatal(err)
		}
		if md.TimePartitioning != nil {
			tbl.TimePartitioning = &bigqueryapi.TimePartitioning{
				Type:  string(md.TimePartitioning.Type),
				Field: md.TimePartitioning.Field,
			}
		}
		if md.Clustering != nil {
			tbl.Clustering = &bigqueryapi.Clustering{Fields: md.Clustering.Fields}
		}
		tbl.Labels = md.Labels
		rest.objects[id] = tbl
	}

	code, stdout, stderr = runCommand(t, "-config="+cfgFile, "-checks=schema", "-format=json")
	if code != 0 {
		t.Fatalf("v1.1.0 tables: exit=%d, want 0; stdout=%s stderr=%s", code, stdout, stderr)
	}
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("unmarshal report: %v\nstdout=%s", err, stdout)
	}
	if !rep.Conforms || rep.SchemaVersion != schema.VersionV1_1 {
		t.Fatalf("v1.1.0 tables: conforms=%v schema_version=%q, want true / %q", rep.Conforms, rep.SchemaVersion, schema.VersionV1_1)
	}
}

func TestValidateNoFlagStartupMetadataHelper(t *testing.T) {
	if os.Getenv("BQ_OTEL_VALIDATE_METADATA_HELPER") != "1" {
		return
	}
	fakeBQURL := os.Getenv("BQ_OTEL_VALIDATE_FAKE_BQ_URL")
	if fakeBQURL == "" {
		t.Fatal("BQ_OTEL_VALIDATE_FAKE_BQ_URL must be set")
	}

	origBQ := bigQueryClientOptions
	t.Cleanup(func() { bigQueryClientOptions = origBQ })
	// Supply only the fake BigQuery endpoint with NO authentication option so
	// cliauth resolves zero-flag ambient GCE metadata credentials end to end.
	bigQueryClientOptions = func() []option.ClientOption {
		return []option.ClientOption{option.WithEndpoint(fakeBQURL + "/bigquery/v2/")}
	}

	args := []string{
		"-project=" + testProject,
		"-dataset=" + testDataset,
		"-checks=schema",
	}
	if timeoutFlag := os.Getenv("BQ_OTEL_VALIDATE_TIMEOUT"); timeoutFlag != "" {
		args = append(args, "-timeout="+timeoutFlag)
	}

	var stdout, stderr bytes.Buffer
	start := time.Now()
	code := run(
		context.Background(),
		args,
		&stdout,
		&stderr,
	)
	elapsed := time.Since(start)
	if os.Getenv("BQ_OTEL_VALIDATE_EXPECT_FAIL") == "1" {
		if code == 0 {
			t.Fatalf("bq-otel-validate unexpectedly succeeded (elapsed=%v), stdout=%q", elapsed, stdout.String())
		}
		if !strings.Contains(stderr.String(), context.DeadlineExceeded.Error()) {
			t.Fatalf("bq-otel-validate stderr = %q, want %q (elapsed=%v)", stderr.String(), context.DeadlineExceeded.Error(), elapsed)
		}
		if elapsed >= 2*time.Second {
			t.Fatalf("bq-otel-validate took %v on stalled metadata server, want prompt exit under -timeout", elapsed)
		}
		return
	}
	if code != 0 {
		t.Fatalf("bq-otel-validate exited %d, stderr=%q, stdout=%q", code, stderr.String(), stdout.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr: %q", stderr.String())
	}
	if !strings.Contains(stdout.String(), "CONFORMANT:") {
		t.Fatalf("stdout missing CONFORMANT summary:\n%s", stdout.String())
	}
}

func TestNoFlagValidateRecoversFromStartupMetadataFailures(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	runHelper := func(t *testing.T, metaHost, fakeBQURL string, extraEnv ...string) (string, error) {
		t.Helper()
		emptyDir := t.TempDir()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()

		cmd := exec.CommandContext(ctx, exe, "-test.v", "-test.run=^TestValidateNoFlagStartupMetadataHelper$")
		env := make([]string, 0, len(os.Environ())+10+len(extraEnv))
		for _, kv := range os.Environ() {
			k, _, _ := strings.Cut(kv, "=")
			switch k {
			case "GOOGLE_APPLICATION_CREDENTIALS",
				"GOOGLE_CLOUD_UNIVERSE_DOMAIN",
				"GOOGLE_CLOUD_QUOTA_PROJECT",
				"GCE_METADATA_HOST",
				"BQ_OTEL_VALIDATE_TIMEOUT",
				"BQ_OTEL_VALIDATE_EXPECT_FAIL",
				"HOME",
				"XDG_CONFIG_HOME",
				"CLOUDSDK_CONFIG",
				"APPDATA":
				continue
			}
			env = append(env, kv)
		}
		env = append(env,
			"BQ_OTEL_VALIDATE_METADATA_HELPER=1",
			"BQ_OTEL_VALIDATE_FAKE_BQ_URL="+fakeBQURL,
			"GCE_METADATA_HOST="+metaHost,
			"HOME="+emptyDir,
			"XDG_CONFIG_HOME="+emptyDir,
			"CLOUDSDK_CONFIG="+emptyDir,
			"APPDATA="+emptyDir,
		)
		env = append(env, extraEnv...)
		cmd.Env = env
		out, runErr := cmd.CombinedOutput()
		return string(out), runErr
	}

	t.Run("delayed_first_universe_domain_response_recovers", func(t *testing.T) {
		write := bqfake.NewServer(t)
		rest := newConformantFakeBigQuery(t, write)
		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Connection", "close")
			rest.ServeHTTP(w, r)
		}))
		defer bqSrv.Close()

		var udHits, tokenHits atomic.Int32
		metaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Connection", "close")
			w.Header().Set("Metadata-Flavor", "Google")
			switch {
			case strings.Contains(r.URL.Path, "universe-domain"):
				if udHits.Add(1) == 1 {
					select {
					case <-time.After(1300 * time.Millisecond):
					case <-r.Context().Done():
					}
					return
				}
				_, _ = io.WriteString(w, "googleapis.com")
			case strings.Contains(r.URL.Path, "/token"):
				tokenHits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"access_token":"gce-startup-delayed-tok","expires_in":3600,"token_type":"Bearer"}`)
			case strings.Contains(r.URL.Path, "project-id"):
				_, _ = io.WriteString(w, testProject)
			default:
				_, _ = io.WriteString(w, "ok")
			}
		}))
		defer metaSrv.Close()

		out, runErr := runHelper(t, strings.TrimPrefix(metaSrv.URL, "http://"), bqSrv.URL)
		if runErr != nil {
			t.Fatalf("bq-otel-validate failed on delayed startup metadata server: %v\noutput:\n%s", runErr, out)
		}
		if got := udHits.Load(); got < 2 {
			t.Fatalf("metadata universe-domain hits = %d, want >= 2", got)
		}
		if got := tokenHits.Load(); got < 1 {
			t.Fatalf("metadata token hits = %d, want >= 1", got)
		}
		rest.mu.Lock()
		gotAuth := slices.Clone(rest.authHeaders)
		rest.mu.Unlock()
		if len(gotAuth) < 4 {
			t.Fatalf("BigQuery API calls with Authorization header = %d, want >= 4", len(gotAuth))
		}
		for _, hdr := range gotAuth {
			if hdr != "Bearer gce-startup-delayed-tok" {
				t.Fatalf("BigQuery Authorization header = %q, want %q", hdr, "Bearer gce-startup-delayed-tok")
			}
		}
	})

	t.Run("brief_connection_refused_metadata_server_recovers", func(t *testing.T) {
		write := bqfake.NewServer(t)
		rest := newConformantFakeBigQuery(t, write)
		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Connection", "close")
			rest.ServeHTTP(w, r)
		}))
		defer bqSrv.Close()

		isBindAddrInUse := func(err error) bool {
			if err == nil {
				return false
			}
			if errors.Is(err, syscall.EADDRINUSE) {
				return true
			}
			msg := strings.ToLower(err.Error())
			return strings.Contains(msg, "address already in use") ||
				strings.Contains(msg, "only one usage of each socket address")
		}

		var udHits, tokenHits atomic.Int32
		metaMux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Connection", "close")
			w.Header().Set("Metadata-Flavor", "Google")
			switch {
			case strings.Contains(r.URL.Path, "universe-domain"):
				udHits.Add(1)
				_, _ = io.WriteString(w, "googleapis.com")
			case strings.Contains(r.URL.Path, "/token"):
				tokenHits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"access_token":"gce-startup-refused-tok","expires_in":3600,"token_type":"Bearer"}`)
			case strings.Contains(r.URL.Path, "project-id"):
				_, _ = io.WriteString(w, testProject)
			default:
				_, _ = io.WriteString(w, "ok")
			}
		})

		const maxPortAttempts = 3
		var (
			out       string
			runErr    error
			listenErr error
			metaAddr  string
		)
		for attempt := 1; attempt <= maxPortAttempts; attempt++ {
			udHits.Store(0)
			tokenHits.Store(0)
			rest.mu.Lock()
			rest.authHeaders = nil
			rest.mu.Unlock()

			// Reserve a loopback address and close the listener so early startup
			// requests receive genuine OS connection-refused errors before the
			// metadata server starts listening.
			probeLn, lnErr := net.Listen("tcp", "127.0.0.1:0")
			if lnErr != nil {
				t.Fatalf("net.Listen probe: %v", lnErr)
			}
			metaAddr = probeLn.Addr().String()
			if closeErr := probeLn.Close(); closeErr != nil {
				t.Fatalf("close probe listener: %v", closeErr)
			}

			srvErrCh := make(chan error, 1)
			stopSrv := make(chan struct{})
			srv := &http.Server{Handler: metaMux}
			var srvWG sync.WaitGroup
			srvWG.Add(1)
			go func(addr string) {
				defer srvWG.Done()
				timer := time.NewTimer(1200 * time.Millisecond)
				defer timer.Stop()
				select {
				case <-stopSrv:
					return
				case <-timer.C:
				}
				ln, err := net.Listen("tcp", addr)
				if err != nil {
					srvErrCh <- err
					return
				}
				srvErrCh <- nil
				_ = srv.Serve(ln)
			}(metaAddr)

			out, runErr = runHelper(t, metaAddr, bqSrv.URL)
			close(stopSrv)
			_ = srv.Close()
			srvWG.Wait()

			listenErr = nil
			select {
			case listenErr = <-srvErrCh:
			default:
			}
			if isBindAddrInUse(listenErr) && attempt < maxPortAttempts {
				t.Logf("attempt %d: delayed metadata rebind on %s hit EADDRINUSE (%v); retrying with fresh port", attempt, metaAddr, listenErr)
				continue
			}
			break
		}
		if listenErr != nil {
			t.Fatalf("delayed metadata listener failed to bind %s: %v", metaAddr, listenErr)
		}
		if runErr != nil {
			t.Fatalf("bq-otel-validate failed on briefly-refusing startup metadata server: %v\noutput:\n%s", runErr, out)
		}
		if got := udHits.Load(); got < 1 {
			t.Fatalf("metadata universe-domain hits = %d, want >= 1", got)
		}
		if got := tokenHits.Load(); got < 1 {
			t.Fatalf("metadata token hits = %d, want >= 1", got)
		}
		rest.mu.Lock()
		gotAuth := slices.Clone(rest.authHeaders)
		rest.mu.Unlock()
		if len(gotAuth) < 4 {
			t.Fatalf("BigQuery API calls with Authorization header = %d, want >= 4", len(gotAuth))
		}
		for _, hdr := range gotAuth {
			if hdr != "Bearer gce-startup-refused-tok" {
				t.Fatalf("BigQuery Authorization header = %q, want %q", hdr, "Bearer gce-startup-refused-tok")
			}
		}
	})

	t.Run("stalled_metadata_server_respects_timeout_and_stops_retrying", func(t *testing.T) {
		write := bqfake.NewServer(t)
		rest := newConformantFakeBigQuery(t, write)
		bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Connection", "close")
			rest.ServeHTTP(w, r)
		}))
		defer bqSrv.Close()

		var udHits atomic.Int32
		release := make(chan struct{})
		metaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Connection", "close")
			w.Header().Set("Metadata-Flavor", "Google")
			if strings.Contains(r.URL.Path, "universe-domain") {
				udHits.Add(1)
				select {
				case <-r.Context().Done():
				case <-release:
				}
				return
			}
			_, _ = io.WriteString(w, "ok")
		}))
		// Close release before metaSrv.Close so any in-flight handler unblocks
		// cleanly without leaking goroutines.
		defer metaSrv.Close()
		defer close(release)

		out, runErr := runHelper(
			t,
			strings.TrimPrefix(metaSrv.URL, "http://"),
			bqSrv.URL,
			"BQ_OTEL_VALIDATE_TIMEOUT=400ms",
			"BQ_OTEL_VALIDATE_EXPECT_FAIL=1",
		)
		if runErr != nil {
			t.Fatalf("stalled metadata -timeout helper failed: %v\noutput:\n%s", runErr, out)
		}
		if got := udHits.Load(); got != 1 {
			t.Fatalf("metadata universe-domain hits after -timeout = %d, want 1 (no extra post-deadline retries)", got)
		}
	})
}
