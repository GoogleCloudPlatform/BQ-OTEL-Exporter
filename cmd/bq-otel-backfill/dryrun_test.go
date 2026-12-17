// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"google.golang.org/api/option"
	"google.golang.org/grpc"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
)

// countWriteOptionCalls counts how often the command asks for its Storage
// Write API client options, which a dry run never does.
func countWriteOptionCalls(t *testing.T) *int {
	t.Helper()
	calls := new(int)
	inner := writeClientOptions
	writeClientOptions = func() []option.ClientOption {
		*calls++
		return inner()
	}
	t.Cleanup(func() { writeClientOptions = inner })
	return calls
}

// withoutGoogleCredentials points Application Default Credentials at a file
// that does not exist, so the command fails if it loads any. The fake Cloud
// Storage asks for none, and a dry run must need no others.
func withoutGoogleCredentials(t *testing.T) {
	t.Helper()
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filepath.Join(t.TempDir(), "no-credentials.json"))
}

// requireNothingAppended fails the test if the fake Storage Write API saw a
// connection, a request, or a row.
func requireNothingAppended(t *testing.T, bq *bqfake.Server) {
	t.Helper()
	if connections, requests, rows := bq.Counts(); connections != 0 || requests != 0 || rows != 0 {
		t.Fatalf("the Storage Write API saw %d connections, %d requests, and %d rows; want none", connections, requests, rows)
	}
	for _, table := range []string{"otel_spans", "otel_logs", "otel_metrics"} {
		if n := bq.RowCount(table); n != 0 {
			t.Fatalf("%s holds %d rows, want 0", table, n)
		}
	}
}

func TestDryRun(t *testing.T) {
	withoutGoogleCredentials(t)
	e := startEnv(t)
	writeOptionCalls := countWriteOptionCalls(t)
	e.gcs.put("exports/2025-03-14.jsonl", jsonl(spansLine, logsLine, metricsLine))
	e.gcs.put("exports/2025-03-15.jsonl.gz", gzipped(t, jsonl(logsLine)))
	e.gcs.put("exports/README.md", []byte("not an archive\n"))
	e.gcs.put("staging/2025-03-14.jsonl", jsonl(spansLine))

	code, stdout, stderr := runCommand(t, withRequired("-dry-run")...)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}
	// The byte counts follow the row encoding; everything else is fixed.
	got := regexp.MustCompile(`\([1-9][0-9]* bytes\)`).ReplaceAllString(stdout, "(N bytes)")
	want := `backfill gs://archive-bucket/exports/ -> test-project.telemetry
DRY RUN  nothing is appended to BigQuery
objects  2 archives, 1 other objects skipped, 0 with failures
lines    4 read, 0 malformed, 0 of other signals
traces   otel_spans: 2 spans, 2 would be appended (N bytes), 0 rejected, 0 unwritten
logs     otel_logs: 2 log records, 2 would be appended (N bytes), 0 rejected, 0 unwritten
metrics  otel_metrics: 1 data points, 1 would be appended (N bytes), 0 rejected, 0 unwritten
DRY RUN COMPLETE: 5 rows would be appended
`
	if got != want {
		t.Errorf("stdout:\n%s\nwant, with any positive byte counts:\n%s", stdout, want)
	}
	// The objects are read at once, so they can finish in either order.
	progress := strings.SplitAfter(stderr, "\n")
	slices.Sort(progress)
	if want := []string{
		"",
		"bq-otel-backfill: gs://archive-bucket/exports/2025-03-14.jsonl: 3 lines, 4 rows would be appended, done\n",
		"bq-otel-backfill: gs://archive-bucket/exports/2025-03-15.jsonl.gz: 1 line, 1 row would be appended, done\n",
	}; !slices.Equal(progress, want) {
		t.Errorf("stderr = %q, want a progress line per archive", stderr)
	}

	if *writeOptionCalls != 0 {
		t.Errorf("the dry run asked for Storage Write API client options %d times, want 0", *writeOptionCalls)
	}
	requireNothingAppended(t, e.bq)
}

const appendRowsMethod = "/google.cloud.bigquery.storage.v1.BigQueryWrite/AppendRows"

// writeAPI is a Storage Write API endpoint that records every call it
// receives.
type writeAPI struct {
	// endpoint is the value to pass as -bigquery-endpoint.
	endpoint string

	mu      sync.Mutex
	methods []string
}

// calls returns the full method name of every call received so far.
func (w *writeAPI) calls() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.methods)
}

// serveWriteAPI serves bq on a loopback listener of its own.
func serveWriteAPI(t *testing.T, bq *bqfake.Server) *writeAPI {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	w := &writeAPI{endpoint: "http://" + lis.Addr().String()}
	record := func(method string) {
		w.mu.Lock()
		w.methods = append(w.methods, method)
		w.mu.Unlock()
	}
	srv := grpc.NewServer(
		grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, h grpc.UnaryHandler) (any, error) {
			record(info.FullMethod)
			return h(ctx, req)
		}),
		grpc.StreamInterceptor(func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, h grpc.StreamHandler) error {
			record(info.FullMethod)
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
	return w
}

// jsonReport is the part of the JSON report the dry-run tests read.
type jsonReport struct {
	DryRun       bool `json:"dry_run"`
	Objects      int  `json:"objects"`
	Lines        int  `json:"lines"`
	FailureCount int  `json:"failure_count"`
	Signals      []struct {
		Signal      string `json:"signal"`
		Table       string `json:"table"`
		Records     int64  `json:"records"`
		Appended    int64  `json:"appended"`
		WouldAppend *struct {
			Rows  int64 `json:"rows"`
			Bytes int64 `json:"bytes"`
		} `json:"would_append"`
		Unwritten int64 `json:"unwritten"`
	} `json:"signals"`
}

func decodeReport(t *testing.T, stdout string) jsonReport {
	t.Helper()
	var rep jsonReport
	if err := json.Unmarshal([]byte(stdout), &rep); err != nil {
		t.Fatalf("stdout is not a JSON report: %v\n%s", err, stdout)
	}
	return rep
}

// TestDryRunMakesNoStorageWriteAPICalls runs one command line twice, with
// and without -dry-run, against a Storage Write API endpoint that records
// its calls. The dry run must make none, and the real run must then append
// exactly the rows and bytes the dry run reported.
func TestDryRunMakesNoStorageWriteAPICalls(t *testing.T) {
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	withoutGoogleCredentials(t)
	e := startEnv(t)
	e.gcs.put("exports/2025-03-14.jsonl", jsonl(spansLine, logsLine, metricsLine))
	e.gcs.put("exports/2025-03-15.jsonl.gz", gzipped(t, jsonl(logsLine)))
	write := serveWriteAPI(t, e.bq)
	// The command takes the endpoint from its own flag, so nothing but
	// -dry-run keeps it from calling it.
	writeOptionCalls := 0
	orig := writeClientOptions
	t.Cleanup(func() { writeClientOptions = orig })
	writeClientOptions = func() []option.ClientOption {
		writeOptionCalls++
		return []option.ClientOption{option.WithoutAuthentication()}
	}
	common := []string{"-bigquery-endpoint=" + write.endpoint, "-format=json", "-progress=false"}

	code, stdout, stderr := runCommand(t, withRequired(append(slices.Clone(common), "-dry-run")...)...)
	if code != 0 || stderr != "" {
		t.Fatalf("dry run: exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}
	if calls := write.calls(); len(calls) != 0 || writeOptionCalls != 0 {
		t.Fatalf("the dry run made the Storage Write API calls %q and asked for client options %d times; want neither",
			calls, writeOptionCalls)
	}
	requireNothingAppended(t, e.bq)
	dry := decodeReport(t, stdout)

	// The control: without -dry-run the same command line calls the
	// endpoint and appends, so the checks above can tell the two apart.
	code, stdout, stderr = runCommand(t, withRequired(common...)...)
	if code != 0 || stderr != "" {
		t.Fatalf("real run: exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}
	if calls := write.calls(); !slices.Contains(calls, appendRowsMethod) || writeOptionCalls != 1 {
		t.Fatalf("the real run made the Storage Write API calls %q and asked for client options %d times; want it to append",
			calls, writeOptionCalls)
	}
	actual := decodeReport(t, stdout)

	if !dry.DryRun || actual.DryRun || dry.Objects != 2 || dry.Lines != 4 || dry.FailureCount != 0 ||
		len(dry.Signals) != 3 || len(actual.Signals) != 3 {
		t.Fatalf("dry run report %+v, real run report %+v", dry, actual)
	}
	wantRows := map[string]int64{"otel_spans": 2, "otel_logs": 2, "otel_metrics": 1}
	for i, d := range dry.Signals {
		a := actual.Signals[i]
		if d.WouldAppend == nil || a.WouldAppend != nil {
			t.Fatalf("%s would_append = %+v in the dry run and %+v in the real one, want it only in the dry run",
				d.Signal, d.WouldAppend, a.WouldAppend)
		}
		if d.Table != a.Table || d.Records != a.Records || d.Appended != 0 || d.Unwritten != 0 ||
			d.WouldAppend.Rows != wantRows[d.Table] || a.Appended != d.WouldAppend.Rows {
			t.Errorf("%s: the dry run reported %+v with would_append %+v, and the real run %+v", d.Signal, d, d.WouldAppend, a)
		}
		if got := int64(e.bq.RowCount(d.Table)); got != d.WouldAppend.Rows {
			t.Errorf("%s holds %d rows, and the dry run reported %d", d.Table, got, d.WouldAppend.Rows)
		}
		if got := e.bq.AckedBytesForTable(d.Table); got != d.WouldAppend.Bytes || got == 0 {
			t.Errorf("%s took %d bytes of rows, and the dry run reported %d", d.Table, got, d.WouldAppend.Bytes)
		}
	}
}

func TestDryRunReportsFailures(t *testing.T) {
	t.Run("malformed line", func(t *testing.T) {
		withoutGoogleCredentials(t)
		e := startEnv(t)
		writeOptionCalls := countWriteOptionCalls(t)
		e.gcs.put("exports/bad.jsonl", jsonl(spansLine, "not json"))

		code, stdout, stderr := runCommand(t, withRequired("-dry-run")...)
		if code != 1 {
			t.Fatalf("exit %d, stderr %q, want exit 1; stdout:\n%s", code, stderr, stdout)
		}
		for _, want := range []string{
			"\nDRY RUN  nothing is appended to BigQuery\n",
			"lines    2 read, 1 malformed, 0 of other signals\n",
			"FAIL     gs://archive-bucket/exports/bad.jsonl line 2: ",
			"\nDRY RUN INCOMPLETE: 2 rows would be appended, 1 failures\n",
		} {
			if !strings.Contains(stdout, want) {
				t.Errorf("stdout does not contain %q:\n%s", want, stdout)
			}
		}
		if want := "bq-otel-backfill: gs://archive-bucket/exports/bad.jsonl: 2 lines, 2 rows would be appended, 1 failure\n"; stderr != want {
			t.Errorf("stderr = %q, want %q", stderr, want)
		}
		if *writeOptionCalls != 0 {
			t.Errorf("the dry run asked for Storage Write API client options %d times, want 0", *writeOptionCalls)
		}
		requireNothingAppended(t, e.bq)
	})

	t.Run("list refused", func(t *testing.T) {
		withoutGoogleCredentials(t)
		e := startEnv(t)
		e.gcs.put("exports/2025-03-14.jsonl", jsonl(spansLine))
		e.gcs.mu.Lock()
		e.gcs.listStatus = http.StatusForbidden
		e.gcs.mu.Unlock()

		code, stdout, stderr := runCommand(t, withRequired("-dry-run")...)
		if want := "bq-otel-backfill: the run did not finish: listing gs://archive-bucket/exports/: HTTP 403: list refused\n"; code != 1 || stderr != want {
			t.Errorf("exit %d, stderr %q; want exit 1 and %q", code, stderr, want)
		}
		for _, want := range []string{
			"STOPPED  listing gs://archive-bucket/exports/: HTTP 403: list refused\n",
			"\nDRY RUN INCOMPLETE: 0 rows would be appended, 0 failures\n",
		} {
			if !strings.Contains(stdout, want) {
				t.Errorf("stdout does not contain %q:\n%s", want, stdout)
			}
		}
		requireNothingAppended(t, e.bq)
	})
}

// TestDryRunFalseAppends guards against reading the flag's presence rather
// than its value.
func TestDryRunFalseAppends(t *testing.T) {
	e := startEnv(t)
	e.gcs.put("exports/2025-03-14.jsonl", jsonl(metricsLine))

	code, stdout, stderr := runCommand(t, withRequired("-dry-run=false", "-progress=false")...)
	if code != 0 || stderr != "" || strings.Contains(stdout, "DRY RUN") || !strings.Contains(stdout, "\nCOMPLETE: 1 rows appended\n") {
		t.Errorf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}
	if got := e.bq.RowCount("otel_metrics"); got != 1 {
		t.Errorf("otel_metrics holds %d rows, want 1", got)
	}
}

// TestDryRunKeepsFlagValidation checks that a dry run rejects the command
// lines a real run rejects, the write-side flags included, so a passing dry
// run validates CLI flags, GCS read access, and local row encoding (though
// not BigQuery credentials, table/schema state, or IAM permissions).
func TestDryRunKeepsFlagValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"not a boolean", withRequired("-dry-run=maybe"), `invalid boolean value "maybe" for -dry-run`},
		{"no dataset", []string{"-dry-run", "-source-gcs-prefix=" + testSource, "-project=p"}, "-source-gcs-prefix, -project, and -dataset are required"},
		{"batch size", withRequired("-dry-run", "-batch-size=0"), "invalid -batch-size 0: want a positive number"},
		{"stream pool size", withRequired("-dry-run", "-stream-pool-size=17"), "invalid -stream-pool-size 17: want between 1 and 16"},
		{"write endpoint scheme", withRequired("-dry-run", "-bigquery-endpoint=http://bigquerystorage.example.com:443"), "plain http:// is only allowed for loopback"},
		{"write endpoint path", withRequired("-dry-run", "-bigquery-endpoint=https://proxy.example.com/v1"), "must not include a URL path"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runCommand(t, tc.args...)
			if code != 2 || stdout != "" || !strings.Contains(stderr, tc.want) {
				t.Errorf("exit %d, stdout %q, stderr %q; want exit 2 and %q", code, stdout, stderr, tc.want)
			}
		})
	}
}

func TestDryRunInHelp(t *testing.T) {
	code, stdout, stderr := runCommand(t, "-h")
	if code != 0 || stdout != "" || !strings.Contains(stderr, "\n  -dry-run\n") || !strings.Contains(stderr, "With -dry-run, ") {
		t.Errorf("exit %d, stdout %q, stderr %q; want exit 0 and a usage text that explains -dry-run", code, stdout, stderr)
	}
}
