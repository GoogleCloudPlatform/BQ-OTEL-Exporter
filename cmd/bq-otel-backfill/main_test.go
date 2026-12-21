// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cliauth"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/redact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
)

const (
	testProject    = "test-project"
	testDataset    = "telemetry"
	testBucket     = "archive-bucket"
	testSource     = "gs://" + testBucket + "/exports/"
	testGeneration = "1700000000000000"
)

// Archive lines as the Collector's file exporter writes them, one OTLP/JSON
// export request per line, recorded in March 2025.
const (
	// spansLine holds two spans of service checkout. The first carries
	// values that only the redaction flags mask.
	spansLine = `{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"checkout"}}]},"scopeSpans":[{"spans":[` +
		`{"traceId":"5b8efff798038103d269b633813fc60c","spanId":"eee19b7ec3c1b174","name":"POST /cart","kind":2,` +
		`"startTimeUnixNano":"1741944413000000000","endTimeUnixNano":"1741944414000000000","attributes":[` +
		`{"key":"x-session","value":{"stringValue":"session-cleartext"}},` +
		`{"key":"x-tenant-key","value":{"stringValue":"tenant-cleartext"}},` +
		`{"key":"note","value":{"stringValue":"card 4111-1111-1111-1111 on file"}}]},` +
		`{"traceId":"5b8efff798038103d269b633813fc60c","spanId":"eee19b7ec3c1b175","parentSpanId":"eee19b7ec3c1b174","name":"SELECT cart","kind":3,` +
		`"startTimeUnixNano":"1741944413100000000","endTimeUnixNano":"1741944413900000000"}]}]}]}`
	// logsLine holds one log record whose attributes carry a log name and
	// an upstream record ID that only the log identity flags select.
	logsLine = `{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"checkout"}}]},"scopeLogs":[{"logRecords":[` +
		`{"timeUnixNano":"1742022000000000000","severityNumber":9,"severityText":"INFO","body":{"stringValue":"login token hunter2-body accepted"},` +
		`"attributes":[{"key":"app.log","value":{"stringValue":"audit"}},{"key":"app.record_id","value":{"stringValue":"rec-42"}}]}]}]}]}`
	// metricsLine holds one sum data point.
	metricsLine = `{"resourceMetrics":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"checkout"}}]},"scopeMetrics":[{"metrics":[` +
		`{"name":"http.server.request.count","sum":{"aggregationTemporality":2,"isMonotonic":true,` +
		`"dataPoints":[{"timeUnixNano":"1742149800000000000","asInt":"3"}]}}]}]}]}`
)

func jsonl(lines ...string) []byte {
	return []byte(strings.Join(lines, "\n") + "\n")
}

func gzipped(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// fakeGCS serves the Cloud Storage JSON API calls a backfill makes: an
// objects.list of a single page, and media downloads of the listed
// generation.
type fakeGCS struct {
	mu            sync.Mutex
	objects       map[string][]byte
	listStatus    int
	authHeaders   []string
	quotaProjects []string
	unexpected    []string
}

func (f *fakeGCS) put(name string, data []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.objects[name] = data
}

func (f *fakeGCS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if auth := r.Header.Get("Authorization"); auth != "" {
		f.authHeaders = append(f.authHeaders, auth)
	}
	if qp := r.Header.Get("X-Goog-User-Project"); qp != "" {
		f.quotaProjects = append(f.quotaProjects, qp)
	}
	const listPath = "/storage/v1/b/" + testBucket + "/o"
	path, q := r.URL.EscapedPath(), r.URL.Query()
	switch {
	case r.Method == http.MethodGet && path == listPath && f.listStatus != 0:
		writeGCSError(w, f.listStatus, "list refused")
	case r.Method == http.MethodGet && path == listPath:
		type item struct {
			Name       string `json:"name"`
			Generation string `json:"generation"`
			Size       string `json:"size"`
		}
		var page struct {
			Items []item `json:"items"`
		}
		for _, name := range slices.Sorted(maps.Keys(f.objects)) {
			if strings.HasPrefix(name, q.Get("prefix")) {
				page.Items = append(page.Items, item{name, testGeneration, strconv.Itoa(len(f.objects[name]))})
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(page)
	case r.Method == http.MethodGet && strings.HasPrefix(path, listPath+"/") &&
		q.Get("alt") == "media" && q.Get("generation") == testGeneration:
		name, err := url.PathUnescape(strings.TrimPrefix(path, listPath+"/"))
		data, ok := f.objects[name]
		if err != nil || !ok {
			f.unexpected = append(f.unexpected, "download of an unlisted object "+path)
			writeGCSError(w, http.StatusNotFound, "no such object")
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(data)
	default:
		f.unexpected = append(f.unexpected, r.Method+" "+r.URL.String())
		writeGCSError(w, http.StatusBadRequest, "unexpected request")
	}
}

func writeGCSError(w http.ResponseWriter, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"code": code, "message": message}})
}

// testEnv is an archive bucket and a Storage Write API to append to.
type testEnv struct {
	gcs *fakeGCS
	bq  *bqfake.Server
}

// startEnv starts the fakes and points the command's client seams at them.
func startEnv(t *testing.T) *testEnv {
	t.Helper()
	e := &testEnv{gcs: &fakeGCS{objects: map[string][]byte{}}, bq: bqfake.NewServer(t)}
	srv := httptest.NewServer(e.gcs)
	t.Cleanup(func() {
		srv.Close()
		e.gcs.mu.Lock()
		defer e.gcs.mu.Unlock()
		if len(e.gcs.unexpected) > 0 {
			t.Errorf("unexpected Cloud Storage requests: %q", e.gcs.unexpected)
		}
	})
	oldStorage, oldWrite := storageClientOptions, writeClientOptions
	storageClientOptions = func() []option.ClientOption {
		return []option.ClientOption{option.WithEndpoint(srv.URL), option.WithoutAuthentication()}
	}
	writeClientOptions = e.bq.WriteClientOptions
	t.Cleanup(func() { storageClientOptions, writeClientOptions = oldStorage, oldWrite })
	return e
}

func runCommand(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = run(context.Background(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

// required are the flags every run needs, for the test source and dataset.
var required = []string{"-source-gcs-prefix=" + testSource, "-project=" + testProject, "-dataset=" + testDataset}

func withRequired(args ...string) []string {
	return append(slices.Clone(required), args...)
}

// column returns one column of rows, sorted.
func column(rows []map[string]any, name string) []string {
	out := make([]string, 0, len(rows))
	for _, row := range rows {
		out = append(out, fmt.Sprint(row[name]))
	}
	slices.Sort(out)
	return out
}

func TestBackfillArchive(t *testing.T) {
	e := startEnv(t)
	e.gcs.put("exports/2025-03-14.jsonl", jsonl(spansLine, logsLine, metricsLine))
	e.gcs.put("exports/2025-03-15.jsonl.gz", gzipped(t, jsonl(logsLine)))
	e.gcs.put("exports/README.md", []byte("not an archive\n"))
	e.gcs.put("staging/2025-03-14.jsonl", jsonl(spansLine))

	code, stdout, stderr := runCommand(t, required...)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}
	for _, want := range []string{
		"backfill gs://archive-bucket/exports/ -> test-project.telemetry\n",
		"objects  2 archives, 1 other objects skipped, 0 with failures\n",
		"lines    4 read, 0 malformed, 0 of other signals\n",
		"traces   otel_spans: 2 spans, 2 appended, 0 rejected, 0 unwritten\n",
		"logs     otel_logs: 2 log records, 2 appended, 0 rejected, 0 unwritten\n",
		"metrics  otel_metrics: 1 data points, 1 appended, 0 rejected, 0 unwritten\n",
		"\nCOMPLETE: 5 rows appended\n",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout does not contain %q:\n%s", want, stdout)
		}
	}
	// The objects are read at once, so they can finish in either order.
	progress := strings.SplitAfter(stderr, "\n")
	slices.Sort(progress)
	if want := []string{
		"",
		"bq-otel-backfill: gs://archive-bucket/exports/2025-03-14.jsonl: 3 lines, 4 rows appended, done\n",
		"bq-otel-backfill: gs://archive-bucket/exports/2025-03-15.jsonl.gz: 1 line, 1 row appended, done\n",
	}; !slices.Equal(progress, want) {
		t.Errorf("stderr = %q, want a progress line per archive", stderr)
	}

	for table, want := range map[string]int{"otel_spans": 2, "otel_logs": 2, "otel_metrics": 1} {
		if got := e.bq.RowCount(table); got != want {
			t.Errorf("%s holds %d rows, want %d", table, got, want)
		}
	}
	// Without the redaction and log identity flags, the exporter's defaults
	// apply: x-session is not a blocked key, and the log name falls back to
	// the service name.
	if dump := fmt.Sprint(e.bq.Rows("otel_spans")); !strings.Contains(dump, "session-cleartext") {
		t.Errorf("the default redaction masked x-session: %s", dump)
	}
	logs := e.bq.Rows("otel_logs")
	if got := column(logs, "log_name"); !slices.Equal(got, []string{"checkout", "checkout"}) {
		t.Errorf("log_name = %q, want the service name", got)
	}
	if got := column(logs, "insert_id"); slices.Contains(got, "rec-42") {
		t.Errorf("insert_id = %q, want the record fingerprint", got)
	}
}

func TestRedactionAndLogIdentityFlags(t *testing.T) {
	e := startEnv(t)
	e.gcs.put("exports/2025-03-14.jsonl", jsonl(spansLine, logsLine))

	code, stdout, stderr := runCommand(t, withRequired(
		"-redact-keys=x-session, X-Tenant-Key",
		`-redact-value-pattern=\d{4}-\d{4}-\d{4}-\d{4}`,
		"-redact-value-pattern=hunter2-[a-z]+",
		"-redact-log-body",
		"-log-name-attribute=app.log",
		"-insert-id-attribute=app.record_id",
	)...)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}

	spans, logs := fmt.Sprint(e.bq.Rows("otel_spans")), fmt.Sprint(e.bq.Rows("otel_logs"))
	for _, secret := range []string{"session-cleartext", "tenant-cleartext", "4111-1111-1111-1111", "hunter2-body"} {
		if strings.Contains(spans, secret) || strings.Contains(logs, secret) {
			t.Errorf("a row holds %q in the clear:\nspans %s\nlogs %s", secret, spans, logs)
		}
	}
	if want := "card " + redact.DefaultMaskReplacement + " on file"; !strings.Contains(spans, want) {
		t.Errorf("span rows do not hold %q: %s", want, spans)
	}
	if want := "login token " + redact.DefaultMaskReplacement + " accepted"; !strings.Contains(logs, want) {
		t.Errorf("log rows do not hold %q: %s", want, logs)
	}
	rows := e.bq.Rows("otel_logs")
	if got := column(rows, "log_name"); !slices.Equal(got, []string{"audit"}) {
		t.Errorf("log_name = %q, want the -log-name-attribute value", got)
	}
	if got := column(rows, "insert_id"); !slices.Equal(got, []string{"rec-42"}) {
		t.Errorf("insert_id = %q, want the -insert-id-attribute value", got)
	}

	// Verify -redact, -redact-disable-default-keys, and -redact-mask-replacement.
	e2 := startEnv(t)
	e2.gcs.put("exports/2025-03-14.jsonl", jsonl(spansLine))
	code, stdout, stderr = runCommand(t, withRequired(
		"-redact",
		"-redact-disable-default-keys",
		"-redact-keys=x-session",
		"-redact-mask-replacement=<MASKED>",
	)...)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}
	spans2 := fmt.Sprint(e2.bq.Rows("otel_spans"))
	if strings.Contains(spans2, "session-cleartext") || !strings.Contains(spans2, "<MASKED>") {
		t.Errorf("custom mask replacement not applied to x-session: %s", spans2)
	}

	// Explicit -redact=false is authoritative even when other -redact-* flags
	// (such as -redact-mask-replacement=[REDACTED] or -redact-keys) are passed.
	e3 := startEnv(t)
	e3.gcs.put("exports/2025-03-14.jsonl", jsonl(spansLine))
	code, stdout, stderr = runCommand(t, withRequired(
		"-redact=false",
		"-redact-mask-replacement=[REDACTED]",
		"-redact-keys=x-session",
	)...)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}
	spans3 := fmt.Sprint(e3.bq.Rows("otel_spans"))
	if !strings.Contains(spans3, "session-cleartext") || strings.Contains(spans3, "[REDACTED]") {
		t.Errorf("explicit -redact=false still redacted spans: %s", spans3)
	}
}

func TestSignalTableAndBatchFlags(t *testing.T) {
	e := startEnv(t)
	e.gcs.put("exports/2025-03-14.jsonl", jsonl(spansLine, logsLine, logsLine, metricsLine))

	code, stdout, stderr := runCommand(t, withRequired(
		"-signal=logs", "-logs-table=archive_logs", "-batch-size=1", "-max-workers=1", "-format=json",
	)...)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}
	var report struct {
		Lines            int `json:"lines"`
		OtherSignalLines int `json:"other_signal_lines"`
		FailureCount     int `json:"failure_count"`
		Signals          []struct {
			Signal   string `json:"signal"`
			Table    string `json:"table"`
			Appended int    `json:"appended"`
		} `json:"signals"`
	}
	if err := json.Unmarshal([]byte(stdout), &report); err != nil {
		t.Fatalf("stdout is not a JSON report: %v\n%s", err, stdout)
	}
	if report.Lines != 4 || report.OtherSignalLines != 2 || report.FailureCount != 0 || len(report.Signals) != 1 ||
		report.Signals[0].Signal != "logs" || report.Signals[0].Table != "archive_logs" || report.Signals[0].Appended != 2 {
		t.Errorf("report = %+v, want 2 logs appended to archive_logs and 2 lines of other signals", report)
	}
	for table, want := range map[string]int{"archive_logs": 2, "otel_logs": 0, "otel_spans": 0, "otel_metrics": 0} {
		if got := e.bq.RowCount(table); got != want {
			t.Errorf("%s holds %d rows, want %d", table, got, want)
		}
	}
	// One append per row.
	if _, requests, _ := e.bq.Counts(); requests != 2 {
		t.Errorf("append requests = %d, want 2 at -batch-size=1", requests)
	}
}

func TestMalformedLine(t *testing.T) {
	e := startEnv(t)
	e.gcs.put("exports/bad.jsonl", jsonl(spansLine, "not json"))

	code, stdout, stderr := runCommand(t, required...)
	if code != 1 {
		t.Fatalf("exit %d, stderr %q, want exit 1; stdout:\n%s", code, stderr, stdout)
	}
	for _, want := range []string{
		"lines    2 read, 1 malformed, 0 of other signals\n",
		"FAIL     gs://archive-bucket/exports/bad.jsonl line 2: ",
		"\nINCOMPLETE: 2 rows appended, 1 failures\n",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout does not contain %q:\n%s", want, stdout)
		}
	}
	if want := "bq-otel-backfill: gs://archive-bucket/exports/bad.jsonl: 2 lines, 2 rows appended, 1 failure\n"; stderr != want {
		t.Errorf("stderr = %q, want %q", stderr, want)
	}
}

func TestRunThatDoesNotFinish(t *testing.T) {
	e := startEnv(t)
	e.gcs.put("exports/2025-03-14.jsonl", jsonl(spansLine))
	e.gcs.mu.Lock()
	e.gcs.listStatus = http.StatusForbidden
	e.gcs.mu.Unlock()

	code, stdout, stderr := runCommand(t, required...)
	if want := "bq-otel-backfill: the run did not finish: listing gs://archive-bucket/exports/: HTTP 403: list refused\n"; code != 1 || stderr != want {
		t.Errorf("exit %d, stderr %q; want exit 1 and %q", code, stderr, want)
	}
	for _, want := range []string{
		"STOPPED  listing gs://archive-bucket/exports/: HTTP 403: list refused\n",
		"\nINCOMPLETE: 0 rows appended, 0 failures\n",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout does not contain %q:\n%s", want, stdout)
		}
	}
	if n := e.bq.RowCount("otel_spans"); n != 0 {
		t.Errorf("otel_spans holds %d rows, want 0", n)
	}
}

func TestRunThatCannotStart(t *testing.T) {
	startEnv(t)
	storageClientOptions = func() []option.ClientOption {
		return []option.ClientOption{option.WithoutAuthentication(), option.WithAPIKey("key")}
	}
	code, stdout, stderr := runCommand(t, required...)
	if code != 1 || stdout != "" || !strings.HasPrefix(stderr, "bq-otel-backfill: creating the Cloud Storage client: ") {
		t.Errorf("exit %d, stdout %q, stderr %q; want exit 1 and the client error alone", code, stdout, stderr)
	}
}

func TestNoProgress(t *testing.T) {
	e := startEnv(t)
	e.gcs.put("exports/2025-03-14.jsonl", jsonl(metricsLine))

	code, stdout, stderr := runCommand(t, withRequired("-progress=false")...)
	if code != 0 || stderr != "" || !strings.Contains(stdout, "\nCOMPLETE: 1 rows appended\n") {
		t.Errorf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}
}

func TestUsageErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"no flags", nil, "-source-gcs-prefix, -project, and -dataset are required"},
		{"no dataset", []string{"-source-gcs-prefix=" + testSource, "-project=p"}, "-source-gcs-prefix, -project, and -dataset are required"},
		{"stray argument", withRequired("extra"), `unexpected arguments ["extra"]`},
		{"unknown flag", []string{"-bogus"}, "flag provided but not defined: -bogus"},
		{"format", withRequired("-format=yaml"), `invalid -format "yaml": want text or json`},
		{"batch size", withRequired("-batch-size=0"), "invalid -batch-size 0: want a positive number"},
		{"max workers", withRequired("-max-workers=-1"), "invalid -max-workers -1: want a positive number"},
		{"stream pool size low", withRequired("-stream-pool-size=0"), "invalid -stream-pool-size 0: want between 1 and 16"},
		{"stream pool size high", withRequired("-stream-pool-size=17"), "invalid -stream-pool-size 17: want between 1 and 16"},
		{"max attempts", withRequired("-max-attempts=0"), "invalid -max-attempts 0: want a positive number"},
		{"max line bytes", withRequired("-max-line-bytes=0"), "invalid -max-line-bytes 0: want a positive number"},
		{"signal", withRequired("-signal=profiles"), `signal "profiles": want traces, logs, metrics, or auto`},
		{"source scheme", []string{"-source-gcs-prefix=s3://bucket/x", "-project=p", "-dataset=d"}, `source "s3://bucket/x": want gs://bucket/prefix`},
		{"source bucket", []string{"-source-gcs-prefix=gs:///x", "-project=p", "-dataset=d"}, `source "gs:///x" names no bucket`},
		{"value pattern", withRequired("-redact-value-pattern=("), "redaction: "},
		{"blocked insert_id_attribute", withRequired("-redact", "-insert-id-attribute=authorization"), `insert_id_attribute "authorization" matches a blocked redaction key`},
		{"blocked log_name_attribute", withRequired("-redact", "-redact-disable-default-keys", "-redact-keys=session_*", "-log-name-attribute=session_stream"), `log_name_attribute "session_stream" matches a blocked redaction key`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, stdout, stderr := runCommand(t, tc.args...)
			if code != 2 || stdout != "" || !strings.Contains(stderr, tc.want) {
				t.Errorf("exit %d, stdout %q, stderr %q; want exit 2 and %q", code, stdout, stderr, tc.want)
			}
		})
	}
}

func TestCount(t *testing.T) {
	for n, want := range map[int64]string{0: "0 lines", 1: "1 line", 2: "2 lines"} {
		if got := count(n, "line"); got != want {
			t.Errorf("count(%d) = %q, want %q", n, got, want)
		}
	}
}

func TestRedactImplicitWhenRedactFlagVisitedEmptyAndExplicitFalse(t *testing.T) {
	secretLine := `{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"svc"}},{"key":"authorization","value":{"stringValue":"Bearer top-secret"}}]},"scopeSpans":[{"spans":[{"traceId":"0102030405060708090a0b0c0d0e0f10","spanId":"0102030405060708","name":"op","startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000001000000000"}]}]}]}`

	t.Run("empty redact-keys enables default redaction", func(t *testing.T) {
		e := startEnv(t)
		e.gcs.put("exports/2025-03-14.jsonl", jsonl(secretLine))
		code, stdout, stderr := runCommand(t, withRequired("-redact-keys=")...)
		if code != 0 {
			t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
		}
		spans := fmt.Sprint(e.bq.Rows("otel_spans"))
		if strings.Contains(spans, "top-secret") {
			t.Fatalf("secret leaked when -redact-keys=\"\" was set: %s", spans)
		}
		if !strings.Contains(spans, redact.DefaultMaskReplacement) {
			t.Fatalf("expected default redaction mask in spans: %s", spans)
		}
	})

	t.Run("explicit redact=false disables redaction despite empty redact-keys", func(t *testing.T) {
		e := startEnv(t)
		e.gcs.put("exports/2025-03-14.jsonl", jsonl(secretLine))
		code, stdout, stderr := runCommand(t, withRequired("-redact=false", "-redact-keys=")...)
		if code != 0 {
			t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
		}
		spans := fmt.Sprint(e.bq.Rows("otel_spans"))
		if !strings.Contains(spans, "top-secret") {
			t.Fatalf("expected secret preserved when -redact=false was set: %s", spans)
		}
	})
}

func TestHelpExitZero(t *testing.T) {
	for _, flagName := range []string{"-h", "-help"} {
		t.Run(flagName, func(t *testing.T) {
			code, stdout, stderr := runCommand(t, flagName)
			if code != 0 || stdout != "" || !strings.Contains(stderr, "-source-gcs-prefix") {
				t.Errorf("%s: exit %d, stdout %q, stderr %q; want exit 0, empty stdout, and usage mentioning -source-gcs-prefix",
					flagName, code, stdout, stderr)
			}
		})
	}
	code, stdout, stderr := runCommand(t, "-bogus")
	if code != 2 || stdout != "" || !strings.Contains(stderr, "flag provided but not defined: -bogus") {
		t.Errorf("unknown flag: exit %d, stdout %q, stderr %q; want exit 2", code, stdout, stderr)
	}
}

type rewriteBackfillTransport struct {
	base    http.RoundTripper
	target  *url.URL
	onRound func(*http.Request)
}

func (rt rewriteBackfillTransport) RoundTrip(req *http.Request) (*http.Response, error) {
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

func writeBackfillExtCreds(t *testing.T, tokenURL, universe string) string {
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

	startWriteGRPC := func(t *testing.T) (*bqfake.Server, string, func() ([]string, []string)) {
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
		return bq, "http://" + lis.Addr().String(), func() ([]string, []string) {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(auths), slices.Clone(quotas)
		}
	}

	t.Run("credentials-file, quota-project, -storage-endpoint, and -bigquery-endpoint", func(t *testing.T) {
		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"backfill-cred-token","token_type":"Bearer","expires_in":3600}`)
		}))
		defer tokenSrv.Close()
		credFile := writeBackfillExtCreds(t, tokenSrv.URL, "")

		gcs := &fakeGCS{objects: map[string][]byte{}}
		gcs.put("exports/2025-03-14.jsonl", jsonl(spansLine, logsLine))
		gcsSrv := httptest.NewServer(gcs)
		defer gcsSrv.Close()

		bq, bqEndpoint, snapGRPC := startWriteGRPC(t)

		code, stdout, stderr := runCommand(t, withRequired(
			"-credentials-file="+credFile,
			"-quota-project=backfill-billing-proj",
			"-storage-endpoint="+gcsSrv.URL,
			"-bigquery-endpoint="+bqEndpoint,
			"-progress=false",
		)...)
		if code != 0 || stderr != "" {
			t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
		}
		if bq.RowCount("otel_spans") != 2 || bq.RowCount("otel_logs") != 1 {
			t.Fatalf("rows = (spans=%d, logs=%d), want (2, 1)", bq.RowCount("otel_spans"), bq.RowCount("otel_logs"))
		}

		gcs.mu.Lock()
		gcsAuth := slices.Clone(gcs.authHeaders)
		gcsQuota := slices.Clone(gcs.quotaProjects)
		gcs.mu.Unlock()
		if !slices.Contains(gcsAuth, "Bearer backfill-cred-token") || !slices.Contains(gcsQuota, "backfill-billing-proj") {
			t.Errorf("GCS headers = (auth=%v, quota=%v), want Bearer backfill-cred-token & backfill-billing-proj", gcsAuth, gcsQuota)
		}
		grpcAuth, grpcQuota := snapGRPC()
		if !slices.Contains(grpcAuth, "Bearer backfill-cred-token") || !slices.Contains(grpcQuota, "backfill-billing-proj") {
			t.Errorf("gRPC metadata = (auth=%v, quota=%v), want Bearer backfill-cred-token & backfill-billing-proj", grpcAuth, grpcQuota)
		}
	})

	t.Run("impersonate-service-account and universe-domain", func(t *testing.T) {
		const universe = "sovereign.example"
		const targetSA = "backfill@sovereign-proj.iam.gserviceaccount.com"

		srcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"ambient-backfill-token","token_type":"Bearer","expires_in":3600}`)
		}))
		defer srcSrv.Close()
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", writeBackfillExtCreds(t, srcSrv.URL, universe))

		var iamHosts []string
		var iamMu sync.Mutex
		iamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
			_, _ = fmt.Fprintf(w, `{"accessToken":"impersonated-backfill-token","expireTime":%q}`, exp)
		}))
		defer iamSrv.Close()
		iamURL, err := url.Parse(iamSrv.URL)
		if err != nil {
			t.Fatal(err)
		}
		restore := cliauth.SetImpersonationHTTPTransport(func(base http.RoundTripper) http.RoundTripper {
			return rewriteBackfillTransport{
				base:   base,
				target: iamURL,
				onRound: func(req *http.Request) {
					iamMu.Lock()
					iamHosts = append(iamHosts, req.URL.Host)
					iamMu.Unlock()
				},
			}
		})
		defer restore()

		gcs := &fakeGCS{objects: map[string][]byte{}}
		gcs.put("exports/2025-03-14.jsonl", jsonl(metricsLine))
		gcsSrv := httptest.NewServer(gcs)
		defer gcsSrv.Close()

		bq, bqEndpoint, snapGRPC := startWriteGRPC(t)

		code, stdout, stderr := runCommand(t, withRequired(
			"-impersonate-service-account="+targetSA,
			"-universe-domain="+universe,
			"-storage-endpoint="+gcsSrv.URL,
			"-bigquery-endpoint="+bqEndpoint,
			"-progress=false",
		)...)
		if code != 0 || stderr != "" {
			t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
		}
		if bq.RowCount("otel_metrics") != 1 {
			t.Fatalf("otel_metrics rows = %d, want 1", bq.RowCount("otel_metrics"))
		}
		iamMu.Lock()
		gotIAMHosts := slices.Clone(iamHosts)
		iamMu.Unlock()
		if !slices.Contains(gotIAMHosts, "iamcredentials."+universe) {
			t.Errorf("IAM hosts = %v, want iamcredentials.%s", gotIAMHosts, universe)
		}
		grpcAuth, _ := snapGRPC()
		if !slices.Contains(grpcAuth, "Bearer impersonated-backfill-token") {
			t.Errorf("gRPC auth = %v, want Bearer impersonated-backfill-token", grpcAuth)
		}
	})

	t.Run("non-loopback http endpoints exit 2", func(t *testing.T) {
		for _, args := range [][]string{
			withRequired("-bigquery-endpoint=http://bigquerystorage.example.com:443"),
			withRequired("-storage-endpoint=http://storage.example.com"),
		} {
			code, stdout, stderr := runCommand(t, args...)
			if code != 2 || stdout != "" || !strings.Contains(stderr, "plain http:// is only allowed for loopback") {
				t.Errorf("args=%v: exit %d, stdout %q, stderr %q; want exit 2", args, code, stdout, stderr)
			}
		}
	})

	t.Run("bigquery-endpoint with URL path exits 2 before GCS auth setup", func(t *testing.T) {
		const secretSentinel = "BACKFILL_ENDPOINT_PATH_SECRET_9911"
		// Point ambient ADC at a nonexistent path and trap storageClientOptions
		// so storage auth errors cannot mask the invalid flag or run first.
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filepath.Join(t.TempDir(), "missing-adc.json"))

		origStorage := storageClientOptions
		storageCalled := false
		storageClientOptions = func() []option.ClientOption {
			storageCalled = true
			return nil
		}
		t.Cleanup(func() { storageClientOptions = origStorage })

		for _, ep := range []string{
			"https://proxy.example.com/v1",
			"https://proxy.example.com/bigquery/v2/",
			"http://127.0.0.1:8080/prefix",
			"https://proxy.example.com/prefix/" + secretSentinel,
		} {
			code, stdout, stderr := runCommand(t, withRequired("-bigquery-endpoint="+ep)...)
			if code != 2 || stdout != "" || !strings.Contains(stderr, "must not include a URL path") {
				t.Errorf("endpoint=%q: exit %d, stdout %q, stderr %q; want exit 2 with URL path error", ep, code, stdout, stderr)
			}
			if strings.Contains(stderr, secretSentinel) {
				t.Fatalf("endpoint=%q: stderr leaked secret sentinel: %q", ep, stderr)
			}
			if storageCalled {
				t.Fatalf("endpoint=%q: storageClientOptions was invoked before write endpoint validation", ep)
			}
		}
	})
}

func TestFallbackIdentityWarningOnStderr(t *testing.T) {
	t.Run("warns once per affected column per run across multiple objects and repeated runs", func(t *testing.T) {
		e := startEnv(t)
		e.gcs.put("exports/logs-1.jsonl", jsonl(logsLine))
		e.gcs.put("exports/logs-2.jsonl", jsonl(logsLine))
		args := withRequired(
			"-signal=logs",
			"-redact",
			"-redact-keys=log.iostream,gcp.insert.id",
			"-insert-id-attribute=custom.insert_id",
			"-progress=false",
		)
		wantLines := [][]string{
			{
				"bq-otel-backfill: warning:",
				`records without a non-empty string in logs.insert_id_attribute ("custom.insert_id") may use a masked fallback for insert_id`,
				"matched_attributes=gcp.insert.id",
			},
			{
				"bq-otel-backfill: warning:",
				"while logs.log_name_attribute is unset",
				"may use a masked fallback for log_name",
				"matched_attributes=log.iostream",
			},
		}
		for runNum := 1; runNum <= 2; runNum++ {
			code, stdout, stderr := runCommand(t, args...)
			if code != 0 {
				t.Fatalf("run %d: exit %d, stderr %q, stdout:\n%s", runNum, code, stderr, stdout)
			}
			if want := "objects  2 archives, 0 other objects skipped, 0 with failures\n"; !strings.Contains(stdout, want) {
				t.Errorf("run %d: stdout does not contain %q:\n%s", runNum, want, stdout)
			}
			trimmed := strings.TrimSpace(stderr)
			if trimmed == "" {
				t.Fatalf("run %d: expected warnings on stderr, got empty", runNum)
			}
			lines := strings.Split(trimmed, "\n")
			if len(lines) != len(wantLines) {
				t.Fatalf("run %d: stderr emitted %d warning line(s), want %d:\n%s", runNum, len(lines), len(wantLines), stderr)
			}
			for _, subs := range wantLines {
				matches := 0
				for _, line := range lines {
					ok := true
					for _, sub := range subs {
						if !strings.Contains(line, sub) {
							ok = false
							break
						}
					}
					if ok {
						matches++
					}
				}
				if matches != 1 {
					t.Errorf("run %d: matched %d stderr lines for %v, want exactly 1:\n%s", runNum, matches, subs, stderr)
				}
			}
		}
	})

	t.Run("default redaction emits no fallback warning on stderr", func(t *testing.T) {
		e := startEnv(t)
		e.gcs.put("exports/logs.jsonl", jsonl(logsLine))
		code, stdout, stderr := runCommand(
			t,
			withRequired("-signal=logs", "-redact", "-progress=false")...,
		)
		if code != 0 {
			t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
		}
		if stderr != "" {
			t.Fatalf("unexpected stderr with default redaction: %q", stderr)
		}
	})
}

func TestCollectorConfigYAMLForwardsJSONStringScrubbing(t *testing.T) {
	e := startEnv(t)
	spanLine := `{"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"agent"}}]},"scopeSpans":[{"spans":[` +
		`{"traceId":"0102030405060708090a0b0c0d0e0f10","spanId":"0102030405060708","name":"op",` +
		`"startTimeUnixNano":"1700000000000000000","endTimeUnixNano":"1700000001000000000","attributes":[` +
		`{"key":"within_bounds","value":{"stringValue":"{\"a\":{\"password\":\"pw-ok\",\"user.id\":\"alice\"}}"}},` +
		`{"key":"over_depth","value":{"stringValue":"{\"a\":{\"b\":{\"password\":\"pw-deep\",\"t\":\"Bearer tok-deep\"}}}"}},` +
		`{"key":"over_bytes","value":{"stringValue":"{\"password\":\"pw-big\",\"pad\":\"123456789012345678901234567890\",\"t\":\"Bearer tok-big\"}"}}` +
		`]}]}]}]}`
	e.gcs.put("exports/json_scrub.jsonl", jsonl(spanLine))

	cfgPath := filepath.Join(t.TempDir(), "collector.yaml")
	cfgYAML := `
exporters:
  bigquery:
    project: test-project
    dataset: telemetry
    redaction:
      enabled: true
      blocked_value_patterns:
        - "Bearer [A-Za-z0-9._-]+"
      hmac_key: "0123456789abcdef0123456789abcdef"
      hmac_key_id: "yaml1"
      pseudonymize_keys:
        - "user.id"
      parse_json_strings: true
      max_json_parse_bytes: 72
      max_json_parse_depth: 2
`
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	code, stdout, stderr := runCommand(t,
		"-source-gcs-prefix="+testSource,
		"-config="+cfgPath,
		"-progress=false",
	)
	if code != 0 || stderr != "" {
		t.Fatalf("exit %d, stderr %q, stdout:\n%s", code, stderr, stdout)
	}
	rows := e.bq.Rows("otel_spans")
	if len(rows) != 1 {
		t.Fatalf("otel_spans rows = %d, want 1", len(rows))
	}
	dump := fmt.Sprint(rows[0])
	for _, secret := range []string{"pw-ok", "alice", "tok-deep", "tok-big"} {
		if strings.Contains(dump, secret) {
			t.Errorf("span row leaked %q: %s", secret, dump)
		}
	}
	if !strings.Contains(dump, "hmac-sha256:yaml1:") {
		t.Errorf("span row missing HMAC pseudonym from JSON string: %s", dump)
	}
	// Verify YAML max_json_parse_depth=2 and max_json_parse_bytes=72 were forwarded.
	if !strings.Contains(dump, "pw-deep") {
		t.Errorf("expected depth-3 JSON to exceed YAML max_json_parse_depth=2: %s", dump)
	}
	if !strings.Contains(dump, "pw-big") {
		t.Errorf("expected >72-byte JSON to exceed YAML max_json_parse_bytes=72: %s", dump)
	}
}
