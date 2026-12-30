// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/pdata/ptrace/ptraceotlp"
	"google.golang.org/api/option"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/quarantinereplay"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cliauth"
)

func TestCLIRun(t *testing.T) {
	td := ptrace.NewTraces()
	sp := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	sp.SetName("cli-span")
	sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
	sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 8})
	raw, err := (&ptrace.JSONMarshaler{}).MarshalTraces(td)
	if err != nil {
		t.Fatal(err)
	}

	tmpDir := t.TempDir()
	inPath := filepath.Join(tmpDir, "quarantine.jsonl")
	outPath := filepath.Join(tmpDir, "replayed.jsonl")
	line := `{"ingest_time":"2026-10-11T10:00:00Z","signal":"spans","error_code":"OVERSIZE_ROW","raw_payload":` +
		strconvQuote(string(raw)) + "}\n"
	if err := os.WriteFile(inPath, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"-input", inPath,
		"-output", outPath,
		"-signal", "spans",
		"-error-code", "OVERSIZE_ROW,ROW_ERROR",
		"-since", "2026-10-11T09:00:00Z",
		"-until", "2026-10-11T11:00:00Z",
	}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run() = %d, stderr=%s", code, stderr.String())
	}
	outBytes, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(outBytes), `"signal":"spans"`) || !strings.Contains(string(outBytes), "cli-span") {
		t.Errorf("replayed output = %s", string(outBytes))
	}

	// Dry-run from stdin
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"-dry-run", "-signal", "traces,metrics"}, strings.NewReader(line), &stdout, &stderr)
	if code != 0 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "replayed_spans=1") || !strings.Contains(stderr.String(), "replayed_metrics=0") {
		t.Errorf("dry-run code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	// Invalid -signal flag returns 2
	if got := run([]string{"-signal", "unknown"}, strings.NewReader(""), &stdout, &stderr); got != 2 {
		t.Errorf("bad -signal flag returned %d, want 2", got)
	}

	// Invalid timestamp flag returns 2
	if got := run([]string{"-since", "bad-time"}, strings.NewReader(""), &stdout, &stderr); got != 2 {
		t.Errorf("bad -since flag returned %d, want 2", got)
	}
}

func strconvQuote(s string) string {
	var b bytes.Buffer
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteByte(s[i])
		case '\n':
			b.WriteString(`\n`)
		default:
			b.WriteByte(s[i])
		}
	}
	b.WriteByte('"')
	return b.String()
}

// spanPayload returns OTLP JSON traces holding one span named name.
func spanPayload(t *testing.T, name string) string {
	t.Helper()
	td := ptrace.NewTraces()
	sp := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	sp.SetName(name)
	sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
	sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 8})
	raw, err := (&ptrace.JSONMarshaler{}).MarshalTraces(td)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func quarantineLine(t *testing.T, spanName string) string {
	t.Helper()
	return `{"ingest_time":"2026-10-11T10:00:00Z","signal":"spans","error_code":"OVERSIZE_ROW","raw_payload":` +
		strconvQuote(spanPayload(t, spanName)) + "}\n"
}

func TestCLIFlagErrors(t *testing.T) {
	for _, args := range [][]string{
		{"-bq-project", "proj"},
		{"-bq-dataset", "ds"},
		{"-bq-project", "proj", "-bq-dataset", "ds", "-input", "rows.jsonl"},
		{"-bq-table", "dead_letters"},
		{"-bq-project", "Bad Project", "-bq-dataset", "ds"},
		{"-bq-project", "proj", "-bq-dataset", "ds", "-bq-table", "t`x"},
		{"-otlp-endpoint", "http://localhost:4318", "-output", "out.jsonl"},
		{"-otlp-endpoint", "http://localhost:4318", "-dry-run"},
		{"-otlp-endpoint", "ftp://localhost:4318"},
		{"-dry-run", "-checkpoint-file", "replay.ckpt"},
		{"-rate-limit", "-1"},
		{"-rate-limit", "NaN"},
		{"-rate-limit", "fast"},
	} {
		var stdout, stderr bytes.Buffer
		if got := run(args, strings.NewReader(""), &stdout, &stderr); got != 2 {
			t.Errorf("run(%q) = %d, want 2 (stderr=%q)", args, got, stderr.String())
		}
	}
}

func TestCLICheckpointResumeAppendsOutput(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "quarantine.jsonl")
	outPath := filepath.Join(dir, "replayed.jsonl")
	ckptPath := filepath.Join(dir, "replay.ckpt")
	if err := os.WriteFile(inPath, []byte(quarantineLine(t, "first")+quarantineLine(t, "second")), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"-input", inPath, "-output", outPath, "-checkpoint-file", ckptPath}
	var stdout, stderr bytes.Buffer
	if code := run(args, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("first run = %d, stderr=%s", code, stderr.String())
	}

	// More rows land in the same export. The rerun replays only those and
	// keeps what the first run wrote.
	f, err := os.OpenFile(inPath, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(quarantineLine(t, "third")); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	stderr.Reset()
	if code := run(args, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("resumed run = %d, stderr=%s", code, stderr.String())
	}
	if got := stderr.String(); !strings.Contains(got, "total_read=1 ") || !strings.Contains(got, "replayed_spans=1 ") || !strings.Contains(got, "skipped_checkpointed=2\n") {
		t.Errorf("resumed run summary = %q, want one record replayed and two skipped", got)
	}
	out, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != 3 || !strings.Contains(lines[0], "first") || !strings.Contains(lines[1], "second") || !strings.Contains(lines[2], "third") {
		t.Errorf("output after the resumed run = %q, want first, second, third", lines)
	}
	ckpt, err := os.ReadFile(ckptPath)
	if err != nil {
		t.Fatal(err)
	}
	var ckptData struct {
		Source string `json:"source"`
	}
	if err := json.Unmarshal(ckpt, &ckptData); err != nil {
		t.Fatalf("unmarshal checkpoint JSON: %v", err)
	}
	if want := "file:" + inPath; ckptData.Source != want {
		t.Errorf("checkpoint source = %q, want %q", ckptData.Source, want)
	}

	// Without a checkpoint the output is replaced, as before.
	if code := run([]string{"-input", inPath, "-output", outPath}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("run without a checkpoint = %d, stderr=%s", code, stderr.String())
	}
	if out, err := os.ReadFile(outPath); err != nil || strings.Count(string(out), "\n") != 3 {
		t.Errorf("output without a checkpoint = %q, %v; want the three records once", out, err)
	}
}

// fakeBigQuery answers jobs.query for project "proj" with every row at once.
// It ignores the resume cursor, so a resumed run has to skip the rows it
// handled before.
type fakeBigQuery struct {
	mu              sync.Mutex
	datasetLocation string
	rows            [][]any
	queries         []string
	locations       []string
}

func (f *fakeBigQuery) snapshot() (queries, locations []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.queries...), append([]string(nil), f.locations...)
}

func (f *fakeBigQuery) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Path == "/bigquery/v2/projects/proj/datasets/ds" {
		f.mu.Lock()
		loc := f.datasetLocation
		f.mu.Unlock()
		if loc == "" {
			http.Error(w, "not configured", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"datasetReference": map[string]string{"projectId": "proj", "datasetId": "ds"},
			"location":         loc,
		})
		return
	}
	var req struct {
		Query    string `json:"query"`
		Location string `json:"location"`
	}
	if r.Method != http.MethodPost || r.URL.Path != "/bigquery/v2/projects/proj/queries" || json.NewDecoder(r.Body).Decode(&req) != nil {
		http.Error(w, "unexpected request "+r.Method+" "+r.URL.Path, http.StatusNotFound)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries = append(f.queries, req.Query)
	f.locations = append(f.locations, req.Location)
	var fields []map[string]string
	for _, name := range []string{"ingest_time_us", "signal", "error_code", "raw_payload", "row_fp", "row_ord", "row_key"} {
		typ := "STRING"
		if name == "ingest_time_us" || name == "row_fp" || name == "row_ord" {
			typ = "INTEGER"
		}
		fields = append(fields, map[string]string{"name": name, "type": typ})
	}
	var rows []map[string]any
	for _, row := range f.rows {
		var cells []map[string]any
		for _, v := range row {
			cells = append(cells, map[string]any{"v": v})
		}
		rows = append(rows, map[string]any{"f": cells})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jobReference": map[string]string{"projectId": "proj", "jobId": "job-1", "location": "US"},
		"jobComplete":  true,
		"schema":       map[string]any{"fields": fields},
		"rows":         rows,
	})
}

// traceReceiver is an OTLP/HTTP receiver for traces that records span names.
type traceReceiver struct {
	mu    sync.Mutex
	names []string
}

func (rc *traceReceiver) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	req := ptraceotlp.NewExportRequest()
	if err != nil || r.URL.Path != "/v1/traces" || req.UnmarshalProto(body) != nil {
		http.Error(w, "unexpected request", http.StatusBadRequest)
		return
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	rss := req.Traces().ResourceSpans()
	for i := range rss.Len() {
		sss := rss.At(i).ScopeSpans()
		for j := range sss.Len() {
			spans := sss.At(j).Spans()
			for k := range spans.Len() {
				rc.names = append(rc.names, spans.At(k).Name())
			}
		}
	}
}

func TestCLIBigQueryToOTLP(t *testing.T) {
	micros := strconv.FormatInt(time.Date(2026, 10, 11, 10, 0, 0, 0, time.UTC).UnixMicro(), 10)
	spanKeyBytes, err := json.Marshal(map[string]string{
		"signal":        "spans",
		"error_code":    "OVERSIZE_ROW",
		"error_message": "rejected",
		"raw_payload":   spanPayload(t, "from-bigquery"),
	})
	if err != nil {
		t.Fatal(err)
	}
	spanKey := string(spanKeyBytes)
	logKey := `{"signal":"logs","error_code":"ROW_ERROR","error_message":"rejected","raw_payload":""}`
	bq := &fakeBigQuery{rows: [][]any{
		{micros, "spans", "OVERSIZE_ROW", spanPayload(t, "from-bigquery"), "42", "0", spanKey},
		{micros, "logs", "ROW_ERROR", "", "43", "0", logKey},
	}}
	bqSrv := httptest.NewServer(bq)
	defer bqSrv.Close()
	prev := bigQueryClientOptions
	bigQueryClientOptions = func() []option.ClientOption {
		return []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()}
	}
	defer func() { bigQueryClientOptions = prev }()
	rc := &traceReceiver{}
	otlpSrv := httptest.NewServer(rc)
	defer otlpSrv.Close()

	args := []string{
		"-bq-project", "proj", "-bq-dataset", "ds", "-bq-table", "dead_letters", "-signal", "spans",
		"-otlp-endpoint", otlpSrv.URL, "-rate-limit", "1000", "-checkpoint-file", filepath.Join(t.TempDir(), "bq.ckpt"),
	}
	var stdout, stderr bytes.Buffer
	if code := run(args, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("run = %d, stderr=%s", code, stderr.String())
	}
	if want := "total_read=2 matched=1 replayed_spans=1 replayed_logs=0 replayed_metrics=0 skipped_filtered=1 "; !strings.Contains(stderr.String(), want) {
		t.Errorf("summary = %q, want %q", stderr.String(), want)
	}
	if stdout.Len() != 0 {
		t.Errorf("an OTLP replay wrote %q to stdout", stdout.String())
	}
	if gotQueries, _ := bq.snapshot(); len(gotQueries) != 1 || !strings.Contains(gotQueries[0], "FROM `proj.ds.dead_letters`") || !strings.Contains(gotQueries[0], "signal IN UNNEST(@signals)") {
		t.Errorf("queries = %q", gotQueries)
	}

	// The rerun resumes after both rows, so nothing is sent twice.
	stderr.Reset()
	if code := run(args, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("rerun = %d, stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "total_read=0 ") || !strings.Contains(stderr.String(), "skipped_checkpointed=2\n") {
		t.Errorf("rerun summary = %q, want both rows skipped", stderr.String())
	}
	if gotQueries, _ := bq.snapshot(); len(gotQueries) != 2 || !strings.Contains(gotQueries[1], "@cursor_time") {
		t.Errorf("the rerun did not resume from the cursor: %q", gotQueries)
	}
	if want := []string{"from-bigquery"}; len(rc.names) != 1 || rc.names[0] != want[0] {
		t.Errorf("receiver got spans %v, want %v", rc.names, want)
	}
}

func TestCLIFlagErrorsAndFileSafety(t *testing.T) {
	t.Run("trailing positional arguments return exit 2 without echoing values", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		const secret = "s3cr3t-stray-token"
		code := run([]string{"-otlp-endpoint=http://127.0.0.1:4318", "-otlp-header", "Authorization=Bearer", secret}, strings.NewReader(""), &stdout, &stderr)
		if code != 2 || !strings.Contains(stderr.String(), "unexpected positional arguments (got 1)") {
			t.Fatalf("code=%d stderr=%q, want exit 2 reporting unexpected positional argument count", code, stderr.String())
		}
		if strings.Contains(stderr.String(), secret) || strings.Contains(stdout.String(), secret) {
			t.Fatalf("positional argument error leaked value: stdout=%q stderr=%q", stdout.String(), stderr.String())
		}
	})

	t.Run("same input and output file is rejected without truncation", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "same.jsonl")
		original := []byte(`{"signal":"traces","raw_payload":"{}"}` + "\n")
		if err := os.WriteFile(path, original, 0o600); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		code := run([]string{"-input=" + path, "-output=" + path}, strings.NewReader(""), &stdout, &stderr)
		if code != 2 {
			t.Fatalf("code=%d stderr=%q, want exit 2 rejecting same input and output", code, stderr.String())
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, original) {
			t.Fatalf("input/output file modified: got %q, want %q", got, original)
		}
	})

	t.Run("redirected stdin and output pointing to same regular file is rejected without truncation", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "same_stdin.jsonl")
		original := []byte(`{"signal":"traces","raw_payload":"{}"}` + "\n")
		if err := os.WriteFile(path, original, 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		var stdout, stderr bytes.Buffer
		code := run([]string{"-output=" + path}, f, &stdout, &stderr)
		if code != 2 {
			t.Fatalf("code=%d stderr=%q, want exit 2 rejecting same stdin and output", code, stderr.String())
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, original) {
			t.Fatalf("stdin/output file modified: got %q, want %q", got, original)
		}
	})

	t.Run("non-regular character device /dev/null allowed for input and output", func(t *testing.T) {
		if _, err := os.Stat(os.DevNull); err != nil {
			t.Skipf("os.DevNull unavailable: %v", err)
		}
		var stdout, stderr bytes.Buffer
		code := run([]string{"-input=" + os.DevNull, "-output=" + os.DevNull}, strings.NewReader(""), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("code=%d stderr=%q, want 0 for /dev/null", code, stderr.String())
		}
	})

	t.Run("output file uses 0600 permissions", func(t *testing.T) {
		dir := t.TempDir()
		inPath := filepath.Join(dir, "in.jsonl")
		outPath := filepath.Join(dir, "out.jsonl")
		if err := os.WriteFile(inPath, []byte(`{"signal":"traces","error_code":"TEST","raw_payload":"{}"}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr bytes.Buffer
		code := run([]string{"-input=" + inPath, "-output=" + outPath}, strings.NewReader(""), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("code=%d stderr=%q, want 0", code, stderr.String())
		}
		info, err := os.Stat(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" {
			if perm := info.Mode().Perm(); perm != 0o600 {
				t.Fatalf("output permissions = %04o, want 0600", perm)
			}
		}
	})

	t.Run("canceled context exits non-zero cleanly", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "unexpected request", http.StatusServiceUnavailable)
		}))
		defer srv.Close()

		origOpts := bigQueryClientOptions
		bigQueryClientOptions = func() []option.ClientOption {
			return []option.ClientOption{option.WithEndpoint(srv.URL), option.WithoutAuthentication()}
		}
		defer func() { bigQueryClientOptions = origOpts }()

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		var stdout, stderr bytes.Buffer
		code := runContext(ctx, []string{"-bq-project=proj", "-bq-dataset=otel", "-dry-run"}, strings.NewReader(""), &stdout, &stderr)
		if code != 1 {
			t.Fatalf("code=%d stderr=%q, want 1 on canceled context", code, stderr.String())
		}
	})

	t.Run("-bq-location without -bq-project and -bq-dataset exits 2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-bq-location=EU"}, strings.NewReader(""), &stdout, &stderr)
		if code != 2 || !strings.Contains(stderr.String(), "-bq-location needs -bq-project and -bq-dataset") {
			t.Fatalf("code=%d stderr=%q, want exit 2", code, stderr.String())
		}
	})

	t.Run("-h and -help return exit 0 and unknown flag returns exit 2", func(t *testing.T) {
		for _, arg := range []string{"-h", "-help"} {
			var stdout, stderr bytes.Buffer
			code := run([]string{arg}, strings.NewReader(""), &stdout, &stderr)
			if code != 0 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "-bq-location") {
				t.Fatalf("%s: code=%d stdout=%q stderr=%q, want exit 0 with usage mentioning -bq-location",
					arg, code, stdout.String(), stderr.String())
			}
		}
		var stdout, stderr bytes.Buffer
		code := run([]string{"-bogus"}, strings.NewReader(""), &stdout, &stderr)
		if code != 2 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "flag provided but not defined: -bogus") {
			t.Fatalf("unknown flag: code=%d stdout=%q stderr=%q, want exit 2", code, stdout.String(), stderr.String())
		}
	})
}

func TestCLIBigQueryLocationFlag(t *testing.T) {
	bq := &fakeBigQuery{datasetLocation: "EU"}
	bqSrv := httptest.NewServer(bq)
	defer bqSrv.Close()

	prev := bigQueryClientOptions
	bigQueryClientOptions = func() []option.ClientOption {
		return []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()}
	}
	defer func() { bigQueryClientOptions = prev }()

	var stdout, stderr bytes.Buffer
	if code := run([]string{"-bq-project=proj", "-bq-dataset=ds", "-dry-run"}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("auto-detect run = %d, stderr=%s", code, stderr.String())
	}
	stderr.Reset()
	if code := run([]string{"-bq-project=proj", "-bq-dataset=ds", "-bq-location=europe-west1", "-dry-run"}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("explicit -bq-location run = %d, stderr=%s", code, stderr.String())
	}
	want := []string{"EU", "europe-west1"}
	_, gotLocations := bq.snapshot()
	if len(gotLocations) != len(want) || gotLocations[0] != want[0] || gotLocations[1] != want[1] {
		t.Fatalf("locations = %v, want %v", gotLocations, want)
	}
}

func TestCLICheckpointResumeTruncatesPartialTrailingLine(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "in.ndjson")
	outPath := filepath.Join(dir, "out.ndjson")
	cpPath := filepath.Join(dir, "replay.checkpoint.json")

	rec0 := quarantineLine(t, "span-zero")
	rec1 := quarantineLine(t, "span-one")
	if err := os.WriteFile(inPath, []byte(rec0), 0o600); err != nil {
		t.Fatal(err)
	}

	var firstStdout, firstStderr bytes.Buffer
	if code := run([]string{"-input=" + inPath, "-output=" + outPath, "-checkpoint-file=" + cpPath}, strings.NewReader(""), &firstStdout, &firstStderr); code != 0 {
		t.Fatalf("initial run failed: code=%d stderr=%s", code, firstStderr.String())
	}

	// Simulate rec1 arriving in input and a subsequent run crashing mid-write
	// while appending rec1, leaving an unterminated JSON fragment at EOF.
	if err := os.WriteFile(inPath, []byte(rec0+rec1), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(outPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"signal":"spans","otlp":{"partial":`); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := run([]string{"-input=" + inPath, "-output=" + outPath, "-checkpoint-file=" + cpPath}, strings.NewReader(""), &stdout, &stderr); code != 0 {
		t.Fatalf("resume failed: code=%d stderr=%s", code, stderr.String())
	}
	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(raw, []byte("\n")) {
		t.Fatalf("resumed output does not end with newline: %q", raw)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) != 2 {
		t.Fatalf("got %d lines (%q), want 2", len(lines), string(raw))
	}
	for i, line := range lines {
		if !json.Valid([]byte(line)) {
			t.Fatalf("line %d is invalid JSON: %q", i, line)
		}
	}
	if !strings.Contains(lines[0], "span-zero") || !strings.Contains(lines[1], "span-one") {
		t.Fatalf("unexpected replayed lines: %q", lines)
	}
}

func TestCLICheckpointPreservesValidUnterminatedTail(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "in.ndjson")
	outPath := filepath.Join(dir, "out.ndjson")
	cpPath := filepath.Join(dir, "replay.checkpoint.json")

	validUnterminated := `{"signal":"spans","otlp":{"preexisting":true}}`
	if err := os.WriteFile(outPath, []byte(validUnterminated), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	var outEmpty, errEmpty bytes.Buffer
	if code := run([]string{"-input=" + inPath, "-output=" + outPath, "-checkpoint-file=" + cpPath}, strings.NewReader(""), &outEmpty, &errEmpty); code != 0 {
		t.Fatalf("empty checkpointed run failed: code=%d stderr=%s", code, errEmpty.String())
	}
	afterEmpty, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterEmpty) != validUnterminated {
		t.Fatalf("valid unterminated tail lost on empty run: got %q, want %q", string(afterEmpty), validUnterminated)
	}

	// Next checkpointed replay must keep line 0 intact and insert '\n' before line 1.
	cpPath2 := filepath.Join(dir, "replay2.checkpoint.json")
	rec0 := quarantineLine(t, "span-after-unterminated")
	if err := os.WriteFile(inPath, []byte(rec0), 0o600); err != nil {
		t.Fatal(err)
	}
	var outNext, errNext bytes.Buffer
	if code := run([]string{"-input=" + inPath, "-output=" + outPath, "-checkpoint-file=" + cpPath2}, strings.NewReader(""), &outNext, &errNext); code != 0 {
		t.Fatalf("checkpointed replay after unterminated tail failed: code=%d stderr=%s", code, errNext.String())
	}
	finalBytes, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(finalBytes, []byte("\n")) {
		t.Fatalf("final output missing trailing newline: %q", string(finalBytes))
	}
	lines := strings.Split(strings.TrimSuffix(string(finalBytes), "\n"), "\n")
	if len(lines) != 2 || lines[0] != validUnterminated || !json.Valid([]byte(lines[1])) || !strings.Contains(lines[1], "span-after-unterminated") {
		t.Fatalf("unexpected CLI output after unterminated tail: %q", string(finalBytes))
	}
}

func TestCLICheckpointRejectsDifferentOutputFileWithoutModification(t *testing.T) {
	dir := t.TempDir()
	inPath := filepath.Join(dir, "in.ndjson")
	outA := filepath.Join(dir, "outA.ndjson")
	outB := filepath.Join(dir, "outB.ndjson")
	cpPath := filepath.Join(dir, "replay.checkpoint.json")

	rec0 := quarantineLine(t, "span-output-a")
	if err := os.WriteFile(inPath, []byte(rec0), 0o600); err != nil {
		t.Fatal(err)
	}
	var out1, err1 bytes.Buffer
	if code := run([]string{"-input=" + inPath, "-output=" + outA, "-checkpoint-file=" + cpPath}, strings.NewReader(""), &out1, &err1); code != 0 {
		t.Fatalf("initial run to outA failed: code=%d stderr=%s", code, err1.String())
	}

	preexistingB := strings.Repeat(`{"signal":"spans","otlp":{"existing":"B"}}`+"\n", 10)
	if err := os.WriteFile(outB, []byte(preexistingB), 0o600); err != nil {
		t.Fatal(err)
	}
	var out2, err2 bytes.Buffer
	if code := run([]string{"-input=" + inPath, "-output=" + outB, "-checkpoint-file=" + cpPath}, strings.NewReader(""), &out2, &err2); code == 0 {
		t.Fatalf("expected non-zero exit resuming cpA against outB, got 0 (stderr=%s)", err2.String())
	}
	gotB, err := os.ReadFile(outB)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotB) != preexistingB {
		t.Fatalf("mismatched checkpoint resume modified outB: got %d bytes, want %d bytes", len(gotB), len(preexistingB))
	}

	// Even when outC shares the exact prefix of outA (e.g. copied before appending),
	// OutputTarget must still reject resuming cpA against a different file path.
	outAVal, err := os.ReadFile(outA)
	if err != nil {
		t.Fatal(err)
	}
	outC := filepath.Join(dir, "outC.ndjson")
	preexistingC := string(outAVal) + `{"signal":"spans","otlp":{"existing":"C"}}` + "\n"
	if err := os.WriteFile(outC, []byte(preexistingC), 0o600); err != nil {
		t.Fatal(err)
	}
	var out3, err3 bytes.Buffer
	if code := run([]string{"-input=" + inPath, "-output=" + outC, "-checkpoint-file=" + cpPath}, strings.NewReader(""), &out3, &err3); code == 0 {
		t.Fatalf("expected non-zero exit resuming cpA against same-prefix outC, got 0 (stderr=%s)", err3.String())
	}
	gotC, err := os.ReadFile(outC)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotC) != preexistingC {
		t.Fatalf("mismatched checkpoint resume modified outC: got %d bytes, want %d bytes", len(gotC), len(preexistingC))
	}
}

func TestCLICheckpointSharedOutputPreservesSecondSourceRecords(t *testing.T) {
	dir := t.TempDir()
	in1 := filepath.Join(dir, "in1.ndjson")
	in2 := filepath.Join(dir, "in2.ndjson")
	sharedOut := filepath.Join(dir, "shared.ndjson")
	cp1 := filepath.Join(dir, "cp1.json")
	cp2 := filepath.Join(dir, "cp2.json")

	rec1 := quarantineLine(t, "shared-src-1")
	rec2 := quarantineLine(t, "shared-src-2")
	if err := os.WriteFile(in1, []byte(rec1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(in2, []byte(rec2), 0o600); err != nil {
		t.Fatal(err)
	}

	var out1, err1 bytes.Buffer
	if code := run([]string{"-input=" + in1, "-output=" + sharedOut, "-checkpoint-file=" + cp1}, strings.NewReader(""), &out1, &err1); code != 0 {
		t.Fatalf("source 1 run failed: code=%d stderr=%s", code, err1.String())
	}
	var out2, err2 bytes.Buffer
	if code := run([]string{"-input=" + in2, "-output=" + sharedOut, "-checkpoint-file=" + cp2}, strings.NewReader(""), &out2, &err2); code != 0 {
		t.Fatalf("source 2 run failed: code=%d stderr=%s", code, err2.String())
	}

	t.Run("unreadable_shared_output_fails_without_modifying_file", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX 0200 read permission check is Unix-only")
		}
		if os.Geteuid() == 0 {
			t.Skip("root ignores 0200 read permission restrictions")
		}
		t.Cleanup(func() { _ = os.Chmod(sharedOut, 0o600) })
		beforeUnreadable, err := os.ReadFile(sharedOut)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(sharedOut, 0o200); err != nil {
			t.Fatal(err)
		}
		requireMode0200Unreadable(t, sharedOut)
		var outUnreadable, errUnreadable bytes.Buffer
		if code := run([]string{"-input=" + in1, "-output=" + sharedOut, "-checkpoint-file=" + cp1}, strings.NewReader(""), &outUnreadable, &errUnreadable); code == 0 {
			t.Fatalf("expected non-zero exit resuming source 1 on unreadable shared output with extra bytes, got 0 (stderr=%s)", errUnreadable.String())
		}
		if err := os.Chmod(sharedOut, 0o600); err != nil {
			t.Fatal(err)
		}
		afterUnreadable, err := os.ReadFile(sharedOut)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(afterUnreadable, beforeUnreadable) {
			t.Fatalf("unreadable shared output resume modified file: got %q, want %q", string(afterUnreadable), string(beforeUnreadable))
		}
	})

	// Resuming source 1 with cp1 against sharedOut must keep source 2's completed record intact.
	var out3, err3 bytes.Buffer
	if code := run([]string{"-input=" + in1, "-output=" + sharedOut, "-checkpoint-file=" + cp1}, strings.NewReader(""), &out3, &err3); code != 0 {
		t.Fatalf("resuming source 1 failed: code=%d stderr=%s", code, err3.String())
	}
	finalBytes, err := os.ReadFile(sharedOut)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(finalBytes), "\n"), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "shared-src-1") || !strings.Contains(lines[1], "shared-src-2") {
		t.Fatalf("shared output lost source 2 record after resuming source 1: %q", string(finalBytes))
	}
}

func TestReviewSharedOutputPreservesOversizedCompleteEnvelope(t *testing.T) {
	dir := t.TempDir()
	in1 := filepath.Join(dir, "in1.ndjson")
	in2 := filepath.Join(dir, "in2.ndjson")
	sharedOut := filepath.Join(dir, "shared.ndjson")
	cp1 := filepath.Join(dir, "cp1.json")
	cp2 := filepath.Join(dir, "cp2.json")

	rec1 := quarantineLine(t, "shared-src-1")
	if err := os.WriteFile(in1, []byte(rec1), 0o600); err != nil {
		t.Fatal(err)
	}
	var out1, err1 bytes.Buffer
	if code := run([]string{"-input=" + in1, "-output=" + sharedOut, "-checkpoint-file=" + cp1}, strings.NewReader(""), &out1, &err1); code != 0 {
		t.Fatalf("source 1 run failed: code=%d stderr=%s", code, err1.String())
	}

	// Build a second input record well under the 64 MiB input scanner limit whose
	// '<' characters expand 6x under json.Marshal HTML escaping past 64 MiB.
	const inputTargetBytes = 12_583_066
	baseLineLen := len(quarantineLine(t, ""))
	rec2 := quarantineLine(t, strings.Repeat("<", inputTargetBytes-baseLineLen))
	if len(rec2) >= 64*1024*1024 {
		t.Fatalf("test setup error: input line len=%d must be < 64 MiB", len(rec2))
	}
	if err := os.WriteFile(in2, []byte(rec2), 0o600); err != nil {
		t.Fatal(err)
	}
	var out2, err2 bytes.Buffer
	if code := run([]string{"-input=" + in2, "-output=" + sharedOut, "-checkpoint-file=" + cp2}, strings.NewReader(""), &out2, &err2); code != 0 {
		t.Fatalf("source 2 run failed: code=%d stderr=%s", code, err2.String())
	}

	beforeInfo, err := os.Stat(sharedOut)
	if err != nil {
		t.Fatal(err)
	}
	if beforeInfo.Size() <= 64*1024*1024 {
		t.Fatalf("sharedOut size=%d, want > 64 MiB", beforeInfo.Size())
	}

	// Idempotent resume of source 1 with no new records must preserve the
	// oversized record from source 2 unchanged.
	var outNoop, errNoop bytes.Buffer
	if code := run([]string{"-input=" + in1, "-output=" + sharedOut, "-checkpoint-file=" + cp1}, strings.NewReader(""), &outNoop, &errNoop); code != 0 {
		t.Fatalf("idempotent resume of source 1 failed: code=%d stderr=%s", code, errNoop.String())
	}
	afterNoopInfo, err := os.Stat(sharedOut)
	if err != nil {
		t.Fatal(err)
	}
	if afterNoopInfo.Size() != beforeInfo.Size() {
		t.Fatalf("idempotent resume changed sharedOut size: got %d, want %d", afterNoopInfo.Size(), beforeInfo.Size())
	}

	// Append a new record for source 1 and resume again so resume also performs
	// a real write after preserving the oversized second-source envelope.
	rec1Next := quarantineLine(t, "shared-src-1-next")
	if err := os.WriteFile(in1, []byte(rec1+rec1Next), 0o600); err != nil {
		t.Fatal(err)
	}

	var out3, err3 bytes.Buffer
	if code := run([]string{"-input=" + in1, "-output=" + sharedOut, "-checkpoint-file=" + cp1}, strings.NewReader(""), &out3, &err3); code != 0 {
		t.Fatalf("resuming source 1 failed: code=%d stderr=%s", code, err3.String())
	}

	finalBytes, err := os.ReadFile(sharedOut)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(finalBytes)) <= beforeInfo.Size() {
		t.Fatalf("resuming source 1 shrank or dropped oversized record: got %d bytes, want > %d bytes", len(finalBytes), beforeInfo.Size())
	}
	if !bytes.HasSuffix(finalBytes, []byte("\n")) {
		t.Fatalf("final output missing trailing newline")
	}
	lines := strings.Split(strings.TrimSuffix(string(finalBytes), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("got %d lines, want 3 (src1 + oversized src2 + src1-next)", len(lines))
	}
	for i, line := range lines {
		if !json.Valid([]byte(line)) {
			t.Fatalf("line %d is invalid JSON (len=%d)", i, len(line))
		}
	}
	if !strings.Contains(lines[0], "shared-src-1") || len(lines[1]) <= 64*1024*1024 || !strings.Contains(lines[2], "shared-src-1-next") {
		t.Fatalf("unexpected line contents: len0=%d len1=%d len2=%d", len(lines[0]), len(lines[1]), len(lines[2]))
	}
}

func TestReviewSharedOutputPreservesRecordsAfterBlankLine(t *testing.T) {
	dir := t.TempDir()
	in1 := filepath.Join(dir, "in1.ndjson")
	in2 := filepath.Join(dir, "in2.ndjson")
	sharedOut := filepath.Join(dir, "shared.ndjson")
	cp1 := filepath.Join(dir, "cp1.json")
	cp2 := filepath.Join(dir, "cp2.json")

	rec1 := quarantineLine(t, "blank-src-1")
	rec2 := quarantineLine(t, "blank-src-2")
	rec1Next := quarantineLine(t, "blank-src-1-next")
	if err := os.WriteFile(in1, []byte(rec1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(in2, []byte(rec2), 0o600); err != nil {
		t.Fatal(err)
	}

	var out1, err1 bytes.Buffer
	if code := run([]string{"-input=" + in1, "-output=" + sharedOut, "-checkpoint-file=" + cp1}, strings.NewReader(""), &out1, &err1); code != 0 {
		t.Fatalf("source 1 run failed: code=%d stderr=%s", code, err1.String())
	}

	// Insert a blank separator line before source 2 appends its record.
	fSep, err := os.OpenFile(sharedOut, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fSep.WriteString("\n"); err != nil {
		_ = fSep.Close()
		t.Fatal(err)
	}
	if err := fSep.Close(); err != nil {
		t.Fatal(err)
	}

	var out2, err2 bytes.Buffer
	if code := run([]string{"-input=" + in2, "-output=" + sharedOut, "-checkpoint-file=" + cp2}, strings.NewReader(""), &out2, &err2); code != 0 {
		t.Fatalf("source 2 run failed: code=%d stderr=%s", code, err2.String())
	}
	beforeResume, err := os.ReadFile(sharedOut)
	if err != nil {
		t.Fatal(err)
	}

	// First resume with no new records: shared output must stay byte-for-byte identical.
	var outEmpty, errEmpty bytes.Buffer
	if code := run([]string{"-input=" + in1, "-output=" + sharedOut, "-checkpoint-file=" + cp1}, strings.NewReader(""), &outEmpty, &errEmpty); code != 0 {
		t.Fatalf("empty resume source 1 failed: code=%d stderr=%s", code, errEmpty.String())
	}
	afterEmpty, err := os.ReadFile(sharedOut)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(afterEmpty, beforeResume) {
		t.Fatalf("resume after blank separator altered file: got %d bytes (%q), want %d bytes (%q)", len(afterEmpty), string(afterEmpty), len(beforeResume), string(beforeResume))
	}

	// Resume again with a new matching record for source 1: both blank-separated
	// records remain intact and rec1Next appends cleanly.
	if err := os.WriteFile(in1, []byte(rec1+rec1Next), 0o600); err != nil {
		t.Fatal(err)
	}
	var out3, err3 bytes.Buffer
	if code := run([]string{"-input=" + in1, "-output=" + sharedOut, "-checkpoint-file=" + cp1}, strings.NewReader(""), &out3, &err3); code != 0 {
		t.Fatalf("resuming source 1 with new record failed: code=%d stderr=%s", code, err3.String())
	}
	finalBytes, err := os.ReadFile(sharedOut)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(finalBytes, beforeResume) {
		t.Fatalf("resumed output lost prefix before blank separator: got %q, want prefix %q", string(finalBytes), string(beforeResume))
	}
	suffix := strings.TrimSuffix(string(finalBytes[len(beforeResume):]), "\n")
	if !json.Valid([]byte(suffix)) || !strings.Contains(suffix, "blank-src-1-next") {
		t.Fatalf("unexpected appended suffix: %q", suffix)
	}
}

func TestCLICheckpointFailsClosedOnInteriorInvalidJSONLine(t *testing.T) {
	dir := t.TempDir()
	in1 := filepath.Join(dir, "in1.ndjson")
	sharedOut := filepath.Join(dir, "shared.ndjson")
	cp1 := filepath.Join(dir, "cp1.json")

	rec1 := quarantineLine(t, "valid-src-1")
	rec1Next := quarantineLine(t, "valid-src-1-next")
	if err := os.WriteFile(in1, []byte(rec1), 0o600); err != nil {
		t.Fatal(err)
	}
	var out1, err1 bytes.Buffer
	if code := run([]string{"-input=" + in1, "-output=" + sharedOut, "-checkpoint-file=" + cp1}, strings.NewReader(""), &out1, &err1); code != 0 {
		t.Fatalf("source 1 run failed: code=%d stderr=%s", code, err1.String())
	}

	// Append an interior non-JSON line followed by a valid envelope record.
	fCorrupt, err := os.OpenFile(sharedOut, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fCorrupt.WriteString("not-valid-json\n{\"signal\":\"spans\",\"otlp\":{\"after_invalid\":true}}\n"); err != nil {
		_ = fCorrupt.Close()
		t.Fatal(err)
	}
	if err := fCorrupt.Close(); err != nil {
		t.Fatal(err)
	}
	beforeFail, err := os.ReadFile(sharedOut)
	if err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(in1, []byte(rec1+rec1Next), 0o600); err != nil {
		t.Fatal(err)
	}
	var out2, err2 bytes.Buffer
	if code := run([]string{"-input=" + in1, "-output=" + sharedOut, "-checkpoint-file=" + cp1}, strings.NewReader(""), &out2, &err2); code == 0 {
		t.Fatalf("expected non-zero exit when trailing output contains interior invalid JSON line, got 0 (stderr=%s)", err2.String())
	}

	afterFail, err := os.ReadFile(sharedOut)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(afterFail, beforeFail) {
		t.Fatalf("fail-closed error modified output file: got %q, want %q", string(afterFail), string(beforeFail))
	}
}

type rewriteReplayTransport struct {
	base    http.RoundTripper
	target  *url.URL
	onRound func(*http.Request)
}

func (rt rewriteReplayTransport) RoundTrip(req *http.Request) (*http.Response, error) {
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

func writeReplayExtCreds(t *testing.T, tokenURL, universe string) string {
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

func TestCLIEnterpriseAuthAndEndpointFlags(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	micros := strconv.FormatInt(time.Date(2026, 10, 11, 10, 0, 0, 0, time.UTC).UnixMicro(), 10)
	offloadedPayload := spanPayload(t, "offloaded-gcs-span")

	newOffloadBQServer := func(t *testing.T, gcsURI string, onReq func(*http.Request)) *httptest.Server {
		t.Helper()
		rowKeyBytes, err := json.Marshal(map[string]string{
			"signal":              "spans",
			"error_code":          "OVERSIZE_ROW",
			"error_message":       "offloaded",
			"raw_payload":         "",
			"payload_ref_uri":     gcsURI,
			"payload_ref_version": "77",
		})
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if onReq != nil {
				onReq(r)
			}
			if r.Method == http.MethodGet && r.URL.Path == "/bigquery/v2/projects/proj/datasets/ds" {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"datasetReference": map[string]string{"projectId": "proj", "datasetId": "ds"},
					"location":         "US",
				})
				return
			}
			if r.Method != http.MethodPost || r.URL.Path != "/bigquery/v2/projects/proj/queries" {
				http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusNotFound)
				return
			}
			fields := []map[string]string{
				{"name": "ingest_time_us", "type": "INTEGER"},
				{"name": "signal", "type": "STRING"},
				{"name": "error_code", "type": "STRING"},
				{"name": "raw_payload", "type": "STRING"},
				{"name": "payload_ref_uri", "type": "STRING"},
				{"name": "payload_ref_version", "type": "STRING"},
				{"name": "row_fp", "type": "INTEGER"},
				{"name": "row_ord", "type": "INTEGER"},
				{"name": "row_key", "type": "STRING"},
			}
			row := []any{micros, "spans", "OVERSIZE_ROW", "", gcsURI, "77", "101", "0", string(rowKeyBytes)}
			var cells []map[string]any
			for _, v := range row {
				cells = append(cells, map[string]any{"v": v})
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jobReference": map[string]string{"projectId": "proj", "jobId": "job-1", "location": "US"},
				"jobComplete":  true,
				"schema":       map[string]any{"fields": fields},
				"rows":         []map[string]any{{"f": cells}},
			})
		}))
		t.Cleanup(srv.Close)
		return srv
	}

	t.Run("credentials-file, quota-project, -bigquery-endpoint, and -storage-endpoint with -fetch-gcs", func(t *testing.T) {
		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"replay-cred-token","token_type":"Bearer","expires_in":3600}`)
		}))
		defer tokenSrv.Close()
		credFile := writeReplayExtCreds(t, tokenSrv.URL, "")

		var mu sync.Mutex
		var bqAuth, bqQuota, gcsAuth, gcsQuota []string

		gcsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			gcsAuth = append(gcsAuth, r.Header.Get("Authorization"))
			gcsQuota = append(gcsQuota, r.Header.Get("X-Goog-User-Project"))
			mu.Unlock()
			if r.URL.EscapedPath() != "/storage/v1/b/quarantine-bkt/o/offload%2Fspan1.json" ||
				r.URL.Query().Get("alt") != "media" ||
				r.URL.Query().Get("generation") != "77" {
				http.Error(w, "unexpected GCS path "+r.URL.String(), http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = io.WriteString(w, offloadedPayload)
		}))
		defer gcsSrv.Close()

		bqSrv := newOffloadBQServer(t, "gs://quarantine-bkt/offload/span1.json", func(r *http.Request) {
			mu.Lock()
			bqAuth = append(bqAuth, r.Header.Get("Authorization"))
			bqQuota = append(bqQuota, r.Header.Get("X-Goog-User-Project"))
			mu.Unlock()
		})

		var stdout, stderr bytes.Buffer
		code := run([]string{
			"-bq-project=proj",
			"-bq-dataset=ds",
			"-fetch-gcs",
			"-credentials-file=" + credFile,
			"-quota-project=replay-billing-proj",
			"-bigquery-endpoint=" + bqSrv.URL,
			"-storage-endpoint=" + gcsSrv.URL,
		}, strings.NewReader(""), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("code=%d stderr=%s", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "offloaded-gcs-span") {
			t.Errorf("stdout missing offloaded span: %s", stdout.String())
		}
		mu.Lock()
		gotBQAuth, gotBQQuota := slices.Clone(bqAuth), slices.Clone(bqQuota)
		gotGCSAuth, gotGCSQuota := slices.Clone(gcsAuth), slices.Clone(gcsQuota)
		mu.Unlock()
		if !slices.Contains(gotBQAuth, "Bearer replay-cred-token") || !slices.Contains(gotBQQuota, "replay-billing-proj") {
			t.Errorf("BQ headers = (auth=%v, quota=%v)", gotBQAuth, gotBQQuota)
		}
		if !slices.Contains(gotGCSAuth, "Bearer replay-cred-token") || !slices.Contains(gotGCSQuota, "replay-billing-proj") {
			t.Errorf("GCS headers = (auth=%v, quota=%v)", gotGCSAuth, gotGCSQuota)
		}
	})

	t.Run("impersonate-service-account and universe-domain", func(t *testing.T) {
		const universe = "sovereign.example"
		const targetSA = "replay@sovereign-proj.iam.gserviceaccount.com"

		srcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"ambient-replay-token","token_type":"Bearer","expires_in":3600}`)
		}))
		defer srcSrv.Close()
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", writeReplayExtCreds(t, srcSrv.URL, universe))

		var iamHosts []string
		var iamMu sync.Mutex
		iamSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
			_, _ = fmt.Fprintf(w, `{"accessToken":"impersonated-replay-token","expireTime":%q}`, exp)
		}))
		defer iamSrv.Close()
		iamURL, err := url.Parse(iamSrv.URL)
		if err != nil {
			t.Fatal(err)
		}
		restore := cliauth.SetImpersonationHTTPTransport(func(base http.RoundTripper) http.RoundTripper {
			return rewriteReplayTransport{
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

		var (
			gcsMu      sync.Mutex
			gotGCSAuth string
		)
		gcsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gcsMu.Lock()
			gotGCSAuth = r.Header.Get("Authorization")
			gcsMu.Unlock()
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = io.WriteString(w, offloadedPayload)
		}))
		defer gcsSrv.Close()

		var gotBQAuth string
		var bqMu sync.Mutex
		bqSrv := newOffloadBQServer(t, "gs://quarantine-bkt/offload/span1.json", func(r *http.Request) {
			bqMu.Lock()
			gotBQAuth = r.Header.Get("Authorization")
			bqMu.Unlock()
		})

		var stdout, stderr bytes.Buffer
		code := run([]string{
			"-bq-project=proj",
			"-bq-dataset=ds",
			"-fetch-gcs",
			"-impersonate-service-account=" + targetSA,
			"-universe-domain=" + universe,
			"-bigquery-endpoint=" + bqSrv.URL,
			"-storage-endpoint=" + gcsSrv.URL,
		}, strings.NewReader(""), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("code=%d stderr=%s", code, stderr.String())
		}
		iamMu.Lock()
		gotHosts := slices.Clone(iamHosts)
		iamMu.Unlock()
		if !slices.Contains(gotHosts, "iamcredentials."+universe) {
			t.Errorf("IAM hosts = %v, want iamcredentials.%s", gotHosts, universe)
		}
		bqMu.Lock()
		bqAuthSnap := gotBQAuth
		bqMu.Unlock()
		gcsMu.Lock()
		gcsAuthSnap := gotGCSAuth
		gcsMu.Unlock()
		if bqAuthSnap != "Bearer impersonated-replay-token" || gcsAuthSnap != "Bearer impersonated-replay-token" {
			t.Errorf("auth headers = (bq=%q, gcs=%q), want Bearer impersonated-replay-token", bqAuthSnap, gcsAuthSnap)
		}
	})

	t.Run("non-loopback http endpoints exit 2 even in file mode", func(t *testing.T) {
		for _, args := range [][]string{
			{"-dry-run", "-bigquery-endpoint=http://bigquery.example.com"},
			{"-dry-run", "-storage-endpoint=http://storage.example.com"},
		} {
			var stdout, stderr bytes.Buffer
			code := run(args, strings.NewReader(""), &stdout, &stderr)
			if code != 2 || !strings.Contains(stderr.String(), "plain http:// is only allowed for loopback") {
				t.Errorf("args=%v: code=%d stderr=%q, want exit 2", args, code, stderr.String())
			}
		}
	})

	t.Run("authorized_user without JSON universe_domain + conflicting -universe-domain fails before truncating -output", func(t *testing.T) {
		dir := t.TempDir()
		credPath := filepath.Join(dir, "authorized_user.json")
		if err := os.WriteFile(credPath, []byte(`{
			"type": "authorized_user",
			"client_id": "cid",
			"client_secret": "csec",
			"refresh_token": "rtok"
		}`), 0o600); err != nil {
			t.Fatal(err)
		}
		outPath := filepath.Join(dir, "existing-output.jsonl")
		const existingContent = "existing-replay-output-must-not-be-truncated\n"
		if err := os.WriteFile(outPath, []byte(existingContent), 0o600); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer
		code := run([]string{
			"-bq-project=proj",
			"-bq-dataset=ds",
			"-bigquery-endpoint=http://127.0.0.1:1",
			"-credentials-file=" + credPath,
			"-universe-domain=apis-tpclp.goog",
			"-output=" + outPath,
		}, strings.NewReader(""), &stdout, &stderr)
		if code != 2 {
			t.Fatalf("code=%d stderr=%q, want exit 2", code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "conflicts with universe_domain") {
			t.Errorf("stderr=%q, want universe_domain conflict error", stderr.String())
		}
		gotOut, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("reading -output after validation failure: %v", err)
		}
		if string(gotOut) != existingContent {
			t.Fatalf("-output was modified/truncated: got %q, want %q", string(gotOut), existingContent)
		}
	})

	t.Run("ambient ADC and GOOGLE_CLOUD_UNIVERSE_DOMAIN mismatches fail before truncating -output", func(t *testing.T) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		privPEM := string(pem.EncodeToMemory(&pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(key),
		}))
		saJSON, err := json.Marshal(map[string]any{
			"type":           "service_account",
			"project_id":     "proj",
			"private_key_id": "kid1",
			"private_key":    privPEM,
			"client_email":   "sa@proj.iam.gserviceaccount.com",
			"token_uri":      "https://oauth2.googleapis.com/token",
		})
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		saPath := filepath.Join(dir, "gdu_sa.json")
		if err := os.WriteFile(saPath, saJSON, 0o600); err != nil {
			t.Fatal(err)
		}

		for _, tc := range []struct {
			name     string
			envUD    string
			args     []string
			wantCode int
			wantErr  string
		}{
			{
				name: "service_account file without universe_domain + -universe-domain=apis-tpclp.goog",
				args: []string{
					"-bq-project=proj",
					"-bq-dataset=ds",
					"-bigquery-endpoint=http://127.0.0.1:1",
					"-credentials-file=" + saPath,
					"-universe-domain=apis-tpclp.goog",
				},
				wantCode: 2,
				wantErr:  "conflicts with universe_domain",
			},
			{
				name: "ambient GDU ADC + -universe-domain=apis-tpclp.goog",
				args: []string{
					"-bq-project=proj",
					"-bq-dataset=ds",
					"-bigquery-endpoint=http://127.0.0.1:1",
					"-universe-domain=apis-tpclp.goog",
				},
				wantCode: 1,
				wantErr:  "conflicts with credentials universe_domain",
			},
			{
				name: "ambient GDU ADC + -impersonate-service-account + -universe-domain=apis-tpclp.goog",
				args: []string{
					"-bq-project=proj",
					"-bq-dataset=ds",
					"-bigquery-endpoint=http://127.0.0.1:1",
					"-impersonate-service-account=replay@proj.iam.gserviceaccount.com",
					"-universe-domain=apis-tpclp.goog",
				},
				wantCode: 1,
				wantErr:  "conflicts with credentials universe_domain",
			},
			{
				name:  "ambient GDU ADC + GOOGLE_CLOUD_UNIVERSE_DOMAIN=sovereign.example",
				envUD: "sovereign.example",
				args: []string{
					"-bq-project=proj",
					"-bq-dataset=ds",
					"-bigquery-endpoint=http://127.0.0.1:1",
				},
				wantCode: 1,
				wantErr:  "conflicts with credentials universe_domain",
			},
			{
				name:  "ambient GDU ADC + -impersonate-service-account + GOOGLE_CLOUD_UNIVERSE_DOMAIN=sovereign.example",
				envUD: "sovereign.example",
				args: []string{
					"-bq-project=proj",
					"-bq-dataset=ds",
					"-bigquery-endpoint=http://127.0.0.1:1",
					"-impersonate-service-account=replay@proj.iam.gserviceaccount.com",
				},
				wantCode: 1,
				wantErr:  "conflicts with credentials universe_domain",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", saPath)
				t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", tc.envUD)
				outPath := filepath.Join(t.TempDir(), "existing-output.jsonl")
				const existingContent = "existing-replay-output-must-not-be-truncated\n"
				if err := os.WriteFile(outPath, []byte(existingContent), 0o600); err != nil {
					t.Fatal(err)
				}

				args := append(slices.Clone(tc.args), "-output="+outPath)
				var stdout, stderr bytes.Buffer
				code := run(args, strings.NewReader(""), &stdout, &stderr)
				if code != tc.wantCode {
					t.Fatalf("code=%d stderr=%q, want exit %d", code, stderr.String(), tc.wantCode)
				}
				if !strings.Contains(stderr.String(), tc.wantErr) {
					t.Errorf("stderr=%q, want substring %q", stderr.String(), tc.wantErr)
				}
				gotOut, err := os.ReadFile(outPath)
				if err != nil {
					t.Fatalf("reading -output after auth failure: %v", err)
				}
				if string(gotOut) != existingContent {
					t.Fatalf("-output was modified/truncated: got %q, want %q", string(gotOut), existingContent)
				}
			})
		}
	})

	t.Run("zero-flag bqMode with mismatched or broken ambient ADC does not truncate -output", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		privPEM := string(pem.EncodeToMemory(&pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(key),
		}))
		sovereignSAJSON, err := json.Marshal(map[string]any{
			"type":            "service_account",
			"project_id":      "proj",
			"private_key_id":  "kid1",
			"private_key":     privPEM,
			"client_email":    "sa@proj.iam.gserviceaccount.com",
			"token_uri":       "https://oauth2.sovereign.example/token",
			"universe_domain": "sovereign.example",
		})
		if err != nil {
			t.Fatal(err)
		}
		sovereignSAPath := filepath.Join(t.TempDir(), "sovereign_sa.json")
		if err := os.WriteFile(sovereignSAPath, sovereignSAJSON, 0o600); err != nil {
			t.Fatal(err)
		}

		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"sovereign-ext-token","token_type":"Bearer","expires_in":3600}`)
		}))
		defer tokenSrv.Close()
		sovereignExtPath := writeReplayExtCreds(t, tokenSrv.URL, "sovereign.example")

		missingADCPath := filepath.Join(t.TempDir(), "missing-adc.json")

		for _, tc := range []struct {
			name    string
			adcPath string
			wantErr string
		}{
			{
				name:    "ambient sovereign service_account ADC",
				adcPath: sovereignSAPath,
				wantErr: "universe domain",
			},
			{
				name:    "ambient sovereign external_account ADC",
				adcPath: sovereignExtPath,
				wantErr: "universe domain",
			},
			{
				name:    "missing ambient ADC file",
				adcPath: missingADCPath,
				wantErr: "creating BigQuery HTTP client",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", tc.adcPath)
				outPath := filepath.Join(t.TempDir(), "existing-output.jsonl")
				const existingContent = "existing-zero-flag-output-must-not-be-truncated\n"
				if err := os.WriteFile(outPath, []byte(existingContent), 0o600); err != nil {
					t.Fatal(err)
				}

				var stdout, stderr bytes.Buffer
				code := run([]string{
					"-bq-project=proj",
					"-bq-dataset=ds",
					"-output=" + outPath,
				}, strings.NewReader(""), &stdout, &stderr)
				if code != 1 {
					t.Fatalf("code=%d stderr=%q, want exit 1", code, stderr.String())
				}
				if !strings.Contains(stderr.String(), tc.wantErr) {
					t.Errorf("stderr=%q, want substring %q", stderr.String(), tc.wantErr)
				}
				gotOut, err := os.ReadFile(outPath)
				if err != nil {
					t.Fatalf("reading -output after zero-flag failure: %v", err)
				}
				if string(gotOut) != existingContent {
					t.Fatalf("-output was modified/truncated: got %q, want %q", string(gotOut), existingContent)
				}
			})
		}
	})

	t.Run("successful zero-row bqMode still truncates -output when no checkpoint is set", func(t *testing.T) {
		bq := &fakeBigQuery{datasetLocation: "US"}
		bqSrv := httptest.NewServer(bq)
		defer bqSrv.Close()

		prev := bigQueryClientOptions
		bigQueryClientOptions = func() []option.ClientOption {
			return []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()}
		}
		t.Cleanup(func() { bigQueryClientOptions = prev })

		outPath := filepath.Join(t.TempDir(), "stale-output.jsonl")
		if err := os.WriteFile(outPath, []byte("stale-content\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer
		code := run([]string{
			"-bq-project=proj",
			"-bq-dataset=ds",
			"-output=" + outPath,
		}, strings.NewReader(""), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("code=%d stderr=%q, want exit 0", code, stderr.String())
		}
		gotOut, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatalf("reading -output after zero-row replay: %v", err)
		}
		if len(gotOut) != 0 {
			t.Fatalf("-output = %q, want empty after successful zero-row replay", string(gotOut))
		}
	})

	t.Run("bad -output path fails fast at startup without reading records or querying BigQuery", func(t *testing.T) {
		dir := t.TempDir()
		inPath := filepath.Join(dir, "in.jsonl")
		if err := os.WriteFile(inPath, []byte(quarantineLine(t, "span-a")+quarantineLine(t, "span-b")), 0o600); err != nil {
			t.Fatal(err)
		}

		badOutputs := []struct {
			name             string
			requiresUnixPerm bool
			path             func(t *testing.T) string
		}{
			{
				name: "missing parent directory",
				path: func(*testing.T) string { return filepath.Join(dir, "no-such-dir", "out.jsonl") },
			},
			{
				name: "directory path",
				path: func(*testing.T) string { return dir },
			},
			{
				name:             "read-only output file",
				requiresUnixPerm: true,
				path: func(t *testing.T) string {
					t.Helper()
					roPath := filepath.Join(dir, "readonly.jsonl")
					if err := os.WriteFile(roPath, []byte("keep\n"), 0o400); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { _ = os.Chmod(roPath, 0o600) })
					return roPath
				},
			},
		}

		for _, tc := range badOutputs {
			t.Run("file-mode/"+tc.name, func(t *testing.T) {
				if tc.requiresUnixPerm {
					if runtime.GOOS == "windows" {
						t.Skip("POSIX 0400 file permission check is Unix-only")
					}
					if os.Geteuid() == 0 {
						t.Skip("root ignores 0400 read-only file permission restrictions")
					}
				}
				outPath := tc.path(t)
				var stdout, stderr bytes.Buffer
				code := run([]string{"-input=" + inPath, "-output=" + outPath}, strings.NewReader(""), &stdout, &stderr)
				if code != 1 {
					t.Fatalf("code=%d stderr=%q, want exit 1", code, stderr.String())
				}
				if !strings.Contains(stderr.String(), "creating output") {
					t.Errorf("stderr=%q, want 'creating output'", stderr.String())
				}
				if strings.Contains(stderr.String(), "record 0:") || strings.Contains(stderr.String(), "quarantine replay summary:") {
					t.Errorf("stderr=%q, bad -output should fail fast before replaying records", stderr.String())
				}
			})
		}

		t.Run("bq-mode fails fast before querying BigQuery", func(t *testing.T) {
			var bqRequests int
			var mu sync.Mutex
			bqSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				mu.Lock()
				bqRequests++
				mu.Unlock()
				http.Error(w, "should not be queried", http.StatusInternalServerError)
			}))
			defer bqSrv.Close()

			prev := bigQueryClientOptions
			bigQueryClientOptions = func() []option.ClientOption {
				return []option.ClientOption{option.WithEndpoint(bqSrv.URL + "/bigquery/v2/"), option.WithoutAuthentication()}
			}
			t.Cleanup(func() { bigQueryClientOptions = prev })

			var stdout, stderr bytes.Buffer
			code := run([]string{
				"-bq-project=proj",
				"-bq-dataset=ds",
				"-output=" + filepath.Join(dir, "no-such-dir", "out.jsonl"),
			}, strings.NewReader(""), &stdout, &stderr)
			if code != 1 {
				t.Fatalf("code=%d stderr=%q, want exit 1", code, stderr.String())
			}
			if !strings.Contains(stderr.String(), "creating output") {
				t.Errorf("stderr=%q, want 'creating output'", stderr.String())
			}
			mu.Lock()
			gotReqs := bqRequests
			mu.Unlock()
			if gotReqs != 0 {
				t.Fatalf("BigQuery received %d requests, want 0 when -output cannot be opened", gotReqs)
			}
		})
	})
}

type fakeFileInfo struct {
	name string
	size int64
	mode fs.FileMode
}

func (fi fakeFileInfo) Name() string       { return fi.name }
func (fi fakeFileInfo) Size() int64        { return fi.size }
func (fi fakeFileInfo) Mode() fs.FileMode  { return fi.mode }
func (fi fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (fi fakeFileInfo) IsDir() bool        { return fi.mode.IsDir() }
func (fi fakeFileInfo) Sys() any           { return nil }

type fakeOutputFile struct {
	name          string
	mode          fs.FileMode
	buf           []byte
	offset        int64
	statErr       error
	writeErr      error
	writeErrAt    int // 1-based Write call index to fail; 0 means always if writeErr != nil
	writeShort    int
	writeZero     bool // when true on a failing Write, return (0, writeErr) without modifying buf
	truncateErr   error
	truncateErrAt int // 1-based call index to fail; 0 means always if truncateErr != nil
	seekErr       error
	seekErrAt     int // 1-based call index to fail; 0 means always if seekErr != nil
	syncErr       error
	closeErr      error

	writeCalls    int
	truncateCalls int
	truncateSizes []int64
	seekCalls     int
	syncCalls     int
	closeCalls    int
}

func (f *fakeOutputFile) Name() string { return f.name }

func (f *fakeOutputFile) Stat() (os.FileInfo, error) {
	if f.statErr != nil {
		return nil, f.statErr
	}
	mode := f.mode
	if mode == 0 {
		mode = 0o600
	}
	return fakeFileInfo{name: f.name, size: int64(len(f.buf)), mode: mode}, nil
}

func (f *fakeOutputFile) Write(p []byte) (int, error) {
	f.writeCalls++
	failing := f.writeErr != nil && (f.writeErrAt == 0 || f.writeCalls == f.writeErrAt)
	if failing && f.writeZero {
		return 0, f.writeErr
	}
	toWrite := p
	if failing && f.writeShort > 0 && f.writeShort < len(p) {
		toWrite = p[:f.writeShort]
	}
	end := int(f.offset) + len(toWrite)
	if end > len(f.buf) {
		grown := make([]byte, end)
		copy(grown, f.buf)
		f.buf = grown
	}
	copy(f.buf[int(f.offset):], toWrite)
	f.offset += int64(len(toWrite))
	if failing {
		return len(toWrite), f.writeErr
	}
	return len(toWrite), nil
}

func (f *fakeOutputFile) Truncate(size int64) error {
	f.truncateCalls++
	f.truncateSizes = append(f.truncateSizes, size)
	if f.truncateErr != nil && (f.truncateErrAt == 0 || f.truncateCalls == f.truncateErrAt) {
		return f.truncateErr
	}
	if size < int64(len(f.buf)) {
		f.buf = f.buf[:size]
	} else if size > int64(len(f.buf)) {
		grown := make([]byte, size)
		copy(grown, f.buf)
		f.buf = grown
	}
	return nil
}

func (f *fakeOutputFile) Seek(offset int64, whence int) (int64, error) {
	f.seekCalls++
	if f.seekErr != nil && (f.seekErrAt == 0 || f.seekCalls == f.seekErrAt) {
		return 0, f.seekErr
	}
	switch whence {
	case io.SeekStart:
		f.offset = offset
	case io.SeekCurrent:
		f.offset += offset
	case io.SeekEnd:
		f.offset = int64(len(f.buf)) + offset
	}
	return f.offset, nil
}

func (f *fakeOutputFile) Sync() error {
	f.syncCalls++
	return f.syncErr
}

func (f *fakeOutputFile) Close() error {
	f.closeCalls++
	return f.closeErr
}

type stagingPrerenameIdentityCase struct {
	name              string
	origContent       string
	foreignTmpContent string
	wantErrSubstr     string
	wantDestContent   string
	wantTmpRemoved    bool
	retryAfterSwap    bool
	mutateOnOrigClose func(t *testing.T, dir, outPath, stagedPath string)
	verifyDest        func(t *testing.T, outPath string)
}

func makeStagingTestTraces(name string) ptrace.Traces {
	td := ptrace.NewTraces()
	sp := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	sp.SetName(name)
	sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
	sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 8})
	return td
}

func runStagingPrerenameIdentityChangeCase(t *testing.T, tc stagingPrerenameIdentityCase) {
	t.Helper()
	dir := t.TempDir()
	outPath := filepath.Join(dir, "out.jsonl")
	if err := os.WriteFile(outPath, []byte(tc.origContent), 0o600); err != nil {
		t.Fatal(err)
	}
	origFile, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	w := newDeferredTruncateFile(origFile)
	t.Cleanup(func() { _ = w.Close() })

	var stagedPath string
	var removedPath string
	renameCalled := false
	reopenCalls := 0

	origCreate := createTempOutput
	origClose := closeOutputFile
	origRemove := removeStagedOutput
	origRename := renameStagedOutput
	origReopen := reopenOutputFile
	t.Cleanup(func() {
		createTempOutput = origCreate
		closeOutputFile = origClose
		removeStagedOutput = origRemove
		renameStagedOutput = origRename
		reopenOutputFile = origReopen
	})

	createTempOutput = func(d, pattern string) (outputFile, error) {
		tf, cerr := os.CreateTemp(d, pattern)
		if cerr != nil {
			return nil, cerr
		}
		stagedPath = tf.Name()
		return tf, nil
	}
	closeOutputFile = func(f outputFile) error {
		cerr := origClose(f)
		if f == origFile && tc.mutateOnOrigClose != nil {
			tc.mutateOnOrigClose(t, dir, outPath, stagedPath)
		}
		return cerr
	}
	removeStagedOutput = func(p string) error {
		removedPath = p
		return os.Remove(p)
	}
	renameStagedOutput = func(oldPath, newPath string) error {
		renameCalled = true
		return os.Rename(oldPath, newPath)
	}
	reopenOutputFile = func(name string) (outputFile, error) {
		reopenCalls++
		return origReopen(name)
	}

	sink := quarantinereplay.NewJSONWriterSink(w)
	err = sink.ExportTraces(t.Context(), makeStagingTestTraces("concurrent-swap"))
	if err == nil || !strings.Contains(err.Error(), tc.wantErrSubstr) || !strings.Contains(err.Error(), "changed identity before commit") {
		t.Fatalf("ExportTraces() = %v, want %q and changed identity before commit", err, tc.wantErrSubstr)
	}
	if strings.Contains(err.Error(), "rollback") {
		t.Fatalf("ExportTraces() = %v, unexpected rollback error", err)
	}
	if renameCalled {
		t.Fatal("renameStagedOutput called despite pre-rename identity change")
	}
	if tc.wantTmpRemoved {
		if removedPath != stagedPath {
			t.Fatalf("removedPath = %q, want %q", removedPath, stagedPath)
		}
		if _, serr := os.Stat(stagedPath); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("staged temp %q still exists: %v", stagedPath, serr)
		}
	} else {
		if removedPath != "" {
			t.Fatalf("removedPath = %q, must not unlink foreign file at stagedPath", removedPath)
		}
		gotTmp, rerr := os.ReadFile(stagedPath)
		if rerr != nil || string(gotTmp) != tc.foreignTmpContent {
			t.Fatalf("foreign file at stagedPath = %q (%v), want %q", gotTmp, rerr, tc.foreignTmpContent)
		}
	}
	if tc.verifyDest != nil {
		tc.verifyDest(t, outPath)
	}
	got, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != tc.wantDestContent {
		t.Fatalf("out.jsonl = %q, want %q", got, tc.wantDestContent)
	}

	if tc.retryAfterSwap {
		if reopenCalls != 1 {
			t.Fatalf("reopenCalls after tmp_replaced = %d, want 1", reopenCalls)
		}
		firstForeignStagedPath := stagedPath
		if rerr := sink.ExportTraces(t.Context(), makeStagingTestTraces("retry-after-tmp-swap")); rerr != nil {
			t.Fatalf("second ExportTraces() retry = %v, want nil", rerr)
		}
		if !renameCalled {
			t.Fatal("expected staged rename on retry after tmp_replaced")
		}
		gotForeign, ferr := os.ReadFile(firstForeignStagedPath)
		if ferr != nil || string(gotForeign) != tc.foreignTmpContent {
			t.Fatalf("foreign file at first stagedPath = %q (%v), want %q", gotForeign, ferr, tc.foreignTmpContent)
		}
		if cerr := w.Close(); cerr != nil {
			t.Fatalf("Close() = %v, want nil", cerr)
		}
		gotAfterRetry, rerr := os.ReadFile(outPath)
		if rerr != nil || !strings.Contains(string(gotAfterRetry), "retry-after-tmp-swap") {
			t.Fatalf("out.jsonl after retry = %q (%v), want retry-after-tmp-swap", gotAfterRetry, rerr)
		}
		return
	}

	if reopenCalls != 0 {
		t.Fatalf("reopenCalls = %d, want 0 when destination verification failed", reopenCalls)
	}
	if cerr := w.Close(); cerr != nil {
		t.Fatalf("Close() = %v, want nil", cerr)
	}
}

func TestDeferredTruncateFileRollbackStatSyncAndClose(t *testing.T) {
	makeTraces := func(name string) ptrace.Traces {
		td := ptrace.NewTraces()
		sp := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		sp.SetName(name)
		sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
		sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 8})
		return td
	}

	t.Run("first_write_zero_bytes_error_preserves_preexisting_bytes", func(t *testing.T) {
		orig := bytes.Repeat([]byte("X"), 100)
		ff := &fakeOutputFile{
			name:      "out.jsonl",
			buf:       slices.Clone(orig),
			writeZero: true,
			writeErr:  errors.New("file too large"),
		}
		w := newDeferredTruncateFile(ff)

		fi, err := w.Stat()
		if err != nil {
			t.Fatalf("Stat before write: %v", err)
		}
		if got, want := fi.Size(), int64(0); got != want {
			t.Fatalf("pre-truncation Stat().Size() = %d, want %d", got, want)
		}

		sink := quarantinereplay.NewJSONWriterSink(w)
		err = sink.ExportTraces(t.Context(), makeTraces("zero-byte-fail-span"))
		if err == nil || !strings.Contains(err.Error(), "file too large") {
			t.Fatalf("ExportTraces() = %v, want file too large error", err)
		}
		if strings.Contains(err.Error(), "rollback") {
			t.Fatalf("ExportTraces() = %v, should not report rollback error when nothing committed", err)
		}
		if !bytes.Equal(ff.buf, orig) {
			t.Fatalf("preexisting buffer modified: got %q, want %q", ff.buf, orig)
		}
		if ff.truncateCalls != 0 || ff.seekCalls != 0 {
			t.Fatalf("got Truncate=%d Seek=%d calls, want 0 and 0", ff.truncateCalls, ff.seekCalls)
		}
	})

	t.Run("first_write_partial_in_place_fallback_rolls_back_to_zero", func(t *testing.T) {
		ff := &fakeOutputFile{
			name:       "out.jsonl",
			buf:        bytes.Repeat([]byte("X"), 100),
			writeShort: 12,
			writeErr:   errors.New("disk full"),
		}
		w := newDeferredTruncateFile(ff)

		// Pre-truncation Stat must report size 0 for regular files so
		// JSONWriterSink records startSize=0 rather than 100.
		fi, err := w.Stat()
		if err != nil {
			t.Fatalf("Stat before write: %v", err)
		}
		if fi.Size() != 0 {
			t.Fatalf("pre-truncation Stat().Size() = %d, want 0", fi.Size())
		}

		sink := quarantinereplay.NewJSONWriterSink(w)
		err = sink.ExportTraces(t.Context(), makeTraces("partial-span"))
		if err == nil || !strings.Contains(err.Error(), "disk full") {
			t.Fatalf("ExportTraces() = %v, want disk full error", err)
		}
		if len(ff.buf) != 0 {
			t.Fatalf("file length after first-write rollback = %d (%q), want 0", len(ff.buf), ff.buf)
		}
		if ff.offset != 0 {
			t.Fatalf("file offset after first-write rollback = %d, want 0", ff.offset)
		}
		if !slices.Equal(ff.truncateSizes, []int64{0}) {
			t.Fatalf("truncate sizes = %v, want [0]", ff.truncateSizes)
		}
	})

	t.Run("midstream_partial_write_after_first_commit_rolls_back_to_first_record_end", func(t *testing.T) {
		ff := &fakeOutputFile{
			name:       "out.jsonl",
			buf:        bytes.Repeat([]byte("X"), 200),
			writeShort: 12,
			writeErr:   errors.New("disk full"),
			writeErrAt: 2,
		}
		w := newDeferredTruncateFile(ff)
		sink := quarantinereplay.NewJSONWriterSink(w)

		if err := sink.ExportTraces(t.Context(), makeTraces("first-ok")); err != nil {
			t.Fatalf("first ExportTraces() = %v, want nil", err)
		}
		committed := slices.Clone(ff.buf)
		if err := sink.ExportTraces(t.Context(), makeTraces("second-partial")); err == nil || !strings.Contains(err.Error(), "disk full") {
			t.Fatalf("second ExportTraces() = %v, want disk full error", err)
		}
		if !bytes.Equal(ff.buf, committed) {
			t.Fatalf("file contents after midstream rollback = %q, want %q", ff.buf, committed)
		}
		if ff.offset != int64(len(committed)) {
			t.Fatalf("file offset after midstream rollback = %d, want %d", ff.offset, len(committed))
		}
	})

	t.Run("rollback truncate and seek errors are propagated on first-write failure", func(t *testing.T) {
		ffTrunc := &fakeOutputFile{
			name:          "out.jsonl",
			buf:           []byte("preexisting"),
			writeShort:    8,
			writeErr:      errors.New("write io err"),
			truncateErr:   errors.New("rollback trunc err"),
			truncateErrAt: 1,
		}
		sinkTrunc := quarantinereplay.NewJSONWriterSink(newDeferredTruncateFile(ffTrunc))
		err := sinkTrunc.ExportTraces(t.Context(), makeTraces("s1"))
		if err == nil || !strings.Contains(err.Error(), "write io err") || !strings.Contains(err.Error(), "rollback trunc err") {
			t.Fatalf("ExportTraces(rollback trunc fail) = %v, want both write and rollback truncate errors", err)
		}

		ffSeek := &fakeOutputFile{
			name:       "out.jsonl",
			buf:        []byte("preexisting"),
			writeShort: 8,
			writeErr:   errors.New("write io err"),
			seekErr:    errors.New("rollback seek err"),
			seekErrAt:  1,
		}
		sinkSeek := quarantinereplay.NewJSONWriterSink(newDeferredTruncateFile(ffSeek))
		err = sinkSeek.ExportTraces(t.Context(), makeTraces("s2"))
		if err == nil || !strings.Contains(err.Error(), "write io err") || !strings.Contains(err.Error(), "rollback seek err") {
			t.Fatalf("ExportTraces(rollback seek fail) = %v, want both write and rollback seek errors", err)
		}
	})

	t.Run("initial truncate failure leaves preexisting bytes untouched without bogus rollback error", func(t *testing.T) {
		orig := []byte("preexisting-data-untouched\n")
		ff := &fakeOutputFile{
			name:        "out.jsonl",
			buf:         slices.Clone(orig),
			truncateErr: errors.New("initial truncate denied"),
		}
		w := newDeferredTruncateFile(ff)
		if err := w.truncateOnce(); err == nil || !strings.Contains(err.Error(), "initial truncate denied") {
			t.Fatalf("truncateOnce() = %v, want initial truncate error", err)
		}
		if !bytes.Equal(ff.buf, orig) {
			t.Fatalf("preexisting buffer modified: got %q, want %q", ff.buf, orig)
		}
	})

	t.Run("in_place_fallback_failed_tail_trim_through_sink", func(t *testing.T) {
		probe := &bytes.Buffer{}
		if err := quarantinereplay.NewJSONWriterSink(probe).ExportTraces(t.Context(), makeTraces("tail-trim")); err != nil {
			t.Fatalf("probe ExportTraces: %v", err)
		}
		wantWritten := int64(probe.Len())
		longOrig := bytes.Repeat([]byte("X"), int(wantWritten)+64)

		t.Run("transient_tail_trim_error_rolls_back_to_zero", func(t *testing.T) {
			ff := &fakeOutputFile{
				name:          "out.jsonl",
				buf:           slices.Clone(longOrig),
				truncateErr:   errors.New("tail trim denied"),
				truncateErrAt: 1,
			}
			sink := quarantinereplay.NewJSONWriterSink(newDeferredTruncateFile(ff))
			err := sink.ExportTraces(t.Context(), makeTraces("tail-trim"))
			if err == nil || !strings.Contains(err.Error(), "tail trim denied") {
				t.Fatalf("ExportTraces() = %v, want tail trim denied", err)
			}
			if strings.Contains(err.Error(), "rollback") {
				t.Fatalf("ExportTraces() = %v, unexpected rollback failure on transient truncate error", err)
			}
			if !slices.Equal(ff.truncateSizes, []int64{wantWritten, 0}) {
				t.Fatalf("truncateSizes = %v, want [%d 0]", ff.truncateSizes, wantWritten)
			}
			if len(ff.buf) != 0 || ff.offset != 0 {
				t.Fatalf("after rollback len(buf)=%d offset=%d, want 0 and 0", len(ff.buf), ff.offset)
			}
		})

		t.Run("persistent_tail_trim_error_reports_rollback_failure", func(t *testing.T) {
			ff := &fakeOutputFile{
				name:        "out.jsonl",
				buf:         slices.Clone(longOrig),
				truncateErr: errors.New("tail trim denied"),
			}
			sink := quarantinereplay.NewJSONWriterSink(newDeferredTruncateFile(ff))
			err := sink.ExportTraces(t.Context(), makeTraces("tail-trim"))
			if err == nil || !strings.Contains(err.Error(), "tail trim denied") || !strings.Contains(err.Error(), "rollback truncate to 0 bytes also failed") {
				t.Fatalf("ExportTraces() = %v, want tail trim and rollback truncate errors", err)
			}
			if !slices.Equal(ff.truncateSizes, []int64{wantWritten, 0}) {
				t.Fatalf("truncateSizes = %v, want [%d 0]", ff.truncateSizes, wantWritten)
			}
		})
	})

	t.Run("in_place_fallback_skips_resize_when_write_covers_old_length", func(t *testing.T) {
		probe := &bytes.Buffer{}
		if err := quarantinereplay.NewJSONWriterSink(probe).ExportTraces(t.Context(), makeTraces("cover-old")); err != nil {
			t.Fatalf("probe ExportTraces: %v", err)
		}
		wantBytes := probe.Bytes()

		for _, tc := range []struct {
			name          string
			origLen       int
			wantTruncates int
			wantSeeks     int
		}{
			{name: "shorter_preexisting", origLen: len(wantBytes) - 1, wantTruncates: 0, wantSeeks: 0},
			{name: "equal_length_preexisting", origLen: len(wantBytes), wantTruncates: 0, wantSeeks: 0},
			{name: "one_byte_longer_preexisting", origLen: len(wantBytes) + 1, wantTruncates: 1, wantSeeks: 1},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ff := &fakeOutputFile{
					name: "out.jsonl",
					buf:  bytes.Repeat([]byte("Y"), tc.origLen),
				}
				if tc.wantTruncates == 0 {
					ff.truncateErr = errors.New("truncate must not be called")
					ff.seekErr = errors.New("seek must not be called")
				}
				sink := quarantinereplay.NewJSONWriterSink(newDeferredTruncateFile(ff))
				if err := sink.ExportTraces(t.Context(), makeTraces("cover-old")); err != nil {
					t.Fatalf("ExportTraces() = %v, want nil", err)
				}
				if ff.truncateCalls != tc.wantTruncates || ff.seekCalls != tc.wantSeeks {
					t.Fatalf("truncateCalls=%d seekCalls=%d, want %d and %d", ff.truncateCalls, ff.seekCalls, tc.wantTruncates, tc.wantSeeks)
				}
				if !bytes.Equal(ff.buf, wantBytes) {
					t.Fatalf("buf = %q, want %q", ff.buf, wantBytes)
				}
				if ff.offset != int64(len(wantBytes)) {
					t.Fatalf("offset = %d, want %d", ff.offset, len(wantBytes))
				}
			})
		}
	})

	t.Run("post-truncation Stat reports real size, Sync and Close propagate errors and close once", func(t *testing.T) {
		ff := &fakeOutputFile{
			name:     "out.jsonl",
			buf:      []byte("old-stale-bytes\n"),
			syncErr:  errors.New("sync failed"),
			closeErr: errors.New("close failed"),
		}
		w := newDeferredTruncateFile(ff)
		if _, err := w.Write([]byte("line1\n")); err != nil {
			t.Fatalf("Write 1: %v", err)
		}
		if _, err := w.Write([]byte("line2\n")); err != nil {
			t.Fatalf("Write 2: %v", err)
		}
		if ff.truncateCalls != 1 {
			t.Fatalf("truncateCalls = %d, want 1 across multiple writes", ff.truncateCalls)
		}
		fi, err := w.Stat()
		if err != nil {
			t.Fatalf("Stat after writes: %v", err)
		}
		if fi.Size() != int64(len("line1\nline2\n")) {
			t.Fatalf("Stat().Size() = %d, want %d", fi.Size(), len("line1\nline2\n"))
		}
		if err := w.Sync(); err == nil || !strings.Contains(err.Error(), "sync failed") {
			t.Fatalf("Sync() = %v, want sync failed", err)
		}
		if err := w.Close(); err == nil || !strings.Contains(err.Error(), "close failed") {
			t.Fatalf("Close() = %v, want close failed", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("second Close() = %v, want nil", err)
		}
		if ff.closeCalls != 1 {
			t.Fatalf("closeCalls = %d, want 1", ff.closeCalls)
		}
		if _, err := w.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("Stat after Close = %v, want os.ErrClosed", err)
		}
		if err := w.Sync(); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("Sync after Close = %v, want os.ErrClosed", err)
		}
	})

	t.Run("non-regular char device skips Truncate and Seek", func(t *testing.T) {
		ff := &fakeOutputFile{
			name:        "/dev/null",
			mode:        fs.ModeDevice | fs.ModeCharDevice | 0o666,
			truncateErr: errors.New("EINVAL on char device"),
			seekErr:     errors.New("ESPIPE on char device"),
		}
		w := newDeferredTruncateFile(ff)
		if err := w.truncateOnce(); err != nil {
			t.Fatalf("truncateOnce on char device: %v", err)
		}
		if _, err := w.Write([]byte("payload\n")); err != nil {
			t.Fatalf("Write on char device: %v", err)
		}
		if ff.truncateCalls != 0 || ff.seekCalls != 0 {
			t.Fatalf("char device called Truncate=%d Seek=%d, want 0 and 0", ff.truncateCalls, ff.seekCalls)
		}
	})

	t.Run("real_regular_file_staging_commits_first_write_and_trims_longer_tail", func(t *testing.T) {
		dir := t.TempDir()
		outPath := filepath.Join(dir, "out.jsonl")
		if err := os.WriteFile(outPath, bytes.Repeat([]byte("old-stale-line\n"), 20), 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(outPath, 0o640); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		w := newDeferredTruncateFile(f)
		t.Cleanup(func() { _ = w.Close() })

		if _, err := w.Write([]byte("line1\n")); err != nil {
			t.Fatalf("first Write: %v", err)
		}
		if got, want := w.Name(), outPath; got != want {
			t.Fatalf("Name() after staged replace = %q, want %q", got, want)
		}
		if _, err := w.Write([]byte("line2\n")); err != nil {
			t.Fatalf("second Write: %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}

		got, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if want := "line1\nline2\n"; string(got) != want {
			t.Fatalf("out.jsonl = %q, want %q", got, want)
		}
		if runtime.GOOS != "windows" {
			fi, err := os.Stat(outPath)
			if err != nil {
				t.Fatal(err)
			}
			if gotPerm, wantPerm := fi.Mode().Perm(), fs.FileMode(0o640); gotPerm != wantPerm {
				t.Fatalf("mode = %o, want %o", gotPerm, wantPerm)
			}
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), ".bq-replay-tmp-") {
				t.Fatalf("leftover staging temp file %q", entry.Name())
			}
		}
	})

	t.Run("staging_closes_both_handles_and_syncs_before_rename", func(t *testing.T) {
		if !supportsStagedACLVerification() {
			t.Skip("staged replacement requires platform ACL verification")
		}
		dir := t.TempDir()
		outPath := filepath.Join(dir, "out.jsonl")
		if err := os.WriteFile(outPath, []byte("preexisting-content\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		origFile, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		w := newDeferredTruncateFile(origFile)
		t.Cleanup(func() { _ = w.Close() })

		var tmpSpy *spyTempFile
		var stagedPath string

		origCreate := createTempOutput
		origClose := closeOutputFile
		origRename := renameStagedOutput
		origReopen := reopenOutputFile
		t.Cleanup(func() {
			createTempOutput = origCreate
			closeOutputFile = origClose
			renameStagedOutput = origRename
			reopenOutputFile = origReopen
		})

		origCloseCalls := 0
		closeOutputFile = func(f outputFile) error {
			if f == origFile {
				origCloseCalls++
			}
			return origClose(f)
		}
		createTempOutput = func(d, pattern string) (outputFile, error) {
			tf, cerr := os.CreateTemp(d, pattern)
			if cerr != nil {
				return nil, cerr
			}
			stagedPath = tf.Name()
			tmpSpy = &spyTempFile{File: tf}
			return tmpSpy, nil
		}
		renameCalled := false
		renameStagedOutput = func(oldPath, newPath string) error {
			renameCalled = true
			if oldPath != stagedPath || newPath != outPath {
				t.Fatalf("rename(%q, %q), want (%q, %q)", oldPath, newPath, stagedPath, outPath)
			}
			if tmpSpy.syncCalls != 1 {
				t.Fatalf("staged Sync() calls before rename = %d, want 1", tmpSpy.syncCalls)
			}
			if tmpSpy.closeCalls != 1 {
				t.Fatalf("staged Close() calls before rename = %d, want 1", tmpSpy.closeCalls)
			}
			if origCloseCalls != 1 {
				t.Fatalf("origFile close calls before rename = %d, want 1", origCloseCalls)
			}
			if cerr := origFile.Close(); !errors.Is(cerr, os.ErrClosed) {
				t.Fatalf("origFile.Close() before rename = %v, want os.ErrClosed", cerr)
			}
			return os.Rename(oldPath, newPath)
		}
		reopenCalled := false
		reopenOutputFile = func(name string) (outputFile, error) {
			reopenCalled = true
			return os.OpenFile(name, os.O_WRONLY, 0)
		}

		if _, err := w.Write([]byte("line1\n")); err != nil {
			t.Fatalf("Write 1: %v", err)
		}
		if !renameCalled || !reopenCalled {
			t.Fatalf("renameCalled=%v reopenCalled=%v, want both true", renameCalled, reopenCalled)
		}
		if _, err := w.Write([]byte("line2\n")); err != nil {
			t.Fatalf("Write 2: %v", err)
		}
		if err := w.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		got, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if want := "line1\nline2\n"; string(got) != want {
			t.Fatalf("out.jsonl = %q, want %q", got, want)
		}
	})

	t.Run("staging_rename_failure_cleans_temp_and_handles_reopen", func(t *testing.T) {
		if !supportsStagedACLVerification() {
			t.Skip("staged replacement requires platform ACL verification")
		}
		const orig = "preexisting-longer-untouched\n"
		for _, tc := range []struct {
			name         string
			renameErr    error
			reopenMode   string // "ok", "fail", "mismatch"
			wantErr      string
			wantFallback bool
		}{
			{
				name:         "reopen_succeeds_falls_back_in_place",
				renameErr:    errors.New("rename failed"),
				reopenMode:   "ok",
				wantFallback: true,
			},
			{
				name:         "permission_link_error_falls_back_in_place",
				renameErr:    &os.LinkError{Op: "rename", Err: os.ErrPermission},
				reopenMode:   "ok",
				wantFallback: true,
			},
			{
				name:       "reopen_also_fails",
				renameErr:  errors.New("rename failed"),
				reopenMode: "fail",
				wantErr:    "reopen denied",
			},
			{
				name:       "reopen_identity_mismatch",
				renameErr:  errors.New("rename failed"),
				reopenMode: "mismatch",
				wantErr:    "changed identity while reopening",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				outPath := filepath.Join(dir, "out.jsonl")
				if err := os.WriteFile(outPath, []byte(orig), 0o600); err != nil {
					t.Fatal(err)
				}
				otherPath := filepath.Join(dir, "other.jsonl")
				if err := os.WriteFile(otherPath, []byte("other\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				origFile, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE, 0o600)
				if err != nil {
					t.Fatal(err)
				}
				w := newDeferredTruncateFile(origFile)
				t.Cleanup(func() { _ = w.Close() })

				origRename := renameStagedOutput
				origRemove := removeStagedOutput
				origReopen := reopenOutputFile
				t.Cleanup(func() {
					renameStagedOutput = origRename
					removeStagedOutput = origRemove
					reopenOutputFile = origReopen
				})

				var removedPath string
				removeStagedOutput = func(p string) error {
					removedPath = p
					return os.Remove(p)
				}
				renameStagedOutput = func(string, string) error {
					return tc.renameErr
				}
				var closeSpy *spyTempFile
				reopenOutputFile = func(p string) (outputFile, error) {
					switch tc.reopenMode {
					case "fail":
						return nil, errors.New("reopen denied")
					case "mismatch":
						sf, serr := os.OpenFile(otherPath, os.O_WRONLY, 0)
						if serr != nil {
							return nil, serr
						}
						closeSpy = &spyTempFile{File: sf}
						return closeSpy, nil
					default:
						return os.OpenFile(p, os.O_WRONLY, 0)
					}
				}

				if tc.wantFallback {
					if _, err := w.Write([]byte("ok\n")); err != nil {
						t.Fatalf("Write() = %v, want nil fallback", err)
					}
					if removedPath == "" {
						t.Fatal("expected staged temp cleanup on rename fallback")
					}
					if _, serr := os.Stat(removedPath); !errors.Is(serr, os.ErrNotExist) {
						t.Fatalf("staged temp %q still exists: %v", removedPath, serr)
					}
					if cerr := w.Close(); cerr != nil {
						t.Fatalf("Close() = %v, want nil", cerr)
					}
					got, err := os.ReadFile(outPath)
					if err != nil {
						t.Fatal(err)
					}
					if want := "ok\n"; string(got) != want {
						t.Fatalf("out.jsonl = %q, want %q", got, want)
					}
					return
				}

				sink := quarantinereplay.NewJSONWriterSink(w)
				err = sink.ExportTraces(t.Context(), makeTraces("rename-fail"))
				if err == nil || !strings.Contains(err.Error(), "rename failed") || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("ExportTraces() = %v, want rename failed and %q", err, tc.wantErr)
				}
				if strings.Contains(err.Error(), "rollback") {
					t.Fatalf("ExportTraces() = %v, unexpected rollback error", err)
				}
				if removedPath == "" {
					t.Fatal("expected staged temp file cleanup after rename failure")
				}
				if _, serr := os.Stat(removedPath); !errors.Is(serr, os.ErrNotExist) {
					t.Fatalf("staged temp %q still exists: %v", removedPath, serr)
				}
				if tc.reopenMode == "mismatch" && (closeSpy == nil || closeSpy.closeCalls != 1) {
					t.Fatalf("expected swapped handle to be closed once, closeSpy=%v", closeSpy)
				}
				if _, serr := w.Stat(); !errors.Is(serr, os.ErrClosed) {
					t.Fatalf("Stat when reopen failed = %v, want os.ErrClosed", serr)
				}
				if cerr := w.Close(); cerr != nil {
					t.Fatalf("Close() = %v, want nil", cerr)
				}
				got, err := os.ReadFile(outPath)
				if err != nil {
					t.Fatal(err)
				}
				if string(got) != orig {
					t.Fatalf("out.jsonl = %q, want %q", got, orig)
				}
			})
		}
	})

	t.Run("staging_close_staged_failure_cleans_temp_and_preserves_original", func(t *testing.T) {
		if !supportsStagedACLVerification() {
			t.Skip("staged replacement requires platform ACL verification")
		}
		const orig = "preexisting-before-tmp-close-err\n"
		dir := t.TempDir()
		outPath := filepath.Join(dir, "out.jsonl")
		if err := os.WriteFile(outPath, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}
		origFile, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		w := newDeferredTruncateFile(origFile)
		t.Cleanup(func() { _ = w.Close() })

		var tmpSpy *spyTempFile
		var stagedPath string
		origCreate := createTempOutput
		origRemove := removeStagedOutput
		t.Cleanup(func() {
			createTempOutput = origCreate
			removeStagedOutput = origRemove
		})
		createTempOutput = func(d, pattern string) (outputFile, error) {
			tf, cerr := os.CreateTemp(d, pattern)
			if cerr != nil {
				return nil, cerr
			}
			stagedPath = tf.Name()
			tmpSpy = &spyTempFile{File: tf, closeErr: errors.New("close staged io error")}
			return tmpSpy, nil
		}
		removed := ""
		removeStagedOutput = func(p string) error {
			removed = p
			return os.Remove(p)
		}

		sink := quarantinereplay.NewJSONWriterSink(w)
		err = sink.ExportTraces(t.Context(), makeTraces("tmp-close-fail"))
		if err == nil || !strings.Contains(err.Error(), "close staged io error") {
			t.Fatalf("ExportTraces() = %v, want close staged io error", err)
		}
		if strings.Contains(err.Error(), "rollback") {
			t.Fatalf("ExportTraces() = %v, unexpected rollback error", err)
		}
		if removed != stagedPath || tmpSpy == nil || tmpSpy.closeCalls != 1 {
			t.Fatalf("cleanup got removed=%q closeSpy=%v, want %q and closeCalls=1", removed, tmpSpy, stagedPath)
		}
		if _, serr := os.Stat(stagedPath); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("staged temp %q still exists: %v", stagedPath, serr)
		}
		if _, serr := w.Stat(); serr != nil {
			t.Fatalf("origFile Stat after tmp close fail = %v, want nil", serr)
		}
		if cerr := w.Close(); cerr != nil {
			t.Fatalf("Close() = %v, want nil", cerr)
		}
		got, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != orig {
			t.Fatalf("out.jsonl = %q, want %q", got, orig)
		}
	})

	t.Run("staging_close_original_failure_cleans_temp_and_reopens", func(t *testing.T) {
		if !supportsStagedACLVerification() {
			t.Skip("staged replacement requires platform ACL verification")
		}
		const orig = "preexisting-before-close-err\n"
		for _, tc := range []struct {
			name       string
			reopenMode string // "ok", "fail", "mismatch"
		}{
			{name: "reopen_succeeds", reopenMode: "ok"},
			{name: "reopen_fails", reopenMode: "fail"},
			{name: "reopen_identity_mismatch", reopenMode: "mismatch"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				outPath := filepath.Join(dir, "out.jsonl")
				if err := os.WriteFile(outPath, []byte(orig), 0o600); err != nil {
					t.Fatal(err)
				}
				otherPath := filepath.Join(dir, "other.jsonl")
				if err := os.WriteFile(otherPath, []byte("other\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				origFile, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE, 0o600)
				if err != nil {
					t.Fatal(err)
				}
				w := newDeferredTruncateFile(origFile)
				t.Cleanup(func() { _ = w.Close() })

				origClose := closeOutputFile
				origRemove := removeStagedOutput
				origReopen := reopenOutputFile
				t.Cleanup(func() {
					closeOutputFile = origClose
					removeStagedOutput = origRemove
					reopenOutputFile = origReopen
				})

				var removedPath string
				removeStagedOutput = func(p string) error {
					removedPath = p
					return os.Remove(p)
				}
				closeOutputFile = func(f outputFile) error {
					if f == origFile {
						_ = f.Close()
						return errors.New("close orig io error")
					}
					return f.Close()
				}
				var mismatchSpy *spyTempFile
				reopenOutputFile = func(p string) (outputFile, error) {
					switch tc.reopenMode {
					case "fail":
						return nil, errors.New("reopen denied")
					case "mismatch":
						sf, serr := os.OpenFile(otherPath, os.O_WRONLY, 0)
						if serr != nil {
							return nil, serr
						}
						mismatchSpy = &spyTempFile{File: sf}
						return mismatchSpy, nil
					default:
						return os.OpenFile(p, os.O_WRONLY, 0)
					}
				}

				sink := quarantinereplay.NewJSONWriterSink(w)
				err = sink.ExportTraces(t.Context(), makeTraces("close-fail"))
				if err == nil || !strings.Contains(err.Error(), "close orig io error") {
					t.Fatalf("ExportTraces() = %v, want close orig io error", err)
				}
				if removedPath == "" {
					t.Fatal("expected staged temp cleanup on origFile close failure")
				}
				if _, serr := os.Stat(removedPath); !errors.Is(serr, os.ErrNotExist) {
					t.Fatalf("staged temp %q still exists: %v", removedPath, serr)
				}
				if tc.reopenMode == "ok" {
					if _, serr := w.Stat(); serr != nil {
						t.Fatalf("Stat after reopen = %v, want nil", serr)
					}
				} else {
					if _, serr := w.Stat(); !errors.Is(serr, os.ErrClosed) {
						t.Fatalf("Stat when reopen failed = %v, want os.ErrClosed", serr)
					}
					if tc.reopenMode == "mismatch" && (mismatchSpy == nil || mismatchSpy.closeCalls != 1) {
						t.Fatalf("expected swapped handle closed once, mismatchSpy=%v", mismatchSpy)
					}
				}
				if cerr := w.Close(); cerr != nil {
					t.Fatalf("Close() = %v, want nil", cerr)
				}
				got, err := os.ReadFile(outPath)
				if err != nil {
					t.Fatal(err)
				}
				if string(got) != orig {
					t.Fatalf("out.jsonl = %q, want %q", got, orig)
				}
			})
		}
	})

	t.Run("staging_sync_error_and_chmod_fallback", func(t *testing.T) {
		if !supportsStagedACLVerification() {
			t.Skip("staged replacement requires platform ACL verification")
		}
		t.Run("sync_error_cleans_temp_and_preserves_original", func(t *testing.T) {
			const orig = "preserve-on-sync-err\n"
			dir := t.TempDir()
			outPath := filepath.Join(dir, "out.jsonl")
			if err := os.WriteFile(outPath, []byte(orig), 0o600); err != nil {
				t.Fatal(err)
			}
			origFile, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			w := newDeferredTruncateFile(origFile)
			t.Cleanup(func() { _ = w.Close() })

			var tmpSpy *spyTempFile
			var stagedPath string
			origCreate := createTempOutput
			origRemove := removeStagedOutput
			t.Cleanup(func() {
				createTempOutput = origCreate
				removeStagedOutput = origRemove
			})
			createTempOutput = func(d, pattern string) (outputFile, error) {
				tf, cerr := os.CreateTemp(d, pattern)
				if cerr != nil {
					return nil, cerr
				}
				stagedPath = tf.Name()
				tmpSpy = &spyTempFile{File: tf, syncErr: errors.New("staged sync io error")}
				return tmpSpy, nil
			}
			removed := ""
			removeStagedOutput = func(p string) error {
				removed = p
				return os.Remove(p)
			}

			if _, err := w.Write([]byte("new\n")); err == nil || !strings.Contains(err.Error(), "staged sync io error") {
				t.Fatalf("Write() = %v, want staged sync io error", err)
			}
			if removed != stagedPath || tmpSpy == nil || tmpSpy.closeCalls != 1 {
				t.Fatalf("cleanup got removed=%q tmpSpy=%v, want %q and closeCalls=1", removed, tmpSpy, stagedPath)
			}
			got, err := os.ReadFile(outPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != orig {
				t.Fatalf("out.jsonl = %q, want %q", got, orig)
			}
		})

		t.Run("chmod_error_falls_back_in_place", func(t *testing.T) {
			dir := t.TempDir()
			outPath := filepath.Join(dir, "out.jsonl")
			if err := os.WriteFile(outPath, []byte("older-longer-contents\n"), 0o640); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(outPath, 0o640); err != nil {
				t.Fatal(err)
			}
			origFile, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			w := newDeferredTruncateFile(origFile)
			t.Cleanup(func() { _ = w.Close() })

			var tmpSpy *spyTempFile
			var stagedPath string
			origCreate := createTempOutput
			origRemove := removeStagedOutput
			t.Cleanup(func() {
				createTempOutput = origCreate
				removeStagedOutput = origRemove
			})
			createTempOutput = func(d, pattern string) (outputFile, error) {
				tf, cerr := os.CreateTemp(d, pattern)
				if cerr != nil {
					return nil, cerr
				}
				stagedPath = tf.Name()
				tmpSpy = &spyTempFile{File: tf, chmodErr: &os.PathError{Op: "chmod", Path: tf.Name(), Err: os.ErrPermission}}
				return tmpSpy, nil
			}
			removed := ""
			removeStagedOutput = func(p string) error {
				removed = p
				return os.Remove(p)
			}

			if _, err := w.Write([]byte("short\n")); err != nil {
				t.Fatalf("Write() = %v, want nil fallback on chmod error", err)
			}
			if removed != stagedPath || tmpSpy == nil || tmpSpy.closeCalls != 1 {
				t.Fatalf("cleanup got removed=%q tmpSpy=%v, want %q and closeCalls=1", removed, tmpSpy, stagedPath)
			}
			if err := w.Close(); err != nil {
				t.Fatalf("Close() = %v, want nil", err)
			}
			got, err := os.ReadFile(outPath)
			if err != nil {
				t.Fatal(err)
			}
			if want := "short\n"; string(got) != want {
				t.Fatalf("out.jsonl = %q, want %q", got, want)
			}
		})
	})

	t.Run("staging_prerename_identity_change_fails_closed", func(t *testing.T) {
		if !supportsStagedACLVerification() {
			t.Skip("staged replacement requires platform ACL verification")
		}
		const orig = "preexisting-before-concurrent-swap\n"
		const newer = "newer-destination-from-other-writer\n"
		const foreignTmp = "foreign-file-at-tmp-path\n"

		for _, tc := range []stagingPrerenameIdentityCase{
			{
				name:            "destination_replaced_before_rename",
				origContent:     orig,
				wantErrSubstr:   "changed identity before commit",
				wantDestContent: newer,
				wantTmpRemoved:  true,
				mutateOnOrigClose: func(t *testing.T, dir, outPath, _ string) {
					swapPath := filepath.Join(dir, "concurrent-newer.jsonl")
					if werr := os.WriteFile(swapPath, []byte(newer), 0o600); werr != nil {
						t.Errorf("WriteFile swapPath: %v", werr)
					} else if rerr := os.Rename(swapPath, outPath); rerr != nil {
						t.Errorf("Rename swapPath over outPath: %v", rerr)
					}
				},
			},
			{
				name:              "staged_temp_replaced_before_rename",
				origContent:       orig,
				foreignTmpContent: foreignTmp,
				wantErrSubstr:     "staged output",
				wantDestContent:   orig,
				wantTmpRemoved:    false,
				retryAfterSwap:    true,
				mutateOnOrigClose: func(t *testing.T, dir, _, stagedPath string) {
					swapTmp := filepath.Join(dir, "foreign-tmp.jsonl")
					if werr := os.WriteFile(swapTmp, []byte(foreignTmp), 0o600); werr != nil {
						t.Errorf("WriteFile swapTmp: %v", werr)
					} else if rerr := os.Rename(swapTmp, stagedPath); rerr != nil {
						t.Errorf("Rename swapTmp over stagedPath: %v", rerr)
					}
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				runStagingPrerenameIdentityChangeCase(t, tc)
			})
		}
	})

	t.Run("staging_prerename_destination_lstat_error_fails_closed", func(t *testing.T) {
		if !supportsStagedACLVerification() {
			t.Skip("staged replacement requires platform ACL verification")
		}
		const orig = "preexisting-before-prerename-lstat-err\n"
		dir := t.TempDir()
		outPath := filepath.Join(dir, "out.jsonl")
		if err := os.WriteFile(outPath, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}
		origFile, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		w := newDeferredTruncateFile(origFile)
		t.Cleanup(func() { _ = w.Close() })

		var stagedPath string
		var removedPath string
		renameCalled := false
		destLstatCalls := 0
		injectedErr := errors.New("prerename dest lstat io error")

		origCreate := createTempOutput
		origLstat := lstatOutputFile
		origRemove := removeStagedOutput
		origRename := renameStagedOutput
		t.Cleanup(func() {
			createTempOutput = origCreate
			lstatOutputFile = origLstat
			removeStagedOutput = origRemove
			renameStagedOutput = origRename
		})

		createTempOutput = func(d, pattern string) (outputFile, error) {
			tf, cerr := os.CreateTemp(d, pattern)
			if cerr != nil {
				return nil, cerr
			}
			stagedPath = tf.Name()
			return tf, nil
		}
		lstatOutputFile = func(name string) (os.FileInfo, error) {
			if name == outPath {
				destLstatCalls++
				if destLstatCalls == 2 {
					return nil, injectedErr
				}
			}
			return origLstat(name)
		}
		removeStagedOutput = func(p string) error {
			removedPath = p
			return os.Remove(p)
		}
		renameStagedOutput = func(oldPath, newPath string) error {
			renameCalled = true
			return os.Rename(oldPath, newPath)
		}

		sink := quarantinereplay.NewJSONWriterSink(w)
		err = sink.ExportTraces(t.Context(), makeTraces("prerename-lstat-err"))
		if !errors.Is(err, injectedErr) || !strings.Contains(err.Error(), "verifying output") {
			t.Fatalf("ExportTraces() = %v, want verifying output error wrapping %v", err, injectedErr)
		}
		if strings.Contains(err.Error(), "rollback") {
			t.Fatalf("ExportTraces() = %v, unexpected rollback error", err)
		}
		if destLstatCalls != 2 {
			t.Fatalf("destLstatCalls = %d, want 2", destLstatCalls)
		}
		if renameCalled {
			t.Fatal("renameStagedOutput called despite pre-rename destination Lstat error")
		}
		if removedPath != stagedPath {
			t.Fatalf("removedPath = %q, want %q", removedPath, stagedPath)
		}
		if _, serr := os.Stat(stagedPath); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("staged temp %q still exists: %v", stagedPath, serr)
		}
		if cerr := w.Close(); cerr != nil {
			t.Fatalf("Close() = %v, want nil", cerr)
		}
		got, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != orig {
			t.Fatalf("out.jsonl = %q, want %q", got, orig)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), ".bq-replay-tmp-") {
				t.Fatalf("leftover staging temp file %q", entry.Name())
			}
		}
	})

	t.Run("staging_prerename_transient_tmp_lstat_error_still_cleans_verified_temp", func(t *testing.T) {
		if !supportsStagedACLVerification() {
			t.Skip("staged replacement requires platform ACL verification")
		}
		const orig = "preexisting-before-transient-tmp-lstat-err\n"
		dir := t.TempDir()
		outPath := filepath.Join(dir, "out.jsonl")
		if err := os.WriteFile(outPath, []byte(orig), 0o600); err != nil {
			t.Fatal(err)
		}
		origFile, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		w := newDeferredTruncateFile(origFile)
		t.Cleanup(func() { _ = w.Close() })

		var stagedPath string
		var removedPath string
		renameCalled := false
		afterOrigClosed := false
		injectedOnce := false
		injectedErr := errors.New("transient prerename tmp lstat io error")

		origCreate := createTempOutput
		origClose := closeOutputFile
		origLstat := lstatOutputFile
		origRemove := removeStagedOutput
		origRename := renameStagedOutput
		t.Cleanup(func() {
			createTempOutput = origCreate
			closeOutputFile = origClose
			lstatOutputFile = origLstat
			removeStagedOutput = origRemove
			renameStagedOutput = origRename
		})

		createTempOutput = func(d, pattern string) (outputFile, error) {
			tf, cerr := os.CreateTemp(d, pattern)
			if cerr != nil {
				return nil, cerr
			}
			stagedPath = tf.Name()
			return tf, nil
		}
		closeOutputFile = func(f outputFile) error {
			cerr := origClose(f)
			if f == origFile {
				afterOrigClosed = true
			}
			return cerr
		}
		lstatOutputFile = func(name string) (os.FileInfo, error) {
			if afterOrigClosed && name == stagedPath && !injectedOnce {
				injectedOnce = true
				return nil, injectedErr
			}
			return origLstat(name)
		}
		removeStagedOutput = func(p string) error {
			removedPath = p
			return os.Remove(p)
		}
		renameStagedOutput = func(oldPath, newPath string) error {
			renameCalled = true
			return os.Rename(oldPath, newPath)
		}

		sink := quarantinereplay.NewJSONWriterSink(w)
		err = sink.ExportTraces(t.Context(), makeTraces("transient-tmp-lstat-err"))
		if !errors.Is(err, injectedErr) || !strings.Contains(err.Error(), "verifying staged output") {
			t.Fatalf("ExportTraces() = %v, want verifying staged output error wrapping %v", err, injectedErr)
		}
		if renameCalled {
			t.Fatal("renameStagedOutput called despite pre-rename staged temp Lstat error")
		}
		if removedPath != stagedPath {
			t.Fatalf("removedPath = %q, want %q cleaned up after transient Lstat failure", removedPath, stagedPath)
		}
		if _, serr := os.Stat(stagedPath); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("staged temp %q still exists: %v", stagedPath, serr)
		}
		gotAfterFail, err := os.ReadFile(outPath)
		if err != nil || string(gotAfterFail) != orig {
			t.Fatalf("out.jsonl after transient tmp Lstat error = %q (%v), want %q", gotAfterFail, err, orig)
		}

		if rerr := sink.ExportTraces(t.Context(), makeTraces("retry-after-transient-tmp-lstat")); rerr != nil {
			t.Fatalf("second ExportTraces() retry = %v, want nil", rerr)
		}
		if !renameCalled {
			t.Fatal("expected staged rename on retry after transient tmp Lstat error")
		}
		if cerr := w.Close(); cerr != nil {
			t.Fatalf("Close() = %v, want nil", cerr)
		}
		gotAfterRetry, err := os.ReadFile(outPath)
		if err != nil || !strings.Contains(string(gotAfterRetry), "retry-after-transient-tmp-lstat") {
			t.Fatalf("out.jsonl after retry = %q (%v), want retry-after-transient-tmp-lstat", gotAfterRetry, err)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			if strings.HasPrefix(entry.Name(), ".bq-replay-tmp-") {
				t.Fatalf("leftover staging temp file %q", entry.Name())
			}
		}
	})

	t.Run("staging_reopen_or_seek_after_commit_failure_reports_without_rollback", func(t *testing.T) {
		if !supportsStagedACLVerification() {
			t.Skip("staged replacement requires platform ACL verification")
		}
		for _, tc := range []struct {
			name    string
			mode    string // "reopen_fail", "identity_mismatch", "seek_fail"
			wantErr string
		}{
			{name: "reopen_fails", mode: "reopen_fail", wantErr: "reopen committed fail"},
			{name: "reopen_identity_mismatch", mode: "identity_mismatch", wantErr: "changed identity while reopening"},
			{name: "seek_fails", mode: "seek_fail", wantErr: "seek committed fail"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				dir := t.TempDir()
				outPath := filepath.Join(dir, "out.jsonl")
				if err := os.WriteFile(outPath, []byte("old\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				otherPath := filepath.Join(dir, "other.jsonl")
				if err := os.WriteFile(otherPath, []byte("other\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				origFile, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE, 0o600)
				if err != nil {
					t.Fatal(err)
				}
				w := newDeferredTruncateFile(origFile)
				t.Cleanup(func() { _ = w.Close() })

				origReopen := reopenOutputFile
				t.Cleanup(func() { reopenOutputFile = origReopen })
				var closeSpy *spyTempFile
				reopenOutputFile = func(p string) (outputFile, error) {
					switch tc.mode {
					case "identity_mismatch":
						sf, serr := os.OpenFile(otherPath, os.O_WRONLY, 0)
						if serr != nil {
							return nil, serr
						}
						closeSpy = &spyTempFile{File: sf}
						return closeSpy, nil
					case "seek_fail":
						sf, serr := os.OpenFile(p, os.O_WRONLY, 0)
						if serr != nil {
							return nil, serr
						}
						closeSpy = &spyTempFile{File: sf, seekErr: errors.New("seek committed fail")}
						return closeSpy, nil
					default:
						return nil, errors.New("reopen committed fail")
					}
				}

				sink := quarantinereplay.NewJSONWriterSink(w)
				err = sink.ExportTraces(t.Context(), makeTraces("commit-reopen"))
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("ExportTraces() = %v, want %q", err, tc.wantErr)
				}
				if strings.Contains(err.Error(), "rollback") {
					t.Fatalf("ExportTraces() = %v, unexpected rollback error", err)
				}
				if (tc.mode == "identity_mismatch" || tc.mode == "seek_fail") && (closeSpy == nil || closeSpy.closeCalls != 1) {
					t.Fatalf("expected reopened handle closed once, closeSpy=%v", closeSpy)
				}
				if cerr := w.Close(); cerr != nil {
					t.Fatalf("Close() = %v, want nil", cerr)
				}
			})
		}
	})

	t.Run("staging_create_temp_error_and_samefile_mismatch_fall_back_in_place", func(t *testing.T) {
		t.Run("create_temp_error", func(t *testing.T) {
			dir := t.TempDir()
			outPath := filepath.Join(dir, "out.jsonl")
			if err := os.WriteFile(outPath, []byte("older-much-longer-contents\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			origFile, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			w := newDeferredTruncateFile(origFile)
			t.Cleanup(func() { _ = w.Close() })

			origCreate := createTempOutput
			t.Cleanup(func() { createTempOutput = origCreate })
			createTempOutput = func(string, string) (outputFile, error) {
				return nil, errors.New("create temp unavailable")
			}

			if _, err := w.Write([]byte("short\n")); err != nil {
				t.Fatalf("Write() = %v, want nil fallback", err)
			}
			if err := w.Close(); err != nil {
				t.Fatalf("Close() = %v, want nil", err)
			}
			got, err := os.ReadFile(outPath)
			if err != nil {
				t.Fatal(err)
			}
			if want := "short\n"; string(got) != want {
				t.Fatalf("out.jsonl = %q, want %q", got, want)
			}
		})

		t.Run("samefile_mismatch_skips_staging", func(t *testing.T) {
			dir := t.TempDir()
			outPath := filepath.Join(dir, "out.jsonl")
			if err := os.WriteFile(outPath, []byte("old-1\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			origFile, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			w := newDeferredTruncateFile(origFile)
			t.Cleanup(func() { _ = w.Close() })

			// Point w.name at a distinct existing file so os.SameFile(fi, lfi)
			// is false without removing an open handle (portable on Windows).
			otherPath := filepath.Join(dir, "other.jsonl")
			const untouched = "other-file-must-stay\n"
			if err := os.WriteFile(otherPath, []byte(untouched), 0o600); err != nil {
				t.Fatal(err)
			}
			w.name = otherPath

			origCreate := createTempOutput
			t.Cleanup(func() { createTempOutput = origCreate })
			createCalled := false
			createTempOutput = func(d, pattern string) (outputFile, error) {
				createCalled = true
				return os.CreateTemp(d, pattern)
			}

			if _, err := w.Write([]byte("to-orig-fd\n")); err != nil {
				t.Fatalf("Write() = %v, want nil", err)
			}
			if err := w.Close(); err != nil {
				t.Fatalf("Close() = %v, want nil", err)
			}
			if createCalled {
				t.Fatal("createTempOutput called despite os.SameFile mismatch")
			}
			gotOther, err := os.ReadFile(otherPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(gotOther) != untouched {
				t.Fatalf("other file = %q, want %q", gotOther, untouched)
			}
			gotOrig, err := os.ReadFile(outPath)
			if err != nil {
				t.Fatal(err)
			}
			if want := "to-orig-fd\n"; string(gotOrig) != want {
				t.Fatalf("out.jsonl = %q, want %q", gotOrig, want)
			}
		})
		t.Run("empty_target_file_skips_staging", func(t *testing.T) {
			dir := t.TempDir()
			outPath := filepath.Join(dir, "empty.jsonl")
			if err := os.WriteFile(outPath, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			origFile, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			w := newDeferredTruncateFile(origFile)
			t.Cleanup(func() { _ = w.Close() })

			origCreate := createTempOutput
			t.Cleanup(func() { createTempOutput = origCreate })
			createCalled := false
			createTempOutput = func(d, pattern string) (outputFile, error) {
				createCalled = true
				return os.CreateTemp(d, pattern)
			}

			if _, err := w.Write([]byte("line1\n")); err != nil {
				t.Fatalf("Write() = %v, want nil", err)
			}
			if err := w.Close(); err != nil {
				t.Fatalf("Close() = %v, want nil", err)
			}
			if createCalled {
				t.Fatal("createTempOutput called on empty target file")
			}
			got, err := os.ReadFile(outPath)
			if err != nil {
				t.Fatal(err)
			}
			if want := "line1\n"; string(got) != want {
				t.Fatalf("empty.jsonl = %q, want %q", got, want)
			}
		})

		t.Run("unconfirmable_acl_platform_falls_back_in_place_without_staging", func(t *testing.T) {
			if supportsStagedACLVerification() {
				t.Skip("platform supports ACL parity verification")
			}
			dir := t.TempDir()
			outPath := filepath.Join(dir, "out.jsonl")
			if err := os.WriteFile(outPath, []byte("preexisting-content\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			origFile, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			w := newDeferredTruncateFile(origFile)
			t.Cleanup(func() { _ = w.Close() })

			origCreate := createTempOutput
			t.Cleanup(func() { createTempOutput = origCreate })
			createCalled := false
			createTempOutput = func(d, pattern string) (outputFile, error) {
				createCalled = true
				return os.CreateTemp(d, pattern)
			}

			if _, err := w.Write([]byte("in-place\n")); err != nil {
				t.Fatalf("Write() = %v, want nil", err)
			}
			if err := w.Close(); err != nil {
				t.Fatalf("Close() = %v, want nil", err)
			}
			if createCalled {
				t.Fatal("createTempOutput called on platform without ACL verification")
			}
			got, err := os.ReadFile(outPath)
			if err != nil {
				t.Fatal(err)
			}
			if want := "in-place\n"; string(got) != want {
				t.Fatalf("out.jsonl = %q, want %q", got, want)
			}
		})
	})
}

type spyTempFile struct {
	*os.File
	chmodErr   error
	writeErr   error
	writeShort int
	syncErr    error
	closeErr   error
	seekErr    error
	chmodCalls int
	writeCalls int
	syncCalls  int
	closeCalls int
}

func (f *spyTempFile) Chmod(mode fs.FileMode) error {
	f.chmodCalls++
	if f.chmodErr != nil {
		return f.chmodErr
	}
	return f.File.Chmod(mode)
}

func (f *spyTempFile) Write(p []byte) (int, error) {
	f.writeCalls++
	if f.writeErr != nil {
		toWrite := p
		if f.writeShort > 0 && f.writeShort < len(p) {
			toWrite = p[:f.writeShort]
		}
		n, _ := f.File.Write(toWrite)
		return n, f.writeErr
	}
	return f.File.Write(p)
}

func (f *spyTempFile) Sync() error {
	f.syncCalls++
	if f.syncErr != nil {
		return f.syncErr
	}
	return f.File.Sync()
}

func (f *spyTempFile) Seek(offset int64, whence int) (int64, error) {
	if f.seekErr != nil {
		return 0, f.seekErr
	}
	return f.File.Seek(offset, whence)
}

func (f *spyTempFile) Close() error {
	f.closeCalls++
	err := f.File.Close()
	if f.closeErr != nil {
		return f.closeErr
	}
	return err
}

type cliRoundTripFunc func(*http.Request) (*http.Response, error)

func (f cliRoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestCLIGCSFetcherLimitAndTimeoutFlags(t *testing.T) {
	// Keep CLI tests independent of any universe-domain override in the
	// caller's shell environment.
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

	marshalSpan := func(t *testing.T, name string) string {
		t.Helper()
		td := ptrace.NewTraces()
		sp := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		sp.SetName(name)
		sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
		sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 8})
		raw, err := (&ptrace.JSONMarshaler{}).MarshalTraces(td)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}

	t.Run("help usage prints single default for GCS fetcher flags", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-help"}, strings.NewReader(""), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("-help exit code = %d, want 0 (stderr=%q)", code, stderr.String())
		}
		helpText := stderr.String()
		for _, tc := range []struct {
			flagName    string
			wantDefault string
		}{
			{flagName: "-gcs-max-object-bytes", wantDefault: "(default 67108864)"},
			{flagName: "-gcs-fetch-timeout", wantDefault: "(default 1m0s)"},
		} {
			idx := strings.Index(helpText, "  "+tc.flagName)
			if idx < 0 {
				t.Fatalf("-help output missing %q:\n%s", tc.flagName, helpText)
			}
			// Extract this flag's two-line usage stanza (stops at next "  -" flag header).
			rest := helpText[idx+len("  "+tc.flagName):]
			if next := strings.Index(rest, "\n  -"); next >= 0 {
				rest = rest[:next]
			}
			stanza := "  " + tc.flagName + rest
			if !strings.Contains(stanza, tc.wantDefault) {
				t.Errorf("%s help stanza = %q, want %q", tc.flagName, stanza, tc.wantDefault)
			}
			if got := strings.Count(stanza, "(default "); got != 1 {
				t.Errorf("%s help stanza has %d '(default ' occurrences, want 1:\n%s", tc.flagName, got, stanza)
			}
		}
	})

	t.Run("default -fetch-gcs limits apply 64 MiB cap and 60s timeout when flags are omitted", func(t *testing.T) {
		spanPayload := marshalSpan(t, "cli-default-cap-span")
		const wantDefaultMaxBytes = int64(64 * 1024 * 1024)
		const wantDefaultTimeout = 60 * time.Second

		var (
			mu                  sync.Mutex
			observedHasDeadline bool
			observedRemaining   time.Duration
		)
		hc := &http.Client{
			Transport: cliRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				if dl, ok := r.Context().Deadline(); ok {
					mu.Lock()
					observedHasDeadline = true
					observedRemaining = time.Until(dl)
					mu.Unlock()
				}
				switch r.URL.Path {
				case "/storage/v1/b/q-bkt/o/exact-64m.json":
					return &http.Response{
						StatusCode:    http.StatusOK,
						Status:        "200 OK",
						Header:        http.Header{"Content-Length": []string{strconv.FormatInt(wantDefaultMaxBytes, 10)}},
						ContentLength: wantDefaultMaxBytes,
						Body:          io.NopCloser(strings.NewReader(spanPayload)),
						Request:       r,
					}, nil
				case "/storage/v1/b/q-bkt/o/over-64m.json":
					return &http.Response{
						StatusCode:    http.StatusOK,
						Status:        "200 OK",
						Header:        http.Header{"Content-Length": []string{strconv.FormatInt(wantDefaultMaxBytes+1, 10)}},
						ContentLength: wantDefaultMaxBytes + 1,
						Body:          io.NopCloser(strings.NewReader(spanPayload)),
						Request:       r,
					}, nil
				default:
					return &http.Response{
						StatusCode: http.StatusNotFound,
						Status:     "404 Not Found",
						Header:     make(http.Header),
						Body:       io.NopCloser(strings.NewReader("not found")),
						Request:    r,
					}, nil
				}
			}),
		}

		origStorageOpts := storageClientOptions
		storageClientOptions = func() []option.ClientOption {
			return []option.ClientOption{
				option.WithHTTPClient(hc),
				option.WithEndpoint("http://127.0.0.1:1"),
			}
		}
		t.Cleanup(func() { storageClientOptions = origStorageOpts })

		tmpDir := t.TempDir()
		exactPath := filepath.Join(tmpDir, "exact.json")
		rawExact, err := json.Marshal([]quarantinereplay.Record{{
			IngestTime: "2026-10-11T12:00:00Z",
			Signal:     "spans",
			PayloadRef: &quarantinereplay.ObjectRef{URI: "gs://q-bkt/exact-64m.json"},
		}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(exactPath, rawExact, 0o600); err != nil {
			t.Fatal(err)
		}

		var stdout1, stderr1 bytes.Buffer
		code1 := run([]string{"-input=" + exactPath, "-fetch-gcs"}, strings.NewReader(""), &stdout1, &stderr1)
		if code1 != 0 {
			t.Fatalf("exact 64 MiB default run exit = %d, want 0 (stderr=%q)", code1, stderr1.String())
		}
		if !strings.Contains(stdout1.String(), "cli-default-cap-span") {
			t.Errorf("exact 64 MiB default run stdout missing span: %s", stdout1.String())
		}
		mu.Lock()
		hasDeadline := observedHasDeadline
		remaining := observedRemaining
		mu.Unlock()
		if !hasDeadline {
			t.Fatal("default -fetch-gcs request context missing deadline")
		}
		if remaining < wantDefaultTimeout-5*time.Second || remaining > wantDefaultTimeout+time.Second {
			t.Fatalf("default -fetch-gcs request timeout remaining = %v, want near %v", remaining, wantDefaultTimeout)
		}

		overPath := filepath.Join(tmpDir, "over.json")
		rawOver, err := json.Marshal([]quarantinereplay.Record{{
			IngestTime: "2026-10-11T12:00:01Z",
			Signal:     "spans",
			PayloadRef: &quarantinereplay.ObjectRef{URI: "gs://q-bkt/over-64m.json"},
		}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(overPath, rawOver, 0o600); err != nil {
			t.Fatal(err)
		}

		var stdout2, stderr2 bytes.Buffer
		code2 := run([]string{"-input=" + overPath, "-fetch-gcs"}, strings.NewReader(""), &stdout2, &stderr2)
		if code2 != 1 {
			t.Fatalf("over 64 MiB default run exit = %d, want 1 (stderr=%q)", code2, stderr2.String())
		}
		for _, want := range []string{"gs://q-bkt/over-64m.json", strconv.FormatInt(wantDefaultMaxBytes, 10), "-gcs-max-object-bytes"} {
			if !strings.Contains(stderr2.String(), want) {
				t.Errorf("over 64 MiB default run stderr = %q, want substring %q", stderr2.String(), want)
			}
		}
	})

	t.Run("flag validation rejects missing -fetch-gcs and out-of-range values with exit 2", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			args []string
			want string
		}{
			{
				name: "max_bytes_without_fetch_gcs",
				args: []string{"-dry-run", "-gcs-max-object-bytes=1024"},
				want: "-gcs-max-object-bytes needs -fetch-gcs",
			},
			{
				name: "fetch_timeout_without_fetch_gcs",
				args: []string{"-dry-run", "-gcs-fetch-timeout=5s"},
				want: "-gcs-fetch-timeout needs -fetch-gcs",
			},
			{
				name: "max_bytes_zero",
				args: []string{"-dry-run", "-fetch-gcs", "-gcs-max-object-bytes=0"},
				want: "invalid -gcs-max-object-bytes",
			},
			{
				name: "max_bytes_negative",
				args: []string{"-dry-run", "-fetch-gcs", "-gcs-max-object-bytes=-1"},
				want: "invalid -gcs-max-object-bytes",
			},
			{
				name: "max_bytes_max_int64",
				args: []string{"-dry-run", "-fetch-gcs", "-gcs-max-object-bytes=" + strconv.FormatInt(math.MaxInt64, 10)},
				want: "invalid -gcs-max-object-bytes",
			},
			{
				name: "fetch_timeout_zero",
				args: []string{"-dry-run", "-fetch-gcs", "-gcs-fetch-timeout=0s"},
				want: "invalid -gcs-fetch-timeout",
			},
			{
				name: "fetch_timeout_negative",
				args: []string{"-dry-run", "-fetch-gcs", "-gcs-fetch-timeout=-1s"},
				want: "invalid -gcs-fetch-timeout",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var stdout, stderr bytes.Buffer
				code := run(tc.args, strings.NewReader(""), &stdout, &stderr)
				if code != 2 {
					t.Fatalf("args=%v: exit code = %d, want 2 (stderr=%q)", tc.args, code, stderr.String())
				}
				if !strings.Contains(stderr.String(), tc.want) {
					t.Errorf("args=%v: stderr = %q, want substring %q", tc.args, stderr.String(), tc.want)
				}
			})
		}
	})

	t.Run("-gcs-max-object-bytes bounds fetches and recovers via -checkpoint-file when raised", func(t *testing.T) {
		largeName := "cli-large-span-" + strings.Repeat("a", 1024)
		largePayload := marshalSpan(t, largeName)
		smallPayload := marshalSpan(t, "cli-small-span")
		smallCap := len(smallPayload) + 64
		if len(largePayload) <= smallCap {
			t.Fatalf("test setup: largePayload (%d) must exceed smallCap (%d)", len(largePayload), smallCap)
		}

		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"replay-token","token_type":"Bearer","expires_in":3600}`)
		}))
		defer tokenSrv.Close()
		credFile := writeReplayExtCreds(t, tokenSrv.URL, "")

		gcsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/storage/v1/b/q-bkt/o/large.json":
				w.Header().Set("Content-Length", strconv.Itoa(len(largePayload)))
				_, _ = io.WriteString(w, largePayload)
			case "/storage/v1/b/q-bkt/o/small.json":
				w.Header().Set("Content-Length", strconv.Itoa(len(smallPayload)))
				_, _ = io.WriteString(w, smallPayload)
			default:
				http.Error(w, "not found", http.StatusNotFound)
			}
		}))
		defer gcsSrv.Close()

		tmpDir := t.TempDir()
		inPath := filepath.Join(tmpDir, "in.json")
		outPath := filepath.Join(tmpDir, "out.jsonl")
		ckptPath := filepath.Join(tmpDir, "replay.ckpt")
		records := []quarantinereplay.Record{
			{
				IngestTime: "2026-10-11T12:00:00Z",
				Signal:     "spans",
				PayloadRef: &quarantinereplay.ObjectRef{URI: "gs://q-bkt/large.json"},
			},
			{
				IngestTime: "2026-10-11T12:00:01Z",
				Signal:     "spans",
				PayloadRef: &quarantinereplay.ObjectRef{URI: "gs://q-bkt/small.json"},
			},
		}
		rawRecords, err := json.Marshal(records)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(inPath, rawRecords, 0o600); err != nil {
			t.Fatal(err)
		}

		// Run 1: small cap fails non-permanently without advancing checkpoint.
		var stdout1, stderr1 bytes.Buffer
		code1 := run([]string{
			"-input=" + inPath,
			"-output=" + outPath,
			"-checkpoint-file=" + ckptPath,
			"-fetch-gcs",
			"-gcs-max-object-bytes=" + strconv.Itoa(smallCap),
			"-credentials-file=" + credFile,
			"-storage-endpoint=" + gcsSrv.URL,
		}, strings.NewReader(""), &stdout1, &stderr1)
		if code1 != 1 {
			t.Fatalf("run 1 exit = %d, want 1 (stderr=%q)", code1, stderr1.String())
		}
		for _, want := range []string{"gs://q-bkt/large.json", "-gcs-max-object-bytes"} {
			if !strings.Contains(stderr1.String(), want) {
				t.Errorf("run 1 stderr = %q, want substring %q", stderr1.String(), want)
			}
		}

		// Run 2: raising -gcs-max-object-bytes replays both records cleanly.
		var stdout2, stderr2 bytes.Buffer
		code2 := run([]string{
			"-input=" + inPath,
			"-output=" + outPath,
			"-checkpoint-file=" + ckptPath,
			"-fetch-gcs",
			"-gcs-max-object-bytes=" + strconv.Itoa(len(largePayload)),
			"-credentials-file=" + credFile,
			"-storage-endpoint=" + gcsSrv.URL,
		}, strings.NewReader(""), &stdout2, &stderr2)
		if code2 != 0 {
			t.Fatalf("run 2 exit = %d, want 0 (stderr=%q)", code2, stderr2.String())
		}
		outBytes, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(outBytes), largeName) || !strings.Contains(string(outBytes), "cli-small-span") {
			t.Errorf("run 2 output missing recovered spans: %s", string(outBytes))
		}
	})

	t.Run("-gcs-fetch-timeout enforces per-object timeout and succeeds when raised", func(t *testing.T) {
		slowPayload := marshalSpan(t, "cli-slow-span")
		split := len(slowPayload) / 2

		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"replay-token","token_type":"Bearer","expires_in":3600}`)
		}))
		defer tokenSrv.Close()
		credFile := writeReplayExtCreds(t, tokenSrv.URL, "")

		gcsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/storage/v1/b/q-bkt/o/slow.json" {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, slowPayload[:split])
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
			timer := time.NewTimer(180 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-r.Context().Done():
				return
			case <-timer.C:
			}
			_, _ = io.WriteString(w, slowPayload[split:])
		}))
		defer gcsSrv.Close()

		tmpDir := t.TempDir()
		inPath := filepath.Join(tmpDir, "slow.json")
		rawRecords, err := json.Marshal([]quarantinereplay.Record{{
			IngestTime: "2026-10-11T12:00:00Z",
			Signal:     "spans",
			PayloadRef: &quarantinereplay.ObjectRef{URI: "gs://q-bkt/slow.json"},
		}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(inPath, rawRecords, 0o600); err != nil {
			t.Fatal(err)
		}

		var stdout1, stderr1 bytes.Buffer
		code1 := run([]string{
			"-input=" + inPath,
			"-fetch-gcs",
			"-gcs-fetch-timeout=60ms",
			"-credentials-file=" + credFile,
			"-storage-endpoint=" + gcsSrv.URL,
		}, strings.NewReader(""), &stdout1, &stderr1)
		if code1 != 1 {
			t.Fatalf("short timeout run exit = %d, want 1 (stderr=%q)", code1, stderr1.String())
		}
		for _, want := range []string{"gs://q-bkt/slow.json", "60ms", "-gcs-fetch-timeout"} {
			if !strings.Contains(stderr1.String(), want) {
				t.Errorf("short timeout stderr = %q, want substring %q", stderr1.String(), want)
			}
		}

		var stdout2, stderr2 bytes.Buffer
		code2 := run([]string{
			"-input=" + inPath,
			"-fetch-gcs",
			"-gcs-fetch-timeout=2s",
			"-credentials-file=" + credFile,
			"-storage-endpoint=" + gcsSrv.URL,
		}, strings.NewReader(""), &stdout2, &stderr2)
		if code2 != 0 {
			t.Fatalf("raised timeout run exit = %d, want 0 (stderr=%q)", code2, stderr2.String())
		}
		if !strings.Contains(stdout2.String(), "cli-slow-span") {
			t.Errorf("raised timeout stdout missing cli-slow-span: %s", stdout2.String())
		}
	})
}

func TestCLICheckpointFlagHelpDocumentsConstraints(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run([]string{"-help"}, strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("-help exit code = %d, want 0 (stderr=%q)", code, stderr.String())
	}
	helpText := stderr.String()
	const flagHeader = "  -checkpoint-file"
	idx := strings.Index(helpText, flagHeader)
	if idx < 0 {
		t.Fatalf("-help output missing %q:\n%s", flagHeader, helpText)
	}
	rest := helpText[idx+len(flagHeader):]
	if next := strings.Index(rest, "\n  -"); next >= 0 {
		rest = rest[:next]
	}
	stanza := flagHeader + rest
	for _, want := range []string{"regular files", "64 MiB", "symlinks", "directories", "FIFOs"} {
		if !strings.Contains(stanza, want) {
			t.Errorf("-checkpoint-file help stanza missing %q:\n%s", want, stanza)
		}
	}
}

type mode0200ProbeTB interface {
	Helper()
	Skipf(format string, args ...any)
	Fatalf(format string, args ...any)
}

// requireMode0200Unreadable skips when a mode 0200 file remains readable (e.g. CAP_DAC_OVERRIDE) and fails on non-fs.ErrPermission errors.
func requireMode0200Unreadable(t *testing.T, path string) {
	t.Helper()
	checkMode0200Unreadable(t, path, os.ReadFile)
}

func checkMode0200Unreadable(tb mode0200ProbeTB, path string, readFile func(string) ([]byte, error)) {
	tb.Helper()
	_, readErr := readFile(path)
	if readErr == nil {
		tb.Skipf("filesystem/process permits reading mode 0200 file %q; cannot exercise unreadable-output resume path", path)
		return
	}
	if !errors.Is(readErr, fs.ErrPermission) {
		tb.Fatalf("precondition ReadFile(0200 %q) = %v, want fs.ErrPermission", path, readErr)
		return
	}
}

type mode0200ProbeStop struct{}

type mode0200ProbeRecorder struct {
	helperCalls int
	skips       []string
	fatals      []string
}

func (r *mode0200ProbeRecorder) Helper() {
	r.helperCalls++
}

func (r *mode0200ProbeRecorder) Skipf(format string, args ...any) {
	r.skips = append(r.skips, fmt.Sprintf(format, args...))
	panic(mode0200ProbeStop{})
}

func (r *mode0200ProbeRecorder) Fatalf(format string, args ...any) {
	r.fatals = append(r.fatals, fmt.Sprintf(format, args...))
	panic(mode0200ProbeStop{})
}

func runMode0200Probe(rec *mode0200ProbeRecorder, path string, readFile func(string) ([]byte, error)) (stopped bool) {
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(mode0200ProbeStop); ok {
				stopped = true
				return
			}
			panic(r)
		}
	}()
	checkMode0200Unreadable(rec, path, readFile)
	return false
}

func TestCheckMode0200Unreadable(t *testing.T) {
	const probePath = `/tmp/mode 0200 "quoted"/out.ndjson`
	quotedPath := fmt.Sprintf("%q", probePath)

	cases := []struct {
		name            string
		readErr         error
		wantStopped     bool
		wantSkipSubstrs []string
		wantFatalSubstr []string
	}{
		{
			name:        "nil_err_skips",
			readErr:     nil,
			wantStopped: true,
			wantSkipSubstrs: []string{
				"mode 0200",
				quotedPath,
			},
		},
		{
			name:        "direct_err_permission_passes",
			readErr:     fs.ErrPermission,
			wantStopped: false,
		},
		{
			name:        "wrapped_err_permission_passes",
			readErr:     fmt.Errorf("open: %w", fs.ErrPermission),
			wantStopped: false,
		},
		{
			name:        "unexpected_err_fatals",
			readErr:     fs.ErrNotExist,
			wantStopped: true,
			wantFatalSubstr: []string{
				quotedPath,
				fs.ErrNotExist.Error(),
				"fs.ErrPermission",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := &mode0200ProbeRecorder{}
			var gotPath string
			stopped := runMode0200Probe(rec, probePath, func(p string) ([]byte, error) {
				gotPath = p
				if tc.readErr == nil {
					return []byte("readable"), nil
				}
				return nil, tc.readErr
			})

			if gotPath != probePath {
				t.Fatalf("readFile path = %q, want %q", gotPath, probePath)
			}
			if rec.helperCalls == 0 {
				t.Fatalf("Helper() was not called")
			}
			if stopped != tc.wantStopped {
				t.Fatalf("stopped = %v, want %v (skips=%q fatals=%q)", stopped, tc.wantStopped, rec.skips, rec.fatals)
			}

			wantSkips := 0
			if len(tc.wantSkipSubstrs) > 0 {
				wantSkips = 1
			}
			if len(rec.skips) != wantSkips {
				t.Fatalf("skip count = %d (%q), want %d", len(rec.skips), rec.skips, wantSkips)
			}
			for _, sub := range tc.wantSkipSubstrs {
				if !strings.Contains(rec.skips[0], sub) {
					t.Errorf("skip message %q missing substring %q", rec.skips[0], sub)
				}
			}

			wantFatals := 0
			if len(tc.wantFatalSubstr) > 0 {
				wantFatals = 1
			}
			if len(rec.fatals) != wantFatals {
				t.Fatalf("fatal count = %d (%q), want %d", len(rec.fatals), rec.fatals, wantFatals)
			}
			for _, sub := range tc.wantFatalSubstr {
				if !strings.Contains(rec.fatals[0], sub) {
					t.Errorf("fatal message %q missing substring %q", rec.fatals[0], sub)
				}
			}
		})
	}
}

func TestInvertedSinceUntilPreservesOutputAndBoundary(t *testing.T) {
	tmpDir := t.TempDir()
	inPath := filepath.Join(tmpDir, "in.jsonl")
	raw := spanPayload(t, "window-span")
	input := `{"ingest_time":"2026-10-11T10:00:00Z","signal":"spans","error_code":"ROW_ERROR","raw_payload":` + strconvQuote(raw) + "}\n" +
		`{"ingest_time":"2026-10-11T10:00:01Z","signal":"spans","error_code":"ROW_ERROR","raw_payload":` + strconvQuote(raw) + "}\n"
	if err := os.WriteFile(inPath, []byte(input), 0o600); err != nil {
		t.Fatal(err)
	}

	const sentinel = "{\"keep\":true}\n"

	for _, tc := range []struct {
		name  string
		since string
		until string
	}{
		{name: "same_tz_inverted", since: "2026-10-11T12:00:00Z", until: "2026-10-11T11:00:00Z"},
		{name: "cross_tz_inverted", since: "2026-10-11T12:00:01Z", until: "2026-10-11T14:00:00+02:00"},
	} {
		t.Run("file_mode/"+tc.name, func(t *testing.T) {
			outPath := filepath.Join(tmpDir, tc.name+".jsonl")
			if err := os.WriteFile(outPath, []byte(sentinel), 0o600); err != nil {
				t.Fatal(err)
			}
			var stdout, stderr bytes.Buffer
			code := run([]string{
				"-input", inPath,
				"-output", outPath,
				"-since", tc.since,
				"-until", tc.until,
			}, strings.NewReader(""), &stdout, &stderr)
			if code != 2 {
				t.Fatalf("run() = %d, want 2 (stdout=%q stderr=%q)", code, stdout.String(), stderr.String())
			}
			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty", stdout.String())
			}
			if !strings.Contains(stderr.String(), "since") || !strings.Contains(stderr.String(), "until") {
				t.Errorf("stderr = %q, want time window error mentioning since and until", stderr.String())
			}
			got, err := os.ReadFile(outPath)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != sentinel {
				t.Fatalf("existing -output mutated to %q, want preserved %q", string(got), sentinel)
			}
		})
	}

	t.Run("bq_mode_inverted_exits_2_and_preserves_output", func(t *testing.T) {
		outPath := filepath.Join(tmpDir, "bq-keep.jsonl")
		if err := os.WriteFile(outPath, []byte(sentinel), 0o600); err != nil {
			t.Fatal(err)
		}
		var (
			mu      sync.Mutex
			bqCalls int
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			mu.Lock()
			bqCalls++
			mu.Unlock()
			http.Error(w, "unexpected request", http.StatusInternalServerError)
		}))
		defer srv.Close()

		var stdout, stderr bytes.Buffer
		code := run([]string{
			"-bq-project", "p",
			"-bq-dataset", "d",
			"-bigquery-endpoint", srv.URL,
			"-output", outPath,
			"-since", "2026-10-11T12:00:00Z",
			"-until", "2026-10-11T11:00:00Z",
		}, strings.NewReader(""), &stdout, &stderr)
		if code != 2 {
			t.Fatalf("run(bq inverted) = %d, want 2 (stderr=%q)", code, stderr.String())
		}
		mu.Lock()
		gotCalls := bqCalls
		mu.Unlock()
		if gotCalls != 0 {
			t.Fatalf("bqCalls = %d, want 0", gotCalls)
		}
		got, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != sentinel {
			t.Fatalf("existing -output mutated to %q, want preserved %q", string(got), sentinel)
		}
	})

	t.Run("since_equal_until_matches_exact_timestamp", func(t *testing.T) {
		outPath := filepath.Join(tmpDir, "exact.jsonl")
		var stdout, stderr bytes.Buffer
		code := run([]string{
			"-input", inPath,
			"-output", outPath,
			"-since", "2026-10-11T10:00:00Z",
			"-until", "2026-10-11T10:00:00Z",
		}, strings.NewReader(""), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("run(Since==Until) = %d, want 0 (stderr=%q)", code, stderr.String())
		}
		if !strings.Contains(stderr.String(), "replayed_spans=1") || !strings.Contains(stderr.String(), "skipped_filtered=1") {
			t.Errorf("stderr = %q, want replayed_spans=1 and skipped_filtered=1", stderr.String())
		}
		got, err := os.ReadFile(outPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(got), "window-span") {
			t.Errorf("output = %q, want replayed window-span", string(got))
		}
	})
}
