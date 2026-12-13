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
	t.Run("trailing positional arguments return exit 2", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"-bq-project=proj", "-bq-dataset=otel", "-dry-run", "stray-arg"}, strings.NewReader(""), &stdout, &stderr)
		if code != 2 || !strings.Contains(stderr.String(), "unexpected arguments") {
			t.Fatalf("code=%d stderr=%q, want exit 2 mentioning unexpected arguments", code, stderr.String())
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

	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		t.Cleanup(func() { _ = os.Chmod(sharedOut, 0o600) })
		beforeUnreadable, err := os.ReadFile(sharedOut)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(sharedOut, 0o200); err != nil {
			t.Fatal(err)
		}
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
	}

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

func TestCLICheckpointMode0200PreservesPendingNewlineAfterFilteredRun(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("0200 read restrictions are not enforced on Windows or for root")
	}
	dir := t.TempDir()
	inPath := filepath.Join(dir, "in.ndjson")
	outPath := filepath.Join(dir, "out.ndjson")
	cpPath := filepath.Join(dir, "replay.checkpoint.json")
	t.Cleanup(func() { _ = os.Chmod(outPath, 0o600) })

	seed := `{"signal":"spans","otlp":{"seed":1}}`
	if err := os.WriteFile(outPath, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	filteredRec := strings.Replace(quarantineLine(t, "filtered-span"), `"error_code":"OVERSIZE_ROW"`, `"error_code":"SKIP_ME"`, 1)
	matchingRec := quarantineLine(t, "matching-span")
	if err := os.WriteFile(inPath, []byte(filteredRec), 0o600); err != nil {
		t.Fatal(err)
	}

	var out1, err1 bytes.Buffer
	if code := run([]string{"-input=" + inPath, "-output=" + outPath, "-error-code=OVERSIZE_ROW", "-checkpoint-file=" + cpPath}, strings.NewReader(""), &out1, &err1); code != 0 {
		t.Fatalf("filtered checkpoint run failed: code=%d stderr=%s", code, err1.String())
	}

	if err := os.Chmod(outPath, 0o200); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inPath, []byte(filteredRec+matchingRec), 0o600); err != nil {
		t.Fatal(err)
	}
	var out2, err2 bytes.Buffer
	if code := run([]string{"-input=" + inPath, "-output=" + outPath, "-error-code=OVERSIZE_ROW", "-checkpoint-file=" + cpPath}, strings.NewReader(""), &out2, &err2); code != 0 {
		t.Fatalf("mode 0200 resume failed: code=%d stderr=%s", code, err2.String())
	}

	if err := os.Chmod(outPath, 0o600); err != nil {
		t.Fatal(err)
	}
	finalBytes, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(finalBytes), "\n"), "\n")
	if len(lines) != 2 || lines[0] != seed || !json.Valid([]byte(lines[1])) || !strings.Contains(lines[1], "matching-span") {
		t.Fatalf("mode 0200 resume dropped pending newline: %q", string(finalBytes))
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
			name string
			path string
		}{
			{name: "missing parent directory", path: filepath.Join(dir, "no-such-dir", "out.jsonl")},
			{name: "directory path", path: dir},
		}
		if runtime.GOOS != "windows" && os.Geteuid() != 0 {
			roPath := filepath.Join(dir, "readonly.jsonl")
			if err := os.WriteFile(roPath, []byte("keep\n"), 0o400); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(roPath, 0o600) })
			badOutputs = append(badOutputs, struct {
				name string
				path string
			}{name: "read-only output file", path: roPath})
		}

		for _, tc := range badOutputs {
			t.Run("file-mode/"+tc.name, func(t *testing.T) {
				var stdout, stderr bytes.Buffer
				code := run([]string{"-input=" + inPath, "-output=" + tc.path}, strings.NewReader(""), &stdout, &stderr)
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
	writeShort    int
	truncateErr   error
	truncateErrAt int // 1-based call index to fail; 0 means always if truncateErr != nil
	seekErr       error
	seekErrAt     int // 1-based call index to fail; 0 means always if seekErr != nil
	syncErr       error
	closeErr      error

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
	toWrite := p
	if f.writeShort > 0 && f.writeShort < len(p) {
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
	if f.writeErr != nil {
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

func TestDeferredTruncateFileRollbackStatSyncAndClose(t *testing.T) {
	makeTraces := func(name string) ptrace.Traces {
		td := ptrace.NewTraces()
		sp := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		sp.SetName(name)
		sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
		sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 8})
		return td
	}

	t.Run("first-write partial write rolls back to size 0 rather than pre-truncation size", func(t *testing.T) {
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
		err = sink.ExportTraces(context.Background(), makeTraces("partial-span"))
		if err == nil || !strings.Contains(err.Error(), "disk full") {
			t.Fatalf("ExportTraces() = %v, want disk full error", err)
		}
		if len(ff.buf) != 0 {
			t.Fatalf("file length after first-write rollback = %d (%q), want 0", len(ff.buf), ff.buf)
		}
		if ff.offset != 0 {
			t.Fatalf("file offset after first-write rollback = %d, want 0", ff.offset)
		}
		if !slices.Equal(ff.truncateSizes, []int64{0, 0}) {
			t.Fatalf("truncate sizes = %v, want [0 0]", ff.truncateSizes)
		}
	})

	t.Run("rollback truncate and seek errors are propagated on first-write failure", func(t *testing.T) {
		ffTrunc := &fakeOutputFile{
			name:          "out.jsonl",
			buf:           []byte("preexisting"),
			writeShort:    8,
			writeErr:      errors.New("write io err"),
			truncateErr:   errors.New("rollback trunc err"),
			truncateErrAt: 2,
		}
		sinkTrunc := quarantinereplay.NewJSONWriterSink(newDeferredTruncateFile(ffTrunc))
		err := sinkTrunc.ExportTraces(context.Background(), makeTraces("s1"))
		if err == nil || !strings.Contains(err.Error(), "write io err") || !strings.Contains(err.Error(), "rollback trunc err") {
			t.Fatalf("ExportTraces(rollback trunc fail) = %v, want both write and rollback truncate errors", err)
		}

		ffSeek := &fakeOutputFile{
			name:       "out.jsonl",
			buf:        []byte("preexisting"),
			writeShort: 8,
			writeErr:   errors.New("write io err"),
			seekErr:    errors.New("rollback seek err"),
			seekErrAt:  2,
		}
		sinkSeek := quarantinereplay.NewJSONWriterSink(newDeferredTruncateFile(ffSeek))
		err = sinkSeek.ExportTraces(context.Background(), makeTraces("s2"))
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
		sink := quarantinereplay.NewJSONWriterSink(newDeferredTruncateFile(ff))
		err := sink.ExportTraces(context.Background(), makeTraces("s1"))
		if err == nil || !strings.Contains(err.Error(), "initial truncate denied") {
			t.Fatalf("ExportTraces() = %v, want initial truncate error", err)
		}
		if strings.Contains(err.Error(), "rollback") {
			t.Fatalf("ExportTraces() = %v, should not report rollback error when initial truncate never ran", err)
		}
		if !bytes.Equal(ff.buf, orig) {
			t.Fatalf("preexisting buffer modified: got %q, want %q", ff.buf, orig)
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
}
