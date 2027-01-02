// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package backfill

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/credentials"
	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"cloud.google.com/go/bigquery/storage/managedwriter"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/config/configopaque"
	"go.opentelemetry.io/collector/exporter/exportertest"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	bigqueryapi "google.golang.org/api/bigquery/v2"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
	bqi "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/googlehttp"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/redact"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

const (
	testProject = "test-project"
	testDataset = "telemetry"
	testBucket  = "archive-bucket"
	testSource  = "gs://" + testBucket + "/exports/"
)

// The archive holds telemetry recorded long before the run, so the tests
// can tell the record times a row must keep from the time it was appended.
var (
	spanStart   = time.Date(2025, time.March, 14, 9, 26, 53, 589793000, time.UTC)
	logTime     = time.Date(2025, time.March, 15, 7, 0, 0, 123456000, time.UTC)
	metricTime  = time.Date(2025, time.March, 16, 18, 30, 0, 0, time.UTC)
	receiveTime = time.Date(2026, time.October, 25, 12, 0, 0, 0, time.UTC)
)

// newSpans returns traces of service checkout holding n spans, the i-th
// named prefix-i and starting i seconds after start.
func newSpans(n int, prefix string, start time.Time) (ptrace.Traces, ptrace.SpanSlice) {
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "checkout")
	spans := rs.ScopeSpans().AppendEmpty().Spans()
	for i := range n {
		sp := spans.AppendEmpty()
		sp.SetName(fmt.Sprintf("%s-%d", prefix, i))
		sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
		sp.SetSpanID(pcommon.SpanID{1, 0, 0, 0, 0, 0, byte(i >> 8), byte(i)})
		begin := start.Add(time.Duration(i) * time.Second)
		sp.SetStartTimestamp(pcommon.NewTimestampFromTime(begin))
		sp.SetEndTimestamp(pcommon.NewTimestampFromTime(begin.Add(250 * time.Millisecond)))
	}
	return td, spans
}

func tracesJSON(t *testing.T, td ptrace.Traces) string {
	t.Helper()
	raw, err := (&ptrace.JSONMarshaler{}).MarshalTraces(td)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func spansLine(t *testing.T, n int, prefix string, start time.Time) string {
	t.Helper()
	td, _ := newSpans(n, prefix, start)
	return tracesJSON(t, td)
}

// newLogs returns logs of service checkout holding n records, the i-th
// with body "body i" and stamped i seconds after ts.
func newLogs(n int, body string, ts time.Time) (plog.Logs, plog.LogRecordSlice) {
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "checkout")
	records := rl.ScopeLogs().AppendEmpty().LogRecords()
	for i := range n {
		lr := records.AppendEmpty()
		lr.SetTimestamp(pcommon.NewTimestampFromTime(ts.Add(time.Duration(i) * time.Second)))
		lr.SetSeverityText("INFO")
		lr.Body().SetStr(fmt.Sprintf("%s %d", body, i))
	}
	return ld, records
}

func logsJSON(t *testing.T, ld plog.Logs) string {
	t.Helper()
	raw, err := (&plog.JSONMarshaler{}).MarshalLogs(ld)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func logsLine(t *testing.T, n int, body string, ts time.Time) string {
	t.Helper()
	ld, _ := newLogs(n, body, ts)
	return logsJSON(t, ld)
}

// newMetrics returns one gauge of service checkout with n data points, the
// i-th stamped i minutes after ts.
func newMetrics(n int, ts time.Time) (pmetric.Metrics, pmetric.NumberDataPointSlice) {
	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	rm.Resource().Attributes().PutStr("service.name", "checkout")
	m := rm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
	m.SetName("queue.depth")
	points := m.SetEmptyGauge().DataPoints()
	for i := range n {
		dp := points.AppendEmpty()
		dp.SetTimestamp(pcommon.NewTimestampFromTime(ts.Add(time.Duration(i) * time.Minute)))
		dp.SetIntValue(int64(i))
	}
	return md, points
}

func metricsJSON(t *testing.T, md pmetric.Metrics) string {
	t.Helper()
	raw, err := (&pmetric.JSONMarshaler{}).MarshalMetrics(md)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func metricsLine(t *testing.T, n int, ts time.Time) string {
	t.Helper()
	md, _ := newMetrics(n, ts)
	return metricsJSON(t, md)
}

// jsonl joins lines into a JSON Lines body.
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

// fakeObject is one object in fakeGCS.
type fakeObject struct {
	stored     []byte
	generation int64
	// transcode marks an object stored gzip-compressed with
	// Content-Encoding: gzip. Cloud Storage serves it decompressed unless
	// the request accepts gzip; plain holds the decompressed bytes.
	transcode bool
	plain     []byte
	// failures answers that many downloads with 503 before serving it.
	failures int
	// status, when nonzero, answers every download with it.
	status int
}

func transcoded(t *testing.T) func(*fakeObject) {
	return func(o *fakeObject) {
		o.plain = o.stored
		o.stored = gzipped(t, o.stored)
		o.transcode = true
	}
}

func failingFirst(n int) func(*fakeObject) {
	return func(o *fakeObject) { o.failures = n }
}

func answering(status int) func(*fakeObject) {
	return func(o *fakeObject) { o.status = status }
}

const backfillTestWaitTimeout = 5 * time.Second

func backfillTestShutdownWithTimeout(fn func(context.Context) error, timeout time.Duration) error {
	shutCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	err := fn(shutCtx)
	if ctxErr := shutCtx.Err(); ctxErr != nil {
		if err == nil {
			return ctxErr
		}
		if !errors.Is(err, ctxErr) {
			return fmt.Errorf("%w: %w", ctxErr, err)
		}
	}
	return err
}

func backfillTestShutdownExporter(
	t *testing.T,
	exp interface{ Shutdown(context.Context) error },
	name string,
	requireNoErr bool,
) {
	t.Helper()
	err := backfillTestShutdownWithTimeout(exp.Shutdown, backfillTestWaitTimeout)
	if requireNoErr {
		if err != nil {
			t.Fatalf("%s.Shutdown: %v", name, err)
		}
		return
	}
	if errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("%s.Shutdown timed out after %v: %v", name, backfillTestWaitTimeout, err)
	}
}

// fakeGCS serves the two Cloud Storage JSON API calls a run makes:
// objects.list, two objects to a page, and media downloads.
type fakeGCS struct {
	srv *httptest.Server

	mu          sync.Mutex
	objects     map[string]*fakeObject
	listStatus  int
	listQueries []url.Values
	downloads   map[string]int
	// barrier makes each download wait, for up to overlapTimeout (default
	// backfillTestWaitTimeout), until two downloads have been in progress at once.
	// overlapCh is closed once under mu (guarded by overlapClosed) when
	// maxInflight reaches 2.
	barrier        bool
	overlapTimeout time.Duration
	overlapCh      chan struct{}
	overlapClosed  bool
	inflight       int
	maxInflight    int
	unexpected     []string
}

func newFakeGCS(t *testing.T) *fakeGCS {
	t.Helper()
	f := &fakeGCS{
		objects:   map[string]*fakeObject{},
		downloads: map[string]int{},
		overlapCh: make(chan struct{}),
	}
	f.srv = httptest.NewServer(f)
	t.Cleanup(func() {
		f.srv.Close()
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(f.unexpected) > 0 {
			t.Errorf("unexpected Cloud Storage requests: %q", f.unexpected)
		}
	})
	return f
}

func (f *fakeGCS) put(name string, data []byte, opts ...func(*fakeObject)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	obj := &fakeObject{stored: data, generation: int64(1000 + len(f.objects))}
	for _, opt := range opts {
		opt(obj)
	}
	f.objects[name] = obj
}

func (f *fakeGCS) edit(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

func (f *fakeGCS) downloadCount(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.downloads[name]
}

func (f *fakeGCS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	const listPath = "/storage/v1/b/" + testBucket + "/o"
	path := r.URL.EscapedPath()
	switch {
	case r.Method == http.MethodGet && path == listPath:
		f.list(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(path, listPath+"/") && r.URL.Query().Get("alt") == "media":
		escaped := strings.TrimPrefix(path, listPath+"/")
		name, err := url.PathUnescape(escaped)
		// The JSON API takes the object name as one path segment.
		if err != nil || strings.Contains(escaped, "/") {
			f.unexpect(w, r)
			return
		}
		f.download(w, r, name)
	default:
		f.unexpect(w, r)
	}
}

func (f *fakeGCS) unexpect(w http.ResponseWriter, r *http.Request) {
	f.edit(func() { f.unexpected = append(f.unexpected, r.Method+" "+r.URL.String()) })
	writeGCSError(w, http.StatusBadRequest, "unexpected request")
}

func (f *fakeGCS) list(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	q := r.URL.Query()
	f.listQueries = append(f.listQueries, q)
	if f.listStatus != 0 {
		writeGCSError(w, f.listStatus, "list refused")
		return
	}
	var names []string
	for name := range f.objects {
		if strings.HasPrefix(name, q.Get("prefix")) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	start := 0
	if tok := q.Get("pageToken"); tok != "" {
		var err error
		if start, err = strconv.Atoi(tok); err != nil || start > len(names) {
			writeGCSError(w, http.StatusBadRequest, "bad page token")
			return
		}
	}
	end := min(start+2, len(names))
	type item struct {
		Name       string `json:"name"`
		Generation string `json:"generation"`
		Size       string `json:"size"`
	}
	var page struct {
		Items         []item `json:"items,omitempty"`
		NextPageToken string `json:"nextPageToken,omitempty"`
	}
	for _, name := range names[start:end] {
		obj := f.objects[name]
		page.Items = append(page.Items, item{name, strconv.FormatInt(obj.generation, 10), strconv.Itoa(len(obj.stored))})
	}
	if end < len(names) {
		page.NextPageToken = strconv.Itoa(end)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(page)
}

func (f *fakeGCS) download(w http.ResponseWriter, r *http.Request, name string) {
	f.mu.Lock()
	f.downloads[name]++
	f.inflight++
	f.maxInflight = max(f.maxInflight, f.inflight)
	if f.maxInflight >= 2 && f.overlapCh != nil && !f.overlapClosed {
		f.overlapClosed = true
		close(f.overlapCh)
	}
	barrier := f.barrier
	status, encoding := http.StatusOK, ""
	var body []byte
	obj, ok := f.objects[name]
	switch {
	case !ok:
		status = http.StatusNotFound
	case r.URL.Query().Get("generation") != strconv.FormatInt(obj.generation, 10):
		f.unexpected = append(f.unexpected, "download of "+name+" without its listed generation")
		status = http.StatusNotFound
	case obj.status != 0:
		status = obj.status
	case obj.failures > 0:
		obj.failures--
		status = http.StatusServiceUnavailable
	case obj.transcode && strings.Contains(r.Header.Get("Accept-Encoding"), "gzip"):
		body, encoding = obj.stored, "gzip"
	case obj.transcode:
		body = obj.plain
	default:
		body = obj.stored
	}
	f.mu.Unlock()
	defer f.edit(func() { f.inflight-- })

	if barrier {
		f.awaitOverlap(r.Context())
	}
	if status != http.StatusOK {
		writeGCSError(w, status, fmt.Sprintf("object %s: %s", name, http.StatusText(status)))
		return
	}
	if encoding != "" {
		w.Header().Set("Content-Encoding", encoding)
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(body)
}

func (f *fakeGCS) awaitOverlap(ctx context.Context) bool {
	f.mu.Lock()
	if f.maxInflight >= 2 {
		f.mu.Unlock()
		return true
	}
	ch := f.overlapCh
	timeout := f.overlapTimeout
	f.mu.Unlock()
	if timeout <= 0 {
		timeout = backfillTestWaitTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
		return true
	case <-ctx.Done():
		return false
	case <-timer.C:
		return false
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

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	return &testEnv{gcs: newFakeGCS(t), bq: bqfake.NewServer(t)}
}

func (e *testEnv) config() Config {
	return Config{
		Source:               testSource,
		Project:              testProject,
		Dataset:              testDataset,
		StorageClientOptions: []option.ClientOption{option.WithEndpoint(e.gcs.srv.URL), option.WithoutAuthentication()},
		WriteClientOptions:   e.bq.WriteClientOptions(),
		RetryBackoff:         time.Millisecond,
		RetryMaxBackoff:      4 * time.Millisecond,
		Now:                  func() time.Time { return receiveTime },
	}
}

func (e *testEnv) requests() int {
	_, requests, _ := e.bq.Counts()
	return requests
}

func mustRun(t *testing.T, cfg Config) *Report {
	t.Helper()
	rep, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return rep
}

func signalReport(t *testing.T, rep *Report, signal string) SignalReport {
	t.Helper()
	for _, s := range rep.Signals {
		if s.Signal == signal {
			return s
		}
	}
	t.Fatalf("the report has no %s entry: %+v", signal, rep.Signals)
	return SignalReport{}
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

// micros returns the TIMESTAMP values the rows must hold, as column
// returns them.
func micros(times ...time.Time) []string {
	out := make([]string, 0, len(times))
	for _, ts := range times {
		out = append(out, strconv.FormatInt(ts.UnixMicro(), 10))
	}
	slices.Sort(out)
	return out
}

func TestRunAppendsArchive(t *testing.T) {
	e := newTestEnv(t)
	e.gcs.put("exports/2025-03-14/spans.jsonl", jsonl(
		spansLine(t, 3, "early", spanStart),
		spansLine(t, 2, "late", spanStart.Add(time.Hour)),
	))
	e.gcs.put("exports/2025-03-15/logs.jsonl.gz", gzipped(t, jsonl(
		logsLine(t, 2, "first", logTime),
		logsLine(t, 1, "second", logTime.Add(time.Hour)),
	)))
	e.gcs.put("exports/2025-03-16/metrics.jsonl.gz", jsonl(metricsLine(t, 4, metricTime)), transcoded(t))
	// CRLF endings, blank lines, and a last line without a newline.
	e.gcs.put("exports/mixed.jsonl", []byte(spansLine(t, 1, "mixed", spanStart.Add(2*time.Hour))+"\r\n\n   \n"+
		logsLine(t, 1, "mixed", logTime)+"\n"+metricsLine(t, 2, metricTime)))
	e.gcs.put("exports/README.md", []byte("# archive\n"))
	e.gcs.put("exports/dir/", nil)
	e.gcs.put("other/spans.jsonl", jsonl(spansLine(t, 1, "outside", spanStart)))

	var finished []ObjectResult
	cfg := e.config()
	cfg.OnObject = func(r ObjectResult) { finished = append(finished, r) }
	rep := mustRun(t, cfg)

	if !rep.Complete() || rep.Error != "" {
		t.Errorf("Complete() = false, failures %+v, error %q", rep.Failures, rep.Error)
	}
	if rep.Objects != 4 || rep.Skipped != 2 || rep.FailedObjects != 0 {
		t.Errorf("objects %d, skipped %d, failed %d; want 4, 2, 0", rep.Objects, rep.Skipped, rep.FailedObjects)
	}
	if rep.Lines != 8 || rep.MalformedLines != 0 || rep.OtherSignalLines != 0 {
		t.Errorf("lines %d, malformed %d, other %d; want 8, 0, 0", rep.Lines, rep.MalformedLines, rep.OtherSignalLines)
	}
	for _, want := range []SignalReport{
		{Signal: SignalTraces, Table: DefaultTracesTable, Records: 6, Appended: 6},
		{Signal: SignalLogs, Table: DefaultLogsTable, Records: 4, Appended: 4},
		{Signal: SignalMetrics, Table: DefaultMetricsTable, Records: 6, Appended: 6},
	} {
		if got := signalReport(t, rep, want.Signal); fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s report = %+v, want %+v", want.Signal, got, want)
		}
	}

	// Rows keep the times the telemetry carries, so they land in the
	// historical partitions; receive_time is when they were appended.
	spans := e.bq.Rows(DefaultTracesTable)
	wantStarts := micros(spanStart, spanStart.Add(time.Second), spanStart.Add(2*time.Second),
		spanStart.Add(time.Hour), spanStart.Add(time.Hour+time.Second), spanStart.Add(2*time.Hour))
	if got := column(spans, "start_time"); !slices.Equal(got, wantStarts) {
		t.Errorf("span start_time = %v, want %v", got, wantStarts)
	}
	logs := e.bq.Rows(DefaultLogsTable)
	wantLogTimes := micros(logTime, logTime.Add(time.Second), logTime.Add(time.Hour), logTime)
	if got := column(logs, "timestamp"); !slices.Equal(got, wantLogTimes) {
		t.Errorf("log timestamp = %v, want %v", got, wantLogTimes)
	}
	if distinct := slices.Compact(column(logs, "timestamp_source")); len(distinct) != 1 || distinct[0] != schema.TimestampSourceEvent {
		t.Errorf("log timestamp_source = %v, want only %q", distinct, schema.TimestampSourceEvent)
	}
	metrics := e.bq.Rows(DefaultMetricsTable)
	wantPoints := micros(metricTime, metricTime.Add(time.Minute), metricTime.Add(2*time.Minute),
		metricTime.Add(3*time.Minute), metricTime, metricTime.Add(time.Minute))
	if got := column(metrics, "timestamp"); !slices.Equal(got, wantPoints) {
		t.Errorf("metric timestamp = %v, want %v", got, wantPoints)
	}
	for table, rows := range map[string][]map[string]any{"spans": spans, "logs": logs, "metrics": metrics} {
		for _, got := range column(rows, "receive_time") {
			if want := micros(receiveTime)[0]; got != want {
				t.Errorf("%s receive_time = %s, want %s", table, got, want)
			}
		}
	}

	for name, want := range map[string]int{
		"exports/2025-03-14/spans.jsonl":      1,
		"exports/2025-03-15/logs.jsonl.gz":    1,
		"exports/2025-03-16/metrics.jsonl.gz": 1,
		"exports/mixed.jsonl":                 1,
		"exports/README.md":                   0,
		"exports/dir/":                        0,
		"other/spans.jsonl":                   0,
	} {
		if got := e.gcs.downloadCount(name); got != want {
			t.Errorf("%s downloaded %d times, want %d", name, got, want)
		}
	}
	e.gcs.edit(func() {
		var tokens []string
		for _, q := range e.gcs.listQueries {
			if q.Get("prefix") != "exports/" {
				t.Errorf("listed with prefix %q, want exports/", q.Get("prefix"))
			}
			tokens = append(tokens, q.Get("pageToken"))
		}
		if want := []string{"", "2", "4"}; !slices.Equal(tokens, want) {
			t.Errorf("page tokens = %q, want %q", tokens, want)
		}
	})

	var urls []string
	var appended int64
	for _, r := range finished {
		urls = append(urls, r.Object)
		appended += r.Appended
		if r.Failures != 0 || r.Err != nil {
			t.Errorf("OnObject(%+v): want no failures", r)
		}
	}
	slices.Sort(urls)
	wantURLs := []string{
		"gs://archive-bucket/exports/2025-03-14/spans.jsonl",
		"gs://archive-bucket/exports/2025-03-15/logs.jsonl.gz",
		"gs://archive-bucket/exports/2025-03-16/metrics.jsonl.gz",
		"gs://archive-bucket/exports/mixed.jsonl",
	}
	if !slices.Equal(urls, wantURLs) || appended != 16 {
		t.Errorf("OnObject saw %q with %d rows appended, want %q with 16", urls, appended, wantURLs)
	}
}

func TestRunRedactsBeforeAppending(t *testing.T) {
	e := newTestEnv(t)
	td, spans := newSpans(1, "secret", spanStart)
	td.ResourceSpans().At(0).Resource().Attributes().PutStr("client_secret", "resource-cleartext")
	attrs := spans.At(0).Attributes()
	attrs.PutStr("password", "span-cleartext")
	attrs.PutStr("X-Session", "session-cleartext")
	attrs.PutStr("note", "card 4111-1111-1111-1111 on file")
	attrs.PutStr("http.route", "/checkout")
	ld, records := newLogs(1, "login token hunter2-body accepted", logTime)
	records.At(0).Attributes().PutStr("api_key", "log-cleartext")
	md, points := newMetrics(1, metricTime)
	points.At(0).Attributes().PutStr("token", "metric-cleartext")
	e.gcs.put("exports/secrets.jsonl.gz", gzipped(t, jsonl(tracesJSON(t, td), logsJSON(t, ld), metricsJSON(t, md))))

	cfg := e.config()
	cfg.Redact = true
	cfg.BlockedKeys = []string{"x-session"}
	cfg.BlockedValuePatterns = []string{`\d{4}-\d{4}-\d{4}-\d{4}`, `hunter2-[a-z]+`}
	cfg.RedactLogBody = true
	if rep := mustRun(t, cfg); !rep.Complete() {
		t.Fatalf("Complete() = false: %+v", rep.Failures)
	}

	kept := map[string][]string{
		DefaultTracesTable:  {"card " + redact.DefaultMaskReplacement + " on file", "/checkout"},
		DefaultLogsTable:    {"login token " + redact.DefaultMaskReplacement + " accepted"},
		DefaultMetricsTable: {redact.DefaultMaskReplacement},
	}
	for table, want := range kept {
		rows := e.bq.Rows(table)
		if len(rows) != 1 {
			t.Fatalf("%s holds %d rows, want 1", table, len(rows))
		}
		dump := fmt.Sprint(rows)
		for _, secret := range []string{
			"resource-cleartext", "span-cleartext", "session-cleartext", "4111-1111-1111-1111",
			"hunter2-body", "log-cleartext", "metric-cleartext",
		} {
			if strings.Contains(dump, secret) {
				t.Errorf("%s row holds %q in the clear: %s", table, secret, dump)
			}
		}
		for _, w := range want {
			if !strings.Contains(dump, w) {
				t.Errorf("%s row does not hold %q: %s", table, w, dump)
			}
		}
	}
}

func TestRunRedactionParityWithLiveExporter(t *testing.T) {
	makeInputs := func() (ptrace.Traces, plog.Logs) {
		td, spans := newSpans(1, "parity", spanStart)
		sAttrs := spans.At(0).Attributes()
		sAttrs.PutStr("authorization", "Bearer secret")
		sAttrs.PutStr("x-custom", "custom value")
		sAttrs.PutStr("note", "card 4111-1111-1111-1111 on file")
		sAttrs.PutStr("payload_json", `{"password":"json-secret","x-custom":"json-custom","big":9007199254740993}`)

		ld, records := newLogs(1, "login token hunter2-body accepted", logTime)
		lAttrs := records.At(0).Attributes()
		lAttrs.PutStr("authorization", "Bearer secret")
		lAttrs.PutStr("x-custom", "custom value")
		lAttrs.PutStr("note", "card 4111-1111-1111-1111 on file")
		lAttrs.PutStr("payload_json", `{"password":"json-secret","x-custom":"json-custom","big":9007199254740993}`)
		return td, ld
	}

	cases := []struct {
		name         string
		configure    func(*bigqueryexporter.RedactionConfig)
		wantAuthKept bool
		wantCustKept bool
	}{
		{
			name: "materialized factory defaults with Enabled=false and MaskReplacement=[REDACTED]",
			configure: func(_ *bigqueryexporter.RedactionConfig) {
				// Leave factory defaults untouched: Enabled=false, MaskReplacement="[REDACTED]".
			},
			wantAuthKept: true,
			wantCustKept: true,
		},
		{
			name: "disabled custom rules with Enabled=false",
			configure: func(rc *bigqueryexporter.RedactionConfig) {
				rc.Enabled = false
				rc.DisableDefaultKeys = true
				rc.BlockedKeys = []string{"x-custom"}
				rc.BlockedValuePatterns = []string{`\d{4}-\d{4}-\d{4}-\d{4}`, `hunter2-[a-z]+`}
				rc.MaskReplacement = "<CUSTOM_MASK>"
				rc.RedactLogBody = true
			},
			wantAuthKept: true,
			wantCustKept: true,
		},
		{
			name: "enabled defaults",
			configure: func(rc *bigqueryexporter.RedactionConfig) {
				rc.Enabled = true
			},
			wantAuthKept: false,
			wantCustKept: true,
		},
		{
			name: "enabled with disabled built-ins",
			configure: func(rc *bigqueryexporter.RedactionConfig) {
				rc.Enabled = true
				rc.DisableDefaultKeys = true
				rc.BlockedKeys = []string{"x-custom"}
			},
			wantAuthKept: true,
			wantCustKept: false,
		},
		{
			name: "enabled custom masks and patterns",
			configure: func(rc *bigqueryexporter.RedactionConfig) {
				rc.Enabled = true
				rc.BlockedKeys = []string{"x-custom"}
				rc.BlockedValuePatterns = []string{`\d{4}-\d{4}-\d{4}-\d{4}`, `hunter2-[a-z]+`}
				rc.MaskReplacement = "<CUSTOM_MASK>"
				rc.RedactLogBody = true
			},
			wantAuthKept: false,
			wantCustKept: false,
		},
		{
			name: "enabled pseudonymization alongside the built-ins",
			configure: func(rc *bigqueryexporter.RedactionConfig) {
				rc.Enabled = true
				rc.HMACKey = testHMACKey
				rc.HMACKeyID = "parity"
				rc.PseudonymizeKeys = []string{"x-custom"}
			},
			wantAuthKept: false,
			wantCustKept: false,
		},
		{
			name: "enabled pseudonymization only, with disabled built-ins",
			configure: func(rc *bigqueryexporter.RedactionConfig) {
				rc.Enabled = true
				rc.DisableDefaultKeys = true
				rc.HMACKey = testHMACKey
				rc.PseudonymizeKeys = []string{"X-Custom"}
			},
			wantAuthKept: true,
			wantCustKept: false,
		},
		{
			name: "enabled JSON-string scrubbing with built-ins and pseudonymization",
			configure: func(rc *bigqueryexporter.RedactionConfig) {
				rc.Enabled = true
				rc.HMACKey = testHMACKey
				rc.HMACKeyID = "json-parity"
				rc.PseudonymizeKeys = []string{"x-custom"}
				rc.ParseJSONStrings = true
				rc.MaxJSONParseBytes = 4096
				rc.MaxJSONParseDepth = 8
			},
			wantAuthKept: false,
			wantCustKept: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			liveSrv := bqfake.NewServer(t)
			factory := bigqueryexporter.NewFactory()
			expCfg := factory.CreateDefaultConfig().(*bigqueryexporter.Config)
			expCfg.Project = testProject
			expCfg.Dataset = testDataset
			expCfg.Endpoint.URL = liveSrv.Addr()
			expCfg.Endpoint.Insecure = true
			expCfg.Endpoint.WithoutAuthentication = true
			expCfg.BackOffConfig.Enabled = false
			tc.configure(&expCfg.Redaction)
			if err := expCfg.Validate(); err != nil {
				t.Fatalf("expCfg.Validate() = %v", err)
			}

			set := exportertest.NewNopSettings(factory.Type())
			tracesExp, err := factory.CreateTraces(ctx, set, expCfg)
			if err != nil {
				t.Fatalf("CreateTraces: %v", err)
			}
			logsExp, err := factory.CreateLogs(ctx, set, expCfg)
			if err != nil {
				t.Fatalf("CreateLogs: %v", err)
			}
			if err := tracesExp.Start(ctx, componenttest.NewNopHost()); err != nil {
				t.Fatalf("tracesExp.Start: %v", err)
			}
			tracesClosed := false
			t.Cleanup(func() {
				if !tracesClosed {
					backfillTestShutdownExporter(t, tracesExp, "tracesExp", false)
				}
			})
			if err := logsExp.Start(ctx, componenttest.NewNopHost()); err != nil {
				t.Fatalf("logsExp.Start: %v", err)
			}
			logsClosed := false
			t.Cleanup(func() {
				if !logsClosed {
					backfillTestShutdownExporter(t, logsExp, "logsExp", false)
				}
			})

			tdLive, ldLive := makeInputs()
			if err := tracesExp.ConsumeTraces(ctx, tdLive); err != nil {
				t.Fatalf("ConsumeTraces: %v", err)
			}
			if err := logsExp.ConsumeLogs(ctx, ldLive); err != nil {
				t.Fatalf("ConsumeLogs: %v", err)
			}
			tracesClosed = true
			backfillTestShutdownExporter(t, tracesExp, "tracesExp", true)
			logsClosed = true
			backfillTestShutdownExporter(t, logsExp, "logsExp", true)

			// Copy all redaction fields from expCfg.Redaction into backfill.Config.
			e := newTestEnv(t)
			tdArchive, ldArchive := makeInputs()
			e.gcs.put("exports/parity.jsonl", jsonl(tracesJSON(t, tdArchive), logsJSON(t, ldArchive)))
			bfCfg := e.config()
			bfCfg.Redact = expCfg.Redaction.Enabled
			bfCfg.BlockedKeys = slices.Clone(expCfg.Redaction.BlockedKeys)
			bfCfg.DisableDefaultKeys = expCfg.Redaction.DisableDefaultKeys
			bfCfg.BlockedValuePatterns = slices.Clone(expCfg.Redaction.BlockedValuePatterns)
			bfCfg.MaskReplacement = expCfg.Redaction.MaskReplacement
			bfCfg.RedactLogBody = expCfg.Redaction.RedactLogBody
			bfCfg.HMACKey = expCfg.Redaction.HMACKey
			bfCfg.HMACKeyID = expCfg.Redaction.HMACKeyID
			bfCfg.PseudonymizeKeys = slices.Clone(expCfg.Redaction.PseudonymizeKeys)
			bfCfg.ParseJSONStrings = expCfg.Redaction.ParseJSONStrings
			bfCfg.MaxJSONParseBytes = expCfg.Redaction.MaxJSONParseBytes
			bfCfg.MaxJSONParseDepth = expCfg.Redaction.MaxJSONParseDepth
			bfCfg.LogNameAttribute = expCfg.Logs.LogNameAttribute
			bfCfg.InsertIDAttribute = expCfg.Logs.InsertIDAttribute

			rep := mustRun(t, bfCfg)
			if !rep.Complete() {
				t.Fatalf("backfill Complete() = false: %+v", rep.Failures)
			}

			liveSpans := liveSrv.Rows(DefaultTracesTable)
			bfSpans := e.bq.Rows(DefaultTracesTable)
			if len(liveSpans) != 1 || len(bfSpans) != 1 {
				t.Fatalf("spans rows: live=%d backfill=%d, want 1 each", len(liveSpans), len(bfSpans))
			}
			delete(liveSpans[0], "receive_time")
			delete(bfSpans[0], "receive_time")
			delete(liveSpans[0], "receive_time_unix_nano")
			delete(bfSpans[0], "receive_time_unix_nano")
			if !reflect.DeepEqual(liveSpans[0], bfSpans[0]) {
				t.Errorf("span row mismatch:\nlive:     %+v\nbackfill: %+v", liveSpans[0], bfSpans[0])
			}

			liveLogs := liveSrv.Rows(DefaultLogsTable)
			bfLogs := e.bq.Rows(DefaultLogsTable)
			if len(liveLogs) != 1 || len(bfLogs) != 1 {
				t.Fatalf("logs rows: live=%d backfill=%d, want 1 each", len(liveLogs), len(bfLogs))
			}
			liveFP := fmt.Sprint(liveLogs[0]["insert_id"])
			bfFP := fmt.Sprint(bfLogs[0]["insert_id"])
			if !strings.HasPrefix(liveFP, schema.InsertIDPrefixV1) || liveFP != bfFP {
				t.Errorf("log insert_id fingerprint mismatch: live=%q backfill=%q", liveFP, bfFP)
			}
			delete(liveLogs[0], "receive_time")
			delete(bfLogs[0], "receive_time")
			delete(liveLogs[0], "receive_time_unix_nano")
			delete(bfLogs[0], "receive_time_unix_nano")
			if !reflect.DeepEqual(liveLogs[0], bfLogs[0]) {
				t.Errorf("log row mismatch:\nlive:     %+v\nbackfill: %+v", liveLogs[0], bfLogs[0])
			}

			dump := fmt.Sprint(bfLogs[0])
			if got := strings.Contains(dump, "Bearer secret"); got != tc.wantAuthKept {
				t.Errorf("authorization cleartext present = %v, want %v (row=%s)", got, tc.wantAuthKept, dump)
			}
			if got := strings.Contains(dump, "custom value"); got != tc.wantCustKept {
				t.Errorf("x-custom cleartext present = %v, want %v (row=%s)", got, tc.wantCustKept, dump)
			}
			if len(expCfg.Redaction.PseudonymizeKeys) > 0 {
				if want := wantPseudonym(expCfg.Redaction.HMACKeyID, "custom value"); !strings.Contains(dump, want) {
					t.Errorf("x-custom is not the pseudonym %q (row=%s)", want, dump)
				}
			}
			if expCfg.Redaction.ParseJSONStrings {
				if strings.Contains(dump, "json-secret") || strings.Contains(dump, "json-custom") {
					t.Errorf("JSON string secrets leaked when ParseJSONStrings=true (row=%s)", dump)
				}
				if !strings.Contains(dump, "9007199254740993") {
					t.Errorf("64-bit integer precision lost in JSON string (row=%s)", dump)
				}
			}
		})
	}
}

// testHMACKey is test data, not a credential.
const testHMACKey = "backfill-test-hmac-key-0123"

// wantPseudonym computes the pseudonym of value under testHMACKey with the
// standard library alone.
func wantPseudonym(keyID, value string) string {
	mac := hmac.New(sha256.New, []byte(testHMACKey))
	mac.Write([]byte(value))
	prefix := "hmac-sha256:"
	if keyID != "" {
		prefix += keyID + ":"
	}
	return prefix + hex.EncodeToString(mac.Sum(nil))
}

// backfillRedactionFields names, for every exporter redaction setting, the
// Config field that carries it.
var backfillRedactionFields = map[string]string{
	"Enabled":              "Redact",
	"BlockedKeys":          "BlockedKeys",
	"DisableDefaultKeys":   "DisableDefaultKeys",
	"BlockedValuePatterns": "BlockedValuePatterns",
	"MaskReplacement":      "MaskReplacement",
	"RedactLogBody":        "RedactLogBody",
	"HMACKey":              "HMACKey",
	"HMACKeyID":            "HMACKeyID",
	"PseudonymizeKeys":     "PseudonymizeKeys",
	"ParseJSONStrings":     "ParseJSONStrings",
	"MaxJSONParseBytes":    "MaxJSONParseBytes",
	"MaxJSONParseDepth":    "MaxJSONParseDepth",
}

// TestConfigCarriesEveryExporterRedactionSetting fails when the exporter
// gains a redaction setting that Config cannot carry. A backfill that drops
// one writes rows the exporter never would, such as cleartext values that
// the exporter pseudonymizes, so add the field to Config, apply it in
// redactor, read it from -config in bq-otel-backfill, and list it here.
func TestConfigCarriesEveryExporterRedactionSetting(t *testing.T) {
	rt := reflect.TypeFor[bigqueryexporter.RedactionConfig]()
	if got, want := rt.NumField(), len(backfillRedactionFields); got != want {
		t.Fatalf("RedactionConfig has %d fields, backfillRedactionFields lists %d", got, want)
	}
	ct := reflect.TypeFor[Config]()
	for i := range rt.NumField() {
		f := rt.Field(i)
		name, ok := backfillRedactionFields[f.Name]
		if !ok {
			t.Errorf("RedactionConfig.%s is not listed in backfillRedactionFields", f.Name)
			continue
		}
		cf, ok := ct.FieldByName(name)
		if !ok {
			t.Errorf("Config has no field %s for RedactionConfig.%s", name, f.Name)
			continue
		}
		if cf.Type != f.Type {
			t.Errorf("Config.%s is a %s, RedactionConfig.%s a %s", name, cf.Type, f.Name, f.Type)
		}
	}
}

func TestRedactionValidatesPseudonymization(t *testing.T) {
	const malformedKey = "redaction: hmac_key must not contain NUL bytes or start or end with whitespace"
	base := Config{
		Source:           testSource,
		Project:          testProject,
		Dataset:          testDataset,
		Redact:           true,
		HMACKey:          testHMACKey,
		PseudonymizeKeys: []string{"user.id"},
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("Validate() = %v", err)
	}
	only := base
	only.DisableDefaultKeys = true
	if err := only.Validate(); err != nil {
		t.Fatalf("Validate() with disable_default_keys and only pseudonymize_keys = %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*Config)
		want string
	}{
		{
			name: "missing hmac_key",
			edit: func(c *Config) { c.HMACKey = "" },
			want: "redaction: hmac_key must be at least 16 bytes when pseudonymize_keys is set",
		},
		{
			name: "short hmac_key",
			edit: func(c *Config) { c.HMACKey = "short-hmac-key" },
			want: "redaction: hmac_key must be at least 16 bytes",
		},
		{
			name: "short hmac_key while redaction is disabled",
			edit: func(c *Config) { c.Redact = false; c.HMACKey = "short-hmac-key" },
			want: "redaction: hmac_key must be at least 16 bytes",
		},
		{
			name: "hmac_key of 16 spaces while redaction is disabled",
			edit: func(c *Config) { c.Redact = false; c.HMACKey = configopaque.String(strings.Repeat(" ", 16)) },
			want: malformedKey,
		},
		{
			name: "hmac_key of 16 NUL bytes",
			edit: func(c *Config) { c.HMACKey = configopaque.String(strings.Repeat("\x00", 16)) },
			want: malformedKey,
		},
		{
			name: "hmac_key with an embedded NUL byte",
			edit: func(c *Config) { c.HMACKey = "backfill-test\x00hmac-key-0123" },
			want: malformedKey,
		},
		{
			name: "hmac_key with a trailing newline",
			edit: func(c *Config) { c.HMACKey = testHMACKey + "\n" },
			want: malformedKey,
		},
		{
			name: "hmac_key with a leading space",
			edit: func(c *Config) { c.HMACKey = " " + testHMACKey },
			want: malformedKey,
		},
		{
			name: "invalid hmac_key_id while redaction is disabled",
			edit: func(c *Config) { c.Redact = false; c.HMACKeyID = "2026:a" },
			want: "redaction: hmac_key_id must be 1 to 32 ASCII letters, digits, '_', or '-'",
		},
		{
			name: "empty pseudonymize_keys entry while redaction is disabled",
			edit: func(c *Config) { c.Redact = false; c.PseudonymizeKeys = []string{"user.id", " "} },
			want: "redaction: pseudonymize_keys[1] is empty",
		},
		{
			name: "overlaps a built-in blocked key",
			edit: func(c *Config) { c.PseudonymizeKeys = []string{"user.id", "Authorization"} },
			want: `redaction: pseudonymize_keys[1] "Authorization" overlaps blocked key "authorization"`,
		},
		{
			name: "overlaps blocked_keys",
			edit: func(c *Config) { c.DisableDefaultKeys = true; c.BlockedKeys = []string{"user.*"} },
			want: `redaction: pseudonymize_keys[0] "user.id" overlaps blocked key "user.*"`,
		},
		{
			name: "insert_id_attribute is pseudonymized",
			edit: func(c *Config) { c.InsertIDAttribute = "USER.ID" },
			want: `redaction: insert_id_attribute "USER.ID" matches pseudonymize_keys and would be replaced by a pseudonym on every record`,
		},
		{
			name: "log_name_attribute is pseudonymized",
			edit: func(c *Config) { c.PseudonymizeKeys = []string{"app.*"}; c.LogNameAttribute = "app.log" },
			want: `redaction: log_name_attribute "app.log" matches pseudonymize_keys and would be replaced by a pseudonym on every record`,
		},
		{
			name: "disable_default_keys leaves nothing to redact",
			edit: func(c *Config) { c.DisableDefaultKeys = true; c.PseudonymizeKeys = nil },
			want: "redaction: redact is enabled but disable_default_keys leaves no blocked_keys and no blocked_value_patterns, and pseudonymize_keys is empty",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			tc.edit(&c)
			err := c.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want %q", err, tc.want)
			}
			hk := string(c.HMACKey)
			for _, k := range []string{hk, strings.Trim(hk, " \t\n\r\v\f\x00")} {
				if k != "" && strings.Contains(err.Error(), k) {
					t.Fatal("Validate() error includes hmac_key")
				}
			}
			e := newTestEnv(t)
			ld, records := newLogs(1, "event", logTime)
			records.At(0).Attributes().PutStr("user.id", "alice")
			e.gcs.put("exports/logs.jsonl", jsonl(logsJSON(t, ld)))
			runCfg := e.config()
			runCfg.Redact = c.Redact
			runCfg.DisableDefaultKeys = c.DisableDefaultKeys
			runCfg.BlockedKeys = c.BlockedKeys
			runCfg.HMACKey = c.HMACKey
			runCfg.HMACKeyID = c.HMACKeyID
			runCfg.PseudonymizeKeys = c.PseudonymizeKeys
			runCfg.InsertIDAttribute = c.InsertIDAttribute
			runCfg.LogNameAttribute = c.LogNameAttribute
			if _, err := Run(context.Background(), runCfg); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Run() error = %v, want %q", err, tc.want)
			}
			if got := e.bq.RowCount(DefaultLogsTable); got != 0 {
				t.Errorf("otel_logs holds %d rows after a rejected redaction config, want 0", got)
			}
		})
	}
}

// TestFallbackWarningNamesOnlyNonEmptyAttributeLists checks that the
// OnWarning text names an attribute list only when it has entries, so a
// collision that reports only pseudonymized attributes carries no empty
// matched_attributes= token.
func TestFallbackWarningNamesOnlyNonEmptyAttributeLists(t *testing.T) {
	base := transform.RedactionFallbackCollision{Column: "log_name", ConfigField: "logs.log_name_attribute"}
	for _, tc := range []struct {
		name                   string
		matched, pseudonymized []string
		want                   string
	}{
		{name: "masked", matched: []string{"log.iostream"}, want: " (matched_attributes=log.iostream)"},
		{
			name:          "masked and pseudonymized",
			matched:       []string{"log.iostream", "log.file.name"},
			pseudonymized: []string{"log.file.name"},
			want:          " (matched_attributes=log.iostream,log.file.name pseudonymized_attributes=log.file.name)",
		},
		{name: "pseudonymized only", pseudonymized: []string{"log.iostream"}, want: " (pseudonymized_attributes=log.iostream)"},
		{name: "no attributes", want: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			c.MatchedAttributes, c.PseudonymizedAttributes = tc.matched, tc.pseudonymized
			got := fallbackWarning(c)
			if want := c.Message() + tc.want; got != want {
				t.Fatalf("fallbackWarning = %q, want %q", got, want)
			}
			for _, empty := range []string{"_attributes= ", "_attributes=)", "()"} {
				if strings.Contains(got, empty) {
					t.Fatalf("fallbackWarning = %q holds the empty token %q", got, empty)
				}
			}
		})
	}
}

func TestRedactionValidatesJSONScrubbing(t *testing.T) {
	base := Config{
		Source:           testSource,
		Project:          testProject,
		Dataset:          testDataset,
		Redact:           true,
		ParseJSONStrings: true,
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("Validate() = %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*Config)
		want string
	}{
		{
			name: "negative max_json_parse_bytes when disabled",
			edit: func(c *Config) { c.Redact = false; c.MaxJSONParseBytes = -1 },
			want: "redaction: max_json_parse_bytes must be between 0 and 1048576",
		},
		{
			name: "over-max max_json_parse_bytes when disabled",
			edit: func(c *Config) { c.Redact = false; c.MaxJSONParseBytes = 1048577 },
			want: "redaction: max_json_parse_bytes must be between 0 and 1048576",
		},
		{
			name: "negative max_json_parse_depth when disabled",
			edit: func(c *Config) { c.Redact = false; c.MaxJSONParseDepth = -1 },
			want: "redaction: max_json_parse_depth must be between 0 and 64",
		},
		{
			name: "over-max max_json_parse_depth when disabled",
			edit: func(c *Config) { c.Redact = false; c.MaxJSONParseDepth = 65 },
			want: "redaction: max_json_parse_depth must be between 0 and 64",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			tc.edit(&c)
			if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate() = %v, want %q", err, tc.want)
			}
			e := newTestEnv(t)
			ld, _ := newLogs(1, "event", logTime)
			e.gcs.put("exports/logs.jsonl", jsonl(logsJSON(t, ld)))
			runCfg := e.config()
			runCfg.Redact = c.Redact
			runCfg.ParseJSONStrings = c.ParseJSONStrings
			runCfg.MaxJSONParseBytes = c.MaxJSONParseBytes
			runCfg.MaxJSONParseDepth = c.MaxJSONParseDepth
			if _, err := Run(context.Background(), runCfg); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Run() error = %v, want %q", err, tc.want)
			}
			if got := e.bq.RowCount(DefaultLogsTable); got != 0 {
				t.Errorf("otel_logs holds %d rows after rejected config, want 0", got)
			}
		})
	}
}

func TestRunScrubsJSONStringsBeforeAppending(t *testing.T) {
	e := newTestEnv(t)
	td, spans := newSpans(1, "json-scrub", spanStart)
	spans.At(0).Attributes().PutStr("payload", `{"password":"span-pw","user.id":"alice","big":9007199254740993}`)
	spans.At(0).Attributes().PutStr("malformed", `{"password":"kept-in-malformed", "note": "Bearer tok-malformed"`)
	ld, records := newLogs(1, "event", logTime)
	records.At(0).Body().SetStr(`{"password":"body-pw","user.id":"bob","note":"Bearer tok-body"}`)
	md, points := newMetrics(1, metricTime)
	points.At(0).Attributes().PutStr("payload", `{"password":"metric-pw","user.id":"carol"}`)
	e.gcs.put("exports/json_scrub.jsonl", jsonl(tracesJSON(t, td), logsJSON(t, ld), metricsJSON(t, md)))

	cfg := e.config()
	cfg.Redact = true
	cfg.RedactLogBody = true
	cfg.BlockedValuePatterns = []string{`Bearer [A-Za-z0-9._-]+`}
	cfg.HMACKey = testHMACKey
	cfg.HMACKeyID = "bf"
	cfg.PseudonymizeKeys = []string{"user.id"}
	cfg.ParseJSONStrings = true
	if rep := mustRun(t, cfg); !rep.Complete() {
		t.Fatalf("Complete() = false: %+v", rep.Failures)
	}

	spanDump := fmt.Sprint(e.bq.Rows(DefaultTracesTable)[0])
	for _, secret := range []string{"span-pw", "alice", "tok-malformed"} {
		if strings.Contains(spanDump, secret) {
			t.Errorf("span row leaked %q: %s", secret, spanDump)
		}
	}
	if !strings.Contains(spanDump, "9007199254740993") || !strings.Contains(spanDump, wantPseudonym("bf", "alice")) {
		t.Errorf("span row missing preserved integer or pseudonym: %s", spanDump)
	}

	logDump := fmt.Sprint(e.bq.Rows(DefaultLogsTable)[0])
	for _, secret := range []string{"body-pw", "bob", "tok-body"} {
		if strings.Contains(logDump, secret) {
			t.Errorf("log row leaked %q: %s", secret, logDump)
		}
	}
	if !strings.Contains(logDump, wantPseudonym("bf", "bob")) {
		t.Errorf("log row missing pseudonym: %s", logDump)
	}

	metricDump := fmt.Sprint(e.bq.Rows(DefaultMetricsTable)[0])
	for _, secret := range []string{"metric-pw", "carol"} {
		if strings.Contains(metricDump, secret) {
			t.Errorf("metric row leaked %q: %s", secret, metricDump)
		}
	}
	if !strings.Contains(metricDump, wantPseudonym("bf", "carol")) {
		t.Errorf("metric row missing pseudonym: %s", metricDump)
	}

	t.Run("max_json_parse_bytes and max_json_parse_depth bounds forwarded", func(t *testing.T) {
		e2 := newTestEnv(t)
		td2, spans2 := newSpans(1, "json-bounds", spanStart)
		// Depth 2: parsed under MaxJSONParseDepth=2.
		spans2.At(0).Attributes().PutStr("shallow", `{"a":{"password":"shallow-pw"}}`)
		// Depth 3: exceeds MaxJSONParseDepth=2 -> falls back to value patterns.
		spans2.At(0).Attributes().PutStr("deep", `{"a":{"b":{"password":"deep-pw","note":"Bearer tok-depth"}}}`)
		// Exceeds MaxJSONParseBytes=48 -> falls back to value patterns.
		spans2.At(0).Attributes().PutStr("oversized", `{"password":"over-pw","pad":"12345678901234567890","note":"Bearer tok-over"}`)
		e2.gcs.put("exports/bounds.jsonl", jsonl(tracesJSON(t, td2)))

		cfg2 := e2.config()
		cfg2.Redact = true
		cfg2.BlockedValuePatterns = []string{`Bearer [A-Za-z0-9._-]+`}
		cfg2.ParseJSONStrings = true
		cfg2.MaxJSONParseBytes = 64
		cfg2.MaxJSONParseDepth = 2
		if rep := mustRun(t, cfg2); !rep.Complete() {
			t.Fatalf("Complete() = false: %+v", rep.Failures)
		}

		dump := fmt.Sprint(e2.bq.Rows(DefaultTracesTable)[0])
		if strings.Contains(dump, "shallow-pw") {
			t.Errorf("depth-2 blocked key leaked: %s", dump)
		}
		if strings.Contains(dump, "tok-depth") || strings.Contains(dump, "tok-over") {
			t.Errorf("fallback value pattern leaked: %s", dump)
		}
		// Prove depth and byte bounds were actually forwarded (not silently left at defaults 16 / 65536).
		if !strings.Contains(dump, "deep-pw") {
			t.Errorf("expected depth-3 JSON to exceed MaxJSONParseDepth=2 and fall back to pattern-only scrubbing: %s", dump)
		}
		if !strings.Contains(dump, "over-pw") {
			t.Errorf("expected >64-byte JSON to exceed MaxJSONParseBytes=64 and fall back to pattern-only scrubbing: %s", dump)
		}
	})
}

func TestRunPseudonymizesBeforeAppending(t *testing.T) {
	for _, tc := range []struct {
		name         string
		disableBuilt bool
		wantAuthKept bool
	}{
		{name: "alongside the built-in keys", wantAuthKept: false},
		{name: "with disable_default_keys and only pseudonymize_keys", disableBuilt: true, wantAuthKept: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			td, spans := newSpans(1, "pseudonym", spanStart)
			spans.At(0).Attributes().PutStr("user.id", "alice")
			spans.At(0).Attributes().PutStr("authorization", "Bearer span-cleartext")
			ld, records := newLogs(1, "event", logTime)
			records.At(0).Attributes().PutStr("User.Id", "bob")
			md, points := newMetrics(1, metricTime)
			points.At(0).Attributes().PutStr("user.id", "carol")
			e.gcs.put("exports/pseudonyms.jsonl", jsonl(tracesJSON(t, td), logsJSON(t, ld), metricsJSON(t, md)))

			cfg := e.config()
			cfg.Redact = true
			cfg.DisableDefaultKeys = tc.disableBuilt
			cfg.HMACKey = testHMACKey
			cfg.HMACKeyID = "k2026"
			cfg.PseudonymizeKeys = []string{"user.id"}
			if rep := mustRun(t, cfg); !rep.Complete() {
				t.Fatalf("Complete() = false: %+v", rep.Failures)
			}
			for table, value := range map[string]string{
				DefaultTracesTable:  "alice",
				DefaultLogsTable:    "bob",
				DefaultMetricsTable: "carol",
			} {
				dump := fmt.Sprint(e.bq.Rows(table))
				if strings.Contains(dump, `"`+value+`"`) {
					t.Errorf("%s rows hold %q in the clear: %s", table, value, dump)
				}
				if want := wantPseudonym("k2026", value); !strings.Contains(dump, want) {
					t.Errorf("%s rows do not hold the pseudonym %q: %s", table, want, dump)
				}
				if strings.Contains(dump, testHMACKey) {
					t.Errorf("%s rows hold hmac_key", table)
				}
			}
			spansDump := fmt.Sprint(e.bq.Rows(DefaultTracesTable))
			if got := strings.Contains(spansDump, "span-cleartext"); got != tc.wantAuthKept {
				t.Errorf("authorization cleartext present = %v, want %v: %s", got, tc.wantAuthKept, spansDump)
			}
		})
	}
}

func TestRedactionRejectsBlockedLogIdentityAttributes(t *testing.T) {
	base := Config{Source: testSource, Project: testProject, Dataset: testDataset, Redact: true}
	for _, tc := range []struct {
		name string
		edit func(*Config)
		want string
	}{
		{
			name: "insert_id_attribute matches built-in exact blocked key",
			edit: func(c *Config) { c.InsertIDAttribute = "authorization" },
			want: `redaction: insert_id_attribute "authorization" matches a blocked redaction key`,
		},
		{
			name: "insert_id_attribute matches built-in glob blocked key",
			edit: func(c *Config) { c.InsertIDAttribute = "user_secret_id" },
			want: `redaction: insert_id_attribute "user_secret_id" matches a blocked redaction key`,
		},
		{
			name: "insert_id_attribute matches custom exact key with DisableDefaultKeys",
			edit: func(c *Config) {
				c.DisableDefaultKeys = true
				c.BlockedKeys = []string{"session_token"}
				c.InsertIDAttribute = "session_token"
			},
			want: `redaction: insert_id_attribute "session_token" matches a blocked redaction key`,
		},
		{
			name: "insert_id_attribute matches custom glob key with DisableDefaultKeys",
			edit: func(c *Config) {
				c.DisableDefaultKeys = true
				c.BlockedKeys = []string{"session_*"}
				c.InsertIDAttribute = "session_token"
			},
			want: `redaction: insert_id_attribute "session_token" matches a blocked redaction key`,
		},
		{
			name: "log_name_attribute matches built-in exact blocked key",
			edit: func(c *Config) { c.LogNameAttribute = "api_key" },
			want: `redaction: log_name_attribute "api_key" matches a blocked redaction key`,
		},
		{
			name: "log_name_attribute matches built-in glob blocked key",
			edit: func(c *Config) { c.LogNameAttribute = "oauth_token" },
			want: `redaction: log_name_attribute "oauth_token" matches a blocked redaction key`,
		},
		{
			name: "log_name_attribute matches custom glob key with DisableDefaultKeys",
			edit: func(c *Config) {
				c.DisableDefaultKeys = true
				c.BlockedKeys = []string{"tenant.*.secret"}
				c.LogNameAttribute = "tenant.prod.secret"
			},
			want: `redaction: log_name_attribute "tenant.prod.secret" matches a blocked redaction key`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := base
			tc.edit(&c)
			if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Validate() = %v, want %q", err, tc.want)
			}
			e := newTestEnv(t)
			ld, records := newLogs(2, "event", logTime)
			records.At(0).Attributes().PutStr(c.InsertIDAttribute, "id-1")
			records.At(1).Attributes().PutStr(c.InsertIDAttribute, "id-2")
			e.gcs.put("exports/logs.jsonl", jsonl(logsJSON(t, ld)))
			runCfg := e.config()
			runCfg.Redact = c.Redact
			runCfg.DisableDefaultKeys = c.DisableDefaultKeys
			runCfg.BlockedKeys = c.BlockedKeys
			runCfg.InsertIDAttribute = c.InsertIDAttribute
			runCfg.LogNameAttribute = c.LogNameAttribute
			if _, err := Run(context.Background(), runCfg); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Run() error = %v, want %q", err, tc.want)
			}
			if got := e.bq.RowCount(DefaultLogsTable); got != 0 {
				t.Errorf("otel_logs holds %d rows after rejected identity config, want 0", got)
			}
		})
	}

	// Row-level check: when InsertIDAttribute and LogNameAttribute do NOT match
	// built-in or custom globs, distinct records keep distinct insert_id and
	// log_name values while sibling blocked attributes are masked.
	e := newTestEnv(t)
	ld, records := newLogs(2, "audit event", logTime)
	records.At(0).Attributes().PutStr("app.record_id", "rec-1")
	records.At(0).Attributes().PutStr("app.log", "audit-a")
	records.At(0).Attributes().PutStr("session_token", "tok-1")
	records.At(1).Attributes().PutStr("app.record_id", "rec-2")
	records.At(1).Attributes().PutStr("app.log", "audit-b")
	records.At(1).Attributes().PutStr("session_token", "tok-2")
	e.gcs.put("exports/logs.jsonl", jsonl(logsJSON(t, ld)))

	cfg := e.config()
	cfg.Redact = true
	cfg.BlockedKeys = []string{"session_*"}
	cfg.InsertIDAttribute = "app.record_id"
	cfg.LogNameAttribute = "app.log"
	rep := mustRun(t, cfg)
	if !rep.Complete() {
		t.Fatalf("Complete() = false: %+v", rep.Failures)
	}
	rows := e.bq.Rows(DefaultLogsTable)
	if len(rows) != 2 {
		t.Fatalf("otel_logs holds %d rows, want 2", len(rows))
	}
	if got := []string{fmt.Sprint(rows[0]["insert_id"]), fmt.Sprint(rows[1]["insert_id"])}; !slices.Equal(got, []string{"rec-1", "rec-2"}) {
		t.Errorf("insert_id values = %v, want [rec-1 rec-2]", got)
	}
	if got := []string{fmt.Sprint(rows[0]["log_name"]), fmt.Sprint(rows[1]["log_name"])}; !slices.Equal(got, []string{"audit-a", "audit-b"}) {
		t.Errorf("log_name values = %v, want [audit-a audit-b]", got)
	}
	if dump := fmt.Sprint(rows); strings.Contains(dump, "tok-1") || strings.Contains(dump, "tok-2") {
		t.Errorf("session_token leaked in rows: %s", dump)
	}
}

func TestRunWarnsOnRedactedFallbackIdentityAttrs(t *testing.T) {
	t.Run("warns once per affected column per run across multiple objects and repeated runs", func(t *testing.T) {
		type wantWarning struct {
			subs       []string
			rejectSubs []string
		}
		cases := []struct {
			name         string
			signal       string
			edit         func(*Config)
			wantWarnings []wantWarning
		}{
			{
				name:   "unset log_name_attribute with log.iostream blocked",
				signal: SignalLogs,
				edit: func(c *Config) {
					c.BlockedKeys = []string{" LOG.IOSTREAM "}
				},
				wantWarnings: []wantWarning{
					{
						subs: []string{
							"while logs.log_name_attribute is unset",
							"may use a masked fallback for log_name",
							"with a non-empty string on every record",
							"matched_attributes=log.iostream",
						},
					},
				},
			},
			{
				name:   "glob colliding with both fallback lists",
				signal: SignalAuto,
				edit: func(c *Config) {
					c.BlockedKeys = []string{"gcp.*"}
				},
				wantWarnings: []wantWarning{
					{
						subs: []string{
							"while logs.insert_id_attribute is unset",
							"may use a masked fallback for insert_id",
							"matched_attributes=gcp.insert.id,gcp.insert_id",
						},
					},
					{
						subs: []string{
							"while logs.log_name_attribute is unset",
							"may use a masked fallback for log_name",
							"matched_attributes=gcp.log_name",
						},
					},
				},
			},
			{
				name:   "unset log_name_attribute with log.iostream pseudonymized",
				signal: SignalLogs,
				edit: func(c *Config) {
					c.HMACKey = testHMACKey
					c.PseudonymizeKeys = []string{"log.iostream"}
				},
				wantWarnings: []wantWarning{
					{
						subs: []string{
							"redaction.pseudonymize_keys matches built-in fallback log_name attribute(s)",
							"may use a pseudonymized fallback for log_name",
							"matched_attributes=log.iostream",
							"pseudonymized_attributes=log.iostream",
						},
						rejectSubs: []string{testHMACKey},
					},
				},
			},
			{
				name:   "fallback keys both blocked and pseudonymized",
				signal: SignalAuto,
				edit: func(c *Config) {
					c.BlockedKeys = []string{"gcp.insert.id"}
					c.HMACKey = testHMACKey
					c.PseudonymizeKeys = []string{"gcp.insert_id"}
				},
				wantWarnings: []wantWarning{
					{
						subs: []string{
							"redaction.blocked_keys and redaction.pseudonymize_keys match built-in fallback insert_id attribute(s)",
							"may use a masked or pseudonymized fallback for insert_id",
							"matched_attributes=gcp.insert.id,gcp.insert_id",
							"pseudonymized_attributes=gcp.insert_id",
						},
					},
				},
			},
			{
				name:   "explicit attributes set while fallback keys are blocked",
				signal: SignalLogs,
				edit: func(c *Config) {
					c.BlockedKeys = []string{"log.iostream", "gcp.insert.id"}
					c.InsertIDAttribute = "custom.insert_id"
					c.LogNameAttribute = "custom.log_name"
				},
				wantWarnings: []wantWarning{
					{
						subs: []string{
							`records without a non-empty string in logs.insert_id_attribute ("custom.insert_id") may use a masked fallback for insert_id`,
							"ensure every record sets logs.insert_id_attribute to a non-empty string",
							"matched_attributes=gcp.insert.id",
						},
						rejectSubs: []string{"is unset"},
					},
					{
						subs: []string{
							`records without a non-empty string in logs.log_name_attribute ("custom.log_name") may use a masked fallback for log_name`,
							"ensure every record sets logs.log_name_attribute to a non-empty string",
							"matched_attributes=log.iostream",
						},
						rejectSubs: []string{"is unset", "pseudonymized_attributes="},
					},
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				e := newTestEnv(t)
				ld1, _ := newLogs(1, "first object", logTime)
				ld2, _ := newLogs(1, "second object", logTime.Add(time.Second))
				e.gcs.put("exports/logs-1.jsonl", jsonl(logsJSON(t, ld1)))
				e.gcs.put("exports/logs-2.jsonl", jsonl(logsJSON(t, ld2)))

				cfg := e.config()
				cfg.Signal = tc.signal
				cfg.Redact = true
				tc.edit(&cfg)
				var warnings []string
				cfg.OnWarning = func(msg string) {
					warnings = append(warnings, msg)
				}

				for runNum := 1; runNum <= 2; runNum++ {
					warnings = nil
					rep := mustRun(t, cfg)
					if !rep.Complete() {
						t.Fatalf("run %d: Complete() = false: %+v", runNum, rep.Failures)
					}
					if rep.Objects != 2 {
						t.Fatalf("run %d: Objects = %d, want 2", runNum, rep.Objects)
					}
					if len(warnings) != len(tc.wantWarnings) {
						t.Fatalf("run %d: emitted %d warning(s), want %d: %q", runNum, len(warnings), len(tc.wantWarnings), warnings)
					}
					for _, want := range tc.wantWarnings {
						matches := 0
						for _, got := range warnings {
							ok := true
							for _, sub := range want.subs {
								if !strings.Contains(got, sub) {
									ok = false
									break
								}
							}
							if !ok {
								continue
							}
							for _, reject := range want.rejectSubs {
								if strings.Contains(got, reject) {
									t.Errorf("run %d: warning %q unexpectedly contained %q", runNum, got, reject)
								}
							}
							matches++
						}
						if matches != 1 {
							t.Errorf("run %d: matched %d warnings for %v, want exactly 1 (warnings=%q)", runNum, matches, want.subs, warnings)
						}
					}
				}
			})
		}
	})

	t.Run("does not warn for default redaction, disabled redaction, or non-logs signals", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			edit func(*Config)
		}{
			{
				name: "default redaction enabled",
				edit: func(c *Config) {
					c.Signal = SignalLogs
					c.Redact = true
				},
			},
			{
				name: "redaction disabled",
				edit: func(c *Config) {
					c.Signal = SignalLogs
					c.Redact = false
					c.BlockedKeys = []string{"log.iostream", "gcp.insert.id"}
				},
			},
			{
				name: "traces signal only",
				edit: func(c *Config) {
					c.Signal = SignalTraces
					c.Redact = true
					c.BlockedKeys = []string{"log.iostream", "gcp.insert.id"}
				},
			},
			{
				name: "metrics signal only",
				edit: func(c *Config) {
					c.Signal = SignalMetrics
					c.Redact = true
					c.BlockedKeys = []string{"log.iostream", "gcp.insert.id"}
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := newTestEnv(t)
				cfg := e.config()
				tc.edit(&cfg)
				var warnings []string
				cfg.OnWarning = func(msg string) {
					warnings = append(warnings, msg)
				}
				if rep := mustRun(t, cfg); !rep.Complete() {
					t.Fatalf("Complete() = false: %+v", rep.Failures)
				}
				if len(warnings) != 0 {
					t.Fatalf("unexpected warnings: %v", warnings)
				}
			})
		}
	})
}

func TestRunSignalSkipsOtherSignals(t *testing.T) {
	e := newTestEnv(t)
	e.gcs.put("exports/mixed.jsonl", jsonl(
		spansLine(t, 1, "skipped", spanStart),
		logsLine(t, 2, "kept", logTime),
		metricsLine(t, 3, metricTime),
	))
	cfg := e.config()
	cfg.Signal = SignalLogs
	cfg.LogsTable = "archive_logs"
	rep := mustRun(t, cfg)

	if rep.Lines != 3 || rep.OtherSignalLines != 2 || !rep.Complete() {
		t.Errorf("lines %d, other %d, complete %v; want 3, 2, true", rep.Lines, rep.OtherSignalLines, rep.Complete())
	}
	want := []SignalReport{{Signal: SignalLogs, Table: "archive_logs", Records: 2, Appended: 2}}
	if fmt.Sprint(rep.Signals) != fmt.Sprint(want) {
		t.Errorf("Signals = %+v, want %+v", rep.Signals, want)
	}
	for table, want := range map[string]int{"archive_logs": 2, DefaultLogsTable: 0, DefaultTracesTable: 0, DefaultMetricsTable: 0} {
		if got := e.bq.RowCount(table); got != want {
			t.Errorf("%s holds %d rows, want %d", table, got, want)
		}
	}
}

func TestRunBatchesAppends(t *testing.T) {
	e := newTestEnv(t)
	e.gcs.put("exports/spans.jsonl", jsonl(
		spansLine(t, 4, "a", spanStart),
		spansLine(t, 3, "b", spanStart.Add(time.Hour)),
	))
	cfg := e.config()
	cfg.BatchSize = 3
	cfg.MaxWorkers = 1
	rep := mustRun(t, cfg)

	if got := signalReport(t, rep, SignalTraces).Appended; got != 7 {
		t.Errorf("appended %d spans, want 7", got)
	}
	// Batches fill across lines: 3, 3, then the last 1.
	if got := e.requests(); got != 3 {
		t.Errorf("%d append requests, want 3", got)
	}
}

func TestRunWorkers(t *testing.T) {
	for _, tc := range []struct {
		name    string
		workers int
		check   func(maxInflight int) bool
		want    string
	}{
		{"objects are read concurrently", 4, func(n int) bool { return n >= 2 }, "at least 2"},
		{"max workers caps concurrency", 1, func(n int) bool { return n == 1 }, "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			for i := range 4 {
				e.gcs.put(fmt.Sprintf("exports/part-%d.jsonl", i), jsonl(spansLine(t, 1, fmt.Sprintf("part%d", i), spanStart)))
			}
			e.gcs.edit(func() { e.gcs.barrier = tc.workers > 1 })
			cfg := e.config()
			cfg.MaxWorkers = tc.workers
			rep := mustRun(t, cfg)

			if got := signalReport(t, rep, SignalTraces).Appended; got != 4 || !rep.Complete() {
				t.Errorf("appended %d spans, complete %v; want 4, true", got, rep.Complete())
			}
			e.gcs.edit(func() {
				if !tc.check(e.gcs.maxInflight) {
					t.Errorf("%d downloads at once, want %s", e.gcs.maxInflight, tc.want)
				}
			})
		})
	}
}

func TestFakeGCSAwaitOverlap(t *testing.T) {
	t.Run("wakes immediately on overlap signal", func(t *testing.T) {
		f := &fakeGCS{overlapCh: make(chan struct{}), overlapTimeout: 3 * time.Second}
		done := make(chan bool, 1)
		go func() {
			done <- f.awaitOverlap(context.Background())
		}()
		f.mu.Lock()
		f.overlapClosed = true
		close(f.overlapCh)
		f.mu.Unlock()
		timer := time.NewTimer(time.Second)
		defer timer.Stop()
		select {
		case ok := <-done:
			if !ok {
				t.Fatal("awaitOverlap = false, want true when overlap signal closes")
			}
		case <-timer.C:
			t.Fatal("awaitOverlap did not wake when overlap signal closed")
		}
	})

	t.Run("unblocks immediately on context cancellation", func(t *testing.T) {
		f := &fakeGCS{overlapCh: make(chan struct{}), overlapTimeout: 5 * time.Second}
		t.Cleanup(func() {
			f.mu.Lock()
			if !f.overlapClosed {
				f.overlapClosed = true
				close(f.overlapCh)
			}
			f.mu.Unlock()
		})
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan bool, 1)
		go func() {
			done <- f.awaitOverlap(ctx)
		}()
		cancel()
		timer := time.NewTimer(time.Second)
		defer timer.Stop()
		select {
		case ok := <-done:
			if ok {
				t.Fatal("awaitOverlap = true, want false on context cancellation")
			}
		case <-timer.C:
			t.Fatal("awaitOverlap did not unblock on context cancellation")
		}
	})

	t.Run("returns false when overlap timer expires", func(t *testing.T) {
		f := &fakeGCS{overlapCh: make(chan struct{}), overlapTimeout: 20 * time.Millisecond}
		if f.awaitOverlap(context.Background()) {
			t.Fatal("awaitOverlap = true, want false on timeout")
		}
	})
}

func TestBackfillTestShutdownWithTimeout(t *testing.T) {
	t.Run("returns nil when shutdown completes within timeout", func(t *testing.T) {
		if err := backfillTestShutdownWithTimeout(func(context.Context) error { return nil }, time.Second); err != nil {
			t.Fatalf("backfillTestShutdownWithTimeout = %v, want nil", err)
		}
	})

	t.Run("returns non-timeout error before deadline expiry", func(t *testing.T) {
		inner := errors.New("flush failed")
		err := backfillTestShutdownWithTimeout(func(context.Context) error { return inner }, time.Second)
		if !errors.Is(err, inner) || errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("backfillTestShutdownWithTimeout = %v, want %v without DeadlineExceeded", err, inner)
		}
	})

	t.Run("normalizes nil return after deadline expiry", func(t *testing.T) {
		err := backfillTestShutdownWithTimeout(func(ctx context.Context) error {
			<-ctx.Done()
			return nil
		}, 20*time.Millisecond)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("backfillTestShutdownWithTimeout = %v, want context.DeadlineExceeded", err)
		}
	})

	t.Run("preserves deadline alongside non-timeout shutdown error", func(t *testing.T) {
		inner := errors.New("flush failed")
		err := backfillTestShutdownWithTimeout(func(ctx context.Context) error {
			<-ctx.Done()
			return inner
		}, 20*time.Millisecond)
		if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, inner) {
			t.Fatalf("backfillTestShutdownWithTimeout = %v, want both DeadlineExceeded and %v", err, inner)
		}
	})
}

func TestRunReportsLineProblems(t *testing.T) {
	e := newTestEnv(t)
	e.gcs.put("exports/bad.jsonl", jsonl(
		spansLine(t, 1, "good", spanStart),
		"not json",
		`{"hello":"world"}`,
		`[1,2,3]`,
		`{"resourceSpans":"nope"}`,
		strings.Repeat("x", 3000),
		spansLine(t, 1, "trailing-html", spanStart)+"<html>502 Bad Gateway</html>",
		spansLine(t, 1, "first-env", spanStart)+spansLine(t, 1, "second-env", spanStart),
		"",
		logsLine(t, 1, "good", logTime),
	))
	cfg := e.config()
	cfg.MaxLineBytes = 2048
	var results []ObjectResult
	cfg.OnObject = func(r ObjectResult) { results = append(results, r) }
	rep := mustRun(t, cfg)

	if rep.Complete() {
		t.Error("Complete() = true, want false")
	}
	if rep.Lines != 9 || rep.MalformedLines != 7 || rep.FailedObjects != 1 || rep.FailureCount != 7 {
		t.Errorf("lines %d, malformed %d, failed objects %d, failures %d; want 9, 7, 1, 7",
			rep.Lines, rep.MalformedLines, rep.FailedObjects, rep.FailureCount)
	}
	wantErrs := map[int64]string{
		2: "not valid JSON",
		3: errNotExportRequest.Error(),
		4: "not a JSON object",
		5: "decoding OTLP JSON traces",
		6: "line longer than 2048 bytes",
		7: "not valid JSON",
		8: "not valid JSON: trailing data after JSON object",
	}
	for _, f := range rep.Failures {
		want, ok := wantErrs[f.Line]
		if !ok || !strings.Contains(f.Error, want) || f.Object != "gs://archive-bucket/exports/bad.jsonl" {
			t.Errorf("unexpected failure %+v", f)
		}
		delete(wantErrs, f.Line)
	}
	if len(wantErrs) > 0 {
		t.Errorf("no failures reported for lines %v", wantErrs)
	}
	if signalReport(t, rep, SignalTraces).Appended != 1 || signalReport(t, rep, SignalLogs).Appended != 1 {
		t.Errorf("the good lines were not appended: %+v", rep.Signals)
	}
	if len(results) != 1 || results[0].Lines != 9 || results[0].Failures != 7 || results[0].Err != nil {
		t.Errorf("OnObject saw %+v", results)
	}
}

func TestRunRetriesTransientAppendFailures(t *testing.T) {
	for _, mode := range []bqfake.FaultMode{bqfake.FaultUnavailable, bqfake.FaultResourceExhausted, bqfake.FaultStreamClosed} {
		t.Run(fmt.Sprint(mode), func(t *testing.T) {
			e := newTestEnv(t)
			e.gcs.put("exports/spans.jsonl", jsonl(spansLine(t, 2, "retried", spanStart)))
			e.bq.EnqueueFault(bqfake.Fault{Mode: mode, Table: DefaultTracesTable}, bqfake.Fault{Mode: mode, Table: DefaultTracesTable})
			rep := mustRun(t, e.config())

			if got := signalReport(t, rep, SignalTraces); got.Appended != 2 || !rep.Complete() {
				t.Errorf("traces %+v, failures %+v; want 2 appended", got, rep.Failures)
			}
			if got := e.bq.RowCount(DefaultTracesTable); got != 2 {
				t.Errorf("otel_spans holds %d rows, want 2", got)
			}
		})
	}
}

func TestRunGivesUpAfterMaxAttempts(t *testing.T) {
	e := newTestEnv(t)
	e.gcs.put("exports/spans.jsonl", jsonl(spansLine(t, 2, "lost", spanStart)))
	e.gcs.put("exports/later.jsonl", jsonl(spansLine(t, 1, "later", spanStart)))
	for range 3 {
		e.bq.EnqueueFault(bqfake.Fault{Mode: bqfake.FaultUnavailable, Table: DefaultTracesTable})
	}
	cfg := e.config()
	cfg.MaxAttempts = 3
	cfg.MaxWorkers = 1
	rep := mustRun(t, cfg)

	if rep.Complete() || rep.FailedObjects != 1 || len(rep.Failures) != 1 {
		t.Fatalf("complete %v, failed objects %d, failures %+v; want one failure", rep.Complete(), rep.FailedObjects, rep.Failures)
	}
	// Objects are read in name order, so later.jsonl meets the faults.
	if f := rep.Failures[0]; !strings.Contains(f.Error, "appending traces rows read by line 1 to otel_spans: giving up after 3 attempts: ") ||
		f.Object != "gs://archive-bucket/exports/later.jsonl" {
		t.Errorf("failure = %+v", f)
	}
	// The object that failed keeps its rows unwritten; the run went on.
	if got := signalReport(t, rep, SignalTraces); got.Appended != 2 || got.Unwritten != 1 {
		t.Errorf("traces %+v, want 2 appended and 1 unwritten", got)
	}
}

func TestRunResendsValidRowsAfterRowErrors(t *testing.T) {
	e := newTestEnv(t)
	e.gcs.put("exports/spans.jsonl", jsonl(spansLine(t, 3, "row", spanStart)))
	e.bq.EnqueueFault(bqfake.Fault{
		Mode:      bqfake.FaultRowErrors,
		Table:     DefaultTracesTable,
		RowErrors: []*storagepb.RowError{{Index: 1, Code: storagepb.RowError_FIELDS_ERROR, Message: "bad value"}},
	})
	rep := mustRun(t, e.config())

	want := SignalReport{Signal: SignalTraces, Table: DefaultTracesTable, Records: 3, Appended: 2,
		Rejected: map[string]int64{"row_error": 1}}
	if got := signalReport(t, rep, SignalTraces); fmt.Sprint(got) != fmt.Sprint(want) || !rep.Complete() {
		t.Errorf("traces %+v, complete %v; want %+v", got, rep.Complete(), want)
	}
	if got, want := column(e.bq.Rows(DefaultTracesTable), "name"), []string{"row-0", "row-2"}; !slices.Equal(got, want) {
		t.Errorf("appended spans %q, want %q", got, want)
	}
	if got := e.requests(); got != 2 {
		t.Errorf("%d append requests, want 2", got)
	}
}

func TestRunStopsOnPermanentAppendFailure(t *testing.T) {
	for _, tc := range []struct {
		name         string
		faults       []bqfake.Fault
		label        string
		wantRequests int
	}{
		{
			name:         "permission denied",
			faults:       []bqfake.Fault{{Mode: bqfake.FaultPermissionDenied, Table: DefaultTracesTable}},
			label:        bqi.LabelPermission,
			wantRequests: 1,
		},
		{
			name: "schema mismatch on a rebuilt stream",
			faults: []bqfake.Fault{
				{Mode: bqfake.FaultInvalidArgument, Table: DefaultTracesTable, Message: "schema mismatch: unknown field"},
				{Mode: bqfake.FaultInvalidArgument, Table: DefaultTracesTable, Message: "schema mismatch: unknown field"},
			},
			label:        bqi.LabelSchemaMismatch,
			wantRequests: 2,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			e.gcs.put("exports/spans.jsonl", jsonl(spansLine(t, 2, "denied", spanStart)))
			e.bq.EnqueueFault(tc.faults...)
			cfg := e.config()
			cfg.MaxWorkers = 1
			rep, err := Run(context.Background(), cfg)

			var permanent *PermanentError
			if !errors.As(err, &permanent) || permanent.Label != tc.label || permanent.Table != DefaultTracesTable {
				t.Fatalf("Run error = %v, want a *PermanentError labeled %s", err, tc.label)
			}
			if rep == nil || rep.Complete() || rep.Error != err.Error() || rep.FailureCount != 0 {
				t.Fatalf("report %+v: want the run's error and no object failures", rep)
			}
			if got := signalReport(t, rep, SignalTraces); got.Appended != 0 || got.Unwritten != 2 {
				t.Errorf("traces %+v, want 2 unwritten", got)
			}
			if got := e.requests(); got != tc.wantRequests {
				t.Errorf("%d append requests, want %d", got, tc.wantRequests)
			}
		})
	}

	t.Run("split batch with row errors and permanent failure aborts", func(t *testing.T) {
		e := newTestEnv(t)
		cfg := e.config()
		if err := cfg.normalize(); err != nil {
			t.Fatal(err)
		}
		lifetimeCtx, cancel := context.WithCancel(context.Background())
		defer cancel()
		client, err := managedwriter.NewClient(lifetimeCtx, cfg.Project, cfg.WriteClientOptions...)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = client.Close() }()
		ts, label := tableSchema(SignalTraces)
		enc, err := protoenc.New(ts)
		if err != nil {
			t.Fatal(err)
		}
		sk := &sink{
			table: DefaultTracesTable,
			enc:   enc,
			writer: bqi.NewWriter(lifetimeCtx, client, bqi.WriterOptions{
				Project:             cfg.Project,
				Dataset:             cfg.Dataset,
				Table:               DefaultTracesTable,
				Signal:              label,
				Descriptor:          enc.Descriptor(),
				MaxRequestBytes:     64,
				MaxInflightRequests: maxInflightRequests,
				MaxInflightBytes:    maxInflightBytes,
				StreamPoolSize:      1,
				TraceID:             writeTraceID,
			}),
		}
		defer func() { _ = sk.writer.Close() }()

		// Build 2 rows of 128 bytes each (> 64-byte MaxRequestBytes) so a single
		// Append call splits into two sub-requests.
		row := bytes.Repeat([]byte{0x08, 0x01}, 64)
		batch := [][]byte{row, row}
		e.bq.EnqueueFault(
			bqfake.Fault{
				Mode:      bqfake.FaultRowErrors,
				Table:     DefaultTracesTable,
				RowErrors: []*storagepb.RowError{{Index: 0, Code: storagepb.RowError_FIELDS_ERROR, Message: "bad row"}},
			},
			bqfake.Fault{
				Mode:  bqfake.FaultPermissionDenied,
				Table: DefaultTracesTable,
			},
		)
		r := &run{cfg: cfg}
		acked, refused, err := r.appendRows(context.Background(), sk, batch)

		var permanent *PermanentError
		if !errors.As(err, &permanent) || permanent.Label != bqi.LabelPermission || permanent.Table != DefaultTracesTable {
			t.Fatalf("appendRows error = %v, want *PermanentError labeled %s", err, bqi.LabelPermission)
		}
		if acked != 0 || refused != 1 {
			t.Errorf("acked=%d refused=%d, want acked=0 refused=1", acked, refused)
		}
		if got := e.requests(); got != 2 {
			t.Errorf("%d append requests, want 2 (no retry after permanent failure)", got)
		}
	})

	t.Run("final batch via batcher.flushAll with row errors and permanent failure aborts", func(t *testing.T) {
		e := newTestEnv(t)
		cfg := e.config()
		if err := cfg.normalize(); err != nil {
			t.Fatal(err)
		}
		lifetimeCtx, cancel := context.WithCancel(context.Background())
		defer cancel()
		client, err := managedwriter.NewClient(lifetimeCtx, cfg.Project, cfg.WriteClientOptions...)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = client.Close() }()
		ts, label := tableSchema(SignalTraces)
		enc, err := protoenc.New(ts)
		if err != nil {
			t.Fatal(err)
		}
		sk := &sink{
			table: DefaultTracesTable,
			enc:   enc,
			writer: bqi.NewWriter(lifetimeCtx, client, bqi.WriterOptions{
				Project:             cfg.Project,
				Dataset:             cfg.Dataset,
				Table:               DefaultTracesTable,
				Signal:              label,
				Descriptor:          enc.Descriptor(),
				MaxRequestBytes:     64,
				MaxInflightRequests: maxInflightRequests,
				MaxInflightBytes:    maxInflightBytes,
				StreamPoolSize:      1,
				TraceID:             writeTraceID,
			}),
		}
		defer func() { _ = sk.writer.Close() }()

		row := bytes.Repeat([]byte{0x08, 0x01}, 64)
		e.bq.EnqueueFault(
			bqfake.Fault{
				Mode:      bqfake.FaultRowErrors,
				Table:     DefaultTracesTable,
				RowErrors: []*storagepb.RowError{{Index: 0, Code: storagepb.RowError_FIELDS_ERROR, Message: "bad row"}},
			},
			bqfake.Fault{
				Mode:  bqfake.FaultPermissionDenied,
				Table: DefaultTracesTable,
			},
		)
		r := &run{
			cfg:    cfg,
			sinks:  map[string]*sink{SignalTraces: sk},
			totals: map[string]*signalStats{},
		}
		st := &objectStats{
			url:     "gs://" + testBucket + "/exports/final.jsonl",
			signals: map[string]*signalStats{SignalTraces: {records: 2, encoded: 2}},
		}
		b := &batcher{
			run:  r,
			st:   st,
			rows: map[string][][]byte{SignalTraces: {row, row}},
		}
		err = b.flushAll(context.Background(), 1)

		var permanent *PermanentError
		if !errors.As(err, &permanent) || permanent.Label != bqi.LabelPermission || permanent.Table != DefaultTracesTable {
			t.Fatalf("flushAll error = %v, want *PermanentError labeled %s", err, bqi.LabelPermission)
		}
		s := st.signal(SignalTraces)
		if s.appended != 0 || s.rejected["row_error"] != 1 || s.encoded-s.appended-s.rejected["row_error"] != 1 {
			t.Errorf("signal stats = %+v, want appended=0 rejected[row_error]=1 unwritten=1", s)
		}
		if got := e.requests(); got != 2 {
			t.Errorf("%d append requests, want 2 (no retry after permanent failure)", got)
		}
	})
}

func TestRunRebuildsStreamOnce(t *testing.T) {
	e := newTestEnv(t)
	e.gcs.put("exports/spans.jsonl", jsonl(spansLine(t, 2, "rebuilt", spanStart)))
	e.bq.EnqueueFault(bqfake.Fault{Mode: bqfake.FaultInvalidArgument, Table: DefaultTracesTable, Message: "schema mismatch: unknown field"})
	rep := mustRun(t, e.config())

	if got := signalReport(t, rep, SignalTraces); got.Appended != 2 || !rep.Complete() {
		t.Errorf("traces %+v, failures %+v; want 2 appended", got, rep.Failures)
	}
	if connections, _, _ := e.bq.Counts(); connections < 2 {
		t.Errorf("%d append connections, want a second one for the rebuilt stream", connections)
	}
}

func TestRunRecordsUnreadableObjects(t *testing.T) {
	e := newTestEnv(t)
	e.gcs.put("exports/a-missing.jsonl", nil, answering(http.StatusNotFound))
	e.gcs.put("exports/b-flaky.jsonl", jsonl(spansLine(t, 1, "flaky", spanStart)), failingFirst(2))
	e.gcs.put("exports/c-down.jsonl", jsonl(spansLine(t, 1, "down", spanStart)), answering(http.StatusServiceUnavailable))
	e.gcs.put("exports/d-good.jsonl", jsonl(spansLine(t, 2, "good", spanStart)))
	cfg := e.config()
	cfg.MaxAttempts = 3
	rep := mustRun(t, cfg)

	if rep.Complete() || rep.FailedObjects != 2 || rep.FailureCount != 2 {
		t.Fatalf("complete %v, failed objects %d, failures %+v; want 2", rep.Complete(), rep.FailedObjects, rep.Failures)
	}
	got := map[string]Failure{}
	for _, f := range rep.Failures {
		got[f.Object] = f
	}
	for object, want := range map[string]string{
		"gs://archive-bucket/exports/a-missing.jsonl": "opening the object: HTTP 404: object exports/a-missing.jsonl: Not Found",
		"gs://archive-bucket/exports/c-down.jsonl":    "opening the object: HTTP 503: object exports/c-down.jsonl: Service Unavailable",
	} {
		if f := got[object]; f.Error != want || f.Line != 0 {
			t.Errorf("failure for %s = %+v, want %q", object, f, want)
		}
	}
	for name, want := range map[string]int{
		"exports/a-missing.jsonl": 1,
		"exports/b-flaky.jsonl":   3,
		"exports/c-down.jsonl":    3,
		"exports/d-good.jsonl":    1,
	} {
		if got := e.gcs.downloadCount(name); got != want {
			t.Errorf("%s downloaded %d times, want %d", name, got, want)
		}
	}
	if got := signalReport(t, rep, SignalTraces).Appended; got != 3 {
		t.Errorf("appended %d spans, want 3", got)
	}
}

func TestRunListFailure(t *testing.T) {
	for _, tc := range []struct {
		status      int
		want        string
		wantQueries int
	}{
		{http.StatusForbidden, "listing gs://archive-bucket/exports/: HTTP 403: list refused", 1},
		{http.StatusServiceUnavailable, "listing gs://archive-bucket/exports/: HTTP 503: list refused", 2},
	} {
		t.Run(strconv.Itoa(tc.status), func(t *testing.T) {
			e := newTestEnv(t)
			e.gcs.edit(func() { e.gcs.listStatus = tc.status })
			cfg := e.config()
			cfg.MaxAttempts = 2
			rep, err := Run(context.Background(), cfg)
			if err == nil || err.Error() != tc.want {
				t.Fatalf("Run error = %v, want %q", err, tc.want)
			}
			if rep == nil || rep.Objects != 0 || rep.Error != tc.want || rep.Complete() {
				t.Errorf("report = %+v", rep)
			}
			e.gcs.edit(func() {
				if len(e.gcs.listQueries) != tc.wantQueries {
					t.Errorf("%d list requests, want %d", len(e.gcs.listQueries), tc.wantQueries)
				}
			})
		})
	}
}

func TestRunCountsRejectedRecords(t *testing.T) {
	e := newTestEnv(t)
	td, spans := newSpans(3, "rejected", spanStart)
	spans.At(1).SetTraceID(pcommon.TraceID{})
	// Each value is under the 256 KiB value limit, but the row is over the
	// 1 MiB row limit.
	big := strings.Repeat("v", 240<<10)
	for i := range 5 {
		spans.At(2).Attributes().PutStr(fmt.Sprintf("blob.%d", i), big)
	}
	e.gcs.put("exports/spans.jsonl", jsonl(tracesJSON(t, td)))
	rep := mustRun(t, e.config())

	want := SignalReport{Signal: SignalTraces, Table: DefaultTracesTable, Records: 3, Appended: 1,
		Rejected: map[string]int64{"invalid_id": 1, "row_bytes": 1}}
	if got := signalReport(t, rep, SignalTraces); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("traces %+v, want %+v", got, want)
	}
	// The exporter rejects the same records; they are not failures.
	if !rep.Complete() {
		t.Errorf("Complete() = false: %+v", rep.Failures)
	}
}

func TestRunStopsWhenContextEnds(t *testing.T) {
	t.Run("during the run", func(t *testing.T) {
		e := newTestEnv(t)
		for i := range 3 {
			e.gcs.put(fmt.Sprintf("exports/part-%d.jsonl", i), jsonl(spansLine(t, 1, "part", spanStart)))
		}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		cfg := e.config()
		cfg.MaxWorkers = 1
		cfg.OnObject = func(ObjectResult) { cancel() }
		rep, err := Run(ctx, cfg)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run error = %v, want context.Canceled", err)
		}
		// Stopping is not an object failure; the report says why it stopped.
		if rep.FailureCount != 0 || rep.Complete() || rep.Error != context.Canceled.Error() {
			t.Errorf("report = %+v", rep)
		}
		if got := signalReport(t, rep, SignalTraces).Appended; got < 1 {
			t.Errorf("appended %d spans, want the first object's", got)
		}
	})
	t.Run("before the run", func(t *testing.T) {
		e := newTestEnv(t)
		e.gcs.put("exports/spans.jsonl", jsonl(spansLine(t, 1, "never", spanStart)))
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := Run(ctx, e.config()); !errors.Is(err, context.Canceled) {
			t.Fatalf("Run error = %v, want context.Canceled", err)
		}
		if got := e.bq.RowCount(DefaultTracesTable); got != 0 {
			t.Errorf("otel_spans holds %d rows, want 0", got)
		}
	})
}

func TestRunCapsListedFailures(t *testing.T) {
	e := newTestEnv(t)
	lines := make([]string, maxListedFailures+5)
	for i := range lines {
		lines[i] = "garbage"
	}
	e.gcs.put("exports/garbage.jsonl", jsonl(lines...))
	rep := mustRun(t, e.config())
	if len(rep.Failures) != maxListedFailures || rep.FailureCount != maxListedFailures+5 || rep.MalformedLines != maxListedFailures+5 {
		t.Errorf("%d failures listed, %d counted, %d malformed; want %d, %d, %d", len(rep.Failures), rep.FailureCount,
			rep.MalformedLines, maxListedFailures, maxListedFailures+5, maxListedFailures+5)
	}
	if last := rep.Failures[len(rep.Failures)-1]; last.Line != maxListedFailures {
		t.Errorf("the last listed failure is line %d, want line %d", last.Line, maxListedFailures)
	}

	// Verify that readObject itself caps per-object failure slice growth at
	// maxListedFailures even on an archive with 100,000 malformed lines.
	const hugeLines = 100_000
	huge := bytes.Repeat([]byte("garbage\n"), hugeLines)
	r := &run{
		cfg:    Config{MaxLineBytes: DefaultMaxLineBytes},
		bucket: testBucket,
		store:  &memStore{objects: map[string][]byte{"exports/huge.jsonl": huge}},
	}
	st := &objectStats{
		url:     "gs://" + testBucket + "/exports/huge.jsonl",
		signals: map[string]*signalStats{},
	}
	if err := r.readObject(context.Background(), Object{Name: "exports/huge.jsonl", Size: int64(len(huge))}, st); err != nil {
		t.Fatalf("readObject(huge): %v", err)
	}
	if len(st.failures) != maxListedFailures || st.failureCount != hugeLines || st.malformed != hugeLines {
		t.Errorf("len(st.failures)=%d st.failureCount=%d st.malformed=%d, want %d, %d, %d",
			len(st.failures), st.failureCount, st.malformed, maxListedFailures, hugeLines, hugeLines)
	}
}

// memStore is an ObjectStore over in-memory objects. readErr makes an
// object's reader fail after its bytes.
type memStore struct {
	objects map[string][]byte
	readErr map[string]error
}

func (m *memStore) List(_ context.Context, _, prefix string, fn func(Object) error) error {
	var names []string
	for name := range m.objects {
		if strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		if err := fn(Object{Name: name, Size: int64(len(m.objects[name]))}); err != nil {
			return err
		}
	}
	return nil
}

func (m *memStore) Open(_ context.Context, _ string, obj Object) (io.ReadCloser, error) {
	r := io.Reader(bytes.NewReader(m.objects[obj.Name]))
	if err := m.readErr[obj.Name]; err != nil {
		r = io.MultiReader(r, &errReader{err})
	}
	return io.NopCloser(r), nil
}

type errReader struct{ err error }

func (r *errReader) Read([]byte) (int, error) { return 0, r.err }

func TestRunRecordsUnreadableContent(t *testing.T) {
	bq := bqfake.NewServer(t)
	good := jsonl(spansLine(t, 2, "good", spanStart))
	compressed := gzipped(t, good)
	store := &memStore{
		objects: map[string][]byte{
			"exports/bad-header.jsonl.gz": {0x1f, 0x8b, 0x00},
			"exports/truncated.jsonl.gz":  compressed[:len(compressed)/2],
			"exports/reset.jsonl":         good,
			"exports/good.jsonl.gz":       compressed,
		},
		readErr: map[string]error{"exports/reset.jsonl": errors.New("connection reset by peer")},
	}
	rep := mustRun(t, Config{
		Source:             testSource,
		Project:            testProject,
		Dataset:            testDataset,
		Signal:             SignalTraces,
		Store:              store,
		WriteClientOptions: bq.WriteClientOptions(),
	})

	got := map[string]string{}
	for _, f := range rep.Failures {
		got[strings.TrimPrefix(f.Object, "gs://"+testBucket+"/")] = f.Error
	}
	for object, want := range map[string]string{
		"exports/bad-header.jsonl.gz": "reading the gzip header",
		"exports/truncated.jsonl.gz":  "reading line 1: unexpected EOF",
		"exports/reset.jsonl":         "reading line 2: connection reset by peer",
	} {
		if !strings.Contains(got[object], want) {
			t.Errorf("failure for %s = %q, want %q", object, got[object], want)
		}
	}
	// The reset object's line was read but its object failed before the
	// rows were appended.
	if s := signalReport(t, rep, SignalTraces); s.Appended != 2 || s.Unwritten != 2 || rep.FailedObjects != 3 {
		t.Errorf("traces %+v, failed objects %d; want 2 appended, 2 unwritten, 3 failed", s, rep.FailedObjects)
	}
}

func TestConfigValidate(t *testing.T) {
	valid := Config{Source: testSource, Project: testProject, Dataset: testDataset}
	if err := valid.Validate(); err != nil {
		t.Fatalf("Validate() = %v", err)
	}
	if valid.Signal != "" || valid.BatchSize != 0 || valid.Now != nil {
		t.Errorf("Validate changed the config: %+v", valid)
	}
	for _, signal := range []string{"", SignalTraces, SignalLogs, SignalMetrics, SignalAuto} {
		c := valid
		c.Signal = signal
		if err := c.Validate(); err != nil {
			t.Errorf("signal %q: Validate() = %v", signal, err)
		}
	}
	for _, tc := range []struct {
		name string
		edit func(*Config)
		want string
	}{
		{"not a gs URL", func(c *Config) { c.Source = "s3://bucket/x" }, `source "s3://bucket/x": want gs://bucket/prefix`},
		{"no bucket", func(c *Config) { c.Source = "gs:///x" }, `source "gs:///x" names no bucket`},
		{"no project", func(c *Config) { c.Project = "" }, "project is required"},
		{"no dataset", func(c *Config) { c.Dataset = "" }, "dataset is required"},
		{"signal", func(c *Config) { c.Signal = "spans" }, `signal "spans": want traces, logs, metrics, or auto`},
		{"batch size", func(c *Config) { c.BatchSize = -1 }, "batch size must be positive, got -1"},
		{"workers", func(c *Config) { c.MaxWorkers = -2 }, "max workers must be positive, got -2"},
		{"line bytes", func(c *Config) { c.MaxLineBytes = -3 }, "max line bytes must be positive, got -3"},
		{"attempts", func(c *Config) { c.MaxAttempts = -4 }, "max attempts must be positive, got -4"},
		{"backoff", func(c *Config) { c.RetryBackoff = -time.Second }, "retry backoff must be positive, got -1s"},
		{"max backoff", func(c *Config) { c.RetryMaxBackoff = -time.Second }, "retry max backoff must be positive, got -1s"},
		{"pattern", func(c *Config) { c.BlockedValuePatterns = []string{"("} }, "redaction: "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := valid
			tc.edit(&c)
			if err := c.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Validate() = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestConfigDefaults(t *testing.T) {
	c := Config{Source: testSource, Project: testProject, Dataset: testDataset, RetryBackoff: time.Minute}
	if err := c.normalize(); err != nil {
		t.Fatal(err)
	}
	got := fmt.Sprint(c.Signal, c.TracesTable, c.LogsTable, c.MetricsTable, c.BatchSize, c.MaxWorkers,
		c.MaxLineBytes, c.MaxAttempts, c.RetryBackoff, c.RetryMaxBackoff, c.Now != nil)
	want := fmt.Sprint(SignalAuto, "otel_spans", "otel_logs", "otel_metrics", 500, 4,
		64<<20, 5, time.Minute, time.Minute, true)
	if got != want {
		t.Errorf("defaults = %s, want %s", got, want)
	}
}

func TestParseSource(t *testing.T) {
	for _, tc := range []struct {
		source, bucket, prefix, err string
	}{
		{source: "gs://b", bucket: "b"},
		{source: "gs://b/", bucket: "b"},
		{source: "gs://b/exports/2025/", bucket: "b", prefix: "exports/2025/"},
		{source: "gs://b/day=1", bucket: "b", prefix: "day=1"},
		{source: "b/exports", err: "want gs://bucket/prefix"},
		{source: "gs://", err: "names no bucket"},
	} {
		bucket, prefix, err := ParseSource(tc.source)
		switch {
		case tc.err != "":
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("ParseSource(%q) error = %v, want %q", tc.source, err, tc.err)
			}
		case err != nil || bucket != tc.bucket || prefix != tc.prefix:
			t.Errorf("ParseSource(%q) = %q, %q, %v; want %q, %q", tc.source, bucket, prefix, err, tc.bucket, tc.prefix)
		}
	}
}

func TestDetectSignal(t *testing.T) {
	for _, tc := range []struct {
		line, signal, err string
	}{
		{line: `{"resourceSpans":[]}`, signal: SignalTraces},
		{line: `{"resource_logs":[]}`, signal: SignalLogs},
		{line: `{"resourceMetrics":[]}`, signal: SignalMetrics},
		{line: `{"resource_spans":[]}`, signal: SignalTraces},
		{line: `{"resourceLogs":[]}`, signal: SignalLogs},
		{line: `{"resource_metrics":[]}`, signal: SignalMetrics},
		// Only top-level keys count.
		{line: `{"meta":{"resourceSpans":[]},"resourceLogs":[]}`, signal: SignalLogs},
		{line: `{"meta":{"resourceSpans":[]}}`, err: errNotExportRequest.Error()},
		{line: `{}`, err: errNotExportRequest.Error()},
		{line: `[]`, err: "not a JSON object"},
		{line: `"resourceSpans"`, err: "not a JSON object"},
		{line: `not json`, err: "not valid JSON"},
		{line: `{"a":`, err: "not valid JSON"},
		{line: `{"a" 1}`, err: "not valid JSON"},
	} {
		signal, err := detectSignal([]byte(tc.line))
		switch {
		case tc.err != "":
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("detectSignal(%s) error = %v, want %q", tc.line, err, tc.err)
			}
		case err != nil || signal != tc.signal:
			t.Errorf("detectSignal(%s) = %q, %v; want %q", tc.line, signal, err, tc.signal)
		}
	}
}

func TestLineReader(t *testing.T) {
	type step struct {
		line string
		err  error
		n    int64
	}
	for _, tc := range []struct {
		input string
		want  []step
	}{
		{
			// A 16-byte buffer splits the long line into fragments.
			input: "short\nexactly10!\nthis line is far too long\n\ncrlf\r\ntail",
			want: []step{
				{"short\n", nil, 1},
				{"exactly10!\n", nil, 2},
				{"", errLineTooLong, 3},
				{"\n", nil, 4},
				{"crlf\r\n", nil, 5},
				{"tail", nil, 6},
				{"", io.EOF, 6},
			},
		},
		{input: "0123456789ABCDEFGHIJ", want: []step{{"", errLineTooLong, 1}, {"", io.EOF, 1}}},
		{input: "", want: []step{{"", io.EOF, 0}}},
	} {
		lr := &lineReader{r: bufio.NewReaderSize(strings.NewReader(tc.input), 16), max: 10}
		for i, want := range tc.want {
			line, err := lr.next()
			if string(line) != want.line || !errors.Is(err, want.err) || lr.n != want.n {
				t.Errorf("%q step %d: next() = %q, %v at line %d; want %q, %v at line %d",
					tc.input, i, line, err, lr.n, want.line, want.err, want.n)
			}
		}
	}
}

func TestReportText(t *testing.T) {
	rep := &Report{
		Source: testSource, Project: testProject, Dataset: testDataset,
		Objects: 3, Skipped: 1, FailedObjects: 1,
		Lines: 10, MalformedLines: 2, OtherSignalLines: 1,
		Signals: []SignalReport{
			{Signal: SignalTraces, Table: "otel_spans", Records: 7, Appended: 4, Rejected: map[string]int64{"row_bytes": 1, "invalid_id": 2}},
			{Signal: SignalLogs, Table: "otel_logs", Records: 2, Appended: 1, Unwritten: 1},
			{Signal: SignalMetrics, Table: "otel_metrics"},
		},
		Failures: []Failure{
			{Object: "gs://b/x.jsonl", Line: 3, Error: "not a JSON object"},
			{Object: "gs://b/y.jsonl", Error: "opening the object: HTTP 404"},
		},
		FailureCount: 4,
		Error:        "listing gs://b/: HTTP 403",
	}
	var buf bytes.Buffer
	if err := rep.WriteText(&buf); err != nil {
		t.Fatal(err)
	}
	want := `backfill gs://archive-bucket/exports/ -> test-project.telemetry
objects  3 archives, 1 other objects skipped, 1 with failures
lines    10 read, 2 malformed, 1 of other signals
traces   otel_spans: 7 spans, 4 appended, 3 rejected (invalid_id 2, row_bytes 1), 0 unwritten
logs     otel_logs: 2 log records, 1 appended, 0 rejected, 1 unwritten
metrics  otel_metrics: 0 data points, 0 appended, 0 rejected, 0 unwritten
FAIL     gs://b/x.jsonl line 3: not a JSON object
FAIL     gs://b/y.jsonl: opening the object: HTTP 404
FAIL     ... and 2 more
STOPPED  listing gs://b/: HTTP 403
INCOMPLETE: 5 rows appended, 4 failures
`
	if got := buf.String(); got != want {
		t.Errorf("WriteText:\n%s\nwant:\n%s", got, want)
	}

	complete := &Report{Source: testSource, Project: testProject, Dataset: testDataset,
		Signals: []SignalReport{{Signal: SignalLogs, Table: "otel_logs", Records: 2, Appended: 2}}}
	buf.Reset()
	if err := complete.WriteText(&buf); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(buf.String(), "\nCOMPLETE: 2 rows appended\n") {
		t.Errorf("WriteText:\n%s", buf.String())
	}
}

func TestReportJSON(t *testing.T) {
	e := newTestEnv(t)
	e.gcs.put("exports/mixed.jsonl", jsonl(spansLine(t, 2, "json", spanStart), "oops"))
	rep := mustRun(t, e.config())
	var buf bytes.Buffer
	if err := rep.WriteJSON(&buf); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Source       string `json:"source"`
		Lines        int    `json:"lines"`
		Malformed    int    `json:"malformed_lines"`
		FailureCount int    `json:"failure_count"`
		Failures     []struct {
			Object string `json:"object"`
			Line   int    `json:"line"`
		} `json:"failures"`
		Signals []struct {
			Signal   string           `json:"signal"`
			Appended int              `json:"appended"`
			Rejected map[string]int64 `json:"rejected"`
		} `json:"signals"`
		Error *string `json:"error"`
	}
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("WriteJSON wrote %s: %v", buf.String(), err)
	}
	if got.Source != testSource || got.Lines != 2 || got.Malformed != 1 || got.FailureCount != 1 ||
		len(got.Failures) != 1 || got.Failures[0].Line != 2 || got.Error != nil {
		t.Errorf("WriteJSON wrote %s", buf.String())
	}
	if len(got.Signals) != 3 || got.Signals[0].Signal != SignalTraces || got.Signals[0].Appended != 2 || got.Signals[0].Rejected != nil {
		t.Errorf("signals = %+v", got.Signals)
	}
}

func TestPermanentErrorMessage(t *testing.T) {
	cause := errors.New("rpc error: code = InvalidArgument")
	schemaErr := &PermanentError{Table: "otel_spans", Label: bqi.LabelSchemaMismatch, Err: cause}
	if got, want := schemaErr.Error(), "append to otel_spans failed permanently (schema_mismatch): rpc error: code = InvalidArgument"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	if !errors.Is(schemaErr, cause) {
		t.Error("errors.Is(PermanentError, cause) = false")
	}
	permErr := &PermanentError{Table: "otel_logs", Label: bqi.LabelPermission, Err: cause}
	if got, want := permErr.Error(), bqi.PermissionHint("otel_logs")+": "+cause.Error(); got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
}

func TestNewGCSStoreEndpoint(t *testing.T) {
	for _, tc := range []struct {
		endpoint, want string
	}{
		{"", "https://storage.googleapis.com"},
		{"storage.example.com/", "https://storage.example.com"},
		{"http://127.0.0.1:9/", "http://127.0.0.1:9"},
	} {
		opts := []option.ClientOption{option.WithoutAuthentication()}
		if tc.endpoint != "" {
			opts = append(opts, option.WithEndpoint(tc.endpoint))
		}
		s, err := newGCSStore(context.Background(), Config{MaxAttempts: 1}, opts...)
		if err != nil {
			t.Fatalf("newGCSStore(%q): %v", tc.endpoint, err)
		}
		if s.baseURL != tc.want {
			t.Errorf("newGCSStore(%q) base URL = %q, want %q", tc.endpoint, s.baseURL, tc.want)
		}
		s.close()
	}
}

type closeCountingReadCloser struct {
	io.Reader
	closes int
}

func (c *closeCountingReadCloser) Close() error {
	c.closes++
	return nil
}

func TestDecompressGzipReaderIsCloserAndReadObjectClosesBackingStore(t *testing.T) {
	var gzBuf bytes.Buffer
	zw := gzip.NewWriter(&gzBuf)
	_, _ = zw.Write([]byte("{}\n"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	src, err := decompress(bytes.NewReader(gzBuf.Bytes()))
	if err != nil {
		t.Fatalf("decompress(gzip) failed: %v", err)
	}
	closer, ok := src.(io.Closer)
	if !ok {
		t.Fatalf("decompress(gzip) returned %T, expected io.Closer (*gzip.Reader)", src)
	}
	if _, err := io.ReadAll(src); err != nil {
		t.Fatalf("reading gzip stream failed: %v", err)
	}
	if err := closer.Close(); err != nil {
		t.Fatalf("closing gzip.Reader failed: %v", err)
	}

	// Ensure readObject closes the backing ReadCloser cleanly even on gzip inputs.
	rc := &closeCountingReadCloser{Reader: bytes.NewReader(gzBuf.Bytes())}
	store := &openTrackingStore{rc: rc}
	r := &run{
		cfg:   Config{MaxLineBytes: 1 << 20},
		store: store,
	}
	st := &objectStats{}
	if err := r.readObject(context.Background(), Object{Name: "batch.jsonl.gz"}, st); err != nil {
		t.Fatalf("readObject failed: %v", err)
	}
	if rc.closes != 1 {
		t.Fatalf("backing ReadCloser closes = %d, want 1", rc.closes)
	}
}

type openTrackingStore struct {
	rc io.ReadCloser
}

func (s *openTrackingStore) List(context.Context, string, string, func(Object) error) error {
	return nil
}

func (s *openTrackingStore) Open(context.Context, string, Object) (io.ReadCloser, error) {
	return s.rc, nil
}

func TestBackfillStreamPoolSizeValidationAndRun(t *testing.T) {
	for _, bad := range []int{-1, 17} {
		cfg := Config{
			Source:         "gs://bucket/prefix",
			Project:        "p",
			Dataset:        "d",
			StreamPoolSize: bad,
		}
		if err := cfg.normalize(); err == nil {
			t.Errorf("Config{StreamPoolSize: %d}.normalize() succeeded, want bounds error", bad)
		}
	}

	e := newTestEnv(t)
	e.gcs.put("exports/logs.jsonl", jsonl(logsLine(t, 1, "stream-pool-log", time.Date(2026, 8, 12, 10, 0, 0, 0, time.UTC))))
	cfg := e.config()
	cfg.StreamPoolSize = 4
	rep, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("Run with StreamPoolSize=4 failed: %v", err)
	}
	var appended int64
	for _, sig := range rep.Signals {
		appended += sig.Appended
	}
	if appended != 1 {
		t.Fatalf("Appended = %d, want 1", appended)
	}
}

// TestWriteClientOptionsAppliesStreamPoolToCallerOptions covers the client
// options for every combination of pool size and caller options: the default
// user-agent and (for poolSize > 1) pool option come first, the caller's
// options follow unchanged and in order (so an explicit caller
// WithGRPCConnectionPool or WithUserAgent still wins).
func TestWriteClientOptionsAppliesStreamPoolToCallerOptions(t *testing.T) {
	ua := option.WithUserAgent(backfillClientAgent())
	endpoint := option.WithEndpoint("localhost:1")
	noAuth := option.WithoutAuthentication()
	callerPool := option.WithGRPCConnectionPool(2)
	for _, tc := range []struct {
		name     string
		poolSize int
		opts     []option.ClientOption
		want     []option.ClientOption
	}{
		{"nil options, pool of 1", 1, nil, []option.ClientOption{ua}},
		{"caller options, pool of 1", 1, []option.ClientOption{endpoint, noAuth}, []option.ClientOption{ua, endpoint, noAuth}},
		{"nil options, pool of 4", 4, nil, []option.ClientOption{ua, option.WithGRPCConnectionPool(4)}},
		{"caller options, pool of 4", 4, []option.ClientOption{endpoint, noAuth}, []option.ClientOption{ua, option.WithGRPCConnectionPool(4), endpoint, noAuth}},
		{"explicit caller pool wins", 16, []option.ClientOption{endpoint, callerPool}, []option.ClientOption{ua, option.WithGRPCConnectionPool(16), endpoint, callerPool}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := slices.Clone(tc.opts)
			got := writeClientOptions(tc.poolSize, tc.opts)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("writeClientOptions(%d, %#v) = %#v, want %#v", tc.poolSize, tc.opts, got, tc.want)
			}
			if !reflect.DeepEqual(tc.opts, before) {
				t.Errorf("writeClientOptions modified the caller's options: %#v, was %#v", tc.opts, before)
			}
		})
	}
}

// TestBackfillStreamPoolSizeWithCallerWriteClientOptions runs a backfill with
// non-nil WriteClientOptions (the fake Storage Write API endpoint) and
// StreamPoolSize > 1, and checks that the client openSinks creates receives the
// gRPC connection pool ahead of every caller option.
func TestBackfillStreamPoolSizeWithCallerWriteClientOptions(t *testing.T) {
	for _, poolSize := range []int{1, 4} {
		t.Run(strconv.Itoa(poolSize), func(t *testing.T) {
			e := newTestEnv(t)
			e.gcs.put("exports/logs.jsonl", jsonl(logsLine(t, 1, "caller-options-pool", time.Date(2026, 8, 12, 10, 0, 0, 0, time.UTC))))
			cfg := e.config()
			if len(cfg.WriteClientOptions) == 0 {
				t.Fatal("the test environment must supply WriteClientOptions")
			}
			cfg.StreamPoolSize = poolSize
			callerOpts := slices.Clone(cfg.WriteClientOptions)

			var got []option.ClientOption
			orig := newWriteClient
			t.Cleanup(func() { newWriteClient = orig })
			newWriteClient = func(ctx context.Context, project string, opts ...option.ClientOption) (*managedwriter.Client, error) {
				got = slices.Clone(opts)
				return orig(ctx, project, opts...)
			}

			rep, err := Run(context.Background(), cfg)
			if err != nil {
				t.Fatalf("Run: %v", err)
			}
			var appended int64
			for _, sig := range rep.Signals {
				appended += sig.Appended
			}
			if appended != 1 {
				t.Fatalf("Appended = %d, want 1", appended)
			}
			want := []option.ClientOption{option.WithUserAgent(backfillClientAgent())}
			if poolSize > 1 {
				want = append(want, option.WithGRPCConnectionPool(poolSize))
			}
			want = append(want, callerOpts...)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("Storage Write API client options = %#v, want %#v", got, want)
			}
			if !reflect.DeepEqual(cfg.WriteClientOptions, callerOpts) {
				t.Errorf("Run modified cfg.WriteClientOptions: %#v, want %#v", cfg.WriteClientOptions, callerOpts)
			}
		})
	}
}

type staticTestTokenProvider string

func (p staticTestTokenProvider) Token(context.Context) (*auth.Token, error) {
	return &auth.Token{Value: string(p), Type: "Bearer"}, nil
}

type trackingReadCloser struct {
	r      io.Reader
	closed *atomic.Bool
}

func (t *trackingReadCloser) Read(p []byte) (int, error) { return t.r.Read(p) }
func (t *trackingReadCloser) Close() error {
	t.closed.Store(true)
	return nil
}

func TestNewGCSStoreUniverseDomainResolution(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")

	t.Run("derives sovereign GCS endpoint from GOOGLE_CLOUD_UNIVERSE_DOMAIN", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "sovereign.example")
		store, err := newGCSStore(context.Background(), Config{MaxAttempts: 1}, option.WithoutAuthentication())
		if err != nil {
			t.Fatalf("newGCSStore: %v", err)
		}
		defer store.close()
		if want := "https://storage.sovereign.example"; store.baseURL != want {
			t.Errorf("baseURL = %q, want %q", store.baseURL, want)
		}
	})

	t.Run("explicit WithUniverseDomain googleapis.com overrides sovereign env", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "sovereign.example")
		store, err := newGCSStore(
			context.Background(),
			Config{MaxAttempts: 1},
			option.WithUniverseDomain("googleapis.com"),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("newGCSStore: %v", err)
		}
		defer store.close()
		if store.baseURL != defaultGCSEndpoint {
			t.Errorf("baseURL = %q, want %q", store.baseURL, defaultGCSEndpoint)
		}
	})

	t.Run("rejects blank and malformed GOOGLE_CLOUD_UNIVERSE_DOMAIN including dry run", func(t *testing.T) {
		for _, raw := range []string{
			"   ",
			"\t\n",
			"googleapis.com.",
			"sovereign.example.",
			"attacker.example/hijack?",
			"https://sovereign.example",
			"sovereign.example:443",
			"sovereign.example#frag",
			"localhost",
		} {
			t.Run(fmt.Sprintf("%q", raw), func(t *testing.T) {
				t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", raw)

				if _, err := newGCSStore(context.Background(), Config{MaxAttempts: 1}, option.WithoutAuthentication()); err == nil || !strings.Contains(err.Error(), "invalid GOOGLE_CLOUD_UNIVERSE_DOMAIN") {
					t.Fatalf("newGCSStore(raw=%q) error = %v, want invalid GOOGLE_CLOUD_UNIVERSE_DOMAIN", raw, err)
				}
				if _, err := Run(context.Background(), Config{
					Source:  testSource,
					Project: testProject,
					Dataset: testDataset,
					Signal:  SignalTraces,
					DryRun:  true,
				}); err == nil || !strings.Contains(err.Error(), "invalid GOOGLE_CLOUD_UNIVERSE_DOMAIN") {
					t.Fatalf("Run(DryRun=true, raw=%q) error = %v, want invalid GOOGLE_CLOUD_UNIVERSE_DOMAIN", raw, err)
				}
			})
		}
	})

	t.Run("padded_and_mixed_case_env_matches_gcs_auth_and_base_url", func(t *testing.T) {
		cases := []struct {
			name        string
			rawEnv      string
			credDomain  string
			wantBaseURL string
		}{
			{
				name:        "padded_mixed_case_gdu",
				rawEnv:      "  GoogleAPIs.com  ",
				credDomain:  "googleapis.com",
				wantBaseURL: defaultGCSEndpoint,
			},
			{
				name:        "padded_uppercase_tpc_exact_casing",
				rawEnv:      "  SOVEREIGN.EXAMPLE  ",
				credDomain:  "SOVEREIGN.EXAMPLE",
				wantBaseURL: "https://storage.sovereign.example",
			},
			{
				name:        "mixed_case_tpc_with_hyphen_exact_casing",
				rawEnv:      "Apis-Tpclp.Goog",
				credDomain:  "Apis-Tpclp.Goog",
				wantBaseURL: "https://storage.apis-tpclp.goog",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", tc.rawEnv)

				// Base URL derivation without custom endpoint.
				storeNoEP, err := newGCSStore(context.Background(), Config{MaxAttempts: 1}, option.WithoutAuthentication())
				if err != nil {
					t.Fatalf("newGCSStore(WithoutAuthentication): %v", err)
				}
				defer storeNoEP.close()
				if storeNoEP.baseURL != tc.wantBaseURL {
					t.Fatalf("baseURL = %q, want %q", storeNoEP.baseURL, tc.wantBaseURL)
				}

				// Real authenticated transport request validates universe domain
				// consistently with canonicalized env (no split-brain with openSinks).
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"items":[]}`)
				}))
				defer srv.Close()

				creds := auth.NewCredentials(&auth.CredentialsOptions{
					TokenProvider: staticTestTokenProvider("gcs-tok"),
					UniverseDomainProvider: auth.CredentialsPropertyFunc(func(context.Context) (string, error) {
						return tc.credDomain, nil
					}),
				})
				storeAuth, err := newGCSStore(
					context.Background(),
					Config{MaxAttempts: 1, RetryBackoff: time.Millisecond, RetryMaxBackoff: time.Millisecond},
					option.WithEndpoint(srv.URL),
					option.WithAuthCredentials(creds),
				)
				if err != nil {
					t.Fatalf("newGCSStore(auth): %v", err)
				}
				defer storeAuth.close()

				if err := storeAuth.List(context.Background(), "b", "exports/", func(Object) error { return nil }); err != nil {
					t.Fatalf("List(rawEnv=%q, credDomain=%q) error = %v", tc.rawEnv, tc.credDomain, err)
				}
			})
		}
	})
}

func putNestedMapAttr(attrs pcommon.Map, key string, depth int, leaf string) {
	// Depth 1 is a scalar attribute value; depth N wraps the scalar in N-1 nested maps.
	if depth <= 1 {
		attrs.PutStr(key, leaf)
		return
	}
	cur := attrs.PutEmptyMap(key)
	for i := 2; i < depth; i++ {
		cur = cur.PutEmptyMap("n")
	}
	cur.PutStr("leaf", leaf)
}

func TestRunRedactionForwardsLimitsMaxNestingDepth(t *testing.T) {
	const deepValue = "deep-preserved-value-18"
	makeInputs := func(depth int) (ptrace.Traces, plog.Logs, pmetric.Metrics) {
		td, spans := newSpans(1, "deep-parity", spanStart)
		sAttrs := spans.At(0).Attributes()
		sAttrs.PutStr("authorization", "Bearer secret-depth")
		putNestedMapAttr(sAttrs, "nested", depth, deepValue)

		ld, records := newLogs(1, "deep log body", logTime)
		lAttrs := records.At(0).Attributes()
		lAttrs.PutStr("authorization", "Bearer secret-depth")
		putNestedMapAttr(lAttrs, "nested", depth, deepValue)

		md, points := newMetrics(1, metricTime)
		mAttrs := points.At(0).Attributes()
		mAttrs.PutStr("authorization", "Bearer secret-depth")
		putNestedMapAttr(mAttrs, "nested", depth, deepValue)
		return td, ld, md
	}

	t.Run("max_nesting_depth 20 preserves depth-18 attribute and matches live exporter fingerprints", func(t *testing.T) {
		ctx := context.Background()
		liveSrv := bqfake.NewServer(t)
		factory := bigqueryexporter.NewFactory()
		expCfg := factory.CreateDefaultConfig().(*bigqueryexporter.Config)
		expCfg.Project = testProject
		expCfg.Dataset = testDataset
		expCfg.Endpoint.URL = liveSrv.Addr()
		expCfg.Endpoint.Insecure = true
		expCfg.Endpoint.WithoutAuthentication = true
		expCfg.BackOffConfig.Enabled = false
		expCfg.Redaction.Enabled = true
		expCfg.Limits.MaxNestingDepth = 20
		if err := expCfg.Validate(); err != nil {
			t.Fatalf("expCfg.Validate() = %v", err)
		}

		set := exportertest.NewNopSettings(factory.Type())
		tracesExp, err := factory.CreateTraces(ctx, set, expCfg)
		if err != nil {
			t.Fatalf("CreateTraces: %v", err)
		}
		logsExp, err := factory.CreateLogs(ctx, set, expCfg)
		if err != nil {
			t.Fatalf("CreateLogs: %v", err)
		}
		metricsExp, err := factory.CreateMetrics(ctx, set, expCfg)
		if err != nil {
			t.Fatalf("CreateMetrics: %v", err)
		}
		if err := tracesExp.Start(ctx, componenttest.NewNopHost()); err != nil {
			t.Fatalf("tracesExp.Start: %v", err)
		}
		tracesClosed := false
		t.Cleanup(func() {
			if !tracesClosed {
				backfillTestShutdownExporter(t, tracesExp, "tracesExp", false)
			}
		})
		if err := logsExp.Start(ctx, componenttest.NewNopHost()); err != nil {
			t.Fatalf("logsExp.Start: %v", err)
		}
		logsClosed := false
		t.Cleanup(func() {
			if !logsClosed {
				backfillTestShutdownExporter(t, logsExp, "logsExp", false)
			}
		})
		if err := metricsExp.Start(ctx, componenttest.NewNopHost()); err != nil {
			t.Fatalf("metricsExp.Start: %v", err)
		}
		metricsClosed := false
		t.Cleanup(func() {
			if !metricsClosed {
				backfillTestShutdownExporter(t, metricsExp, "metricsExp", false)
			}
		})

		tdLive, ldLive, mdLive := makeInputs(18)
		if err := tracesExp.ConsumeTraces(ctx, tdLive); err != nil {
			t.Fatalf("ConsumeTraces: %v", err)
		}
		if err := logsExp.ConsumeLogs(ctx, ldLive); err != nil {
			t.Fatalf("ConsumeLogs: %v", err)
		}
		if err := metricsExp.ConsumeMetrics(ctx, mdLive); err != nil {
			t.Fatalf("ConsumeMetrics: %v", err)
		}
		tracesClosed = true
		backfillTestShutdownExporter(t, tracesExp, "tracesExp", true)
		logsClosed = true
		backfillTestShutdownExporter(t, logsExp, "logsExp", true)
		metricsClosed = true
		backfillTestShutdownExporter(t, metricsExp, "metricsExp", true)

		e := newTestEnv(t)
		tdArchive, ldArchive, mdArchive := makeInputs(18)
		e.gcs.put("exports/deep.jsonl", jsonl(tracesJSON(t, tdArchive), logsJSON(t, ldArchive), metricsJSON(t, mdArchive)))
		lim := transform.DefaultLimits()
		lim.MaxNestingDepth = 20
		bfCfg := e.config()
		bfCfg.Redact = true
		bfCfg.Limits = &lim

		rd, err := bfCfg.redactor()
		if err != nil {
			t.Fatalf("bfCfg.redactor(): %v", err)
		}
		if got := rd.MaxNestingDepth(); got != 20 {
			t.Fatalf("redactor.MaxNestingDepth() = %d, want 20", got)
		}

		rep := mustRun(t, bfCfg)
		if !rep.Complete() {
			t.Fatalf("backfill Complete() = false: %+v", rep.Failures)
		}

		liveSpans := liveSrv.Rows(DefaultTracesTable)
		bfSpans := e.bq.Rows(DefaultTracesTable)
		if len(liveSpans) != 1 || len(bfSpans) != 1 {
			t.Fatalf("spans rows: live=%d backfill=%d, want 1 each", len(liveSpans), len(bfSpans))
		}
		spanAttrs := fmt.Sprint(bfSpans[0]["attributes"])
		if !strings.Contains(spanAttrs, deepValue) {
			t.Errorf("depth-18 span attribute silently truncated/redacted: %s", spanAttrs)
		}
		if strings.Contains(spanAttrs, "Bearer secret-depth") {
			t.Errorf("span authorization secret leaked: %s", spanAttrs)
		}
		for _, k := range []string{"receive_time", "receive_time_unix_nano"} {
			delete(liveSpans[0], k)
			delete(bfSpans[0], k)
		}
		if !reflect.DeepEqual(liveSpans[0], bfSpans[0]) {
			t.Errorf("span row mismatch with live exporter:\nlive:     %+v\nbackfill: %+v", liveSpans[0], bfSpans[0])
		}

		liveLogs := liveSrv.Rows(DefaultLogsTable)
		bfLogs := e.bq.Rows(DefaultLogsTable)
		if len(liveLogs) != 1 || len(bfLogs) != 1 {
			t.Fatalf("logs rows: live=%d backfill=%d, want 1 each", len(liveLogs), len(bfLogs))
		}
		logAttrs := fmt.Sprint(bfLogs[0]["attributes"])
		if !strings.Contains(logAttrs, deepValue) {
			t.Errorf("depth-18 log attribute silently truncated/redacted: %s", logAttrs)
		}
		if strings.Contains(logAttrs, "Bearer secret-depth") {
			t.Errorf("log authorization secret leaked: %s", logAttrs)
		}
		liveFP := fmt.Sprint(liveLogs[0]["insert_id"])
		bfFP := fmt.Sprint(bfLogs[0]["insert_id"])
		if !strings.HasPrefix(liveFP, schema.InsertIDPrefixV1) || liveFP != bfFP {
			t.Errorf("log insert_id fingerprint mismatch (breaks _dedup parity): live=%q backfill=%q", liveFP, bfFP)
		}
		for _, k := range []string{"receive_time", "receive_time_unix_nano"} {
			delete(liveLogs[0], k)
			delete(bfLogs[0], k)
		}
		if !reflect.DeepEqual(liveLogs[0], bfLogs[0]) {
			t.Errorf("log row mismatch with live exporter:\nlive:     %+v\nbackfill: %+v", liveLogs[0], bfLogs[0])
		}

		liveMetrics := liveSrv.Rows(DefaultMetricsTable)
		bfMetrics := e.bq.Rows(DefaultMetricsTable)
		if len(liveMetrics) != 1 || len(bfMetrics) != 1 {
			t.Fatalf("metrics rows: live=%d backfill=%d, want 1 each", len(liveMetrics), len(bfMetrics))
		}
		metricAttrs := fmt.Sprint(bfMetrics[0]["attributes"])
		if !strings.Contains(metricAttrs, deepValue) {
			t.Errorf("depth-18 metric attribute silently truncated/redacted: %s", metricAttrs)
		}
		if strings.Contains(metricAttrs, "Bearer secret-depth") {
			t.Errorf("metric authorization secret leaked: %s", metricAttrs)
		}
		liveMetricFP := fmt.Sprint(liveMetrics[0]["point_fingerprint"])
		bfMetricFP := fmt.Sprint(bfMetrics[0]["point_fingerprint"])
		if liveMetricFP == "" || liveMetricFP != bfMetricFP {
			t.Errorf("metric point_fingerprint mismatch (breaks _dedup parity): live=%q backfill=%q", liveMetricFP, bfMetricFP)
		}
		for _, k := range []string{"receive_time", "receive_time_unix_nano"} {
			delete(liveMetrics[0], k)
			delete(bfMetrics[0], k)
		}
		if !reflect.DeepEqual(liveMetrics[0], bfMetrics[0]) {
			t.Errorf("metric row mismatch with live exporter:\nlive:     %+v\nbackfill: %+v", liveMetrics[0], bfMetrics[0])
		}
	})

	t.Run("max_nesting_depth 6 rejects depth-7 and forwards tighter ceiling to redactor", func(t *testing.T) {
		e := newTestEnv(t)
		tdArchive, ldArchive, mdArchive := makeInputs(7)
		e.gcs.put("exports/too-deep.jsonl", jsonl(tracesJSON(t, tdArchive), logsJSON(t, ldArchive), metricsJSON(t, mdArchive)))
		lim := transform.DefaultLimits()
		lim.MaxNestingDepth = 6
		bfCfg := e.config()
		bfCfg.Redact = true
		bfCfg.Limits = &lim

		rd, err := bfCfg.redactor()
		if err != nil {
			t.Fatalf("bfCfg.redactor(): %v", err)
		}
		if got := rd.MaxNestingDepth(); got != 6 {
			t.Fatalf("redactor.MaxNestingDepth() = %d, want 6", got)
		}

		rep := mustRun(t, bfCfg)
		if !rep.Complete() {
			t.Fatalf("backfill Complete() = false: %+v", rep.Failures)
		}
		if got := len(e.bq.Rows(DefaultTracesTable)); got != 0 {
			t.Errorf("expected depth-7 span rejected under max_nesting_depth=6, got %d rows", got)
		}
		if got := len(e.bq.Rows(DefaultLogsTable)); got != 0 {
			t.Errorf("expected depth-7 log rejected under max_nesting_depth=6, got %d rows", got)
		}
		if got := len(e.bq.Rows(DefaultMetricsTable)); got != 0 {
			t.Errorf("expected depth-7 metric rejected under max_nesting_depth=6, got %d rows", got)
		}
	})
}

func TestRunLimitsOnOversizeTruncateParity(t *testing.T) {
	e := newTestEnv(t)
	for _, tbl := range []struct {
		name string
		ts   *storagepb.TableSchema
	}{
		{DefaultTracesTable, schema.SpansTableSchemaForContract(schema.ContractV1_1)},
		{DefaultLogsTable, schema.LogsTableSchemaForContract(schema.ContractV1_1)},
		{DefaultMetricsTable, schema.MetricsTableSchemaForContract(schema.ContractV1_1)},
	} {
		if err := e.bq.SeedTable(testProject, testDataset, tbl.name, tbl.ts); err != nil {
			t.Fatalf("SeedTable(%s): %v", tbl.name, err)
		}
	}

	oversize := "éééééééééé" // 20 bytes (10 x 2-byte UTF-8 runes)

	td, spans := newSpans(1, "trunc-span", spanStart)
	spans.At(0).Attributes().PutStr("oversize.attr", oversize)

	ld, records := newLogs(1, "short", logTime)
	records.At(0).Body().SetStr(oversize)

	md, points := newMetrics(1, metricTime)
	points.At(0).Attributes().PutStr("oversize.attr", oversize)

	e.gcs.put("exports/oversize.jsonl", jsonl(tracesJSON(t, td), logsJSON(t, ld), metricsJSON(t, md)))

	lim := transform.DefaultLimits()
	lim.MaxValueBytes = 5 // fits 2 runes = 4 bytes ("éé") without splitting a 2-byte rune
	lim.OnOversize = transform.OnOversizeTruncate

	bfCfg := e.config()
	bfCfg.Limits = &lim

	rep := mustRun(t, bfCfg)
	if !rep.Complete() {
		t.Fatalf("backfill Complete() = false: %+v", rep.Failures)
	}

	spanRows := e.bq.Rows(DefaultTracesTable)
	if len(spanRows) != 1 {
		t.Fatalf("spans rows = %d, want 1", len(spanRows))
	}
	if got, _ := spanRows[0]["is_truncated"].(bool); !got {
		t.Errorf("span is_truncated = %v, want true", spanRows[0]["is_truncated"])
	}
	if attrs := fmt.Sprint(spanRows[0]["attributes"]); !strings.Contains(attrs, "éé") || strings.Contains(attrs, "ééé") {
		t.Errorf("span attributes = %s, want truncated to 2 runes (éé)", attrs)
	}

	logRows := e.bq.Rows(DefaultLogsTable)
	if len(logRows) != 1 {
		t.Fatalf("logs rows = %d, want 1", len(logRows))
	}
	if got, _ := logRows[0]["is_truncated"].(bool); !got {
		t.Errorf("log is_truncated = %v, want true", logRows[0]["is_truncated"])
	}
	if body := fmt.Sprint(logRows[0]["body"]); body != `"éé"` {
		t.Errorf("log body = %q, want %q", body, `"éé"`)
	}

	metricRows := e.bq.Rows(DefaultMetricsTable)
	if len(metricRows) != 1 {
		t.Fatalf("metrics rows = %d, want 1", len(metricRows))
	}
	if got, _ := metricRows[0]["is_truncated"].(bool); !got {
		t.Errorf("metric is_truncated = %v, want true", metricRows[0]["is_truncated"])
	}
	if attrs := fmt.Sprint(metricRows[0]["attributes"]); !strings.Contains(attrs, "éé") || strings.Contains(attrs, "ééé") {
		t.Errorf("metric attributes = %s, want truncated to 2 runes (éé)", attrs)
	}
}

type expiringPoolWriteServer struct {
	storagepb.UnimplementedBigQueryWriteServer

	mu              sync.Mutex
	nextStreamID    int
	expired         map[int]bool
	failStreamCalls map[[2]int]bool
	expireAll       bool
	barePrecond     bool
	streamsOpened   int
	appendCalls     int
	ackedRows       int
}

func newExpiringPoolWriteServer(t *testing.T) (*expiringPoolWriteServer, []option.ClientOption) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	srv := &expiringPoolWriteServer{
		expired:         map[int]bool{},
		failStreamCalls: map[[2]int]bool{},
	}
	gs := grpc.NewServer()
	storagepb.RegisterBigQueryWriteServer(gs, srv)
	go func() { _ = gs.Serve(lis) }()
	t.Cleanup(func() {
		gs.Stop()
		_ = lis.Close()
	})
	opts := []option.ClientOption{
		option.WithEndpoint(lis.Addr().String()),
		option.WithoutAuthentication(),
		option.WithGRPCDialOption(grpc.WithTransportCredentials(insecure.NewCredentials())),
	}
	return srv, opts
}

func (s *expiringPoolWriteServer) expireStreams(ids ...int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, id := range ids {
		s.expired[id] = true
	}
}

func (s *expiringPoolWriteServer) setExpireAll(v bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireAll = v
}

func (s *expiringPoolWriteServer) failOnStreamCall(streamID, callIndex int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failStreamCalls[[2]int{streamID, callIndex}] = true
}

func (s *expiringPoolWriteServer) counts() (streamsOpened, appendCalls, ackedRows int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.streamsOpened, s.appendCalls, s.ackedRows
}

func (s *expiringPoolWriteServer) expiredErr(bare bool) error {
	st := status.New(codes.FailedPrecondition, "stream finalized while idle")
	if bare {
		return st.Err()
	}
	withDetail, err := st.WithDetails(&storagepb.StorageError{
		Code:         storagepb.StorageError_STREAM_FINALIZED,
		ErrorMessage: "stream finalized while idle",
	})
	if err != nil {
		return st.Err()
	}
	return withDetail.Err()
}

func (s *expiringPoolWriteServer) GetWriteStream(_ context.Context, req *storagepb.GetWriteStreamRequest) (*storagepb.WriteStream, error) {
	return &storagepb.WriteStream{
		Name:     req.GetName(),
		Type:     storagepb.WriteStream_COMMITTED,
		Location: "US",
	}, nil
}

func (s *expiringPoolWriteServer) AppendRows(stream storagepb.BigQueryWrite_AppendRowsServer) error {
	s.mu.Lock()
	s.nextStreamID++
	id := s.nextStreamID
	s.streamsOpened++
	s.mu.Unlock()

	streamCall := 0
	for {
		req, err := stream.Recv()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		streamCall++
		s.mu.Lock()
		s.appendCalls++
		fail := s.expireAll || s.expired[id] || s.failStreamCalls[[2]int{id, streamCall}]
		bare := s.barePrecond
		if !fail {
			s.ackedRows += len(req.GetProtoRows().GetRows().GetSerializedRows())
		}
		s.mu.Unlock()

		if fail {
			return s.expiredErr(bare)
		}
		if err := stream.Send(&storagepb.AppendRowsResponse{
			Response: &storagepb.AppendRowsResponse_AppendResult_{
				AppendResult: &storagepb.AppendRowsResponse_AppendResult{},
			},
		}); err != nil {
			return err
		}
	}
}

func TestRunMultiStreamPoolRecoversExpiredIdleSlotsAndFailsOnPersistentError(t *testing.T) {
	t.Run("two_of_three_expired_idle_slots_recover", func(t *testing.T) {
		srv, writeOpts := newExpiringPoolWriteServer(t)
		store := &memStore{objects: map[string][]byte{}}
		for i := 1; i <= 5; i++ {
			store.objects[fmt.Sprintf("exports/%02d.jsonl", i)] = jsonl(spansLine(t, 1, fmt.Sprintf("s%d", i), spanStart))
		}
		rep, err := Run(context.Background(), Config{
			Source:             testSource,
			Project:            testProject,
			Dataset:            testDataset,
			Signal:             SignalTraces,
			BatchSize:          1,
			MaxWorkers:         1,
			StreamPoolSize:     3,
			MaxAttempts:        3,
			RetryBackoff:       time.Millisecond,
			RetryMaxBackoff:    time.Millisecond,
			Store:              store,
			WriteClientOptions: writeOpts,
			OnObject: func(res ObjectResult) {
				if strings.HasSuffix(res.Object, "/exports/03.jsonl") {
					srv.expireStreams(1, 2)
				}
			},
		})
		if err != nil {
			t.Fatalf("Run() error = %v, want nil after recovering 2 expired pool slots", err)
		}
		if !rep.Complete() {
			t.Fatalf("report incomplete: %+v", rep)
		}
		if got := signalReport(t, rep, SignalTraces); got.Appended != 5 || got.Unwritten != 0 {
			t.Fatalf("traces report = %+v, want Appended=5 Unwritten=0", got)
		}
		streamsOpened, _, ackedRows := srv.counts()
		if ackedRows != 5 {
			t.Fatalf("server ackedRows = %d, want 5", ackedRows)
		}
		if streamsOpened < 4 {
			t.Fatalf("streamsOpened = %d, want >= 4 (3 initial + rebuilt slot)", streamsOpened)
		}
	})

	t.Run("all_three_expired_idle_slots_recover_via_fresh_stream", func(t *testing.T) {
		srv, writeOpts := newExpiringPoolWriteServer(t)
		store := &memStore{objects: map[string][]byte{}}
		for i := 1; i <= 4; i++ {
			store.objects[fmt.Sprintf("exports/%02d.jsonl", i)] = jsonl(spansLine(t, 1, fmt.Sprintf("s%d", i), spanStart))
		}
		rep, err := Run(context.Background(), Config{
			Source:             testSource,
			Project:            testProject,
			Dataset:            testDataset,
			Signal:             SignalTraces,
			BatchSize:          1,
			MaxWorkers:         1,
			StreamPoolSize:     3,
			MaxAttempts:        3,
			RetryBackoff:       time.Millisecond,
			RetryMaxBackoff:    time.Millisecond,
			Store:              store,
			WriteClientOptions: writeOpts,
			OnObject: func(res ObjectResult) {
				if strings.HasSuffix(res.Object, "/exports/03.jsonl") {
					srv.expireStreams(1, 2, 3)
				}
			},
		})
		if err != nil {
			t.Fatalf("Run() error = %v, want nil after recovering all 3 expired pool slots", err)
		}
		if !rep.Complete() {
			t.Fatalf("report incomplete: %+v", rep)
		}
		if got := signalReport(t, rep, SignalTraces); got.Appended != 4 || got.Unwritten != 0 {
			t.Fatalf("traces report = %+v, want Appended=4 Unwritten=0", got)
		}
		streamsOpened, appendCalls, ackedRows := srv.counts()
		if ackedRows != 4 || streamsOpened < 4 || appendCalls != 7 {
			t.Fatalf("server counts = (streams=%d, calls=%d, acked=%d), want (streams>=4, calls=7, acked=4)",
				streamsOpened, appendCalls, ackedRows)
		}
	})

	t.Run("fourth_persistent_failure_returns_PermanentError", func(t *testing.T) {
		srv, writeOpts := newExpiringPoolWriteServer(t)
		store := &memStore{objects: map[string][]byte{}}
		for i := 1; i <= 5; i++ {
			store.objects[fmt.Sprintf("exports/%02d.jsonl", i)] = jsonl(spansLine(t, 1, fmt.Sprintf("s%d", i), spanStart))
		}
		rep, err := Run(context.Background(), Config{
			Source:             testSource,
			Project:            testProject,
			Dataset:            testDataset,
			Signal:             SignalTraces,
			BatchSize:          1,
			MaxWorkers:         1,
			StreamPoolSize:     3,
			MaxAttempts:        5,
			RetryBackoff:       time.Millisecond,
			RetryMaxBackoff:    time.Millisecond,
			Store:              store,
			WriteClientOptions: writeOpts,
			OnObject: func(res ObjectResult) {
				if strings.HasSuffix(res.Object, "/exports/03.jsonl") {
					srv.setExpireAll(true)
				}
			},
		})
		var permanent *PermanentError
		if !errors.As(err, &permanent) || permanent.Label != bqi.LabelInvalidStream || permanent.Table != DefaultTracesTable {
			t.Fatalf("Run() error = %v, want *PermanentError labeled %s on %s", err, bqi.LabelInvalidStream, DefaultTracesTable)
		}
		if rep == nil || rep.Complete() || rep.Error != err.Error() {
			t.Fatalf("report = %+v, want stopped with permanent error", rep)
		}
		if got := signalReport(t, rep, SignalTraces); got.Appended != 3 || got.Unwritten != 1 {
			t.Fatalf("traces report = %+v, want Appended=3 Unwritten=1", got)
		}
		streamsOpened, appendCalls, ackedRows := srv.counts()
		if streamsOpened != 4 || appendCalls != 7 || ackedRows != 3 {
			t.Fatalf("server counts = (streams=%d, calls=%d, acked=%d), want (4, 7, 3)",
				streamsOpened, appendCalls, ackedRows)
		}
	})

	t.Run("two_of_three_expired_bare_failed_precondition_slots_recover", func(t *testing.T) {
		srv, writeOpts := newExpiringPoolWriteServer(t)
		srv.barePrecond = true
		store := &memStore{objects: map[string][]byte{}}
		for i := 1; i <= 4; i++ {
			store.objects[fmt.Sprintf("exports/%02d.jsonl", i)] = jsonl(spansLine(t, 1, fmt.Sprintf("s%d", i), spanStart))
		}
		rep, err := Run(context.Background(), Config{
			Source:             testSource,
			Project:            testProject,
			Dataset:            testDataset,
			Signal:             SignalTraces,
			BatchSize:          1,
			MaxWorkers:         1,
			StreamPoolSize:     3,
			MaxAttempts:        3,
			RetryBackoff:       time.Millisecond,
			RetryMaxBackoff:    time.Millisecond,
			Store:              store,
			WriteClientOptions: writeOpts,
			OnObject: func(res ObjectResult) {
				if strings.HasSuffix(res.Object, "/exports/03.jsonl") {
					srv.expireStreams(1, 2)
				}
			},
		})
		if err != nil {
			t.Fatalf("Run() error = %v, want nil after recovering 2 bare FailedPrecondition slots", err)
		}
		if !rep.Complete() {
			t.Fatalf("report incomplete: %+v", rep)
		}
		if got := signalReport(t, rep, SignalTraces); got.Appended != 4 || got.Unwritten != 0 {
			t.Fatalf("traces report = %+v, want Appended=4 Unwritten=0", got)
		}
	})

	t.Run("partially_warm_pool_persistent_bare_failed_precondition_aborts_with_PermanentError", func(t *testing.T) {
		srv, writeOpts := newExpiringPoolWriteServer(t)
		srv.barePrecond = true
		store := &memStore{objects: map[string][]byte{}}
		for i := 1; i <= 5; i++ {
			store.objects[fmt.Sprintf("exports/%02d.jsonl", i)] = jsonl(spansLine(t, 1, fmt.Sprintf("s%d", i), spanStart))
		}
		rep, err := Run(context.Background(), Config{
			Source:             testSource,
			Project:            testProject,
			Dataset:            testDataset,
			Signal:             SignalTraces,
			BatchSize:          1,
			MaxWorkers:         1,
			StreamPoolSize:     3,
			MaxAttempts:        5,
			RetryBackoff:       time.Millisecond,
			RetryMaxBackoff:    time.Millisecond,
			Store:              store,
			WriteClientOptions: writeOpts,
			OnObject: func(res ObjectResult) {
				if strings.HasSuffix(res.Object, "/exports/02.jsonl") {
					srv.setExpireAll(true)
				}
			},
		})
		var permanent *PermanentError
		if !errors.As(err, &permanent) || permanent.Label != bqi.LabelInvalidStream || permanent.Table != DefaultTracesTable {
			t.Fatalf("Run() error = %v, want *PermanentError labeled %s on %s", err, bqi.LabelInvalidStream, DefaultTracesTable)
		}
		if rep == nil || rep.Complete() || rep.FailedObjects != 0 || rep.Error != err.Error() {
			t.Fatalf("report = %+v, want aborted on object 3 with 0 transient FailedObjects", rep)
		}
		if got := signalReport(t, rep, SignalTraces); got.Appended != 2 || got.Unwritten != 1 {
			t.Fatalf("traces report = %+v, want Appended=2 Unwritten=1", got)
		}
		streamsOpened, appendCalls, ackedRows := srv.counts()
		if streamsOpened != 4 || appendCalls != 6 || ackedRows != 2 {
			t.Fatalf("server counts = (streams=%d, calls=%d, acked=%d), want (4, 6, 2)",
				streamsOpened, appendCalls, ackedRows)
		}
	})

	t.Run("cold_pool_schema_mismatch_returns_PermanentError_and_aborts", func(t *testing.T) {
		e := newTestEnv(t)
		for i := 1; i <= 3; i++ {
			e.gcs.put(fmt.Sprintf("exports/%02d.jsonl", i), jsonl(spansLine(t, 1, fmt.Sprintf("s%d", i), spanStart)))
		}
		for range 10 {
			e.bq.EnqueueFault(bqfake.Fault{
				Mode:    bqfake.FaultInvalidArgument,
				Table:   DefaultTracesTable,
				Message: "schema mismatch: unknown field",
			})
		}
		cfg := e.config()
		cfg.Signal = SignalTraces
		cfg.BatchSize = 1
		cfg.MaxWorkers = 1
		cfg.StreamPoolSize = 3
		cfg.MaxAttempts = 5
		rep, err := Run(context.Background(), cfg)
		var permanent *PermanentError
		if !errors.As(err, &permanent) || permanent.Label != bqi.LabelSchemaMismatch || permanent.Table != DefaultTracesTable {
			t.Fatalf("Run() error = %v, want *PermanentError labeled %s on %s", err, bqi.LabelSchemaMismatch, DefaultTracesTable)
		}
		if rep == nil || rep.Complete() || rep.FailedObjects != 0 || rep.Error != err.Error() {
			t.Fatalf("report = %+v, want aborted on first object with 0 transient FailedObjects", rep)
		}
		if got := e.requests(); got != 2 {
			t.Fatalf("requests = %d, want 2 (initial cold stream + 1 fresh rebuild before aborting)", got)
		}
	})

	t.Run("cold_pool_default_retry_config_size_7_returns_PermanentError", func(t *testing.T) {
		srv, writeOpts := newExpiringPoolWriteServer(t)
		srv.setExpireAll(true)
		store := &memStore{objects: map[string][]byte{}}
		for i := 1; i <= 3; i++ {
			store.objects[fmt.Sprintf("exports/%02d.jsonl", i)] = jsonl(spansLine(t, 1, fmt.Sprintf("s%d", i), spanStart))
		}
		rep, err := Run(context.Background(), Config{
			Source:             testSource,
			Project:            testProject,
			Dataset:            testDataset,
			Signal:             SignalTraces,
			BatchSize:          1,
			MaxWorkers:         1,
			StreamPoolSize:     7,
			MaxAttempts:        DefaultMaxAttempts,
			RetryBackoff:       DefaultRetryBackoff,
			RetryMaxBackoff:    DefaultRetryMaxBackoff,
			Store:              store,
			WriteClientOptions: writeOpts,
		})
		var permanent *PermanentError
		if !errors.As(err, &permanent) || permanent.Label != bqi.LabelInvalidStream || permanent.Table != DefaultTracesTable {
			t.Fatalf("Run() error = %v, want *PermanentError labeled %s on %s", err, bqi.LabelInvalidStream, DefaultTracesTable)
		}
		if rep == nil || rep.Complete() || rep.FailedObjects != 0 || rep.Error != err.Error() {
			t.Fatalf("report = %+v, want immediate abort with 0 transient FailedObjects", rep)
		}
		streamsOpened, appendCalls, ackedRows := srv.counts()
		if streamsOpened != 2 || appendCalls != 2 || ackedRows != 0 {
			t.Fatalf("server counts = (streams=%d, calls=%d, acked=%d), want (2, 2, 0)",
				streamsOpened, appendCalls, ackedRows)
		}
	})

	t.Run("partially_warm_pool_size_7_returns_PermanentError_on_persistent_failure", func(t *testing.T) {
		srv, writeOpts := newExpiringPoolWriteServer(t)
		store := &memStore{objects: map[string][]byte{}}
		for i := 1; i <= 5; i++ {
			store.objects[fmt.Sprintf("exports/%02d.jsonl", i)] = jsonl(spansLine(t, 1, fmt.Sprintf("s%d", i), spanStart))
		}
		rep, err := Run(context.Background(), Config{
			Source:             testSource,
			Project:            testProject,
			Dataset:            testDataset,
			Signal:             SignalTraces,
			BatchSize:          1,
			MaxWorkers:         1,
			StreamPoolSize:     7,
			MaxAttempts:        DefaultMaxAttempts,
			RetryBackoff:       DefaultRetryBackoff,
			RetryMaxBackoff:    DefaultRetryMaxBackoff,
			Store:              store,
			WriteClientOptions: writeOpts,
			OnObject: func(res ObjectResult) {
				if strings.HasSuffix(res.Object, "/exports/02.jsonl") {
					srv.setExpireAll(true)
				}
			},
		})
		var permanent *PermanentError
		if !errors.As(err, &permanent) || permanent.Label != bqi.LabelInvalidStream || permanent.Table != DefaultTracesTable {
			t.Fatalf("Run() error = %v, want *PermanentError labeled %s on %s", err, bqi.LabelInvalidStream, DefaultTracesTable)
		}
		if rep == nil || rep.Complete() || rep.FailedObjects != 0 || rep.Error != err.Error() {
			t.Fatalf("report = %+v, want stopped on object 3 with 0 transient FailedObjects", rep)
		}
		if got := signalReport(t, rep, SignalTraces); got.Appended != 2 || got.Unwritten != 1 {
			t.Fatalf("traces report = %+v, want Appended=2 Unwritten=1", got)
		}
	})

	t.Run("partially_warm_pool_size_7_recovers_expired_slots", func(t *testing.T) {
		srv, writeOpts := newExpiringPoolWriteServer(t)
		store := &memStore{objects: map[string][]byte{}}
		for i := 1; i <= 5; i++ {
			store.objects[fmt.Sprintf("exports/%02d.jsonl", i)] = jsonl(spansLine(t, 1, fmt.Sprintf("s%d", i), spanStart))
		}
		rep, err := Run(context.Background(), Config{
			Source:             testSource,
			Project:            testProject,
			Dataset:            testDataset,
			Signal:             SignalTraces,
			BatchSize:          1,
			MaxWorkers:         1,
			StreamPoolSize:     7,
			MaxAttempts:        3,
			RetryBackoff:       time.Millisecond,
			RetryMaxBackoff:    time.Millisecond,
			Store:              store,
			WriteClientOptions: writeOpts,
			OnObject: func(res ObjectResult) {
				if strings.HasSuffix(res.Object, "/exports/02.jsonl") {
					srv.expireStreams(1, 2)
				}
			},
		})
		if err != nil {
			t.Fatalf("Run() error = %v, want nil after recovering partially warm pool", err)
		}
		if !rep.Complete() {
			t.Fatalf("report incomplete: %+v", rep)
		}
		if got := signalReport(t, rep, SignalTraces); got.Appended != 5 || got.Unwritten != 0 {
			t.Fatalf("traces report = %+v, want Appended=5 Unwritten=0", got)
		}
	})

	t.Run("split_batch_partial_ack_resets_rebuild_budget", func(t *testing.T) {
		srv, writeOpts := newExpiringPoolWriteServer(t)
		// Stream 1 fails immediately on row 0 (consumes rebuild #1 with 0 acks).
		// Stream 2 acknowledges row 0 (ackedNow=1, resetting rebuilds to 0) and
		// then fails on row 1 (requiring a fresh rebuild within the same
		// appendRows call). Stream 3 acknowledges rows 1 and 2.
		srv.failOnStreamCall(1, 1)
		srv.failOnStreamCall(2, 2)

		cfg := Config{
			Source:             testSource,
			Project:            testProject,
			Dataset:            testDataset,
			Signal:             SignalTraces,
			StreamPoolSize:     1,
			MaxAttempts:        2,
			RetryBackoff:       time.Millisecond,
			RetryMaxBackoff:    time.Millisecond,
			WriteClientOptions: writeOpts,
		}
		if err := cfg.normalize(); err != nil {
			t.Fatal(err)
		}
		lifetimeCtx, cancel := context.WithCancel(context.Background())
		defer cancel()
		client, err := managedwriter.NewClient(lifetimeCtx, cfg.Project, cfg.WriteClientOptions...)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = client.Close() }()
		ts, label := tableSchema(SignalTraces)
		enc, err := protoenc.New(ts)
		if err != nil {
			t.Fatal(err)
		}
		sk := &sink{
			table: DefaultTracesTable,
			enc:   enc,
			writer: bqi.NewWriter(lifetimeCtx, client, bqi.WriterOptions{
				Project:             cfg.Project,
				Dataset:             cfg.Dataset,
				Table:               DefaultTracesTable,
				Signal:              label,
				Descriptor:          enc.Descriptor(),
				MaxRequestBytes:     64,
				MaxInflightRequests: 1,
				MaxInflightBytes:    maxInflightBytes,
				StreamPoolSize:      1,
				TraceID:             writeTraceID,
			}),
		}
		defer func() { _ = sk.writer.Close() }()

		row := bytes.Repeat([]byte{0x08, 0x01}, 64)
		batch := [][]byte{row, row, row}
		r := &run{cfg: cfg}
		acked, refused, err := r.appendRows(context.Background(), sk, batch)
		if err != nil {
			t.Fatalf("appendRows() error = %v, want nil after partial-ack rebuild budget reset", err)
		}
		if acked != 3 || refused != 0 {
			t.Fatalf("acked=%d refused=%d, want acked=3 refused=0", acked, refused)
		}
		streamsOpened, appendCalls, ackedRows := srv.counts()
		if streamsOpened != 3 || appendCalls != 5 || ackedRows != 3 {
			t.Fatalf("server counts = (streams=%d, calls=%d, acked=%d), want (3, 5, 3)",
				streamsOpened, appendCalls, ackedRows)
		}
	})
}

func findTransportResponseHeaderTimeout(rt http.RoundTripper) (time.Duration, bool) {
	seen := map[uintptr]bool{}
	rtType := reflect.TypeFor[http.RoundTripper]()
	httpTrType := reflect.TypeFor[*http.Transport]()
	var walk func(reflect.Value) (time.Duration, bool)
	walk = func(v reflect.Value) (time.Duration, bool) {
		if !v.IsValid() {
			return 0, false
		}
		for v.Kind() == reflect.Interface {
			if v.IsNil() {
				return 0, false
			}
			v = v.Elem()
		}
		if v.Type() == httpTrType {
			if v.IsNil() {
				return 0, false
			}
			f := v.Elem().FieldByName("ResponseHeaderTimeout")
			if f.IsValid() && f.Kind() == reflect.Int64 {
				return time.Duration(f.Int()), true
			}
			return 0, false
		}
		if v.Kind() == reflect.Pointer {
			if v.IsNil() {
				return 0, false
			}
			ptr := v.Pointer()
			if seen[ptr] {
				return 0, false
			}
			seen[ptr] = true
			v = v.Elem()
		}
		if v.Kind() != reflect.Struct {
			return 0, false
		}
		for i := range v.NumField() {
			f := v.Field(i)
			if !f.Type().Implements(rtType) {
				continue
			}
			if d, ok := walk(f); ok {
				return d, true
			}
		}
		return 0, false
	}
	return walk(reflect.ValueOf(rt))
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type testNetTimeoutError struct{ msg string }

func (e testNetTimeoutError) Error() string   { return e.msg }
func (e testNetTimeoutError) Timeout() bool   { return true }
func (e testNetTimeoutError) Temporary() bool { return true }

func TestGCSStoreOpenResponseHeaderTimeoutAndStreamingBody(t *testing.T) {
	t.Run("newGCSStore_defaults_header_timeout_and_allows_WithHTTPClient", func(t *testing.T) {
		gs, err := newGCSStore(
			context.Background(),
			Config{MaxAttempts: 1, RetryBackoff: time.Millisecond, RetryMaxBackoff: time.Millisecond},
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatalf("newGCSStore: %v", err)
		}
		defer gs.close()
		if gs.client.Timeout != 0 {
			t.Fatalf("newGCSStore client.Timeout = %v, want 0", gs.client.Timeout)
		}
		if gs.openHeaderTimeout != defaultGCSOpenResponseHeaderTimeout {
			t.Fatalf("newGCSStore openHeaderTimeout = %v, want %v", gs.openHeaderTimeout, defaultGCSOpenResponseHeaderTimeout)
		}
		if !gs.ownedTransportHeaderTimeout {
			t.Fatal("newGCSStore ownedTransportHeaderTimeout = false, want true")
		}
		defaultHeaderTimeout, ok := findTransportResponseHeaderTimeout(gs.client.Transport)
		if !ok {
			t.Fatalf("could not unwrap *http.Transport from %T", gs.client.Transport)
		}
		if defaultHeaderTimeout != defaultGCSOpenResponseHeaderTimeout {
			t.Fatalf("default base transport ResponseHeaderTimeout = %v, want %v",
				defaultHeaderTimeout, defaultGCSOpenResponseHeaderTimeout)
		}

		gsCustomTimeout, err := newGCSStore(
			context.Background(),
			Config{MaxAttempts: 1, RetryBackoff: time.Millisecond, RetryMaxBackoff: time.Millisecond},
			option.WithoutAuthentication(),
			googlehttp.WithResponseHeaderTimeout(15*time.Second),
		)
		if err != nil {
			t.Fatalf("newGCSStore(WithResponseHeaderTimeout): %v", err)
		}
		defer gsCustomTimeout.close()
		if gsCustomTimeout.openHeaderTimeout != 15*time.Second {
			t.Fatalf("openHeaderTimeout = %v, want 15s", gsCustomTimeout.openHeaderTimeout)
		}
		customHeaderTimeout, ok := findTransportResponseHeaderTimeout(gsCustomTimeout.client.Transport)
		if !ok {
			t.Fatalf("could not unwrap *http.Transport from %T", gsCustomTimeout.client.Transport)
		}
		if customHeaderTimeout != 15*time.Second {
			t.Fatalf("custom timeout base transport ResponseHeaderTimeout = %v, want 15s",
				customHeaderTimeout)
		}

		gsNilClient, err := newGCSStore(
			context.Background(),
			Config{MaxAttempts: 1, RetryBackoff: time.Millisecond, RetryMaxBackoff: time.Millisecond},
			option.WithoutAuthentication(),
			option.WithHTTPClient(nil),
		)
		if err != nil {
			t.Fatalf("newGCSStore(WithHTTPClient(nil)): %v", err)
		}
		defer gsNilClient.close()
		if !gsNilClient.ownedTransportHeaderTimeout {
			t.Fatal("WithHTTPClient(nil) ownedTransportHeaderTimeout = false, want true")
		}
		nilClientHeaderTimeout, ok := findTransportResponseHeaderTimeout(gsNilClient.client.Transport)
		if !ok {
			t.Fatalf("could not unwrap *http.Transport from %T", gsNilClient.client.Transport)
		}
		if nilClientHeaderTimeout != defaultGCSOpenResponseHeaderTimeout {
			t.Fatalf("WithHTTPClient(nil) base transport ResponseHeaderTimeout = %v, want %v",
				nilClientHeaderTimeout, defaultGCSOpenResponseHeaderTimeout)
		}

		customTr := &http.Transport{ResponseHeaderTimeout: 90 * time.Second}
		gsCustomClient, err := newGCSStore(
			context.Background(),
			Config{MaxAttempts: 1, RetryBackoff: time.Millisecond, RetryMaxBackoff: time.Millisecond},
			option.WithHTTPClient(&http.Client{Transport: customTr}),
		)
		if err != nil {
			t.Fatalf("newGCSStore(WithHTTPClient): %v", err)
		}
		defer gsCustomClient.close()
		if gsCustomClient.openHeaderTimeout != defaultGCSOpenResponseHeaderTimeout {
			t.Fatalf("openHeaderTimeout with custom client = %v, want %v", gsCustomClient.openHeaderTimeout, defaultGCSOpenResponseHeaderTimeout)
		}
		if gsCustomClient.ownedTransportHeaderTimeout {
			t.Fatal("WithHTTPClient(custom) ownedTransportHeaderTimeout = true, want false")
		}
		if got := gsCustomClient.effectiveTransportHeaderTimeout(120 * time.Second); got != 90*time.Second {
			t.Fatalf("custom client effectiveTransportHeaderTimeout(120s) = %v, want 90s (must not clamp to uninstalled 60s openHeaderTimeout)", got)
		}
	})

	t.Run("stalled_headers_timeout_and_retry_to_success", func(t *testing.T) {
		var attempts atomic.Int32
		releaseStall := make(chan struct{})

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if attempts.Add(1) == 1 {
				select {
				case <-releaseStall:
				case <-r.Context().Done():
				}
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "recovered-payload")
		}))
		t.Cleanup(srv.Close)
		t.Cleanup(func() { close(releaseStall) })

		gs, err := newGCSStore(
			context.Background(),
			Config{MaxAttempts: 3, RetryBackoff: time.Millisecond, RetryMaxBackoff: time.Millisecond},
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
			googlehttp.WithResponseHeaderTimeout(50*time.Millisecond),
		)
		if err != nil {
			t.Fatalf("newGCSStore: %v", err)
		}
		t.Cleanup(gs.close)

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		rc, err := gs.Open(ctx, "b", Object{Name: "stalled.jsonl"})
		if err != nil {
			t.Fatalf("Open() error = %v, want retry recovery on attempt 2", err)
		}
		defer func() { _ = rc.Close() }()
		body, err := io.ReadAll(rc)
		if err != nil {
			t.Fatalf("ReadAll: %v", err)
		}
		if string(body) != "recovered-payload" {
			t.Fatalf("body = %q, want %q", string(body), "recovered-payload")
		}
		if got := attempts.Load(); got != 2 {
			t.Fatalf("attempts = %d, want 2", got)
		}
	})

	t.Run("exhausted_stalled_headers_returns_deadline_exceeded", func(t *testing.T) {
		var attempts atomic.Int32
		releaseStall := make(chan struct{})

		srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			select {
			case <-releaseStall:
			case <-r.Context().Done():
			}
		}))
		t.Cleanup(srv.Close)
		t.Cleanup(func() { close(releaseStall) })

		store := &gcsStore{
			client:            srv.Client(),
			baseURL:           srv.URL,
			cleanup:           func() {},
			attempts:          2,
			backoff:           time.Millisecond,
			maxBackoff:        time.Millisecond,
			openHeaderTimeout: 40 * time.Millisecond,
		}

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		rc, err := store.Open(ctx, "b", Object{Name: "always-stalled.jsonl"})
		if rc != nil {
			_ = rc.Close()
		}
		if err == nil {
			t.Fatal("Open() error = nil, want header timeout error")
		}
		if ctx.Err() != nil {
			t.Fatalf("Open() hit outer context deadline instead of openHeaderTimeout: %v", err)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Open() error = %v, want wrapped context.DeadlineExceeded", err)
		}
		if !strings.Contains(err.Error(), "timed out awaiting response headers") {
			t.Fatalf("Open() error = %q, want response-header timeout diagnostic", err.Error())
		}
		if got := attempts.Load(); got != 2 {
			t.Fatalf("attempts = %d, want 2", got)
		}
	})

	t.Run("healthy_streaming_body_longer_than_header_timeout_completes", func(t *testing.T) {
		chunk := strings.Repeat("b", 64)
		const chunks = 4
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			for i := range chunks {
				if i > 0 {
					timer := time.NewTimer(45 * time.Millisecond)
					select {
					case <-timer.C:
					case <-r.Context().Done():
						timer.Stop()
						return
					}
					timer.Stop()
				}
				_, _ = io.WriteString(w, chunk)
				if fl, ok := w.(http.Flusher); ok {
					fl.Flush()
				}
			}
		}))
		t.Cleanup(srv.Close)

		gs, err := newGCSStore(
			context.Background(),
			Config{MaxAttempts: 2, RetryBackoff: time.Millisecond, RetryMaxBackoff: time.Millisecond},
			option.WithEndpoint(srv.URL),
			option.WithoutAuthentication(),
			googlehttp.WithResponseHeaderTimeout(40*time.Millisecond),
		)
		if err != nil {
			t.Fatalf("newGCSStore: %v", err)
		}
		t.Cleanup(gs.close)

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		rc, err := gs.Open(ctx, "b", Object{Name: "slow-body.jsonl"})
		if err != nil {
			t.Fatalf("Open() error = %v", err)
		}
		defer func() { _ = rc.Close() }()

		body, err := io.ReadAll(rc)
		if err != nil {
			t.Fatalf("streaming body read failed after headers arrived: %v", err)
		}
		if want := strings.Repeat(chunk, chunks); string(body) != want {
			t.Fatalf("body len = %d, want %d", len(body), len(want))
		}
	})

	t.Run("stalled_error_body_retries_on_503_and_fails_fast_on_403", func(t *testing.T) {
		var attempts503 atomic.Int32
		release503 := make(chan struct{})

		srv503 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if attempts503.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				if fl, ok := w.(http.Flusher); ok {
					fl.Flush()
				}
				select {
				case <-release503:
				case <-r.Context().Done():
				}
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok-after-503-stall")
		}))
		t.Cleanup(srv503.Close)
		t.Cleanup(func() { close(release503) })

		store503 := &gcsStore{
			client:            srv503.Client(),
			baseURL:           srv503.URL,
			cleanup:           func() {},
			attempts:          2,
			backoff:           time.Millisecond,
			maxBackoff:        time.Millisecond,
			openHeaderTimeout: 40 * time.Millisecond,
		}
		ctx503, cancel503 := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel503()
		rc, err := store503.Open(ctx503, "b", Object{Name: "err503.jsonl"})
		if err != nil {
			t.Fatalf("Open(503 stalled body) error = %v, want retry recovery", err)
		}
		body, rerr := io.ReadAll(rc)
		_ = rc.Close()
		if rerr != nil || string(body) != "ok-after-503-stall" {
			t.Fatalf("body = %q err = %v, want ok-after-503-stall", string(body), rerr)
		}
		if got := attempts503.Load(); got != 2 {
			t.Fatalf("503 attempts = %d, want 2", got)
		}

		var attempts403 atomic.Int32
		release403 := make(chan struct{})
		srv403 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts403.Add(1)
			w.WriteHeader(http.StatusForbidden)
			if fl, ok := w.(http.Flusher); ok {
				fl.Flush()
			}
			select {
			case <-release403:
			case <-r.Context().Done():
			}
		}))
		t.Cleanup(srv403.Close)
		t.Cleanup(func() { close(release403) })

		store403 := &gcsStore{
			client:            srv403.Client(),
			baseURL:           srv403.URL,
			cleanup:           func() {},
			attempts:          3,
			backoff:           time.Millisecond,
			maxBackoff:        time.Millisecond,
			openHeaderTimeout: 40 * time.Millisecond,
		}
		ctx403, cancel403 := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel403()
		rc403, err := store403.Open(ctx403, "b", Object{Name: "err403.jsonl"})
		if rc403 != nil {
			_ = rc403.Close()
		}
		if ctx403.Err() != nil {
			t.Fatalf("Open(403 stalled body) hit outer context deadline instead of openHeaderTimeout: %v", err)
		}
		if err == nil || !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "HTTP 403") {
			t.Fatalf("Open(403 stalled body) err = %v, want HTTP 403 wrapping context.DeadlineExceeded", err)
		}
		if got := attempts403.Load(); got != 1 {
			t.Fatalf("403 attempts = %d, want 1 (non-retryable)", got)
		}
	})

	t.Run("transport_response_header_timeout_preserves_last_status_error", func(t *testing.T) {
		t.Run("list_transport_header_timeout_beats_page_timeout", func(t *testing.T) {
			var attempts atomic.Int32
			releaseStall := make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if attempts.Add(1) == 1 {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = io.WriteString(w, `{"error":{"message":"backend overloaded"}}`)
					return
				}
				select {
				case <-releaseStall:
				case <-r.Context().Done():
				}
			}))
			t.Cleanup(srv.Close)
			t.Cleanup(func() { close(releaseStall) })

			gs, err := newGCSStore(
				context.Background(),
				Config{MaxAttempts: 2, RetryBackoff: time.Millisecond, RetryMaxBackoff: time.Millisecond},
				option.WithEndpoint(srv.URL),
				option.WithoutAuthentication(),
				googlehttp.WithResponseHeaderTimeout(40*time.Millisecond),
			)
			if err != nil {
				t.Fatalf("newGCSStore: %v", err)
			}
			t.Cleanup(gs.close)

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			err = gs.List(ctx, "b", "exports/", func(Object) error { return nil })
			if err == nil {
				t.Fatal("List() error = nil, want transport response-header timeout error")
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("List() error = %v, want wrapped context.DeadlineExceeded", err)
			}
			if !strings.Contains(err.Error(), "attempt 2/2 timed out awaiting response headers after 40ms") {
				t.Fatalf("List() error = %q, want formatted response-header timeout", err.Error())
			}
			if !strings.Contains(err.Error(), "(last HTTP error: HTTP 503: backend overloaded)") {
				t.Fatalf("List() error = %q, want preserved last HTTP 503 error", err.Error())
			}
		})

		t.Run("open_transport_header_timeout_beats_header_timer", func(t *testing.T) {
			var attempts atomic.Int32
			releaseStall := make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if attempts.Add(1) == 1 {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = io.WriteString(w, `{"error":{"message":"open overloaded"}}`)
					return
				}
				select {
				case <-releaseStall:
				case <-r.Context().Done():
				}
			}))
			t.Cleanup(srv.Close)
			t.Cleanup(func() { close(releaseStall) })

			tr := srv.Client().Transport.(*http.Transport).Clone()
			tr.ResponseHeaderTimeout = 30 * time.Millisecond
			t.Cleanup(tr.CloseIdleConnections)

			store := &gcsStore{
				client:            &http.Client{Transport: tr},
				baseURL:           srv.URL,
				cleanup:           func() {},
				attempts:          2,
				backoff:           time.Millisecond,
				maxBackoff:        time.Millisecond,
				openHeaderTimeout: 500 * time.Millisecond,
			}

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			rc, err := store.Open(ctx, "b", Object{Name: "stalled.jsonl"})
			if rc != nil {
				_ = rc.Close()
			}
			if err == nil {
				t.Fatal("Open() error = nil, want transport response-header timeout error")
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Open() error = %v, want wrapped context.DeadlineExceeded", err)
			}
			if !strings.Contains(err.Error(), "attempt 2/2 timed out awaiting response headers after 30ms") {
				t.Fatalf("Open() error = %q, want formatted response-header timeout", err.Error())
			}
			if !strings.Contains(err.Error(), "(last HTTP error: HTTP 503: open overloaded)") {
				t.Fatalf("Open() error = %q, want preserved last HTTP 503 error", err.Error())
			}
		})

		t.Run("custom_http_client_list_does_not_clamp_to_uninstalled_open_header_timeout", func(t *testing.T) {
			var attempts atomic.Int32
			releaseStall := make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if attempts.Add(1) == 1 {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = io.WriteString(w, `{"error":{"message":"custom busy"}}`)
					return
				}
				select {
				case <-releaseStall:
				case <-r.Context().Done():
				}
			}))
			t.Cleanup(srv.Close)
			t.Cleanup(func() { close(releaseStall) })

			tr := srv.Client().Transport.(*http.Transport).Clone()
			tr.ResponseHeaderTimeout = 75 * time.Millisecond
			t.Cleanup(tr.CloseIdleConnections)

			gs, err := newGCSStore(
				context.Background(),
				Config{MaxAttempts: 2, RetryBackoff: time.Millisecond, RetryMaxBackoff: time.Millisecond},
				option.WithEndpoint(srv.URL),
				option.WithHTTPClient(&http.Client{Transport: tr}),
			)
			if err != nil {
				t.Fatalf("newGCSStore(WithHTTPClient): %v", err)
			}
			defer gs.close()
			gs.listPageTimeout = 90 * time.Second
			gs.openHeaderTimeout = 20 * time.Millisecond

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			err = gs.List(ctx, "b", "exports/", func(Object) error { return nil })
			if err == nil {
				t.Fatal("List() error = nil, want timeout error")
			}
			if !strings.Contains(err.Error(), "attempt 2/2 timed out awaiting response headers after 75ms") {
				t.Fatalf("List() error = %q, want 75ms transport header timeout (must not clamp to uninstalled 20ms openHeaderTimeout)", err.Error())
			}
			if !strings.Contains(err.Error(), "(last HTTP error: HTTP 503: custom busy)") {
				t.Fatalf("List() error = %q, want preserved last HTTP 503 error", err.Error())
			}
		})

		t.Run("non_header_deadline_exceeded_formats_as_generic_timeout", func(t *testing.T) {
			var attempts atomic.Int32
			oauthTimeoutErr := fmt.Errorf("oauth2: token fetch: %w", context.DeadlineExceeded)
			store := &gcsStore{
				client: &http.Client{
					Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
						if attempts.Add(1) == 1 {
							return &http.Response{
								StatusCode: http.StatusServiceUnavailable,
								Header:     http.Header{"Content-Type": []string{"application/json"}},
								Body:       io.NopCloser(strings.NewReader(`{"error":{"message":"oauth retry"}}`)),
							}, nil
						}
						return nil, oauthTimeoutErr
					}),
				},
				baseURL:           "https://storage.example",
				cleanup:           func() {},
				attempts:          2,
				backoff:           time.Millisecond,
				maxBackoff:        time.Millisecond,
				listPageTimeout:   90 * time.Second,
				openHeaderTimeout: 60 * time.Second,
			}

			rc, err := store.Open(context.Background(), "b", Object{Name: "token-timeout.jsonl"})
			if rc != nil {
				_ = rc.Close()
			}
			if err == nil {
				t.Fatal("Open() error = nil, want generic timeout error")
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Open() error = %v, want wrapped context.DeadlineExceeded", err)
			}
			if strings.Contains(err.Error(), "awaiting response headers") {
				t.Fatalf("Open() error = %q, must not label non-header DeadlineExceeded as awaiting response headers", err.Error())
			}
			if !strings.Contains(err.Error(), "attempt 2/2 timed out:") {
				t.Fatalf("Open() error = %q, want generic attempt timeout formatting", err.Error())
			}
			if !strings.Contains(err.Error(), "(last HTTP error: HTTP 503: oauth retry)") {
				t.Fatalf("Open() error = %q, want preserved last HTTP 503 error", err.Error())
			}
		})

		t.Run("wrapped_custom_transport_header_timeout_omits_inaccurate_duration", func(t *testing.T) {
			cases := []struct {
				name          string
				clientTimeout time.Duration
				errMsg        string
			}{
				{
					name:          "zero_client_timeout_http1",
					clientTimeout: 0,
					errMsg:        "net/http: timeout awaiting response headers",
				},
				{
					name:          "positive_client_timeout_http2",
					clientTimeout: 500 * time.Millisecond,
					errMsg:        "http2: timeout awaiting response headers",
				},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					var attempts atomic.Int32
					customClient := &http.Client{
						Timeout: tc.clientTimeout,
						Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
							if attempts.Add(1) == 1 {
								return &http.Response{
									StatusCode: http.StatusServiceUnavailable,
									Header:     http.Header{"Content-Type": []string{"application/json"}},
									Body:       io.NopCloser(strings.NewReader(`{"error":{"message":"wrapped busy"}}`)),
								}, nil
							}
							return nil, testNetTimeoutError{msg: tc.errMsg}
						}),
					}
					gs, err := newGCSStore(
						context.Background(),
						Config{MaxAttempts: 2, RetryBackoff: time.Millisecond, RetryMaxBackoff: time.Millisecond},
						option.WithEndpoint("https://storage.example"),
						option.WithHTTPClient(customClient),
					)
					if err != nil {
						t.Fatalf("newGCSStore(WithHTTPClient): %v", err)
					}
					defer gs.close()

					rc, err := gs.Open(context.Background(), "b", Object{Name: "wrapped-header-timeout.jsonl"})
					if rc != nil {
						_ = rc.Close()
					}
					if err == nil {
						t.Fatal("Open() error = nil, want header timeout error")
					}
					if !strings.Contains(err.Error(), "attempt 2/2 timed out awaiting response headers:") {
						t.Fatalf("Open() error = %q, want header timeout without inaccurate duration", err.Error())
					}
					if strings.Contains(err.Error(), "after ") {
						t.Fatalf("Open() error = %q, must omit inaccurate 'after <duration>' for wrapped non-*http.Transport", err.Error())
					}
					if !strings.Contains(err.Error(), "(last HTTP error: HTTP 503: wrapped busy)") {
						t.Fatalf("Open() error = %q, want preserved last HTTP 503 error", err.Error())
					}
				})
			}
		})

		t.Run("header_timer_firing_before_2xx_return_closes_body_and_retries", func(t *testing.T) {
			var (
				attempts   atomic.Int32
				bodyClosed atomic.Bool
			)
			store := &gcsStore{
				client: &http.Client{
					Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
						if attempts.Add(1) == 1 {
							return &http.Response{
								StatusCode: http.StatusServiceUnavailable,
								Header:     http.Header{"Content-Type": []string{"application/json"}},
								Body:       io.NopCloser(strings.NewReader(`{"error":{"message":"late 200 retry"}}`)),
							}, nil
						}
						// Wait for headerTimer's attemptCancel() so headerTimedOut is
						// guaranteed true before returning a 200 OK response.
						<-r.Context().Done()
						return &http.Response{
							StatusCode: http.StatusOK,
							Header:     make(http.Header),
							Body:       &trackingReadCloser{r: strings.NewReader("late-body"), closed: &bodyClosed},
						}, nil
					}),
				},
				baseURL:           "https://storage.example",
				cleanup:           func() {},
				attempts:          2,
				backoff:           time.Millisecond,
				maxBackoff:        time.Millisecond,
				openHeaderTimeout: 10 * time.Millisecond,
			}

			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			rc, err := store.Open(ctx, "b", Object{Name: "late-200.jsonl"})
			if rc != nil {
				_ = rc.Close()
			}
			if err == nil {
				t.Fatal("Open() error = nil, want header timeout error when headerTimer fired before 2xx return")
			}
			if !bodyClosed.Load() {
				t.Fatal("200 response body was not closed after disarmHeaderTimer() returned true")
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Open() error = %v, want wrapped context.DeadlineExceeded", err)
			}
			if !strings.Contains(err.Error(), "attempt 2/2 timed out awaiting response headers after 10ms") {
				t.Fatalf("Open() error = %q, want formatted header timeout after 10ms", err.Error())
			}
			if !strings.Contains(err.Error(), "(last HTTP error: HTTP 503: late 200 retry)") {
				t.Fatalf("Open() error = %q, want preserved last HTTP 503 error", err.Error())
			}
		})

		t.Run("http2_transport_header_timeout_preserves_attempt_and_last_status_error", func(t *testing.T) {
			var attempts atomic.Int32
			releaseStall := make(chan struct{})
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor != 2 {
					t.Errorf("request ProtoMajor = %d, want 2 (HTTP/2)", r.ProtoMajor)
				}
				if attempts.Add(1) == 1 {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = io.WriteString(w, `{"error":{"message":"h2 overloaded"}}`)
					return
				}
				select {
				case <-releaseStall:
				case <-r.Context().Done():
				}
			}))
			srv.EnableHTTP2 = true
			srv.StartTLS()
			t.Cleanup(srv.Close)
			t.Cleanup(func() { close(releaseStall) })

			tr := srv.Client().Transport.(*http.Transport).Clone()
			tr.ResponseHeaderTimeout = 40 * time.Millisecond
			t.Cleanup(tr.CloseIdleConnections)

			store := &gcsStore{
				client:            &http.Client{Transport: tr},
				baseURL:           srv.URL,
				cleanup:           func() {},
				attempts:          2,
				backoff:           time.Millisecond,
				maxBackoff:        time.Millisecond,
				listPageTimeout:   5 * time.Second,
				openHeaderTimeout: 5 * time.Second,
			}

			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			err := store.List(ctx, "b", "exports/", func(Object) error { return nil })
			if err == nil {
				t.Fatal("List() error = nil, want HTTP/2 transport header timeout error")
			}
			var netErr net.Error
			if !errors.As(err, &netErr) || !netErr.Timeout() {
				t.Fatalf("List() error = %v, want wrapped net.Error timeout", err)
			}
			if !strings.Contains(err.Error(), "attempt 2/2 timed out awaiting response headers after 40ms") {
				t.Fatalf("List() error = %q, want formatted attempt + header timeout duration", err.Error())
			}
			if !strings.Contains(err.Error(), "(last HTTP error: HTTP 503: h2 overloaded)") {
				t.Fatalf("List() error = %q, want preserved last HTTP 503 error", err.Error())
			}
		})

		t.Run("generic_net_timeout_preserves_attempt_and_last_status_error", func(t *testing.T) {
			var attempts atomic.Int32
			store := &gcsStore{
				client: &http.Client{
					Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
						if attempts.Add(1) == 1 {
							return &http.Response{
								StatusCode: http.StatusServiceUnavailable,
								Header:     http.Header{"Content-Type": []string{"application/json"}},
								Body:       io.NopCloser(strings.NewReader(`{"error":{"message":"tls stall"}}`)),
							}, nil
						}
						return nil, testNetTimeoutError{msg: "net/http: TLS handshake timeout"}
					}),
				},
				baseURL:           "https://storage.example",
				cleanup:           func() {},
				attempts:          2,
				backoff:           time.Millisecond,
				maxBackoff:        time.Millisecond,
				listPageTimeout:   5 * time.Second,
				openHeaderTimeout: 5 * time.Second,
			}
			err := store.List(context.Background(), "b", "exports/", func(Object) error { return nil })
			if err == nil {
				t.Fatal("List() error = nil, want net timeout error")
			}
			if !strings.Contains(err.Error(), "attempt 2/2 timed out:") {
				t.Fatalf("List() error = %q, want attempt count on net timeout", err.Error())
			}
			if !strings.Contains(err.Error(), "(last HTTP error: HTTP 503: tls stall)") {
				t.Fatalf("List() error = %q, want preserved last HTTP 503 error", err.Error())
			}
		})
	})

	t.Run("open_close_cancels_per_attempt_context", func(t *testing.T) {
		var reqCtx context.Context
		store := &gcsStore{
			client: &http.Client{
				Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					reqCtx = r.Context()
					return &http.Response{
						StatusCode: http.StatusOK,
						Header:     make(http.Header),
						Body:       io.NopCloser(strings.NewReader("stream-body")),
					}, nil
				}),
			},
			baseURL:           "https://storage.example",
			cleanup:           func() {},
			attempts:          1,
			backoff:           time.Millisecond,
			maxBackoff:        time.Millisecond,
			openHeaderTimeout: 5 * time.Second,
		}

		rc, err := store.Open(context.Background(), "b", Object{Name: "stream.jsonl"})
		if err != nil {
			t.Fatalf("Open() error = %v", err)
		}
		if reqCtx == nil {
			t.Fatal("RoundTrip did not capture request context")
		}
		if err := reqCtx.Err(); err != nil {
			t.Fatalf("per-attempt request context canceled before Close(): %v", err)
		}
		body, err := io.ReadAll(rc)
		if err != nil || string(body) != "stream-body" {
			t.Fatalf("ReadAll = (%q, %v), want (%q, nil)", string(body), err, "stream-body")
		}
		if err := reqCtx.Err(); err != nil {
			t.Fatalf("per-attempt request context canceled before Close(): %v", err)
		}
		if err := rc.Close(); err != nil {
			t.Fatalf("Close() error = %v", err)
		}
		if !errors.Is(reqCtx.Err(), context.Canceled) {
			t.Fatalf("per-attempt request context Err() after Close() = %v, want context.Canceled", reqCtx.Err())
		}
	})
}

func explicitUniverseDomainOption(opts []option.ClientOption) (string, bool) {
	var (
		universe string
		found    bool
	)
	for _, opt := range opts {
		typ := reflect.TypeOf(opt)
		if typ != nil && typ.PkgPath() == "google.golang.org/api/option" &&
			typ.Name() == "withUniverseDomain" && typ.Kind() == reflect.String {
			universe = reflect.ValueOf(opt).String()
			found = true
		}
	}
	return universe, found
}

func TestOpenSinksPropagatesUniverseDomainFromEnv(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")

	t.Run("sets_universe_domain_and_credentials_when_env_configured", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "  sovereign.example  ")

		var (
			gotDetect         credentials.DetectOptions
			gotClientUniverse string
			credsCleaned      bool
			capturedOpts      []option.ClientOption
		)
		origCreds := newWriteCredentials
		t.Cleanup(func() { newWriteCredentials = origCreds })
		newWriteCredentials = func(
			detect credentials.DetectOptions,
			_ []byte,
			_ googlehttp.CredentialsPolicy,
			clientUniverse string,
		) (*auth.Credentials, func(), error) {
			gotDetect = detect
			gotClientUniverse = clientUniverse
			fakeCreds := auth.NewCredentials(&auth.CredentialsOptions{
				UniverseDomainProvider: auth.CredentialsPropertyFunc(func(context.Context) (string, error) {
					return "sovereign.example", nil
				}),
			})
			return fakeCreds, func() { credsCleaned = true }, nil
		}

		sentinel := errors.New("stop-after-capture")
		origClient := newWriteClient
		t.Cleanup(func() { newWriteClient = origClient })
		newWriteClient = func(_ context.Context, _ string, opts ...option.ClientOption) (*managedwriter.Client, error) {
			capturedOpts = slices.Clone(opts)
			return nil, sentinel
		}

		cfg := Config{
			Source:         testSource,
			Project:        testProject,
			Dataset:        testDataset,
			Signal:         SignalTraces,
			TracesTable:    DefaultTracesTable,
			StreamPoolSize: 1,
		}
		_, _, err := openSinks(cfg)
		if !errors.Is(err, sentinel) {
			t.Fatalf("openSinks() error = %v, want sentinel", err)
		}
		if !credsCleaned {
			t.Fatal("credentials cleanup did not run on newWriteClient error")
		}
		if gotClientUniverse != "sovereign.example" {
			t.Fatalf("clientUniverse = %q, want %q", gotClientUniverse, "sovereign.example")
		}
		if gotDetect.UniverseDomain != "" {
			t.Fatalf("DetectOptions.UniverseDomain = %q, want empty so ADC keeps declared universe", gotDetect.UniverseDomain)
		}
		if !gotDetect.UseSelfSignedJWT || !slices.Equal(gotDetect.Scopes, []string{bigqueryapi.BigqueryInsertdataScope}) {
			t.Fatalf("DetectOptions = %+v, want UseSelfSignedJWT=true and BigqueryInsertdataScope", gotDetect)
		}
		gotOptUniverse, found := explicitUniverseDomainOption(capturedOpts)
		if !found || gotOptUniverse != "sovereign.example" {
			t.Fatalf("explicit option.WithUniverseDomain = (%q, %v), want (%q, true); opts=%#v",
				gotOptUniverse, found, "sovereign.example", capturedOpts)
		}
	})

	t.Run("canonicalizes_default_googleapis_universe_domain_case", func(t *testing.T) {
		for _, raw := range []string{"GOOGLEAPIS.COM", "  GoogleAPIs.com  ", "googleapis.com"} {
			t.Run(strings.TrimSpace(raw), func(t *testing.T) {
				t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", raw)

				var (
					gotClientUniverse string
					capturedOpts      []option.ClientOption
				)
				origCreds := newWriteCredentials
				t.Cleanup(func() { newWriteCredentials = origCreds })
				newWriteCredentials = func(
					_ credentials.DetectOptions,
					_ []byte,
					_ googlehttp.CredentialsPolicy,
					clientUniverse string,
				) (*auth.Credentials, func(), error) {
					gotClientUniverse = clientUniverse
					return auth.NewCredentials(&auth.CredentialsOptions{}), func() {}, nil
				}
				sentinel := errors.New("stop-after-capture")
				origClient := newWriteClient
				t.Cleanup(func() { newWriteClient = origClient })
				newWriteClient = func(_ context.Context, _ string, opts ...option.ClientOption) (*managedwriter.Client, error) {
					capturedOpts = slices.Clone(opts)
					return nil, sentinel
				}

				_, _, err := openSinks(Config{
					Source:         testSource,
					Project:        testProject,
					Dataset:        testDataset,
					Signal:         SignalTraces,
					TracesTable:    DefaultTracesTable,
					StreamPoolSize: 1,
				})
				if !errors.Is(err, sentinel) {
					t.Fatalf("raw=%q: openSinks() error = %v, want sentinel", raw, err)
				}
				if gotClientUniverse != "googleapis.com" {
					t.Fatalf("raw=%q: clientUniverse = %q, want %q", raw, gotClientUniverse, "googleapis.com")
				}
				gotOptUniverse, found := explicitUniverseDomainOption(capturedOpts)
				if !found || gotOptUniverse != "googleapis.com" {
					t.Fatalf("raw=%q: explicit option.WithUniverseDomain = (%q, %v), want (%q, true)",
						raw, gotOptUniverse, found, "googleapis.com")
				}
			})
		}
	})

	t.Run("omits_universe_domain_when_env_unset", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

		var (
			gotClientUniverse string
			capturedOpts      []option.ClientOption
		)
		origCreds := newWriteCredentials
		t.Cleanup(func() { newWriteCredentials = origCreds })
		newWriteCredentials = func(
			_ credentials.DetectOptions,
			_ []byte,
			_ googlehttp.CredentialsPolicy,
			clientUniverse string,
		) (*auth.Credentials, func(), error) {
			gotClientUniverse = clientUniverse
			return auth.NewCredentials(&auth.CredentialsOptions{}), func() {}, nil
		}
		sentinel := errors.New("stop-after-capture")
		origClient := newWriteClient
		t.Cleanup(func() { newWriteClient = origClient })
		newWriteClient = func(_ context.Context, _ string, opts ...option.ClientOption) (*managedwriter.Client, error) {
			capturedOpts = slices.Clone(opts)
			return nil, sentinel
		}

		_, _, err := openSinks(Config{
			Source:         testSource,
			Project:        testProject,
			Dataset:        testDataset,
			Signal:         SignalTraces,
			TracesTable:    DefaultTracesTable,
			StreamPoolSize: 1,
		})
		if !errors.Is(err, sentinel) {
			t.Fatalf("openSinks() error = %v, want sentinel", err)
		}
		if gotClientUniverse != "" {
			t.Fatalf("clientUniverse = %q, want empty", gotClientUniverse)
		}
		if gotOptUniverse, found := explicitUniverseDomainOption(capturedOpts); found {
			t.Fatalf("unexpected explicit option.WithUniverseDomain(%q)", gotOptUniverse)
		}
	})

	t.Run("rejects_whitespace_only_and_malformed_universe_domain_env", func(t *testing.T) {
		for _, raw := range []string{
			"   ",
			"\t\n",
			"googleapis.com.",
			"attacker.example/hijack?",
			"https://sovereign.example",
			"sovereign.example:443",
		} {
			t.Run(fmt.Sprintf("%q", raw), func(t *testing.T) {
				t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", raw)

				origCreds := newWriteCredentials
				t.Cleanup(func() { newWriteCredentials = origCreds })
				newWriteCredentials = func(
					credentials.DetectOptions,
					[]byte,
					googlehttp.CredentialsPolicy,
					string,
				) (*auth.Credentials, func(), error) {
					t.Fatalf("newWriteCredentials should not be called for invalid GOOGLE_CLOUD_UNIVERSE_DOMAIN %q", raw)
					return nil, nil, nil
				}
				origClient := newWriteClient
				t.Cleanup(func() { newWriteClient = origClient })
				newWriteClient = func(context.Context, string, ...option.ClientOption) (*managedwriter.Client, error) {
					t.Fatalf("newWriteClient should not be called for invalid GOOGLE_CLOUD_UNIVERSE_DOMAIN %q", raw)
					return nil, nil
				}

				_, _, err := openSinks(Config{
					Source:         testSource,
					Project:        testProject,
					Dataset:        testDataset,
					Signal:         SignalTraces,
					TracesTable:    DefaultTracesTable,
					StreamPoolSize: 1,
				})
				if err == nil || !strings.Contains(err.Error(), "invalid GOOGLE_CLOUD_UNIVERSE_DOMAIN") {
					t.Fatalf("openSinks(raw=%q) error = %v, want invalid GOOGLE_CLOUD_UNIVERSE_DOMAIN", raw, err)
				}
			})
		}
	})

	t.Run("preserves_non_default_sovereign_casing_for_exact_adc_match", func(t *testing.T) {
		credsPath := filepath.Join(t.TempDir(), "sovereign-adc.json")
		adcJSON := `{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":"rtok","universe_domain":"Apis-Tpclp.Goog"}`
		if err := os.WriteFile(credsPath, []byte(adcJSON), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credsPath)
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "  Apis-Tpclp.Goog  ")

		var (
			gotClientUniverse string
			capturedCreds     *auth.Credentials
			capturedOpts      []option.ClientOption
		)
		origCreds := newWriteCredentials
		t.Cleanup(func() { newWriteCredentials = origCreds })
		newWriteCredentials = func(
			detect credentials.DetectOptions,
			data []byte,
			policy googlehttp.CredentialsPolicy,
			clientUniverse string,
		) (*auth.Credentials, func(), error) {
			gotClientUniverse = clientUniverse
			creds, cleanup, err := origCreds(detect, data, policy, clientUniverse)
			capturedCreds = creds
			return creds, cleanup, err
		}
		sentinel := errors.New("stop-after-capture")
		origClient := newWriteClient
		t.Cleanup(func() { newWriteClient = origClient })
		newWriteClient = func(_ context.Context, _ string, opts ...option.ClientOption) (*managedwriter.Client, error) {
			capturedOpts = slices.Clone(opts)
			return nil, sentinel
		}

		_, _, err := openSinks(Config{
			Source:         testSource,
			Project:        testProject,
			Dataset:        testDataset,
			Signal:         SignalTraces,
			TracesTable:    DefaultTracesTable,
			StreamPoolSize: 1,
		})
		if !errors.Is(err, sentinel) {
			t.Fatalf("openSinks() error = %v, want sentinel", err)
		}
		if gotClientUniverse != "Apis-Tpclp.Goog" {
			t.Fatalf("clientUniverse = %q, want exact sovereign casing %q", gotClientUniverse, "Apis-Tpclp.Goog")
		}
		gotOptUniverse, found := explicitUniverseDomainOption(capturedOpts)
		if !found || gotOptUniverse != "Apis-Tpclp.Goog" {
			t.Fatalf("explicit option.WithUniverseDomain = (%q, %v), want (%q, true)", gotOptUniverse, found, "Apis-Tpclp.Goog")
		}
		if capturedCreds == nil {
			t.Fatal("newWriteCredentials did not return credentials")
		}
		u, uerr := capturedCreds.UniverseDomain(context.Background())
		if uerr != nil {
			t.Fatalf("UniverseDomain: %v", uerr)
		}
		if u != gotOptUniverse {
			t.Fatalf("ADC credentials UniverseDomain = %q != option.WithUniverseDomain = %q (must match for ValidateUniverseDomain)", u, gotOptUniverse)
		}
	})

	t.Run("real_credentials_preserve_json_universe_and_forward_env_universe", func(t *testing.T) {
		credsPath := filepath.Join(t.TempDir(), "adc.json")
		adcJSON := `{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":"rtok","universe_domain":"googleapis.com"}`
		if err := os.WriteFile(credsPath, []byte(adcJSON), 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", credsPath)
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "sovereign.example")

		var (
			capturedCreds *auth.Credentials
			capturedOpts  []option.ClientOption
		)
		origCreds := newWriteCredentials
		t.Cleanup(func() { newWriteCredentials = origCreds })
		newWriteCredentials = func(
			detect credentials.DetectOptions,
			data []byte,
			policy googlehttp.CredentialsPolicy,
			clientUniverse string,
		) (*auth.Credentials, func(), error) {
			creds, cleanup, err := origCreds(detect, data, policy, clientUniverse)
			capturedCreds = creds
			return creds, cleanup, err
		}

		sentinel := errors.New("stop-after-capture")
		origClient := newWriteClient
		t.Cleanup(func() { newWriteClient = origClient })
		newWriteClient = func(_ context.Context, _ string, opts ...option.ClientOption) (*managedwriter.Client, error) {
			capturedOpts = slices.Clone(opts)
			return nil, sentinel
		}

		_, _, err := openSinks(Config{
			Source:         testSource,
			Project:        testProject,
			Dataset:        testDataset,
			Signal:         SignalTraces,
			TracesTable:    DefaultTracesTable,
			StreamPoolSize: 1,
		})
		if !errors.Is(err, sentinel) {
			t.Fatalf("openSinks() error = %v, want sentinel", err)
		}
		gotOptUniverse, found := explicitUniverseDomainOption(capturedOpts)
		if !found || gotOptUniverse != "sovereign.example" {
			t.Fatalf("explicit option.WithUniverseDomain = (%q, %v), want (%q, true)", gotOptUniverse, found, "sovereign.example")
		}
		if capturedCreds == nil {
			t.Fatal("newWriteCredentials did not return credentials")
		}
		u, uerr := capturedCreds.UniverseDomain(context.Background())
		if uerr != nil {
			t.Fatalf("UniverseDomain: %v", uerr)
		}
		if u != "googleapis.com" {
			t.Fatalf("credentials UniverseDomain = %q, want %q (must not relabel ADC)", u, "googleapis.com")
		}
	})
}
