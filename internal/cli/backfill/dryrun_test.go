// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package backfill

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/managedwriter"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"google.golang.org/api/option"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
)

// countWriteClients counts the Storage Write API clients Run asks for. With
// refuse set every request fails, so no run can reach an endpoint.
func countWriteClients(t *testing.T, refuse bool) *int {
	t.Helper()
	created := new(int)
	orig := newWriteClient
	t.Cleanup(func() { newWriteClient = orig })
	newWriteClient = func(ctx context.Context, project string, opts ...option.ClientOption) (*managedwriter.Client, error) {
		*created++
		if refuse {
			return nil, errors.New("refused by the test")
		}
		return orig(ctx, project, opts...)
	}
	return created
}

// requireNothingAppended fails the test if the fake Storage Write API saw a
// connection, a request, or a row.
func requireNothingAppended(t *testing.T, bq *bqfake.Server) {
	t.Helper()
	connections, requests, rows := bq.Counts()
	if connections != 0 || requests != 0 || rows != 0 || bq.AckedBytes() != 0 {
		t.Fatalf("the Storage Write API saw %d connections, %d requests, %d rows, and %d bytes; want none",
			connections, requests, rows, bq.AckedBytes())
	}
}

// putMixedArchive fills the bucket with every kind of content a run meets:
// the three signals, a gzip object, an object Cloud Storage decompresses, a
// record the transform rejects, a row over the row limit, a malformed line,
// an object that is not an archive, and an object outside the prefix.
func putMixedArchive(t *testing.T, gcs *fakeGCS) {
	t.Helper()
	gcs.put("exports/2025-03-14/spans.jsonl", jsonl(
		spansLine(t, 3, "early", spanStart),
		spansLine(t, 2, "late", spanStart.Add(time.Hour)),
	))
	gcs.put("exports/2025-03-15/logs.jsonl.gz", gzipped(t, jsonl(
		logsLine(t, 2, "first", logTime),
		logsLine(t, 1, "second", logTime.Add(time.Hour)),
	)))
	gcs.put("exports/2025-03-16/metrics.jsonl.gz", jsonl(metricsLine(t, 4, metricTime)), transcoded(t))
	td, spans := newSpans(3, "rejected", spanStart.Add(2*time.Hour))
	spans.At(1).SetTraceID(pcommon.TraceID{})
	// Each value is under the 256 KiB value limit, but the row is over the
	// 1 MiB row limit.
	big := strings.Repeat("v", 240<<10)
	for i := range 5 {
		spans.At(2).Attributes().PutStr(fmt.Sprintf("blob.%d", i), big)
	}
	gcs.put("exports/rejects.jsonl", jsonl(tracesJSON(t, td), "not json"))
	gcs.put("exports/README.md", []byte("# archive\n"))
	gcs.put("other/spans.jsonl", jsonl(spansLine(t, 1, "outside", spanStart)))
}

func TestDryRunReportsWhatARunWouldAppend(t *testing.T) {
	e := newTestEnv(t)
	putMixedArchive(t, e.gcs)
	created := countWriteClients(t, false)

	var finished []ObjectResult
	cfg := e.config()
	cfg.DryRun = true
	cfg.OnObject = func(r ObjectResult) { finished = append(finished, r) }
	rep := mustRun(t, cfg)

	if !rep.DryRun {
		t.Error("Report.DryRun = false, want true")
	}
	if rep.Objects != 4 || rep.Skipped != 1 || rep.FailedObjects != 1 {
		t.Errorf("objects %d, skipped %d, failed %d; want 4, 1, 1", rep.Objects, rep.Skipped, rep.FailedObjects)
	}
	if rep.Lines != 7 || rep.MalformedLines != 1 || rep.OtherSignalLines != 0 {
		t.Errorf("lines %d, malformed %d, other %d; want 7, 1, 0", rep.Lines, rep.MalformedLines, rep.OtherSignalLines)
	}
	// The malformed line is a failure in a dry run as it is in a real one.
	wantFailure := Failure{Object: "gs://archive-bucket/exports/rejects.jsonl", Line: 2}
	if rep.Complete() || rep.Error != "" || rep.FailureCount != 1 || len(rep.Failures) != 1 ||
		rep.Failures[0].Object != wantFailure.Object || rep.Failures[0].Line != wantFailure.Line {
		t.Errorf("complete %v, error %q, failures %+v (%d); want only %+v", rep.Complete(), rep.Error, rep.Failures, rep.FailureCount, wantFailure)
	}
	for _, want := range []struct {
		signal, table string
		records, rows int64
		rejected      map[string]int64
	}{
		{SignalTraces, DefaultTracesTable, 8, 6, map[string]int64{"invalid_id": 1, "row_bytes": 1}},
		{SignalLogs, DefaultLogsTable, 3, 3, nil},
		{SignalMetrics, DefaultMetricsTable, 4, 4, nil},
	} {
		got := signalReport(t, rep, want.signal)
		if got.Table != want.table || got.Records != want.records || got.Appended != 0 || got.Unwritten != 0 ||
			!maps.Equal(got.Rejected, want.rejected) {
			t.Errorf("%s report = %+v; want table %s, %d records, 0 appended, 0 unwritten, rejected %v",
				want.signal, got, want.table, want.records, want.rejected)
		}
		if got.WouldAppend == nil || got.WouldAppend.Rows != want.rows || got.WouldAppend.Bytes <= 0 {
			t.Errorf("%s WouldAppend = %+v, want %d rows of a positive size", want.signal, got.WouldAppend, want.rows)
		}
	}

	var wouldAppend int64
	for _, r := range finished {
		wouldAppend += r.WouldAppend
		if r.Appended != 0 {
			t.Errorf("OnObject(%+v): a dry run appended rows", r)
		}
	}
	if len(finished) != 4 || wouldAppend != 13 {
		t.Errorf("OnObject saw %d objects with %d rows to append, want 4 with 13", len(finished), wouldAppend)
	}

	if *created != 0 {
		t.Errorf("the dry run created %d Storage Write API clients, want 0", *created)
	}
	requireNothingAppended(t, e.bq)
	for _, table := range []string{DefaultTracesTable, DefaultLogsTable, DefaultMetricsTable} {
		if got := e.bq.RowCount(table); got != 0 {
			t.Errorf("%s holds %d rows after a dry run, want 0", table, got)
		}
	}
}

// TestDryRunMatchesRealRun runs one archive twice, dry and then for real,
// and checks that the dry run predicted the real one: the same lines,
// records, rejections, and failures, and exactly the rows and the bytes the
// Storage Write API then acknowledged.
func TestDryRunMatchesRealRun(t *testing.T) {
	e := newTestEnv(t)
	created := countWriteClients(t, false)
	putMixedArchive(t, e.gcs)
	// Redaction changes the size of these rows, so the byte counts only
	// agree if the dry run encodes what a real run sends: the redacted row.
	td, spans := newSpans(2, "secret", spanStart.Add(3*time.Hour))
	spans.At(0).Attributes().PutStr("password", strings.Repeat("p", 500))
	spans.At(1).Attributes().PutStr("note", "card 4111-1111-1111-1111 on file")
	ld, records := newLogs(1, "login token hunter2-body accepted", logTime.Add(2*time.Hour))
	records.At(0).Attributes().PutStr("api_key", strings.Repeat("k", 300))
	e.gcs.put("exports/secrets.jsonl", jsonl(tracesJSON(t, td), logsJSON(t, ld)))

	cfg := e.config()
	cfg.Redact = true
	cfg.BlockedValuePatterns = []string{`\d{4}-\d{4}-\d{4}-\d{4}`, `hunter2-[a-z]+`}
	cfg.RedactLogBody = true

	dryCfg := cfg
	dryCfg.DryRun = true
	dry := mustRun(t, dryCfg)
	if *created != 0 {
		t.Fatalf("the dry run created %d Storage Write API clients, want 0", *created)
	}
	requireNothingAppended(t, e.bq)

	actual := mustRun(t, cfg)
	if *created != 1 {
		t.Errorf("the real run created %d Storage Write API clients, want 1", *created)
	}
	if actual.DryRun || !dry.DryRun {
		t.Errorf("DryRun = %v for the dry run and %v for the real one, want true and false", dry.DryRun, actual.DryRun)
	}
	if dry.Objects != actual.Objects || dry.Skipped != actual.Skipped || dry.FailedObjects != actual.FailedObjects ||
		dry.Lines != actual.Lines || dry.MalformedLines != actual.MalformedLines ||
		dry.OtherSignalLines != actual.OtherSignalLines || dry.FailureCount != actual.FailureCount ||
		!slices.Equal(dry.Failures, actual.Failures) || dry.Complete() != actual.Complete() {
		t.Errorf("the dry run reported\n%+v\nand the real run\n%+v", dry, actual)
	}
	if dry.Objects != 5 || dry.Lines != 9 || dry.FailureCount != 1 {
		t.Errorf("objects %d, lines %d, failures %d; want 5, 9, 1", dry.Objects, dry.Lines, dry.FailureCount)
	}
	for _, signal := range allSignals {
		d, a := signalReport(t, dry, signal), signalReport(t, actual, signal)
		if d.WouldAppend == nil || a.WouldAppend != nil {
			t.Fatalf("%s WouldAppend = %+v for the dry run and %+v for the real one, want it set only for the dry run",
				signal, d.WouldAppend, a.WouldAppend)
		}
		if d.Table != a.Table || d.Records != a.Records || !maps.Equal(d.Rejected, a.Rejected) || d.Unwritten != a.Unwritten {
			t.Errorf("%s: the dry run reported %+v and the real run %+v", signal, d, a)
		}
		if d.Appended != 0 || d.WouldAppend.Rows != a.Appended || a.Appended == 0 {
			t.Errorf("%s: the dry run appended %d rows and predicted %d; the real run appended %d",
				signal, d.Appended, d.WouldAppend.Rows, a.Appended)
		}
		if got := int64(e.bq.RowCount(d.Table)); got != d.WouldAppend.Rows {
			t.Errorf("%s holds %d rows, and the dry run predicted %d", d.Table, got, d.WouldAppend.Rows)
		}
		if got := e.bq.AckedBytesForTable(d.Table); got != d.WouldAppend.Bytes || got == 0 {
			t.Errorf("%s took %d bytes of rows, and the dry run predicted %d", d.Table, got, d.WouldAppend.Bytes)
		}
	}
}

// TestDryRunStopsCountingWhereARunStopsAppending reads an object whose
// download breaks after its only line. A real run has by then appended the
// batches that filled and leaves the rest unwritten, and a dry run must
// split the rows the same way.
func TestDryRunStopsCountingWhereARunStopsAppending(t *testing.T) {
	for _, tc := range []struct {
		batchSize       int
		rows, unwritten int64
	}{
		{batchSize: 2, rows: 4, unwritten: 1},
		{batchSize: 500, rows: 0, unwritten: 5},
	} {
		t.Run(fmt.Sprintf("batch size %d", tc.batchSize), func(t *testing.T) {
			bq := bqfake.NewServer(t)
			cfg := Config{
				Source:    testSource,
				Project:   testProject,
				Dataset:   testDataset,
				Signal:    SignalTraces,
				BatchSize: tc.batchSize,
				Store: &memStore{
					objects: map[string][]byte{"exports/reset.jsonl": jsonl(spansLine(t, 5, "reset", spanStart))},
					readErr: map[string]error{"exports/reset.jsonl": errors.New("connection reset by peer")},
				},
				WriteClientOptions: bq.WriteClientOptions(),
			}

			dryCfg := cfg
			dryCfg.DryRun = true
			dryRep := mustRun(t, dryCfg)
			requireNothingAppended(t, bq)
			dry := signalReport(t, dryRep, SignalTraces)
			if dry.WouldAppend == nil {
				t.Fatalf("dry run: %+v has no WouldAppend", dry)
			}
			if dry.Records != 5 || dry.WouldAppend.Rows != tc.rows || dry.Unwritten != tc.unwritten {
				t.Errorf("dry run: %+v with WouldAppend %+v; want 5 records, %d rows to append, %d unwritten",
					dry, dry.WouldAppend, tc.rows, tc.unwritten)
			}
			if (dry.WouldAppend.Bytes > 0) != (tc.rows > 0) {
				t.Errorf("dry run: %d bytes for %d rows", dry.WouldAppend.Bytes, tc.rows)
			}
			if dryRep.FailedObjects != 1 || len(dryRep.Failures) != 1 ||
				!strings.Contains(dryRep.Failures[0].Error, "reading line 2: connection reset by peer") {
				t.Errorf("dry run failures = %+v, want the broken download", dryRep.Failures)
			}

			actual := signalReport(t, mustRun(t, cfg), SignalTraces)
			if actual.Appended != tc.rows || actual.Unwritten != tc.unwritten {
				t.Errorf("real run: %+v; want %d appended and %d unwritten, as the dry run predicted", actual, tc.rows, tc.unwritten)
			}
			if got := bq.AckedBytesForTable(DefaultTracesTable); got != dry.WouldAppend.Bytes {
				t.Errorf("the real run appended %d bytes, and the dry run predicted %d", got, dry.WouldAppend.Bytes)
			}
		})
	}
}

// TestDryRunCreatesNoWriteClient takes the default-credentials path: with
// no WriteClientOptions a real run loads Application Default Credentials
// and creates a client for the real endpoint. The test refuses every client
// instead, and a dry run must not ask for one.
func TestDryRunCreatesNoWriteClient(t *testing.T) {
	created := countWriteClients(t, true)
	cfg := Config{
		Source:  testSource,
		Project: testProject,
		Dataset: testDataset,
		Store:   &memStore{objects: map[string][]byte{"exports/spans.jsonl": jsonl(spansLine(t, 2, "offline", spanStart))}},
	}

	// The control: a real run asks for its client before it reads anything.
	rep, err := Run(context.Background(), cfg)
	if rep != nil || err == nil || !strings.Contains(err.Error(), "creating the Storage Write API client: refused by the test") || *created != 1 {
		t.Fatalf("real run: report %+v, error %v, %d clients requested; want only the refusal of 1 client", rep, err, *created)
	}

	cfg.DryRun = true
	rep = mustRun(t, cfg)
	if *created != 1 {
		t.Errorf("the dry run asked for %d Storage Write API clients, want 0", *created-1)
	}
	if got := signalReport(t, rep, SignalTraces); !rep.Complete() || got.Records != 2 || got.WouldAppend == nil || got.WouldAppend.Rows != 2 {
		t.Errorf("complete %v, traces %+v with WouldAppend %+v; want 2 rows to append", rep.Complete(), got, got.WouldAppend)
	}
	if len(rep.Signals) != 3 {
		t.Errorf("the report has %d signals, want all 3", len(rep.Signals))
	}
}

func TestDryRunSignalSkipsOtherSignals(t *testing.T) {
	created := countWriteClients(t, true)
	rep := mustRun(t, Config{
		Source:    testSource,
		Project:   testProject,
		Dataset:   testDataset,
		Signal:    SignalLogs,
		LogsTable: "archive_logs",
		DryRun:    true,
		Store: &memStore{objects: map[string][]byte{"exports/mixed.jsonl": jsonl(
			spansLine(t, 1, "skipped", spanStart),
			logsLine(t, 2, "kept", logTime),
			metricsLine(t, 3, metricTime),
		)}},
	})

	if rep.Lines != 3 || rep.OtherSignalLines != 2 || !rep.Complete() || *created != 0 {
		t.Errorf("lines %d, other %d, complete %v, clients %d; want 3, 2, true, 0",
			rep.Lines, rep.OtherSignalLines, rep.Complete(), *created)
	}
	if len(rep.Signals) != 1 {
		t.Fatalf("Signals = %+v, want only logs", rep.Signals)
	}
	got := rep.Signals[0]
	if got.Signal != SignalLogs || got.Table != "archive_logs" || got.Records != 2 || got.Appended != 0 ||
		got.WouldAppend == nil || got.WouldAppend.Rows != 2 || got.WouldAppend.Bytes <= 0 {
		t.Errorf("logs report = %+v with WouldAppend %+v; want 2 rows to append to archive_logs", got, got.WouldAppend)
	}
}

// chunkStore holds one object whose content arrives a chunk per Read.
// before, when set, runs just before chunk i is served.
type chunkStore struct {
	name   string
	chunks [][]byte
	before func(i int)
}

func (s *chunkStore) List(_ context.Context, _, _ string, fn func(Object) error) error {
	return fn(Object{Name: s.name})
}

func (s *chunkStore) Open(context.Context, string, Object) (io.ReadCloser, error) {
	return io.NopCloser(&chunkReader{store: s}), nil
}

type chunkReader struct {
	store *chunkStore
	// next is the chunk being served and off the bytes of it already read.
	next, off int
}

func (r *chunkReader) Read(p []byte) (int, error) {
	if r.next == len(r.store.chunks) {
		return 0, io.EOF
	}
	if r.off == 0 && r.store.before != nil {
		r.store.before(r.next)
	}
	chunk := r.store.chunks[r.next]
	n := copy(p, chunk[r.off:])
	if r.off += n; r.off == len(chunk) {
		r.next, r.off = r.next+1, 0
	}
	return n, nil
}

func TestDryRunStopsWhenContextEnds(t *testing.T) {
	created := countWriteClients(t, true)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store := &chunkStore{
		name: "exports/spans.jsonl",
		chunks: [][]byte{
			jsonl(spansLine(t, 1, "counted", spanStart)),
			jsonl(spansLine(t, 1, "interrupted", spanStart.Add(time.Second))),
		},
		// The context ends once the first line's batch is counted and
		// before the second line is read.
		before: func(i int) {
			if i == 1 {
				cancel()
			}
		},
	}
	rep, err := Run(ctx, Config{
		Source:    testSource,
		Project:   testProject,
		Dataset:   testDataset,
		Signal:    SignalTraces,
		BatchSize: 1,
		DryRun:    true,
		Store:     store,
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Run error = %v, want context.Canceled", err)
	}
	// Stopping is not an object failure; the report says why it stopped.
	if rep == nil || !rep.DryRun || rep.Error != context.Canceled.Error() || rep.FailureCount != 0 || rep.Complete() {
		t.Fatalf("report = %+v", rep)
	}
	// A real run's append of the second batch would have failed on the
	// ended context and left its row unwritten.
	got := signalReport(t, rep, SignalTraces)
	if got.Records != 2 || got.WouldAppend == nil || got.WouldAppend.Rows != 1 || got.Unwritten != 1 {
		t.Errorf("traces %+v with WouldAppend %+v; want 2 records, 1 row to append, 1 unwritten", got, got.WouldAppend)
	}
	if *created != 0 {
		t.Errorf("the dry run asked for %d Storage Write API clients, want 0", *created)
	}
}

func TestDryRunStillWarns(t *testing.T) {
	created := countWriteClients(t, true)
	var warnings []string
	rep := mustRun(t, Config{
		Source:      testSource,
		Project:     testProject,
		Dataset:     testDataset,
		Signal:      SignalLogs,
		Redact:      true,
		BlockedKeys: []string{"log.iostream"},
		DryRun:      true,
		Store:       &memStore{objects: map[string][]byte{"exports/logs.jsonl": jsonl(logsLine(t, 1, "warned", logTime))}},
		OnWarning:   func(msg string) { warnings = append(warnings, msg) },
	})
	if len(warnings) != 1 || !strings.Contains(warnings[0], "may use a masked fallback for log_name") {
		t.Errorf("warnings = %q, want the masked log_name fallback warning", warnings)
	}
	if got := signalReport(t, rep, SignalLogs); got.WouldAppend == nil || got.WouldAppend.Rows != 1 {
		t.Errorf("logs %+v with WouldAppend %+v, want 1 row to append", got, got.WouldAppend)
	}
	if *created != 0 {
		t.Errorf("the dry run asked for %d Storage Write API clients, want 0", *created)
	}
}

func TestDryRunReportText(t *testing.T) {
	rep := &Report{
		Source: testSource, Project: testProject, Dataset: testDataset, DryRun: true,
		Objects: 3, Skipped: 1, FailedObjects: 1,
		Lines: 10, MalformedLines: 2, OtherSignalLines: 1,
		Signals: []SignalReport{
			{Signal: SignalTraces, Table: "otel_spans", Records: 7, WouldAppend: &AppendPreview{Rows: 4, Bytes: 4096},
				Rejected: map[string]int64{"row_bytes": 1, "invalid_id": 2}},
			{Signal: SignalLogs, Table: "otel_logs", Records: 2, WouldAppend: &AppendPreview{Rows: 1, Bytes: 300}, Unwritten: 1},
			// A report built by hand may leave WouldAppend unset.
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
DRY RUN  nothing is appended to BigQuery
objects  3 archives, 1 other objects skipped, 1 with failures
lines    10 read, 2 malformed, 1 of other signals
traces   otel_spans: 7 spans, 4 would be appended (4096 bytes), 3 rejected (invalid_id 2, row_bytes 1), 0 unwritten
logs     otel_logs: 2 log records, 1 would be appended (300 bytes), 0 rejected, 1 unwritten
metrics  otel_metrics: 0 data points, 0 would be appended (0 bytes), 0 rejected, 0 unwritten
FAIL     gs://b/x.jsonl line 3: not a JSON object
FAIL     gs://b/y.jsonl: opening the object: HTTP 404
FAIL     ... and 2 more
STOPPED  listing gs://b/: HTTP 403
DRY RUN INCOMPLETE: 5 rows would be appended, 4 failures
`
	if got := buf.String(); got != want {
		t.Errorf("WriteText:\n%s\nwant:\n%s", got, want)
	}

	complete := &Report{Source: testSource, Project: testProject, Dataset: testDataset, DryRun: true,
		Signals: []SignalReport{{Signal: SignalLogs, Table: "otel_logs", Records: 2, WouldAppend: &AppendPreview{Rows: 2, Bytes: 600}}}}
	buf.Reset()
	if err := complete.WriteText(&buf); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(buf.String(), "\nDRY RUN COMPLETE: 2 rows would be appended\n") {
		t.Errorf("WriteText:\n%s", buf.String())
	}
}

func TestDryRunReportJSON(t *testing.T) {
	signals := func(dryRun bool) []SignalReport {
		traces := SignalReport{Signal: SignalTraces, Table: "otel_spans", Records: 3, Rejected: map[string]int64{"invalid_id": 1}}
		logs := SignalReport{Signal: SignalLogs, Table: "otel_logs"}
		if dryRun {
			traces.WouldAppend = &AppendPreview{Rows: 2, Bytes: 812}
			logs.WouldAppend = &AppendPreview{}
		} else {
			traces.Appended = 2
		}
		return []SignalReport{traces, logs}
	}
	for _, tc := range []struct {
		name string
		rep  *Report
		want string
	}{
		{
			// A signal with nothing to append still says so: zero rows.
			name: "dry run",
			rep: &Report{Source: testSource, Project: testProject, Dataset: testDataset, DryRun: true,
				Objects: 1, Lines: 1, Signals: signals(true), Failures: []Failure{}},
			want: `{
  "source": "gs://archive-bucket/exports/",
  "project": "test-project",
  "dataset": "telemetry",
  "dry_run": true,
  "objects": 1,
  "skipped": 0,
  "failed_objects": 0,
  "lines": 1,
  "malformed_lines": 0,
  "other_signal_lines": 0,
  "signals": [
    {
      "signal": "traces",
      "table": "otel_spans",
      "records": 3,
      "appended": 0,
      "would_append": {
        "rows": 2,
        "bytes": 812
      },
      "rejected": {
        "invalid_id": 1
      },
      "unwritten": 0
    },
    {
      "signal": "logs",
      "table": "otel_logs",
      "records": 0,
      "appended": 0,
      "would_append": {
        "rows": 0,
        "bytes": 0
      },
      "unwritten": 0
    }
  ],
  "failures": [],
  "failure_count": 0
}
`,
		},
		{
			// The report of a real run has neither dry_run nor would_append.
			name: "real run",
			rep: &Report{Source: testSource, Project: testProject, Dataset: testDataset,
				Objects: 1, Lines: 1, Signals: signals(false), Failures: []Failure{}},
			want: `{
  "source": "gs://archive-bucket/exports/",
  "project": "test-project",
  "dataset": "telemetry",
  "objects": 1,
  "skipped": 0,
  "failed_objects": 0,
  "lines": 1,
  "malformed_lines": 0,
  "other_signal_lines": 0,
  "signals": [
    {
      "signal": "traces",
      "table": "otel_spans",
      "records": 3,
      "appended": 2,
      "rejected": {
        "invalid_id": 1
      },
      "unwritten": 0
    },
    {
      "signal": "logs",
      "table": "otel_logs",
      "records": 0,
      "appended": 0,
      "unwritten": 0
    }
  ],
  "failures": [],
  "failure_count": 0
}
`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := tc.rep.WriteJSON(&buf); err != nil {
				t.Fatal(err)
			}
			if got := buf.String(); got != tc.want {
				t.Errorf("WriteJSON:\n%s\nwant:\n%s", got, tc.want)
			}
		})
	}
}
