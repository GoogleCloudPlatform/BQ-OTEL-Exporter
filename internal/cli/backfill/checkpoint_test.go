// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package backfill

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

const checkpointTestWaitTimeout = 5 * time.Second

func awaitCheckpointSignal(t *testing.T, ch <-chan struct{}, timeout time.Duration, what string) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		t.Fatalf("timed out after %v waiting for %s", timeout, what)
	}
}

func waitCheckpointWaitGroup(wg *sync.WaitGroup, timeout time.Duration) bool {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

func awaitCheckpointWaitGroup(t *testing.T, wg *sync.WaitGroup, timeout time.Duration, what string) {
	t.Helper()
	if !waitCheckpointWaitGroup(wg, timeout) {
		t.Fatalf("timed out after %v waiting for %s", timeout, what)
	}
}

func drainCheckpointWaitGroup(t *testing.T, wg *sync.WaitGroup, timeout time.Duration, what string) {
	t.Helper()
	if !waitCheckpointWaitGroup(wg, timeout) {
		t.Errorf("cleanup: timed out after %v waiting for %s", timeout, what)
	}
}

// countingStore wraps an ObjectStore and records every Open call.
type countingStore struct {
	inner  ObjectStore
	mu     sync.Mutex
	opened []string
	failOn map[string]error
}

func (s *countingStore) List(ctx context.Context, bucket, prefix string, fn func(Object) error) error {
	return s.inner.List(ctx, bucket, prefix, fn)
}

func (s *countingStore) Open(ctx context.Context, bucket string, obj Object) (io.ReadCloser, error) {
	s.mu.Lock()
	s.opened = append(s.opened, obj.Name)
	err := s.failOn[obj.Name]
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return s.inner.Open(ctx, bucket, obj)
}

func (s *countingStore) openedSorted() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Clone(s.opened)
	slices.Sort(out)
	return out
}

func newCountingStore(t *testing.T, e *testEnv, failOn map[string]error) *countingStore {
	t.Helper()
	cfg := e.config()
	if err := cfg.normalize(); err != nil {
		t.Fatal(err)
	}
	gs, err := newGCSStore(context.Background(), cfg, cfg.StorageClientOptions...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gs.close)
	return &countingStore{inner: gs, failOn: failOn}
}

func readCheckpointLedger(t *testing.T, path string) (checkpointHeader, []string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read checkpoint %q: %v", path, err)
	}
	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	if len(lines) == 0 || lines[0] == "" {
		t.Fatalf("checkpoint %q is empty", path)
	}
	var hdr checkpointHeader
	if err := json.Unmarshal([]byte(lines[0]), &hdr); err != nil {
		t.Fatalf("unmarshal checkpoint header: %v", err)
	}
	entries := make([]string, 0, len(lines)-1)
	for i, line := range lines[1:] {
		var e checkpointEntry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("unmarshal checkpoint entry line %d: %v", i+2, err)
		}
		entries = append(entries, e.Object)
	}
	return hdr, entries
}

func validScopeHeaderLine(t *testing.T) string {
	t.Helper()
	b, err := json.Marshal(checkpointHeader{
		Version:      checkpointVersion,
		Source:       testSource,
		Signal:       SignalAuto,
		Project:      testProject,
		Dataset:      testDataset,
		TracesTable:  DefaultTracesTable,
		LogsTable:    DefaultLogsTable,
		MetricsTable: DefaultMetricsTable,
		UpdatedAt:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestCheckpointAtomicSaveAndResume(t *testing.T) {
	e := newTestEnv(t)
	e.gcs.put("exports/a.jsonl", jsonl(spansLine(t, 2, "a", spanStart)))
	e.gcs.put("exports/b.jsonl", jsonl(spansLine(t, 1, "b", spanStart.Add(time.Minute))))
	e.gcs.put("exports/c.jsonl", jsonl(logsLine(t, 3, "c", logTime)))

	cpPath := filepath.Join(t.TempDir(), "backfill-checkpoint.jsonl")

	// First run processes all 3 objects and persists the JSONL checkpoint ledger.
	store1 := newCountingStore(t, e, nil)
	cfg1 := e.config()
	cfg1.Store = store1
	cfg1.CheckpointFile = cpPath
	rep1 := mustRun(t, cfg1)
	if rep1.Objects != 3 || rep1.SkippedCheckpointed != 0 {
		t.Fatalf("first run objects=%d skipped_checkpointed=%d, want 3 and 0", rep1.Objects, rep1.SkippedCheckpointed)
	}
	if got := store1.openedSorted(); !slices.Equal(got, []string{"exports/a.jsonl", "exports/b.jsonl", "exports/c.jsonl"}) {
		t.Fatalf("first run opened = %q, want all 3 objects", got)
	}

	// Verify file permissions (0600) and JSONL structure (header + 3 entry lines).
	info, err := os.Stat(cpPath)
	if err != nil {
		t.Fatalf("stat checkpoint: %v", err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Errorf("checkpoint mode = %#o, want 0600", perm)
		}
	}
	hdr, entries := readCheckpointLedger(t, cpPath)
	if hdr.Version != 1 || hdr.Source != testSource {
		t.Errorf("checkpoint header = {version:%d source:%q}, want {1 %q}", hdr.Version, hdr.Source, testSource)
	}
	slices.Sort(entries)
	if !slices.Equal(entries, []string{"exports/a.jsonl", "exports/b.jsonl", "exports/c.jsonl"}) {
		t.Errorf("checkpoint completed = %q, want 3 objects", entries)
	}
	if hdr.UpdatedAt.IsZero() {
		t.Errorf("checkpoint updated_at is zero")
	}

	// Add a 4th object and resume; the 3 completed objects must never be opened.
	e.gcs.put("exports/d.jsonl", jsonl(metricsLine(t, 2, metricTime)))
	store2 := newCountingStore(t, e, nil)
	cfg2 := e.config()
	cfg2.Store = store2
	cfg2.CheckpointFile = cpPath
	rep2 := mustRun(t, cfg2)
	if rep2.Objects != 1 || rep2.SkippedCheckpointed != 3 {
		t.Fatalf("resume objects=%d skipped_checkpointed=%d, want 1 and 3", rep2.Objects, rep2.SkippedCheckpointed)
	}
	if got := store2.openedSorted(); !slices.Equal(got, []string{"exports/d.jsonl"}) {
		t.Fatalf("resume opened = %q, want only exports/d.jsonl", got)
	}
	if got := e.bq.RowCount("otel_spans"); got != 3 {
		t.Errorf("otel_spans rows = %d, want 3 (no duplicate append from resumed objects)", got)
	}
	if got := e.bq.RowCount("otel_metrics"); got != 2 {
		t.Errorf("otel_metrics rows = %d, want 2", got)
	}
	_, entriesAfter := readCheckpointLedger(t, cpPath)
	slices.Sort(entriesAfter)
	if !slices.Equal(entriesAfter, []string{"exports/a.jsonl", "exports/b.jsonl", "exports/c.jsonl", "exports/d.jsonl"}) {
		t.Errorf("checkpoint completed after resume = %q, want 4 objects", entriesAfter)
	}
}

func TestCheckpointDoesNotMarkFailedOrMalformedObjects(t *testing.T) {
	e := newTestEnv(t)
	e.gcs.put("exports/good.jsonl", jsonl(spansLine(t, 1, "good", spanStart)))
	e.gcs.put("exports/malformed.jsonl", jsonl(spansLine(t, 1, "ok", spanStart), "{broken json"))
	e.gcs.put("exports/unreadable.jsonl", jsonl(spansLine(t, 1, "unreadable", spanStart)))

	cpPath := filepath.Join(t.TempDir(), "cp.jsonl")
	store1 := newCountingStore(t, e, map[string]error{"exports/unreadable.jsonl": errors.New("transient read failure")})
	cfg := e.config()
	cfg.Store = store1
	cfg.CheckpointFile = cpPath
	rep1, err := Run(context.Background(), cfg)
	if err != nil {
		t.Fatalf("unexpected fatal error: %v", err)
	}
	if rep1.Complete() {
		t.Fatalf("expected incomplete report with failures")
	}

	_, entries := readCheckpointLedger(t, cpPath)
	if !slices.Equal(entries, []string{"exports/good.jsonl"}) {
		t.Fatalf("completed = %q, want only [exports/good.jsonl]", entries)
	}

	// Fix both failed objects and resume; only the two previously failed objects run.
	e.gcs.put("exports/malformed.jsonl", jsonl(spansLine(t, 1, "fixed", spanStart)))
	store2 := newCountingStore(t, e, nil)
	cfg.Store = store2
	rep2 := mustRun(t, cfg)
	if rep2.SkippedCheckpointed != 1 || rep2.Objects != 2 {
		t.Fatalf("resume skipped_checkpointed=%d objects=%d, want 1 and 2", rep2.SkippedCheckpointed, rep2.Objects)
	}
	if got := store2.openedSorted(); !slices.Equal(got, []string{"exports/malformed.jsonl", "exports/unreadable.jsonl"}) {
		t.Fatalf("resume opened = %q, want malformed and unreadable only", got)
	}
}

func TestCheckpointSourcePrefixMismatchRejected(t *testing.T) {
	e := newTestEnv(t)
	e.gcs.put("exports/a.jsonl", jsonl(spansLine(t, 1, "a", spanStart)))
	e.gcs.put("other/a.jsonl", jsonl(spansLine(t, 1, "other", spanStart)))

	cpPath := filepath.Join(t.TempDir(), "cp.jsonl")
	cfg1 := e.config()
	cfg1.CheckpointFile = cpPath
	mustRun(t, cfg1)

	store2 := newCountingStore(t, e, nil)
	cfg2 := e.config()
	cfg2.Source = "gs://" + testBucket + "/other/"
	cfg2.Store = store2
	cfg2.CheckpointFile = cpPath
	rep, err := Run(context.Background(), cfg2)
	if err == nil {
		t.Fatalf("expected error on checkpoint source mismatch, got nil (report=%+v)", rep)
	}
	if !errors.Is(err, ErrCheckpointMismatch) {
		t.Errorf("error = %v, want errors.Is(err, ErrCheckpointMismatch)", err)
	}
	if !strings.Contains(err.Error(), testSource) || !strings.Contains(err.Error(), cfg2.Source) {
		t.Errorf("error %q should name both checkpoint source and current source", err)
	}
	if len(store2.openedSorted()) != 0 {
		t.Errorf("opened objects on source mismatch: %q", store2.openedSorted())
	}
}

func TestCheckpointScopeMismatchRejected(t *testing.T) {
	e := newTestEnv(t)
	e.gcs.put("exports/a.jsonl", jsonl(spansLine(t, 1, "a", spanStart.Add(time.Second))))

	t0 := spanStart
	t2 := spanStart.Add(2 * time.Second)
	t10 := spanStart.Add(10 * time.Second)

	cpPath := filepath.Join(t.TempDir(), "scoped-cp.jsonl")
	cfg1 := e.config()
	cfg1.Signal = SignalTraces
	cfg1.StartTime = &t0
	cfg1.EndTime = &t2
	cfg1.CheckpointFile = cpPath
	mustRun(t, cfg1)

	cases := []struct {
		name     string
		mutate   func(*Config)
		wantPart string
	}{
		{
			name: "time window shifted",
			mutate: func(c *Config) {
				c.StartTime = &t2
				c.EndTime = &t10
			},
			wantPart: "start_time",
		},
		{
			name: "end_time changed only",
			mutate: func(c *Config) {
				c.EndTime = &t10
			},
			wantPart: "end_time",
		},
		{
			name: "time window cleared",
			mutate: func(c *Config) {
				c.StartTime = nil
				c.EndTime = nil
			},
			wantPart: "start_time",
		},
		{
			name: "signal changed traces to logs",
			mutate: func(c *Config) {
				c.Signal = SignalLogs
			},
			wantPart: "signal",
		},
		{
			name: "project changed",
			mutate: func(c *Config) {
				c.Project = "other-project"
			},
			wantPart: "project",
		},
		{
			name: "dataset changed",
			mutate: func(c *Config) {
				c.Dataset = "other_dataset"
			},
			wantPart: "dataset",
		},
		{
			name: "traces table changed",
			mutate: func(c *Config) {
				c.TracesTable = "other_spans"
			},
			wantPart: "traces_table",
		},
		{
			name: "logs table changed",
			mutate: func(c *Config) {
				c.LogsTable = "other_logs"
			},
			wantPart: "logs_table",
		},
		{
			name: "metrics table changed",
			mutate: func(c *Config) {
				c.MetricsTable = "other_metrics"
			},
			wantPart: "metrics_table",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := newCountingStore(t, e, nil)
			cfg := e.config()
			cfg.Signal = SignalTraces
			cfg.StartTime = &t0
			cfg.EndTime = &t2
			cfg.Store = store
			cfg.CheckpointFile = cpPath
			tc.mutate(&cfg)

			rep, err := Run(context.Background(), cfg)
			if err == nil {
				t.Fatalf("expected checkpoint scope mismatch error, got nil (report=%+v)", rep)
			}
			if !errors.Is(err, ErrCheckpointMismatch) {
				t.Errorf("error = %v, want ErrCheckpointMismatch", err)
			}
			if !strings.Contains(err.Error(), tc.wantPart) {
				t.Errorf("error %q missing mismatched field %q", err, tc.wantPart)
			}
			if len(store.openedSorted()) != 0 {
				t.Errorf("opened objects on scope mismatch: %q", store.openedSorted())
			}
		})
	}
}

func TestCheckpointCorruptAndInvalidFilesRejected(t *testing.T) {
	dir := t.TempDir()
	validHdr := validScopeHeaderLine(t)
	hdrWithUnknown := strings.TrimSuffix(validHdr, "}") + `,"extra":true}`

	cases := []struct {
		name    string
		path    string
		content string
		wantErr string
	}{
		{
			name:    "corrupt json",
			path:    filepath.Join(dir, "corrupt.jsonl"),
			content: "{not valid json\n",
			wantErr: "decoding checkpoint file",
		},
		{
			name:    "unknown field in header",
			path:    filepath.Join(dir, "unknown-header.jsonl"),
			content: hdrWithUnknown + "\n",
			wantErr: "unknown field",
		},
		{
			name:    "trailing data on header",
			path:    filepath.Join(dir, "trailing-header.jsonl"),
			content: validHdr + " trailing\n",
			wantErr: "unexpected trailing data",
		},
		{
			name:    "unknown field in entry",
			path:    filepath.Join(dir, "unknown-entry.jsonl"),
			content: validHdr + "\n" + `{"object":"exports/a.jsonl","extra":true}` + "\n",
			wantErr: "unknown field",
		},
		{
			name:    "trailing data on entry",
			path:    filepath.Join(dir, "trailing-entry.jsonl"),
			content: validHdr + "\n" + `{"object":"exports/a.jsonl"} trailing` + "\n",
			wantErr: "unexpected trailing data",
		},
		{
			name:    "empty object in entry",
			path:    filepath.Join(dir, "empty-object.jsonl"),
			content: validHdr + "\n" + `{"object":"   "}` + "\n",
			wantErr: "empty completed entry",
		},
		{
			name:    "unsupported version",
			path:    filepath.Join(dir, "v2.jsonl"),
			content: strings.Replace(validHdr, `"version":1`, `"version":2`, 1) + "\n",
			wantErr: "unsupported version",
		},
		{
			name:    "directory path",
			path:    dir,
			wantErr: "directory",
		},
		{
			name:    "whitespace only path",
			path:    "   ",
			wantErr: "checkpoint",
		},
		{
			name:    "nul byte in path",
			path:    filepath.Join(dir, "bad\x00.jsonl"),
			wantErr: "checkpoint",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.content != "" {
				if err := os.WriteFile(tc.path, []byte(tc.content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			e := newTestEnv(t)
			cfg := e.config()
			cfg.CheckpointFile = tc.path
			_, err := Run(context.Background(), cfg)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(strings.ToLower(err.Error()), tc.wantErr) {
				t.Errorf("error = %q, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestCheckpointDryRunReadsButNeverWrites(t *testing.T) {
	e := newTestEnv(t)
	e.gcs.put("exports/a.jsonl", jsonl(spansLine(t, 2, "a", spanStart)))
	e.gcs.put("exports/b.jsonl", jsonl(spansLine(t, 3, "b", spanStart.Add(time.Minute))))

	// Case 1: Checkpoint does not exist yet -> dry run must NOT create it.
	missingCP := filepath.Join(t.TempDir(), "does-not-exist", "cp.jsonl")
	cfg1 := e.config()
	cfg1.DryRun = true
	cfg1.CheckpointFile = missingCP
	rep1 := mustRun(t, cfg1)
	if rep1.Objects != 2 || rep1.SkippedCheckpointed != 0 {
		t.Fatalf("dry run without checkpoint: objects=%d skipped=%d, want 2 and 0", rep1.Objects, rep1.SkippedCheckpointed)
	}
	if _, err := os.Stat(missingCP); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("dry run must not create checkpoint file, stat err=%v", err)
	}

	// Case 2: Existing checkpoint with duplicate entry -> dry run skips a.jsonl
	// and never modifies or compacts the file.
	existingCP := filepath.Join(t.TempDir(), "existing.jsonl")
	initialContent := validScopeHeaderLine(t) + "\n" +
		`{"object":"exports/a.jsonl"}` + "\n" +
		`{"object":"exports/a.jsonl"}` + "\n"
	if err := os.WriteFile(existingCP, []byte(initialContent), 0o600); err != nil {
		t.Fatal(err)
	}
	store := newCountingStore(t, e, nil)
	cfg2 := e.config()
	cfg2.DryRun = true
	cfg2.Store = store
	cfg2.CheckpointFile = existingCP
	rep2 := mustRun(t, cfg2)
	if rep2.SkippedCheckpointed != 1 || rep2.Objects != 1 {
		t.Fatalf("dry run with checkpoint: skipped=%d objects=%d, want 1 and 1", rep2.SkippedCheckpointed, rep2.Objects)
	}
	if got := store.openedSorted(); !slices.Equal(got, []string{"exports/b.jsonl"}) {
		t.Fatalf("dry run opened = %q, want only exports/b.jsonl", got)
	}
	if rep2.Signals[0].WouldAppend == nil || rep2.Signals[0].WouldAppend.Rows != 3 {
		t.Fatalf("dry run would_append = %+v, want 3 rows from b.jsonl", rep2.Signals[0].WouldAppend)
	}
	after, err := os.ReadFile(existingCP)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != initialContent {
		t.Errorf("dry run modified checkpoint file!\nbefore: %s\nafter:  %s", initialContent, string(after))
	}
}

func TestCheckpointOpenCompactsDuplicates(t *testing.T) {
	dir := t.TempDir()
	cpPath := filepath.Join(dir, "dup.jsonl")
	initial := validScopeHeaderLine(t) + "\n" +
		`{"object":"exports/b.jsonl"}` + "\n" +
		`{"object":"exports/a.jsonl"}` + "\n" +
		`{"object":"exports/b.jsonl"}` + "\n"
	if err := os.WriteFile(cpPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	scope := checkpointScope{
		Source:       testSource,
		Signal:       SignalAuto,
		Project:      testProject,
		Dataset:      testDataset,
		TracesTable:  DefaultTracesTable,
		LogsTable:    DefaultLogsTable,
		MetricsTable: DefaultMetricsTable,
	}
	cp, err := openCheckpoint(cpPath, scope, false, func() time.Time { return receiveTime })
	if err != nil {
		t.Fatalf("openCheckpoint: %v", err)
	}
	if !cp.isCompleted("exports/a.jsonl") || !cp.isCompleted("exports/b.jsonl") {
		t.Fatalf("expected both a and b completed after compaction")
	}
	_, entries := readCheckpointLedger(t, cpPath)
	if !slices.Equal(entries, []string{"exports/a.jsonl", "exports/b.jsonl"}) {
		t.Errorf("compacted entries = %q, want deduplicated sorted [a, b]", entries)
	}
}

func TestCheckpointAtomicWriteOrderAppendAndRollback(t *testing.T) {
	dir := t.TempDir()
	cpPath := filepath.Join(dir, "cp.jsonl")

	var events []string
	var mu sync.Mutex
	record := func(ev string) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	}

	origFS := defaultCheckpointFS
	t.Cleanup(func() { defaultCheckpointFS = origFS })

	var createdTmp string
	defaultCheckpointFS = checkpointFS{
		createTemp: func(d, pattern string) (*os.File, error) {
			if d != dir {
				t.Errorf("temp file dir = %q, want %q", d, dir)
			}
			f, err := origFS.createTemp(d, pattern)
			if err == nil {
				createdTmp = f.Name()
			}
			record("createTemp")
			return f, err
		},
		openRead: origFS.openRead,
		openAppend: func(name string) (*os.File, error) {
			if name != cpPath {
				t.Errorf("openAppend(%q), want %q", name, cpPath)
			}
			record("openAppend")
			return origFS.openAppend(name)
		},
		openWrite:    origFS.openWrite,
		sameFile:     origFS.sameFile,
		writeFile:    origFS.writeFile,
		truncateFile: origFS.truncateFile,
		chmod: func(f *os.File, mode os.FileMode) error {
			if mode != 0o600 {
				t.Errorf("chmod mode = %#o, want 0600", mode)
			}
			record("chmod")
			return origFS.chmod(f, mode)
		},
		syncFile: func(f *os.File) error {
			record("syncFile")
			return origFS.syncFile(f)
		},
		rename: func(oldpath, newpath string) error {
			if oldpath != createdTmp || newpath != cpPath {
				t.Errorf("rename(%q, %q), want (%q, %q)", oldpath, newpath, createdTmp, cpPath)
			}
			record("rename")
			return origFS.rename(oldpath, newpath)
		},
		remove: func(name string) error {
			record("remove")
			return origFS.remove(name)
		},
		syncDir: func(d string) error {
			if d != dir {
				t.Errorf("syncDir(%q), want %q", d, dir)
			}
			record("syncDir")
			return origFS.syncDir(d)
		},
	}

	scope := checkpointScope{
		Source:       testSource,
		Signal:       SignalAuto,
		Project:      testProject,
		Dataset:      testDataset,
		TracesTable:  DefaultTracesTable,
		LogsTable:    DefaultLogsTable,
		MetricsTable: DefaultMetricsTable,
	}
	// openCheckpoint creates the header-only ledger atomically upfront
	// (createTemp + chmod + syncFile + rename + syncDir).
	cp, err := openCheckpoint(cpPath, scope, false, func() time.Time { return receiveTime })
	if err != nil {
		t.Fatalf("openCheckpoint: %v", err)
	}
	wantCreate := []string{"createTemp", "chmod", "syncFile", "rename", "syncDir"}
	if !slices.Equal(events, wantCreate) {
		t.Errorf("initial create order = %v, want %v", events, wantCreate)
	}

	// Subsequent completions append O(1) via openAppend + syncFile (no temp file / rename).
	events = nil
	if err := cp.markCompleted("exports/a.jsonl"); err != nil {
		t.Fatalf("markCompleted(a): %v", err)
	}
	wantAppend := []string{"openAppend", "syncFile"}
	if !slices.Equal(events, wantAppend) {
		t.Errorf("first append order = %v, want %v", events, wantAppend)
	}

	events = nil
	if err := cp.markCompleted("exports/b.jsonl"); err != nil {
		t.Fatalf("markCompleted(b): %v", err)
	}
	if !slices.Equal(events, wantAppend) {
		t.Errorf("second append order = %v, want %v", events, wantAppend)
	}

	// Inject syncFile failure on O(1) append: must return error, roll back
	// in-memory completion, and poison sticky writeErr for subsequent calls.
	events = nil
	defaultCheckpointFS.syncFile = func(*os.File) error {
		record("syncFile-fail")
		return errors.New("injected append sync error")
	}
	if err := cp.markCompleted("exports/c.jsonl"); err == nil {
		t.Fatalf("expected error on append syncFile failure")
	}
	if cp.isCompleted("exports/c.jsonl") {
		t.Errorf("failed append must roll back in-memory completion for exports/c.jsonl")
	}
	if err := cp.markCompleted("exports/d.jsonl"); err == nil || !strings.Contains(err.Error(), "previously failed") {
		t.Errorf("subsequent markCompleted after sync failure err = %v, want sticky previously failed error", err)
	}

	// Inject rename failure on fresh checkpoint: openCheckpoint fails fast and
	// cleans up the temporary file.
	cp2Path := filepath.Join(dir, "cp2.jsonl")
	events = nil
	defaultCheckpointFS.syncFile = origFS.syncFile
	defaultCheckpointFS.rename = func(_, _ string) error {
		record("rename-fail")
		return errors.New("injected rename error")
	}
	if _, err := openCheckpoint(cp2Path, scope, false, func() time.Time { return receiveTime }); err == nil {
		t.Fatalf("expected error on rename failure during openCheckpoint")
	}
	if !slices.Contains(events, "remove") {
		t.Errorf("expected temp file cleanup on rename failure, events=%v", events)
	}

	// Verify real syncDir error surfaces and updates fileBytes right after rename,
	// while ignorable EINVAL succeeds.
	defaultCheckpointFS.openAppend = origFS.openAppend
	defaultCheckpointFS.rename = origFS.rename
	defaultCheckpointFS.syncDir = func(string) error { return syscall.EIO }
	cp3Path := filepath.Join(dir, "cp3.jsonl")
	cp3 := &checkpoint{
		path:      cp3Path,
		scope:     scope,
		now:       func() time.Time { return receiveTime },
		completed: map[string]struct{}{},
	}
	if err := cp3.writeFullLocked(); !errors.Is(err, syscall.EIO) {
		t.Errorf("syncDir(EIO) err = %v, want syscall.EIO", err)
	}
	info3, statErr := os.Stat(cp3Path)
	if statErr != nil {
		t.Fatalf("expected renamed checkpoint file after syncDir EIO: %v", statErr)
	}
	if cp3.fileBytes != info3.Size() {
		t.Errorf("fileBytes = %d after rename+syncDir(EIO), want %d", cp3.fileBytes, info3.Size())
	}

	defaultCheckpointFS.syncDir = func(string) error { return syscall.EINVAL }
	cp4Path := filepath.Join(dir, "cp4.jsonl")
	cp4, err := openCheckpoint(cp4Path, scope, false, func() time.Time { return receiveTime })
	if err != nil {
		t.Fatalf("openCheckpoint(cp4) with EINVAL syncDir: %v", err)
	}
	if err := cp4.markCompleted("exports/z.jsonl"); err != nil {
		t.Errorf("markCompleted after EINVAL syncDir: %v", err)
	}
}

func TestCheckpointMaxBytesEnforcedOnWriteAndAppend(t *testing.T) {
	origLimit := checkpointMaxBytes
	t.Cleanup(func() { checkpointMaxBytes = origLimit })

	scope := checkpointScope{
		Source:       testSource,
		Signal:       SignalAuto,
		Project:      testProject,
		Dataset:      testDataset,
		TracesTable:  DefaultTracesTable,
		LogsTable:    DefaultLogsTable,
		MetricsTable: DefaultMetricsTable,
	}

	// Case 1: Initial header exceeding limit fails fast in openCheckpoint BEFORE
	// creating the file.
	checkpointMaxBytes = 64
	cpTooSmall := filepath.Join(t.TempDir(), "too-small.jsonl")
	if _, err := openCheckpoint(cpTooSmall, scope, false, func() time.Time { return receiveTime }); err == nil || !strings.Contains(err.Error(), "exceeds maximum") {
		t.Fatalf("openCheckpoint over limit err = %v, want exceeds maximum", err)
	}
	if _, err := os.Stat(cpTooSmall); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("oversized initial write must not create checkpoint file, stat err=%v", err)
	}

	// Case 2: Initial write succeeds within limit; exact-cap append succeeds and
	// reopens cleanly, while +1 byte over the cap fails closed before writing.
	cpAppend := filepath.Join(t.TempDir(), "append-cap.jsonl")
	checkpointMaxBytes = 4096
	cp2, err := openCheckpoint(cpAppend, scope, false, func() time.Time { return receiveTime })
	if err != nil {
		t.Fatalf("openCheckpoint(append-cap): %v", err)
	}
	if err := cp2.markCompleted("exports/a.jsonl"); err != nil {
		t.Fatalf("markCompleted(a): %v", err)
	}
	beforeBytes, err := os.ReadFile(cpAppend)
	if err != nil {
		t.Fatal(err)
	}
	entryB, err := json.Marshal(checkpointEntry{Object: "exports/b.jsonl"})
	if err != nil {
		t.Fatal(err)
	}
	lineBLen := int64(len(entryB) + 1)

	// One byte short of fitting exports/b.jsonl must fail closed before writing.
	checkpointMaxBytes = int64(len(beforeBytes)) + lineBLen - 1
	if err := cp2.markCompleted("exports/b.jsonl"); err == nil || !strings.Contains(err.Error(), "exceed maximum size") {
		t.Fatalf("append +1 byte over limit err = %v, want exceed maximum size", err)
	}
	if cp2.isCompleted("exports/b.jsonl") {
		t.Errorf("oversized append must not mark exports/b.jsonl complete")
	}
	afterFailBytes, err := os.ReadFile(cpAppend)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeBytes, afterFailBytes) {
		t.Errorf("oversized append modified checkpoint file on disk")
	}

	// Exact boundary (len(before) + len(lineB) == checkpointMaxBytes) must succeed and reopen cleanly.
	checkpointMaxBytes = int64(len(beforeBytes)) + lineBLen
	if err := cp2.markCompleted("exports/b.jsonl"); err != nil {
		t.Fatalf("append reaching exact limit failed: %v", err)
	}
	exactBytes, err := os.ReadFile(cpAppend)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(exactBytes)) != checkpointMaxBytes {
		t.Fatalf("on-disk size = %d, want exact cap %d", len(exactBytes), checkpointMaxBytes)
	}
	reopened, err := openCheckpoint(cpAppend, scope, false, func() time.Time { return receiveTime })
	if err != nil {
		t.Fatalf("openCheckpoint at exact cap: %v", err)
	}
	if !reopened.isCompleted("exports/a.jsonl") || !reopened.isCompleted("exports/b.jsonl") {
		t.Errorf("reopened exact-cap checkpoint missing expected entries")
	}
}

func TestSyncDirectoryBestEffortRealTempDir(t *testing.T) {
	if err := syncDirectoryBestEffort(t.TempDir()); err != nil {
		t.Fatalf("syncDirectoryBestEffort(t.TempDir()) = %v, want nil", err)
	}
}

func TestCheckpointTornTrailingLineRecoveryAndCorruptFailClosed(t *testing.T) {
	scope := checkpointScope{
		Source:       testSource,
		Signal:       SignalAuto,
		Project:      testProject,
		Dataset:      testDataset,
		TracesTable:  DefaultTracesTable,
		LogsTable:    DefaultLogsTable,
		MetricsTable: DefaultMetricsTable,
	}
	validHdr := validScopeHeaderLine(t)

	t.Run("torn partial final line without newline recovered in dry-run and compacted in normal mode", func(t *testing.T) {
		cpPath := filepath.Join(t.TempDir(), "torn-tail.jsonl")
		tornContent := validHdr + "\n" + `{"object":"exports/a.jsonl"}` + "\n" + `{"object":"exports/b.js`
		if err := os.WriteFile(cpPath, []byte(tornContent), 0o600); err != nil {
			t.Fatal(err)
		}

		// Dry-run reads safely without mutating the file.
		dryCP, err := openCheckpoint(cpPath, scope, true, func() time.Time { return receiveTime })
		if err != nil {
			t.Fatalf("openCheckpoint(dryRun) on torn tail: %v", err)
		}
		if !dryCP.isCompleted("exports/a.jsonl") || dryCP.isCompleted("exports/b.jsonl") {
			t.Fatalf("dry-run torn tail state unexpected: a=%v b=%v", dryCP.isCompleted("exports/a.jsonl"), dryCP.isCompleted("exports/b.jsonl"))
		}
		afterDry, err := os.ReadFile(cpPath)
		if err != nil {
			t.Fatal(err)
		}
		if string(afterDry) != tornContent {
			t.Fatalf("dry-run modified torn checkpoint file")
		}

		// Normal open discards the torn tail and compacts atomically.
		cp, err := openCheckpoint(cpPath, scope, false, func() time.Time { return receiveTime })
		if err != nil {
			t.Fatalf("openCheckpoint(normal) on torn tail: %v", err)
		}
		if !cp.isCompleted("exports/a.jsonl") || cp.isCompleted("exports/b.jsonl") {
			t.Fatalf("normal torn tail state unexpected: a=%v b=%v", cp.isCompleted("exports/a.jsonl"), cp.isCompleted("exports/b.jsonl"))
		}
		compacted, err := os.ReadFile(cpPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.HasSuffix(compacted, []byte("\n")) || strings.Contains(string(compacted), "exports/b.js") {
			t.Fatalf("compacted checkpoint still contains torn tail or lacks trailing newline:\n%s", string(compacted))
		}
		// Subsequent completion appends cleanly and persists on reopen.
		if err := cp.markCompleted("exports/b.jsonl"); err != nil {
			t.Fatalf("markCompleted(b) after torn-tail compaction: %v", err)
		}
		reopened, err := openCheckpoint(cpPath, scope, false, func() time.Time { return receiveTime })
		if err != nil {
			t.Fatalf("reopen after torn-tail recovery: %v", err)
		}
		if !reopened.isCompleted("exports/a.jsonl") || !reopened.isCompleted("exports/b.jsonl") {
			t.Fatalf("reopened checkpoint missing expected entries after recovery")
		}
	})

	t.Run("newline-terminated corrupt tail, corrupt middle line, and corrupt header fail closed", func(t *testing.T) {
		failCases := []struct {
			name    string
			content string
		}{
			{
				name:    "corrupt final line with trailing newline",
				content: validHdr + "\n" + `{"object":"exports/a.jsonl"}` + "\n" + `{"object":"exports/b.js` + "\n",
			},
			{
				name:    "corrupt middle line",
				content: validHdr + "\n" + `{"object":"exports/broken` + "\n" + `{"object":"exports/a.jsonl"}` + "\n",
			},
			{
				name:    "corrupt header without trailing newline",
				content: `{"version":1,"source":"gs://truncated`,
			},
			{
				name:    "corrupt header with trailing newline",
				content: `{"version":1,"source":"gs://truncated` + "\n",
			},
		}
		for _, tc := range failCases {
			t.Run(tc.name, func(t *testing.T) {
				cpPath := filepath.Join(t.TempDir(), "corrupt.jsonl")
				if err := os.WriteFile(cpPath, []byte(tc.content), 0o600); err != nil {
					t.Fatal(err)
				}
				if _, err := openCheckpoint(cpPath, scope, false, func() time.Time { return receiveTime }); err == nil {
					t.Fatalf("expected error for %s, got nil", tc.name)
				}
			})
		}
	})
}

func TestCheckpointUnterminatedValidFinalLineCompacted(t *testing.T) {
	scope := checkpointScope{
		Source:       testSource,
		Signal:       SignalAuto,
		Project:      testProject,
		Dataset:      testDataset,
		TracesTable:  DefaultTracesTable,
		LogsTable:    DefaultLogsTable,
		MetricsTable: DefaultMetricsTable,
	}
	cpPath := filepath.Join(t.TempDir(), "no-trailing-nl.jsonl")
	initial := validScopeHeaderLine(t) + "\n" + `{"object":"exports/a.jsonl"}`
	if err := os.WriteFile(cpPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}

	// Dry-run open must leave on-disk bytes unchanged.
	dryCP, err := openCheckpoint(cpPath, scope, true, func() time.Time { return receiveTime })
	if err != nil {
		t.Fatalf("openCheckpoint(dryRun): %v", err)
	}
	if !dryCP.isCompleted("exports/a.jsonl") {
		t.Fatalf("dry-run expected exports/a.jsonl completed")
	}
	afterDry, err := os.ReadFile(cpPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(afterDry) != initial {
		t.Fatalf("dry-run modified file without trailing newline")
	}

	// Normal open compacts so file ends with '\n', then subsequent markCompleted appends cleanly.
	cp, err := openCheckpoint(cpPath, scope, false, func() time.Time { return receiveTime })
	if err != nil {
		t.Fatalf("openCheckpoint(normal): %v", err)
	}
	afterOpen, err := os.ReadFile(cpPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(afterOpen, []byte("\n")) {
		t.Fatalf("normal open did not compact missing trailing newline")
	}
	if err := cp.markCompleted("exports/b.jsonl"); err != nil {
		t.Fatalf("markCompleted(b): %v", err)
	}
	reopened, err := openCheckpoint(cpPath, scope, false, func() time.Time { return receiveTime })
	if err != nil {
		t.Fatalf("reopen after append: %v", err)
	}
	if !reopened.isCompleted("exports/a.jsonl") || !reopened.isCompleted("exports/b.jsonl") {
		t.Errorf("reopened checkpoint missing expected entries: a=%v b=%v",
			reopened.isCompleted("exports/a.jsonl"), reopened.isCompleted("exports/b.jsonl"))
	}
}

func TestRunAbortsOnCheckpointSaveFailure(t *testing.T) {
	e := newTestEnv(t)
	e.gcs.put("exports/a.jsonl", jsonl(spansLine(t, 1, "a", spanStart)))

	origFS := defaultCheckpointFS
	t.Cleanup(func() { defaultCheckpointFS = origFS })
	var syncCalls int
	var syncMu sync.Mutex
	defaultCheckpointFS.syncFile = func(f *os.File) error {
		syncMu.Lock()
		syncCalls++
		n := syncCalls
		syncMu.Unlock()
		// Allow initial header creation in openCheckpoint, then fail mid-run append.
		if n == 1 {
			return origFS.syncFile(f)
		}
		return errors.New("disk full on checkpoint sync")
	}

	cfg := e.config()
	cfg.CheckpointFile = filepath.Join(t.TempDir(), "fail.jsonl")
	rep, err := Run(context.Background(), cfg)
	if err == nil {
		t.Fatalf("expected Run error on checkpoint save failure, got nil (report=%+v)", rep)
	}
	if !strings.Contains(err.Error(), "saving checkpoint") {
		t.Errorf("Run err = %q, want saving checkpoint", err)
	}
	if rep == nil || rep.Complete() || rep.Error == "" {
		t.Errorf("report = %+v, want non-nil incomplete report with Error set", rep)
	}
}

func TestCheckpointPartialWriteRollbackAndStickyWriteError(t *testing.T) {
	scope := checkpointScope{
		Source:       testSource,
		Signal:       SignalAuto,
		Project:      testProject,
		Dataset:      testDataset,
		TracesTable:  DefaultTracesTable,
		LogsTable:    DefaultLogsTable,
		MetricsTable: DefaultMetricsTable,
	}

	t.Run("partial write rolls back via truncate and sticky error blocks queued sibling worker", func(t *testing.T) {
		origFS := defaultCheckpointFS
		t.Cleanup(func() { defaultCheckpointFS = origFS })

		cpPath := filepath.Join(t.TempDir(), "partial-rollback.jsonl")
		cp, err := openCheckpoint(cpPath, scope, false, func() time.Time { return receiveTime })
		if err != nil {
			t.Fatalf("openCheckpoint: %v", err)
		}
		if err := cp.markCompleted("exports/a.jsonl"); err != nil {
			t.Fatalf("markCompleted(a): %v", err)
		}
		beforeBytes, err := os.ReadFile(cpPath)
		if err != nil {
			t.Fatal(err)
		}

		// Inject a partial write (half the JSONL line written, then ENOSPC) while
		// holding c.mu so a sibling goroutine queues behind it and observes the
		// sticky writeErr without touching disk.
		enteredWrite := make(chan struct{})
		enteredOnce := sync.OnceFunc(func() { close(enteredWrite) })
		releaseWrite := make(chan struct{})
		releaseOnce := sync.OnceFunc(func() { close(releaseWrite) })
		var writeCalls int
		var writeMu sync.Mutex
		var truncated bool

		defaultCheckpointFS.writeFile = func(f *os.File, p []byte) (int, error) {
			writeMu.Lock()
			writeCalls++
			call := writeCalls
			writeMu.Unlock()
			if call == 1 {
				enteredOnce()
				<-releaseWrite
				half := p[:len(p)/2]
				n, _ := f.Write(half)
				return n, syscall.ENOSPC
			}
			return origFS.writeFile(f, p)
		}
		defaultCheckpointFS.truncateFile = func(f *os.File, size int64) error {
			truncated = true
			return origFS.truncateFile(f, size)
		}

		var err1, err2 error
		var wg sync.WaitGroup
		workersDrained := false
		defer func() {
			releaseOnce()
			if !workersDrained {
				drainCheckpointWaitGroup(t, &wg, checkpointTestWaitTimeout, "partial-write workers")
			}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			err1 = cp.markCompleted("exports/b.jsonl")
		}()
		awaitCheckpointSignal(t, enteredWrite, checkpointTestWaitTimeout, "worker 1 entering writeFile")
		siblingStarted := make(chan struct{})
		wg.Add(1)
		go func() {
			defer wg.Done()
			close(siblingStarted)
			err2 = cp.markCompleted("exports/c.jsonl")
		}()
		awaitCheckpointSignal(t, siblingStarted, checkpointTestWaitTimeout, "sibling worker launch")
		// Yield once so the sibling goroutine can queue on c.mu before releasing worker 1.
		runtime.Gosched()
		releaseOnce()
		awaitCheckpointWaitGroup(t, &wg, checkpointTestWaitTimeout, "partial-write workers")
		workersDrained = true

		if !errors.Is(err1, syscall.ENOSPC) {
			t.Fatalf("worker 1 err = %v, want syscall.ENOSPC", err1)
		}
		if err2 == nil || !strings.Contains(err2.Error(), "previously failed") {
			t.Fatalf("queued sibling worker err = %v, want sticky previously failed error", err2)
		}
		if !truncated {
			t.Errorf("expected f.Truncate rollback after partial write")
		}
		writeMu.Lock()
		gotWrites := writeCalls
		writeMu.Unlock()
		if gotWrites != 1 {
			t.Errorf("writeFile called %d times, want 1 (sibling worker must fail fast without writing)", gotWrites)
		}

		afterBytes, err := os.ReadFile(cpPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(beforeBytes, afterBytes) {
			t.Errorf("ledger not cleanly rolled back:\nbefore: %q\nafter:  %q", string(beforeBytes), string(afterBytes))
		}

		// Subsequent openCheckpoint recovers cleanly with only exports/a.jsonl.
		defaultCheckpointFS = origFS
		reopened, err := openCheckpoint(cpPath, scope, false, func() time.Time { return receiveTime })
		if err != nil {
			t.Fatalf("reopen after partial-write rollback: %v", err)
		}
		if !reopened.isCompleted("exports/a.jsonl") || reopened.isCompleted("exports/b.jsonl") || reopened.isCompleted("exports/c.jsonl") {
			t.Errorf("reopened state unexpected: a=%v b=%v c=%v",
				reopened.isCompleted("exports/a.jsonl"), reopened.isCompleted("exports/b.jsonl"), reopened.isCompleted("exports/c.jsonl"))
		}
	})

	t.Run("truncate failure joins errors, blocks sibling worker, and reopen recovers torn tail", func(t *testing.T) {
		origFS := defaultCheckpointFS
		t.Cleanup(func() { defaultCheckpointFS = origFS })

		cpPath := filepath.Join(t.TempDir(), "partial-trunc-fail.jsonl")
		cp, err := openCheckpoint(cpPath, scope, false, func() time.Time { return receiveTime })
		if err != nil {
			t.Fatalf("openCheckpoint: %v", err)
		}
		if err := cp.markCompleted("exports/a.jsonl"); err != nil {
			t.Fatalf("markCompleted(a): %v", err)
		}

		truncErr := errors.New("injected truncate I/O error")
		defaultCheckpointFS.writeFile = func(f *os.File, p []byte) (int, error) {
			half := p[:len(p)/2]
			n, _ := f.Write(half)
			return n, syscall.ENOSPC
		}
		defaultCheckpointFS.truncateFile = func(*os.File, int64) error {
			return truncErr
		}

		err = cp.markCompleted("exports/b.jsonl")
		if !errors.Is(err, syscall.ENOSPC) || !errors.Is(err, truncErr) {
			t.Fatalf("err = %v, want both ENOSPC and joined truncate error", err)
		}
		if err2 := cp.markCompleted("exports/c.jsonl"); err2 == nil || !strings.Contains(err2.Error(), "previously failed") {
			t.Fatalf("sibling worker after truncate failure err = %v, want sticky error", err2)
		}

		// Reopening with default FS discards the torn tail and recovers cleanly.
		defaultCheckpointFS = origFS
		reopened, err := openCheckpoint(cpPath, scope, false, func() time.Time { return receiveTime })
		if err != nil {
			t.Fatalf("reopen after failed truncate: %v", err)
		}
		if !reopened.isCompleted("exports/a.jsonl") || reopened.isCompleted("exports/b.jsonl") {
			t.Errorf("reopened state unexpected: a=%v b=%v", reopened.isCompleted("exports/a.jsonl"), reopened.isCompleted("exports/b.jsonl"))
		}
	})
}

func TestCheckpointFailFastWritabilityAndCapacityReservationZeroRows(t *testing.T) {
	t.Run("checkpoint already at max bytes aborts with zero BigQuery rows appended", func(t *testing.T) {
		origLimit := checkpointMaxBytes
		t.Cleanup(func() { checkpointMaxBytes = origLimit })

		e := newTestEnv(t)
		e.gcs.put("exports/a.jsonl", jsonl(spansLine(t, 2, "a", spanStart)))
		e.gcs.put("exports/b.jsonl", jsonl(spansLine(t, 3, "b", spanStart.Add(time.Minute))))

		cpPath := filepath.Join(t.TempDir(), "at-cap.jsonl")
		initial := validScopeHeaderLine(t) + "\n" + `{"object":"exports/a.jsonl"}` + "\n"
		if err := os.WriteFile(cpPath, []byte(initial), 0o600); err != nil {
			t.Fatal(err)
		}
		checkpointMaxBytes = int64(len(initial))

		store := newCountingStore(t, e, nil)
		cfg := e.config()
		cfg.Store = store
		cfg.CheckpointFile = cpPath
		_, err := Run(context.Background(), cfg)
		if err == nil || !strings.Contains(err.Error(), "exceed maximum size") {
			t.Fatalf("Run at-cap err = %v, want exceed maximum size", err)
		}
		if got := e.bq.RowCount("otel_spans"); got != 0 {
			t.Errorf("otel_spans rows = %d, want 0 when checkpoint is at cap", got)
		}
		if len(store.openedSorted()) != 0 {
			t.Errorf("opened objects = %q, want 0 when reservation fails before read", store.openedSorted())
		}
	})

	t.Run("unwritable parent directory fails fast with zero BigQuery rows appended", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("POSIX directory permission check requires non-root Unix")
		}
		e := newTestEnv(t)
		e.gcs.put("exports/a.jsonl", jsonl(spansLine(t, 2, "a", spanStart)))

		roDir := filepath.Join(t.TempDir(), "readonly-dir")
		if err := os.Mkdir(roDir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(roDir, 0o700) })

		store := newCountingStore(t, e, nil)
		cfg := e.config()
		cfg.Store = store
		cfg.CheckpointFile = filepath.Join(roDir, "cp.jsonl")
		rep, err := Run(context.Background(), cfg)
		if err == nil {
			t.Fatalf("expected error for unwritable checkpoint directory, got nil (report=%+v)", rep)
		}
		if rep != nil {
			t.Errorf("expected nil report on startup writability failure, got %+v", rep)
		}
		if got := e.bq.RowCount("otel_spans"); got != 0 {
			t.Errorf("otel_spans rows = %d, want 0", got)
		}
		if len(store.openedSorted()) != 0 {
			t.Errorf("opened objects = %q, want 0", store.openedSorted())
		}
	})

	t.Run("read-only existing checkpoint file fails fast with zero BigQuery rows appended", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("POSIX file permission check requires non-root Unix")
		}
		e := newTestEnv(t)
		e.gcs.put("exports/a.jsonl", jsonl(spansLine(t, 2, "a", spanStart)))

		cpPath := filepath.Join(t.TempDir(), "readonly.jsonl")
		if err := os.WriteFile(cpPath, []byte(validScopeHeaderLine(t)+"\n"), 0o400); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(cpPath, 0o600) })

		store := newCountingStore(t, e, nil)
		cfg := e.config()
		cfg.Store = store
		cfg.CheckpointFile = cpPath
		rep, err := Run(context.Background(), cfg)
		if err == nil {
			t.Fatalf("expected error for read-only checkpoint file, got nil (report=%+v)", rep)
		}
		if rep != nil {
			t.Errorf("expected nil report on read-only checkpoint startup failure, got %+v", rep)
		}
		if got := e.bq.RowCount("otel_spans"); got != 0 {
			t.Errorf("otel_spans rows = %d, want 0", got)
		}
		if len(store.openedSorted()) != 0 {
			t.Errorf("opened objects = %q, want 0", store.openedSorted())
		}
	})

	t.Run("reservation released on failed object allows subsequent object within tight cap", func(t *testing.T) {
		origLimit := checkpointMaxBytes
		t.Cleanup(func() { checkpointMaxBytes = origLimit })

		e := newTestEnv(t)
		e.gcs.put("exports/01-fail.jsonl", jsonl(spansLine(t, 1, "a", spanStart)))
		e.gcs.put("exports/02-good.jsonl", jsonl(spansLine(t, 1, "b", spanStart.Add(time.Minute))))

		cpPath := filepath.Join(t.TempDir(), "tight-release.jsonl")
		hdr := validScopeHeaderLine(t) + "\n"
		if err := os.WriteFile(cpPath, []byte(hdr), 0o600); err != nil {
			t.Fatal(err)
		}
		entryLine, err := checkpointEntryLine("exports/02-good.jsonl")
		if err != nil {
			t.Fatal(err)
		}
		// Exactly enough space for ONE entry (not two).
		checkpointMaxBytes = int64(len(hdr)) + int64(len(entryLine))

		store := newCountingStore(t, e, map[string]error{"exports/01-fail.jsonl": errors.New("transient read failure")})
		cfg := e.config()
		cfg.MaxWorkers = 1
		cfg.Store = store
		cfg.CheckpointFile = cpPath
		rep, err := Run(context.Background(), cfg)
		if err != nil {
			t.Fatalf("Run unexpected fatal error: %v", err)
		}
		if rep.FailedObjects != 1 || e.bq.RowCount("otel_spans") != 1 {
			t.Fatalf("failed_objects=%d rows=%d, want 1 and 1", rep.FailedObjects, e.bq.RowCount("otel_spans"))
		}
		_, entries := readCheckpointLedger(t, cpPath)
		if !slices.Equal(entries, []string{"exports/02-good.jsonl"}) {
			t.Errorf("entries = %q, want [exports/02-good.jsonl]", entries)
		}
	})
}

func TestCheckpointNearCapCompactionPreservesHeaderUpdatedAt(t *testing.T) {
	origLimit := checkpointMaxBytes
	t.Cleanup(func() { checkpointMaxBytes = origLimit })

	scope := checkpointScope{
		Source:       testSource,
		Signal:       SignalAuto,
		Project:      testProject,
		Dataset:      testDataset,
		TracesTable:  DefaultTracesTable,
		LogsTable:    DefaultLogsTable,
		MetricsTable: DefaultMetricsTable,
	}

	// Original header uses whole-second UTC timestamp (20 chars: "2026-01-01T00:00:00Z").
	// File lacks trailing '\n' and sits 1 byte below the cap so compaction adds '\n'
	// reaching exact cap. If compaction re-marshaled updated_at with 9-digit nanos
	// (+10 bytes), it would exceed checkpointMaxBytes and fail.
	cpPath := filepath.Join(t.TempDir(), "near-cap.jsonl")
	initial := validScopeHeaderLine(t) + "\n" + `{"object":"exports/a.jsonl"}`
	if err := os.WriteFile(cpPath, []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	checkpointMaxBytes = int64(len(initial) + 1)

	nanoNow := time.Date(2026, 6, 15, 12, 34, 56, 123456789, time.UTC)
	cp, err := openCheckpoint(cpPath, scope, false, func() time.Time { return nanoNow })
	if err != nil {
		t.Fatalf("openCheckpoint near-cap compaction failed: %v", err)
	}
	if !cp.isCompleted("exports/a.jsonl") {
		t.Errorf("expected exports/a.jsonl completed after near-cap compaction")
	}
	hdr, entries := readCheckpointLedger(t, cpPath)
	wantUpdatedAt := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if !hdr.UpdatedAt.Equal(wantUpdatedAt) {
		t.Errorf("compacted UpdatedAt = %v, want preserved %v", hdr.UpdatedAt, wantUpdatedAt)
	}
	if !slices.Equal(entries, []string{"exports/a.jsonl"}) {
		t.Errorf("compacted entries = %q, want [exports/a.jsonl]", entries)
	}
}

func TestCheckpointZeroEntryHeaderRebindAndCompletedMismatch(t *testing.T) {
	e := newTestEnv(t)
	e.gcs.put("exports/a.jsonl", jsonl(spansLine(t, 1, "a", spanStart)))

	cpPath := filepath.Join(t.TempDir(), "rebind.jsonl")
	// Seed a clean 0-entry header-only ledger from a prior run with a typo dataset.
	typoScope := checkpointScope{
		Source:       testSource,
		Signal:       SignalAuto,
		Project:      testProject,
		Dataset:      "typo_dataset",
		TracesTable:  DefaultTracesTable,
		LogsTable:    DefaultLogsTable,
		MetricsTable: DefaultMetricsTable,
	}
	if _, err := openCheckpoint(cpPath, typoScope, false, func() time.Time { return receiveTime }); err != nil {
		t.Fatalf("openCheckpoint(typo): %v", err)
	}
	beforeDry, err := os.ReadFile(cpPath)
	if err != nil {
		t.Fatal(err)
	}

	// Dry-run against corrected scope accepts the 0-entry ledger without modifying disk.
	cfgDry := e.config()
	cfgDry.DryRun = true
	cfgDry.CheckpointFile = cpPath
	repDry := mustRun(t, cfgDry)
	if repDry.Objects != 1 || repDry.SkippedCheckpointed != 0 {
		t.Fatalf("dry-run rebind objects=%d skipped=%d, want 1 and 0", repDry.Objects, repDry.SkippedCheckpointed)
	}
	afterDry, err := os.ReadFile(cpPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(beforeDry, afterDry) {
		t.Fatalf("dry-run modified 0-entry checkpoint file on disk")
	}

	// Normal run against corrected scope rebinds the 0-entry header atomically and completes.
	cfgRun := e.config()
	cfgRun.CheckpointFile = cpPath
	repRun := mustRun(t, cfgRun)
	if repRun.Objects != 1 || e.bq.RowCount("otel_spans") != 1 {
		t.Fatalf("normal rebind objects=%d rows=%d, want 1 and 1", repRun.Objects, e.bq.RowCount("otel_spans"))
	}
	hdr, entries := readCheckpointLedger(t, cpPath)
	if hdr.Dataset != testDataset {
		t.Errorf("rebound header dataset = %q, want %q", hdr.Dataset, testDataset)
	}
	if !slices.Equal(entries, []string{"exports/a.jsonl"}) {
		t.Errorf("rebound entries = %q, want [exports/a.jsonl]", entries)
	}

	// Once >=1 entry has completed, a scope mismatch MUST fail closed with ErrCheckpointMismatch.
	cfgMismatch := e.config()
	cfgMismatch.Dataset = "different_dataset"
	cfgMismatch.CheckpointFile = cpPath
	if _, err := Run(context.Background(), cfgMismatch); !errors.Is(err, ErrCheckpointMismatch) {
		t.Fatalf("completed ledger mismatch err = %v, want ErrCheckpointMismatch", err)
	}

	// A 0-entry ledger with a torn partial entry line must also fail closed on scope mismatch.
	tornPath := filepath.Join(t.TempDir(), "torn-rebind.jsonl")
	tornData := string(beforeDry) + `{"object":"exports/in-flight`
	if err := os.WriteFile(tornPath, []byte(tornData), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgTorn := e.config()
	cfgTorn.CheckpointFile = tornPath
	if _, err := Run(context.Background(), cfgTorn); !errors.Is(err, ErrCheckpointMismatch) {
		t.Fatalf("torn 0-entry ledger mismatch err = %v, want ErrCheckpointMismatch", err)
	}
}

type blockingOpenStore struct {
	inner  ObjectStore
	mu     sync.Mutex
	opened []string
	onOpen func(ctx context.Context, name string)
}

func (s *blockingOpenStore) List(ctx context.Context, bucket, prefix string, fn func(Object) error) error {
	return s.inner.List(ctx, bucket, prefix, fn)
}

func (s *blockingOpenStore) Open(ctx context.Context, bucket string, obj Object) (io.ReadCloser, error) {
	s.mu.Lock()
	s.opened = append(s.opened, obj.Name)
	s.mu.Unlock()
	if s.onOpen != nil {
		s.onOpen(ctx, obj.Name)
	}
	return s.inner.Open(ctx, bucket, obj)
}

func (s *blockingOpenStore) openedCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.opened)
}

func TestCheckpointConcurrentReservationContention(t *testing.T) {
	origLimit := checkpointMaxBytes
	t.Cleanup(func() { checkpointMaxBytes = origLimit })

	scope := checkpointScope{
		Source:       testSource,
		Signal:       SignalAuto,
		Project:      testProject,
		Dataset:      testDataset,
		TracesTable:  DefaultTracesTable,
		LogsTable:    DefaultLogsTable,
		MetricsTable: DefaultMetricsTable,
	}

	// Part 1: Deterministic 2-worker contention on cap = header + 1 entry:
	// strictly 1 worker reserves & commits while the sibling fails reservation.
	cpPath := filepath.Join(t.TempDir(), "contention.jsonl")
	hdr := validScopeHeaderLine(t) + "\n"
	if err := os.WriteFile(cpPath, []byte(hdr), 0o600); err != nil {
		t.Fatal(err)
	}
	entryA, err := checkpointEntryLine("exports/a.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	checkpointMaxBytes = int64(len(hdr)) + int64(len(entryA))

	cp, err := openCheckpoint(cpPath, scope, false, func() time.Time { return receiveTime })
	if err != nil {
		t.Fatalf("openCheckpoint: %v", err)
	}

	reservedFirst := make(chan struct{})
	reservedFirstOnce := sync.OnceFunc(func() { close(reservedFirst) })
	releaseFirst := make(chan struct{})
	releaseFirstOnce := sync.OnceFunc(func() { close(releaseFirst) })
	var commitErr, contendErr error
	var wg sync.WaitGroup
	workersDrained := false
	defer func() {
		reservedFirstOnce()
		releaseFirstOnce()
		if !workersDrained {
			drainCheckpointWaitGroup(t, &wg, checkpointTestWaitTimeout, "concurrent reservation contention workers")
		}
	}()
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer reservedFirstOnce()
		n, rerr := cp.reserveCapacity("exports/a.jsonl")
		if rerr != nil {
			commitErr = rerr
			return
		}
		reservedFirstOnce()
		<-releaseFirst
		commitErr = cp.completeReserved("exports/a.jsonl", n)
	}()
	go func() {
		defer wg.Done()
		defer releaseFirstOnce()
		<-reservedFirst
		_, contendErr = cp.reserveCapacity("exports/b.jsonl")
	}()
	awaitCheckpointWaitGroup(t, &wg, checkpointTestWaitTimeout, "concurrent reservation contention workers")
	workersDrained = true

	if commitErr != nil {
		t.Fatalf("winning worker commit failed: %v", commitErr)
	}
	if contendErr == nil || !strings.Contains(contendErr.Error(), "exceed maximum size") {
		t.Fatalf("contending worker err = %v, want exceed maximum size", contendErr)
	}
	_, entries := readCheckpointLedger(t, cpPath)
	if !slices.Equal(entries, []string{"exports/a.jsonl"}) {
		t.Errorf("committed entries = %q, want strictly [exports/a.jsonl]", entries)
	}

	// Part 2: End-to-end Run with MaxWorkers=2 and cap = header + 1 entry,
	// blocking inside readObject/Open so both workers contend concurrently:
	// strictly 1 object opens and the contending worker aborts with 0 rows
	// appended from the aborted object.
	e := newTestEnv(t)
	e.gcs.put("exports/a.jsonl", jsonl(spansLine(t, 2, "a", spanStart)))
	e.gcs.put("exports/b.jsonl", jsonl(spansLine(t, 2, "b", spanStart.Add(time.Minute))))

	runCP := filepath.Join(t.TempDir(), "run-contention.jsonl")
	if err := os.WriteFile(runCP, []byte(hdr), 0o600); err != nil {
		t.Fatal(err)
	}
	baseStore := newCountingStore(t, e, nil)
	store := &blockingOpenStore{
		inner: baseStore.inner,
		onOpen: func(ctx context.Context, _ string) {
			// Hold worker 1 inside readObject until worker 2 hits reserveCapacity
			// and cancels ctx via r.abort.
			<-ctx.Done()
		},
	}
	cfg := e.config()
	cfg.MaxWorkers = 2
	cfg.Store = store
	cfg.CheckpointFile = runCP
	runCtx, cancelRun := context.WithTimeout(context.Background(), checkpointTestWaitTimeout)
	defer cancelRun()
	_, runErr := Run(runCtx, cfg)
	if ctxErr := runCtx.Err(); ctxErr != nil {
		t.Fatalf("Run returned only after the %v test deadline (%v); reservation failure did not cancel the blocked worker (runErr=%v)", checkpointTestWaitTimeout, ctxErr, runErr)
	}
	if runErr == nil || !strings.Contains(runErr.Error(), "exceed maximum size") {
		t.Fatalf("Run contention err = %v, want exceed maximum size", runErr)
	}
	if got := store.openedCount(); got != 1 {
		t.Errorf("opened objects = %d, want strictly 1 (second worker must abort before Open)", got)
	}
	if got := e.bq.RowCount("otel_spans"); got != 0 {
		t.Errorf("otel_spans rows = %d, want 0 after contention abort", got)
	}
}

func TestCheckpointSequentialTwoObjectsExactCap(t *testing.T) {
	origLimit := checkpointMaxBytes
	t.Cleanup(func() { checkpointMaxBytes = origLimit })

	e := newTestEnv(t)
	e.gcs.put("exports/01.jsonl", jsonl(spansLine(t, 1, "a", spanStart)))
	e.gcs.put("exports/02.jsonl", jsonl(spansLine(t, 1, "b", spanStart.Add(time.Minute))))

	cpPath := filepath.Join(t.TempDir(), "seq-exact.jsonl")
	hdr := validScopeHeaderLine(t) + "\n"
	if err := os.WriteFile(cpPath, []byte(hdr), 0o600); err != nil {
		t.Fatal(err)
	}
	line1, err := checkpointEntryLine("exports/01.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	line2, err := checkpointEntryLine("exports/02.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	checkpointMaxBytes = int64(len(hdr)) + int64(len(line1)) + int64(len(line2))

	cfg := e.config()
	cfg.MaxWorkers = 1
	cfg.CheckpointFile = cpPath
	rep := mustRun(t, cfg)
	if rep.Objects != 2 || e.bq.RowCount("otel_spans") != 2 {
		t.Fatalf("objects=%d rows=%d, want 2 and 2", rep.Objects, e.bq.RowCount("otel_spans"))
	}
	_, entries := readCheckpointLedger(t, cpPath)
	if !slices.Equal(entries, []string{"exports/01.jsonl", "exports/02.jsonl"}) {
		t.Errorf("entries = %q, want [exports/01.jsonl exports/02.jsonl]", entries)
	}
}

func TestCheckpointMultiCommitExactFitReservation(t *testing.T) {
	origLimit := checkpointMaxBytes
	t.Cleanup(func() { checkpointMaxBytes = origLimit })

	scope := checkpointScope{
		Source:       testSource,
		Signal:       SignalAuto,
		Project:      testProject,
		Dataset:      testDataset,
		TracesTable:  DefaultTracesTable,
		LogsTable:    DefaultLogsTable,
		MetricsTable: DefaultMetricsTable,
	}
	cpPath := filepath.Join(t.TempDir(), "multi-exact.jsonl")
	hdr := validScopeHeaderLine(t) + "\n"
	if err := os.WriteFile(cpPath, []byte(hdr), 0o600); err != nil {
		t.Fatal(err)
	}

	names := []string{
		"exports/obj-01.jsonl",
		"exports/obj-02.jsonl",
		"exports/obj-03.jsonl",
		"exports/obj-04.jsonl",
		"exports/obj-final.jsonl",
	}
	totalCap := int64(len(hdr))
	for _, name := range names {
		line, err := checkpointEntryLine(name)
		if err != nil {
			t.Fatal(err)
		}
		totalCap += int64(len(line))
	}
	checkpointMaxBytes = totalCap

	cp, err := openCheckpoint(cpPath, scope, false, func() time.Time { return receiveTime })
	if err != nil {
		t.Fatalf("openCheckpoint: %v", err)
	}

	// Commit the first 4 objects concurrently via reserveCapacity + completeReserved.
	var wg sync.WaitGroup
	workersDrained := false
	defer func() {
		if !workersDrained {
			drainCheckpointWaitGroup(t, &wg, checkpointTestWaitTimeout, "multi-commit exact-fit workers")
		}
	}()
	errs := make([]error, 4)
	for i := range 4 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			n, rerr := cp.reserveCapacity(names[idx])
			if rerr != nil {
				errs[idx] = rerr
				return
			}
			errs[idx] = cp.completeReserved(names[idx], n)
		}(i)
	}
	awaitCheckpointWaitGroup(t, &wg, checkpointTestWaitTimeout, "multi-commit exact-fit workers")
	workersDrained = true
	for i, cerr := range errs {
		if cerr != nil {
			t.Fatalf("worker %d failed: %v", i, cerr)
		}
	}

	// Final object must fit the exact remaining cap (proving reservations were
	// neither leaked nor double-released).
	nFinal, err := cp.reserveCapacity(names[4])
	if err != nil {
		t.Fatalf("reserveCapacity(final) failed at exact remaining cap: %v", err)
	}
	if err := cp.completeReserved(names[4], nFinal); err != nil {
		t.Fatalf("completeReserved(final) failed: %v", err)
	}
	cp.mu.Lock()
	remReserved := cp.reservedBytes
	gotBytes := cp.fileBytes
	cp.mu.Unlock()
	if remReserved != 0 {
		t.Errorf("reservedBytes = %d after all commits, want 0", remReserved)
	}
	if gotBytes != totalCap {
		t.Errorf("fileBytes = %d, want exact cap %d", gotBytes, totalCap)
	}
	// One more object beyond exact cap must now fail reservation.
	if _, err := cp.reserveCapacity("exports/obj-over.jsonl"); err == nil || !strings.Contains(err.Error(), "exceed maximum size") {
		t.Errorf("reserveCapacity past exact cap err = %v, want exceed maximum size", err)
	}
}

func TestCheckpointStickyErrorShortCircuitsReserveCapacity(t *testing.T) {
	origFS := defaultCheckpointFS
	t.Cleanup(func() { defaultCheckpointFS = origFS })

	scope := checkpointScope{
		Source:       testSource,
		Signal:       SignalAuto,
		Project:      testProject,
		Dataset:      testDataset,
		TracesTable:  DefaultTracesTable,
		LogsTable:    DefaultLogsTable,
		MetricsTable: DefaultMetricsTable,
	}
	cpPath := filepath.Join(t.TempDir(), "sticky-reserve.jsonl")
	cp, err := openCheckpoint(cpPath, scope, false, func() time.Time { return receiveTime })
	if err != nil {
		t.Fatalf("openCheckpoint: %v", err)
	}

	defaultCheckpointFS.writeFile = func(*os.File, []byte) (int, error) {
		return 0, syscall.EIO
	}
	if err := cp.markCompleted("exports/a.jsonl"); !errors.Is(err, syscall.EIO) {
		t.Fatalf("markCompleted err = %v, want syscall.EIO", err)
	}

	// reserveCapacity must immediately return the sticky error without reserving bytes.
	n, err := cp.reserveCapacity("exports/next.jsonl")
	if err == nil || !strings.Contains(err.Error(), "previously failed") || !errors.Is(err, syscall.EIO) {
		t.Fatalf("reserveCapacity after sticky writeErr = (%d, %v), want sticky syscall.EIO", n, err)
	}
	if n != 0 {
		t.Errorf("reserved bytes = %d on sticky failure, want 0", n)
	}
}

func TestCheckpointConcurrentWorkers(t *testing.T) {
	e := newTestEnv(t)
	const nObjects = 16
	for i := range nObjects {
		name := fmt.Sprintf("exports/obj-%02d.jsonl", i)
		e.gcs.put(name, jsonl(spansLine(t, 1, fmt.Sprintf("s%02d", i), spanStart.Add(time.Duration(i)*time.Second))))
	}
	cpPath := filepath.Join(t.TempDir(), "concurrent.jsonl")
	cfg := e.config()
	cfg.MaxWorkers = 8
	cfg.CheckpointFile = cpPath
	rep := mustRun(t, cfg)
	if rep.Objects != nObjects || rep.FailureCount != 0 {
		t.Fatalf("objects=%d failures=%d, want %d and 0", rep.Objects, rep.FailureCount, nObjects)
	}

	// Re-run with same checkpoint: every object must be skipped.
	store2 := newCountingStore(t, e, nil)
	cfg.Store = store2
	rep2 := mustRun(t, cfg)
	if rep2.SkippedCheckpointed != nObjects || rep2.Objects != 0 {
		t.Fatalf("second run skipped=%d objects=%d, want %d and 0", rep2.SkippedCheckpointed, rep2.Objects, nObjects)
	}
	if len(store2.openedSorted()) != 0 {
		t.Errorf("expected 0 opened objects on second run, got %d", len(store2.openedSorted()))
	}
}

func TestCheckpointReportTextAndJSON(t *testing.T) {
	rep := &Report{
		Source:              testSource,
		Project:             testProject,
		Dataset:             testDataset,
		Objects:             1,
		SkippedCheckpointed: 2,
		Skipped:             3,
		Signals: []SignalReport{
			{Signal: SignalTraces, Table: DefaultTracesTable, Records: 1, Appended: 1},
		},
		Failures: []Failure{},
	}
	var textBuf bytes.Buffer
	if err := rep.WriteText(&textBuf); err != nil {
		t.Fatal(err)
	}
	wantLine := "objects  1 archives, 2 checkpointed skipped, 3 other objects skipped, 0 with failures\n"
	if !strings.Contains(textBuf.String(), wantLine) {
		t.Errorf("WriteText missing %q:\n%s", wantLine, textBuf.String())
	}

	var jsonBuf bytes.Buffer
	if err := rep.WriteJSON(&jsonBuf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(jsonBuf.String(), `"skipped_checkpointed": 2`) {
		t.Errorf("WriteJSON missing skipped_checkpointed:\n%s", jsonBuf.String())
	}
}

func TestLimitsAndSynthesizeInsertIDInBackfill(t *testing.T) {
	e := newTestEnv(t)

	// One span with a 100-byte attribute value and one with a 10-byte attribute value.
	td, spans := newSpans(2, "lim", spanStart)
	spans.At(0).Attributes().PutStr("k", strings.Repeat("x", 100))
	spans.At(1).Attributes().PutStr("k", "short")

	// One ID-less log record.
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "checkout")
	lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	lr.SetTimestamp(pcommon.NewTimestampFromTime(logTime))
	lr.Body().SetStr("no-id-log")

	e.gcs.put("exports/data.jsonl", jsonl(tracesJSON(t, td), logsJSON(t, ld)))

	limits := transform.DefaultLimits()
	limits.MaxValueBytes = 32
	synth := false

	cfg := e.config()
	cfg.Limits = &limits
	cfg.SynthesizeInsertID = &synth
	rep := mustRun(t, cfg)

	// Span 0 rejected by value_size limit; span 1 appended.
	if rep.Signals[0].Appended != 1 || rep.Signals[0].Rejected[string(transform.ReasonValueSize)] != 1 {
		t.Fatalf("traces signal report = %+v, want 1 appended and 1 value_size rejected", rep.Signals[0])
	}
	// Log record has NULL insert_id when SynthesizeInsertID is false.
	logRows := e.bq.Rows("otel_logs")
	if len(logRows) != 1 {
		t.Fatalf("otel_logs rows = %d, want 1", len(logRows))
	}
	if v, ok := logRows[0]["insert_id"]; ok && v != nil && v != "" {
		t.Errorf("insert_id = %#v, want nil/empty when SynthesizeInsertID=false", v)
	}
}

func testCheckpointScope() checkpointScope {
	return checkpointScope{
		Source:       testSource,
		Signal:       SignalAuto,
		Project:      testProject,
		Dataset:      testDataset,
		TracesTable:  DefaultTracesTable,
		LogsTable:    DefaultLogsTable,
		MetricsTable: DefaultMetricsTable,
	}
}

func makeLazySameFileModel() (sameFile func(os.FileInfo, os.FileInfo) bool, bumpGen func()) {
	type capturedID struct {
		info os.FileInfo
		gen  int
	}
	var captured []capturedID
	pathGen := 1
	resolveGen := func(fi os.FileInfo) int {
		for _, c := range captured {
			if c.info == fi {
				return c.gen
			}
		}
		captured = append(captured, capturedID{info: fi, gen: pathGen})
		return pathGen
	}
	return func(fi1, fi2 os.FileInfo) bool {
			return resolveGen(fi1) == resolveGen(fi2)
		}, func() {
			pathGen++
		}
}

func TestCheckpointSameFilePrimingAndPreOpenGuards(t *testing.T) {
	scope := testCheckpointScope()

	t.Run("load_lazy_samefile_priming_detects_replacement", func(t *testing.T) {
		origFS := defaultCheckpointFS
		t.Cleanup(func() { defaultCheckpointFS = origFS })

		dir := t.TempDir()
		cpPath := filepath.Join(dir, "lazy-load.jsonl")
		hdr := validScopeHeaderLine(t) + "\n"
		if err := os.WriteFile(cpPath, []byte(hdr), 0o600); err != nil {
			t.Fatal(err)
		}

		lazySame, bumpGen := makeLazySameFileModel()
		defaultCheckpointFS.sameFile = lazySame
		defaultCheckpointFS.openRead = func(name string) (*os.File, error) {
			repl := filepath.Join(dir, "replacement.jsonl")
			if err := os.WriteFile(repl, []byte(hdr), 0o600); err != nil {
				return nil, err
			}
			if err := os.Rename(repl, name); err != nil {
				return nil, err
			}
			bumpGen()
			return origFS.openRead(name)
		}

		_, err := openCheckpoint(cpPath, scope, true, func() time.Time { return receiveTime })
		if err == nil || !strings.Contains(err.Error(), "changed or is not a regular file") {
			t.Fatalf("openCheckpoint(lazy replace) err = %v, want changed or is not a regular file", err)
		}
	})

	t.Run("append_lazy_samefile_priming_detects_replacement", func(t *testing.T) {
		origFS := defaultCheckpointFS
		t.Cleanup(func() { defaultCheckpointFS = origFS })

		dir := t.TempDir()
		cpPath := filepath.Join(dir, "lazy-append.jsonl")
		hdr := validScopeHeaderLine(t) + "\n"
		if err := os.WriteFile(cpPath, []byte(hdr), 0o600); err != nil {
			t.Fatal(err)
		}
		cp, err := openCheckpoint(cpPath, scope, false, func() time.Time { return receiveTime })
		if err != nil {
			t.Fatalf("openCheckpoint: %v", err)
		}

		lazySame, bumpGen := makeLazySameFileModel()
		defaultCheckpointFS.sameFile = lazySame
		defaultCheckpointFS.openAppend = func(name string) (*os.File, error) {
			repl := filepath.Join(dir, "replacement.jsonl")
			if err := os.WriteFile(repl, []byte(hdr), 0o600); err != nil {
				return nil, err
			}
			if err := os.Rename(repl, name); err != nil {
				return nil, err
			}
			bumpGen()
			return origFS.openAppend(name)
		}

		err = cp.markCompleted("exports/a.jsonl")
		if err == nil || !strings.Contains(err.Error(), "changed or is not a regular file") {
			t.Fatalf("markCompleted(lazy replace) err = %v, want changed or is not a regular file", err)
		}
	})

	t.Run("verify_writable_lazy_samefile_priming_detects_replacement", func(t *testing.T) {
		origFS := defaultCheckpointFS
		t.Cleanup(func() { defaultCheckpointFS = origFS })

		dir := t.TempDir()
		cpPath := filepath.Join(dir, "lazy-verify.jsonl")
		hdr := validScopeHeaderLine(t) + "\n"
		if err := os.WriteFile(cpPath, []byte(hdr), 0o600); err != nil {
			t.Fatal(err)
		}
		info, err := os.Lstat(cpPath)
		if err != nil {
			t.Fatal(err)
		}

		lazySame, bumpGen := makeLazySameFileModel()
		defaultCheckpointFS.sameFile = lazySame
		defaultCheckpointFS.openAppend = func(name string) (*os.File, error) {
			repl := filepath.Join(dir, "replacement.jsonl")
			if err := os.WriteFile(repl, []byte(hdr), 0o600); err != nil {
				return nil, err
			}
			if err := os.Rename(repl, name); err != nil {
				return nil, err
			}
			bumpGen()
			return origFS.openAppend(name)
		}

		err = verifyCheckpointWritable(cpPath, info)
		if err == nil || !strings.Contains(err.Error(), "changed or is not a regular file") {
			t.Fatalf("verifyCheckpointWritable(lazy replace) err = %v, want changed or is not a regular file", err)
		}
	})

	t.Run("load_prime_failure_skips_open", func(t *testing.T) {
		origFS := defaultCheckpointFS
		t.Cleanup(func() { defaultCheckpointFS = origFS })

		cpPath := filepath.Join(t.TempDir(), "prime-fail-load.jsonl")
		if err := os.WriteFile(cpPath, []byte(validScopeHeaderLine(t)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		var openCalls atomic.Int32
		defaultCheckpointFS.sameFile = func(fi1, fi2 os.FileInfo) bool { return fi1 != fi2 }
		defaultCheckpointFS.openRead = func(name string) (*os.File, error) {
			openCalls.Add(1)
			return origFS.openRead(name)
		}

		_, err := openCheckpoint(cpPath, scope, true, func() time.Time { return receiveTime })
		if err == nil || !strings.Contains(err.Error(), "changed or is not a regular file") {
			t.Fatalf("openCheckpoint(prime fail) err = %v, want changed or is not a regular file", err)
		}
		if got := openCalls.Load(); got != 0 {
			t.Fatalf("openRead calls = %d, want 0 when pre-open priming fails", got)
		}
	})

	t.Run("append_prime_failure_skips_open", func(t *testing.T) {
		origFS := defaultCheckpointFS
		t.Cleanup(func() { defaultCheckpointFS = origFS })

		cpPath := filepath.Join(t.TempDir(), "prime-fail-append.jsonl")
		if err := os.WriteFile(cpPath, []byte(validScopeHeaderLine(t)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		cp, err := openCheckpoint(cpPath, scope, false, func() time.Time { return receiveTime })
		if err != nil {
			t.Fatalf("openCheckpoint: %v", err)
		}

		var openCalls atomic.Int32
		defaultCheckpointFS.sameFile = func(fi1, fi2 os.FileInfo) bool { return fi1 != fi2 }
		defaultCheckpointFS.openAppend = func(name string) (*os.File, error) {
			openCalls.Add(1)
			return origFS.openAppend(name)
		}

		err = cp.markCompleted("exports/a.jsonl")
		if err == nil || !strings.Contains(err.Error(), "changed or is not a regular file") {
			t.Fatalf("markCompleted(prime fail) err = %v, want changed or is not a regular file", err)
		}
		if got := openCalls.Load(); got != 0 {
			t.Fatalf("openAppend calls = %d, want 0 when pre-open priming fails", got)
		}
	})

	t.Run("verify_writable_prime_failure_skips_open", func(t *testing.T) {
		origFS := defaultCheckpointFS
		t.Cleanup(func() { defaultCheckpointFS = origFS })

		cpPath := filepath.Join(t.TempDir(), "prime-fail-verify.jsonl")
		if err := os.WriteFile(cpPath, []byte(validScopeHeaderLine(t)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		info, err := os.Lstat(cpPath)
		if err != nil {
			t.Fatal(err)
		}

		var openCalls atomic.Int32
		defaultCheckpointFS.sameFile = func(fi1, fi2 os.FileInfo) bool { return fi1 != fi2 }
		defaultCheckpointFS.openAppend = func(name string) (*os.File, error) {
			openCalls.Add(1)
			return origFS.openAppend(name)
		}

		err = verifyCheckpointWritable(cpPath, info)
		if err == nil || !strings.Contains(err.Error(), "changed or is not a regular file") {
			t.Fatalf("verifyCheckpointWritable(prime fail) err = %v, want changed or is not a regular file", err)
		}
		if got := openCalls.Load(); got != 0 {
			t.Fatalf("openAppend calls = %d, want 0 when pre-open priming fails", got)
		}
	})

	t.Run("load_pre_open_directory_and_oversized_skip_open", func(t *testing.T) {
		origFS := defaultCheckpointFS
		origLimit := checkpointMaxBytes
		t.Cleanup(func() {
			defaultCheckpointFS = origFS
			checkpointMaxBytes = origLimit
		})

		var openCalls atomic.Int32
		defaultCheckpointFS.openRead = func(name string) (*os.File, error) {
			openCalls.Add(1)
			return origFS.openRead(name)
		}

		_, err := openCheckpoint(t.TempDir(), scope, true, func() time.Time { return receiveTime })
		if err == nil || !strings.Contains(err.Error(), "is a directory") {
			t.Fatalf("openCheckpoint(dir) err = %v, want is a directory", err)
		}
		if got := openCalls.Load(); got != 0 {
			t.Fatalf("openRead calls on dir = %d, want 0", got)
		}

		overPath := filepath.Join(t.TempDir(), "oversized.jsonl")
		hdr := validScopeHeaderLine(t) + "\n"
		if err := os.WriteFile(overPath, []byte(hdr), 0o600); err != nil {
			t.Fatal(err)
		}
		checkpointMaxBytes = int64(len(hdr)) - 1
		_, err = openCheckpoint(overPath, scope, true, func() time.Time { return receiveTime })
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum of") {
			t.Fatalf("openCheckpoint(oversized) err = %v, want exceeds maximum of", err)
		}
		if got := openCalls.Load(); got != 0 {
			t.Fatalf("openRead calls on oversized = %d, want 0", got)
		}
	})

	t.Run("append_pre_open_non_regular_and_oversized_skip_open", func(t *testing.T) {
		origFS := defaultCheckpointFS
		origLimit := checkpointMaxBytes
		t.Cleanup(func() {
			defaultCheckpointFS = origFS
			checkpointMaxBytes = origLimit
		})

		dir := t.TempDir()
		cpPath := filepath.Join(dir, "append-preopen.jsonl")
		hdr := validScopeHeaderLine(t) + "\n"
		if err := os.WriteFile(cpPath, []byte(hdr), 0o600); err != nil {
			t.Fatal(err)
		}
		entryLine, err := checkpointEntryLine("exports/a.jsonl")
		if err != nil {
			t.Fatal(err)
		}
		checkpointMaxBytes = int64(len(hdr)) + int64(len(entryLine))

		cp, err := openCheckpoint(cpPath, scope, false, func() time.Time { return receiveTime })
		if err != nil {
			t.Fatalf("openCheckpoint: %v", err)
		}

		var openCalls atomic.Int32
		defaultCheckpointFS.openAppend = func(name string) (*os.File, error) {
			openCalls.Add(1)
			return origFS.openAppend(name)
		}

		// Grow the file on disk past cap while cp.fileBytes still thinks it fits.
		if err := os.WriteFile(cpPath, append([]byte(hdr), ' '), 0o600); err != nil {
			t.Fatal(err)
		}
		err = cp.markCompleted("exports/a.jsonl")
		if err == nil || !strings.Contains(err.Error(), "would exceed maximum size") {
			t.Fatalf("markCompleted(disk oversized) err = %v, want would exceed maximum size", err)
		}
		if got := openCalls.Load(); got != 0 {
			t.Fatalf("openAppend calls on oversized = %d, want 0", got)
		}

		// Replace the path with a directory before append.
		if err := os.Remove(cpPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(cpPath, 0o700); err != nil {
			t.Fatal(err)
		}
		err = cp.markCompleted("exports/a.jsonl")
		if err == nil || !strings.Contains(err.Error(), "is not a regular file") {
			t.Fatalf("markCompleted(dir) err = %v, want is not a regular file", err)
		}
		if got := openCalls.Load(); got != 0 {
			t.Fatalf("openAppend calls on dir = %d, want 0", got)
		}
	})

	t.Run("load_rejects_non_regular_opened_descriptor", func(t *testing.T) {
		origFS := defaultCheckpointFS
		t.Cleanup(func() { defaultCheckpointFS = origFS })

		cpPath := filepath.Join(t.TempDir(), "pipe-load.jsonl")
		if err := os.WriteFile(cpPath, []byte(validScopeHeaderLine(t)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := pw.Close(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = pr.Close() })

		defaultCheckpointFS.sameFile = func(os.FileInfo, os.FileInfo) bool { return true }
		defaultCheckpointFS.openRead = func(string) (*os.File, error) { return pr, nil }

		_, err = openCheckpoint(cpPath, scope, true, func() time.Time { return receiveTime })
		if err == nil || !strings.Contains(err.Error(), "changed or is not a regular file") {
			t.Fatalf("openCheckpoint(pipe fd) err = %v, want changed or is not a regular file", err)
		}
	})

	t.Run("load_rejects_in_read_growth_after_fstat", func(t *testing.T) {
		origFS := defaultCheckpointFS
		origLimit := checkpointMaxBytes
		t.Cleanup(func() {
			defaultCheckpointFS = origFS
			checkpointMaxBytes = origLimit
		})

		cpPath := filepath.Join(t.TempDir(), "late-grow.jsonl")
		hdr := validScopeHeaderLine(t) + "\n"
		if err := os.WriteFile(cpPath, []byte(hdr), 0o600); err != nil {
			t.Fatal(err)
		}
		entryLine, err := checkpointEntryLine("exports/a.jsonl")
		if err != nil {
			t.Fatal(err)
		}
		checkpointMaxBytes = int64(len(hdr)) + int64(len(entryLine))

		var grew atomic.Bool
		var appendErr error
		defaultCheckpointFS.sameFile = func(fi1, fi2 os.FileInfo) bool {
			if fi1 != fi2 && grew.CompareAndSwap(false, true) {
				wf, oerr := os.OpenFile(cpPath, os.O_WRONLY|os.O_APPEND, 0)
				if oerr != nil {
					appendErr = oerr
				} else {
					_, werr := wf.Write(append(bytes.Clone(entryLine), entryLine...))
					cerr := wf.Close()
					if werr != nil {
						appendErr = werr
					} else if cerr != nil {
						appendErr = cerr
					}
				}
			}
			return origFS.sameFile(fi1, fi2)
		}

		_, err = openCheckpoint(cpPath, scope, true, func() time.Time { return receiveTime })
		if appendErr != nil {
			t.Fatalf("appending after f.Stat(): %v", appendErr)
		}
		if !grew.Load() {
			t.Fatal("expected post-f.Stat() sameFile hook to fire")
		}
		if err == nil || !strings.Contains(err.Error(), "exceeds maximum size of") {
			t.Fatalf("openCheckpoint(in-read growth) err = %v, want exceeds maximum size of", err)
		}
	})

	t.Run("rollback_rejects_replaced_file_before_truncate", func(t *testing.T) {
		origFS := defaultCheckpointFS
		t.Cleanup(func() { defaultCheckpointFS = origFS })

		dir := t.TempDir()
		cpPath := filepath.Join(dir, "rollback-swap.jsonl")
		hdr := validScopeHeaderLine(t) + "\n"
		if err := os.WriteFile(cpPath, []byte(hdr), 0o600); err != nil {
			t.Fatal(err)
		}
		cp, err := openCheckpoint(cpPath, scope, false, func() time.Time { return receiveTime })
		if err != nil {
			t.Fatalf("openCheckpoint: %v", err)
		}

		const replacementContent = "replacement-sentinel\n"
		var swapped atomic.Bool
		var truncateCalls atomic.Int32
		defaultCheckpointFS.writeFile = func(f *os.File, p []byte) (int, error) {
			if _, werr := f.Write(p[:1]); werr != nil {
				return 0, werr
			}
			return 1, errors.New("injected partial append")
		}
		defaultCheckpointFS.openWrite = func(name string) (*os.File, error) {
			if swapped.CompareAndSwap(false, true) {
				tmpPath := filepath.Join(dir, "replacement.jsonl")
				if werr := os.WriteFile(tmpPath, []byte(replacementContent), 0o600); werr != nil {
					return nil, werr
				}
				if rerr := os.Rename(tmpPath, name); rerr != nil {
					return nil, rerr
				}
			}
			return origFS.openWrite(name)
		}
		defaultCheckpointFS.truncateFile = func(f *os.File, size int64) error {
			truncateCalls.Add(1)
			return origFS.truncateFile(f, size)
		}

		err = cp.markCompleted("exports/a.jsonl")
		if !swapped.Load() {
			t.Fatal("expected rollback openWrite hook to replace checkpoint path")
		}
		if err == nil || !strings.Contains(err.Error(), "changed before partial-append rollback") {
			t.Fatalf("markCompleted(rollback swap) err = %v, want changed before partial-append rollback", err)
		}
		if got := truncateCalls.Load(); got != 0 {
			t.Fatalf("truncateFile called %d times on replaced file, want 0", got)
		}
		gotBytes, rerr := os.ReadFile(cpPath)
		if rerr != nil {
			t.Fatalf("reading replacement checkpoint: %v", rerr)
		}
		if string(gotBytes) != replacementContent {
			t.Fatalf("replacement content = %q, want %q", string(gotBytes), replacementContent)
		}
	})

	t.Run("load_real_samefile_detects_on_disk_replacement", func(t *testing.T) {
		origFS := defaultCheckpointFS
		t.Cleanup(func() { defaultCheckpointFS = origFS })

		dir := t.TempDir()
		cpPath := filepath.Join(dir, "real-swap-load.jsonl")
		hdr := validScopeHeaderLine(t) + "\n"
		if err := os.WriteFile(cpPath, []byte(hdr), 0o600); err != nil {
			t.Fatal(err)
		}

		// Keep defaultCheckpointFS.sameFile as real os.SameFile. Rename the
		// original file aside (retaining its inode/file index so the OS cannot
		// reuse it) and create a distinct regular file at cpPath before open.
		var swapped atomic.Bool
		defaultCheckpointFS.openRead = func(name string) (*os.File, error) {
			if swapped.CompareAndSwap(false, true) {
				kept := filepath.Join(dir, "original-kept.jsonl")
				if err := os.Rename(name, kept); err != nil {
					return nil, err
				}
				if err := os.WriteFile(name, []byte(hdr), 0o600); err != nil {
					return nil, err
				}
			}
			return origFS.openRead(name)
		}

		_, err := openCheckpoint(cpPath, scope, true, func() time.Time { return receiveTime })
		if !swapped.Load() {
			t.Fatal("expected openRead hook to replace checkpoint path")
		}
		if err == nil || !strings.Contains(err.Error(), "changed or is not a regular file") {
			t.Fatalf("openCheckpoint(real swap) err = %v, want changed or is not a regular file", err)
		}
	})

	t.Run("append_real_samefile_detects_on_disk_replacement", func(t *testing.T) {
		origFS := defaultCheckpointFS
		t.Cleanup(func() { defaultCheckpointFS = origFS })

		dir := t.TempDir()
		cpPath := filepath.Join(dir, "real-swap-append.jsonl")
		hdr := validScopeHeaderLine(t) + "\n"
		if err := os.WriteFile(cpPath, []byte(hdr), 0o600); err != nil {
			t.Fatal(err)
		}
		cp, err := openCheckpoint(cpPath, scope, false, func() time.Time { return receiveTime })
		if err != nil {
			t.Fatalf("openCheckpoint: %v", err)
		}

		const replacementContent = "replacement-must-stay-intact\n"
		var swapped atomic.Bool
		defaultCheckpointFS.openAppend = func(name string) (*os.File, error) {
			if swapped.CompareAndSwap(false, true) {
				kept := filepath.Join(dir, "original-append-kept.jsonl")
				if err := os.Rename(name, kept); err != nil {
					return nil, err
				}
				if err := os.WriteFile(name, []byte(replacementContent), 0o600); err != nil {
					return nil, err
				}
			}
			return origFS.openAppend(name)
		}

		err = cp.markCompleted("exports/a.jsonl")
		if !swapped.Load() {
			t.Fatal("expected openAppend hook to replace checkpoint path")
		}
		if err == nil || !strings.Contains(err.Error(), "changed or is not a regular file") {
			t.Fatalf("markCompleted(real swap) err = %v, want changed or is not a regular file", err)
		}
		gotBytes, rerr := os.ReadFile(cpPath)
		if rerr != nil {
			t.Fatalf("reading replacement checkpoint: %v", rerr)
		}
		if string(gotBytes) != replacementContent {
			t.Fatalf("replacement content = %q, want %q", string(gotBytes), replacementContent)
		}
	})

	t.Run("verify_writable_real_samefile_detects_on_disk_replacement", func(t *testing.T) {
		origFS := defaultCheckpointFS
		t.Cleanup(func() { defaultCheckpointFS = origFS })

		dir := t.TempDir()
		cpPath := filepath.Join(dir, "real-swap-verify.jsonl")
		hdr := validScopeHeaderLine(t) + "\n"
		if err := os.WriteFile(cpPath, []byte(hdr), 0o600); err != nil {
			t.Fatal(err)
		}
		info, err := os.Lstat(cpPath)
		if err != nil {
			t.Fatal(err)
		}

		// Keep defaultCheckpointFS.sameFile as real os.SameFile. Rename the
		// original file aside (retaining its inode/file index so the OS cannot
		// reuse it) and create a distinct regular file at cpPath before open.
		const replacementContent = "replacement-verify-must-stay-intact\n"
		var swapped atomic.Bool
		defaultCheckpointFS.openAppend = func(name string) (*os.File, error) {
			if swapped.CompareAndSwap(false, true) {
				kept := filepath.Join(dir, "original-verify-kept.jsonl")
				if err := os.Rename(name, kept); err != nil {
					return nil, err
				}
				if err := os.WriteFile(name, []byte(replacementContent), 0o600); err != nil {
					return nil, err
				}
			}
			return origFS.openAppend(name)
		}

		err = verifyCheckpointWritable(cpPath, info)
		if !swapped.Load() {
			t.Fatal("expected openAppend hook to replace checkpoint path")
		}
		if err == nil || !strings.Contains(err.Error(), "changed or is not a regular file") {
			t.Fatalf("verifyCheckpointWritable(real swap) err = %v, want changed or is not a regular file", err)
		}
		gotBytes, rerr := os.ReadFile(cpPath)
		if rerr != nil {
			t.Fatalf("reading replacement checkpoint: %v", rerr)
		}
		if string(gotBytes) != replacementContent {
			t.Fatalf("replacement content = %q, want %q", string(gotBytes), replacementContent)
		}
	})
}
