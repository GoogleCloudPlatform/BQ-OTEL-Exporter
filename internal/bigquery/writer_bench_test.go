// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigquery

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"cloud.google.com/go/bigquery/storage/managedwriter"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/descriptorpb"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
)

var writerBenchClosedReady = func() <-chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}()

type writerBenchSyncResult struct{}

func (writerBenchSyncResult) Ready() <-chan struct{}                   { return writerBenchClosedReady }
func (writerBenchSyncResult) GetResult(context.Context) (int64, error) { return 0, nil }
func (writerBenchSyncResult) FullResponse(context.Context) (*storagepb.AppendRowsResponse, error) {
	return nil, nil
}

type writerBenchSyncStream struct{}

func (writerBenchSyncStream) AppendRows(context.Context, [][]byte, ...managedwriter.AppendOption) (appendResult, error) {
	return writerBenchSyncResult{}, nil
}

func (writerBenchSyncStream) Close() error { return nil }

// writerBenchAsyncResult starts unready and completes asynchronously when the
// owning stream's responder closes ready, exercising Writer.Append's async
// ready-first harvesting and multiplexed drain path without sleep jitter.
type writerBenchAsyncResult struct {
	ready chan struct{}
}

func (r *writerBenchAsyncResult) Ready() <-chan struct{} { return r.ready }

func (r *writerBenchAsyncResult) GetResult(ctx context.Context) (int64, error) {
	select {
	case <-r.ready:
		return 0, nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (r *writerBenchAsyncResult) FullResponse(context.Context) (*storagepb.AppendRowsResponse, error) {
	return nil, nil
}

// writerBenchAsyncStream uses an RWMutex so concurrent AppendRows callers hold
// a shared read lock instead of serializing on the fake stream's mutex, while
// Close takes the exclusive write lock before closing ackCh.
type writerBenchAsyncStream struct {
	mu     sync.RWMutex
	closed bool
	ackCh  chan chan struct{}
	wg     sync.WaitGroup
}

func newWriterBenchAsyncStream() *writerBenchAsyncStream {
	s := &writerBenchAsyncStream{
		ackCh: make(chan chan struct{}, 256),
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for ch := range s.ackCh {
			close(ch)
		}
	}()
	return s
}

func (s *writerBenchAsyncStream) AppendRows(ctx context.Context, _ [][]byte, _ ...managedwriter.AppendOption) (appendResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ch := make(chan struct{})
	s.mu.RLock()
	if s.closed {
		s.mu.RUnlock()
		return nil, errWriterClosed
	}
	s.ackCh <- ch
	s.mu.RUnlock()
	return &writerBenchAsyncResult{ready: ch}, nil
}

func (s *writerBenchAsyncStream) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.ackCh)
	s.mu.Unlock()
	s.wg.Wait()
	return nil
}

func benchmarkSpansDescriptor(tb testing.TB) *descriptorpb.DescriptorProto {
	tb.Helper()
	enc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		tb.Fatalf("protoenc.New(SpansTableSchema): %v", err)
	}
	desc := enc.Descriptor()
	if proto.Size(desc) == 0 {
		tb.Fatal("expected non-empty SpansTableSchema DescriptorProto")
	}
	return desc
}

func makeBenchSerializedRows(count, rowBytes int) [][]byte {
	rows := make([][]byte, count)
	for i := range rows {
		rows[i] = bytes.Repeat([]byte{byte('a' + (i % 26))}, rowBytes)
	}
	return rows
}

type writerBenchCase struct {
	name               string
	rowCount           int
	rowBytes           int
	maxRequestBytes    int
	maxInflightReqs    int
	wantMinSubReqs     int
	wantMaxSubReqs     int  // 0 means no upper bound
	wantExceedInflight bool // require split count > effective MaxInflightRequests
}

func writerBenchCases() []writerBenchCase {
	return []writerBenchCase{
		{
			name:            "single_subreq",
			rowCount:        4,
			rowBytes:        512,
			maxRequestBytes: 64 * 1024,
			maxInflightReqs: 8,
			wantMinSubReqs:  1,
			wantMaxSubReqs:  1,
		},
		{
			name:               "multi_subreq",
			rowCount:           32,
			rowBytes:           1024,
			maxRequestBytes:    8 * 1024,
			maxInflightReqs:    4,
			wantMinSubReqs:     2,
			wantExceedInflight: true,
		},
	}
}

func newBenchmarkWriter(
	desc *descriptorpb.DescriptorProto,
	poolSize, maxRequestBytes, maxInflightReqs int,
	async bool,
) (*Writer, *atomic.Int64) {
	var opened atomic.Int64
	w := NewWriter(context.Background(), nil, WriterOptions{
		Project:             "bench-project",
		Dataset:             "otel",
		Table:               "otel_spans",
		Signal:              "traces",
		Descriptor:          desc,
		MaxRequestBytes:     maxRequestBytes,
		MaxInflightRequests: maxInflightReqs,
		MaxInflightBytes:    64 * 1024 * 1024,
		StreamPoolSize:      poolSize,
		TraceID:             "bq-otel-bench",
	})
	w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
		opened.Add(1)
		if async {
			return newWriterBenchAsyncStream(), nil
		}
		return writerBenchSyncStream{}, nil
	}
	return w, &opened
}

// warmBenchmarkWriter opens every stream slot before measurement begins so
// benchmark timings isolate steady-state Writer.Append overhead.
func warmBenchmarkWriter(tb testing.TB, w *Writer, poolSize int, warmRows [][]byte, opened *atomic.Int64) {
	tb.Helper()
	ctx := context.Background()
	wantSlots := max(1, poolSize)
	for range wantSlots {
		out := w.Append(ctx, warmRows)
		if out.Err != nil || out.AcknowledgedRows != len(warmRows) {
			tb.Fatalf("warm-up Append outcome = %+v, want %d acked rows and nil err", out, len(warmRows))
		}
	}
	if got := opened.Load(); got != int64(wantSlots) {
		tb.Fatalf("warm-up opened %d streams, want %d", got, wantSlots)
	}
}

// runBenchmarkWriterAppend executes the timed Writer.Append loop for
// BenchmarkWriterAppend and returns the first failure message, if any, after
// stopping the timer and verifying no extra streams were opened during steady
// state.
func runBenchmarkWriterAppend(
	ctx context.Context,
	b *testing.B,
	w *Writer,
	opened *atomic.Int64,
	poolSize int,
	rows [][]byte,
	parallel bool,
) string {
	var firstErr string
	b.ReportAllocs()
	b.ResetTimer()
	if parallel {
		var errOnce sync.Once
		b.RunParallel(func(pb *testing.PB) {
			for pb.Next() {
				out := w.Append(ctx, rows)
				if out.Err != nil || out.AcknowledgedRows != len(rows) {
					errOnce.Do(func() {
						firstErr = fmt.Sprintf("Append outcome = %+v, want %d acked rows and nil err", out, len(rows))
					})
					// Drain pb.Next() so testing.(*B).RunParallel does not
					// abort with "body exited without pb.Next() == false"
					// before the main goroutine reports firstErr.
					for pb.Next() {
					}
					return
				}
			}
		})
	} else {
		for i := 0; i < b.N; i++ {
			out := w.Append(ctx, rows)
			if out.Err != nil || out.AcknowledgedRows != len(rows) {
				firstErr = fmt.Sprintf("Append outcome = %+v, want %d acked rows and nil err", out, len(rows))
				break
			}
		}
	}
	b.StopTimer()
	if firstErr != "" {
		return firstErr
	}
	wantOpened := int64(max(1, poolSize))
	if got := opened.Load(); got != wantOpened {
		return fmt.Sprintf("total opened streams = %d, want %d", got, wantOpened)
	}
	return ""
}

// BenchmarkWriterAppend establishes a steady-state baseline for Writer.Append
// across stream_pool_size=1 and 4, single- and multi-subrequest batches, sync
// and async result delivery, and serial vs concurrent callers using the real
// SpansTableSchema protobuf descriptor.
func BenchmarkWriterAppend(b *testing.B) {
	desc := benchmarkSpansDescriptor(b)
	warmRows := makeBenchSerializedRows(1, 128)
	ctx := context.Background()

	for _, poolSize := range []int{1, 4} {
		for _, bc := range writerBenchCases() {
			rows := makeBenchSerializedRows(bc.rowCount, bc.rowBytes)
			for _, async := range []bool{false, true} {
				ackLabel := "sync"
				if async {
					ackLabel = "async"
				}
				for _, parallel := range []bool{false, true} {
					modeLabel := "serial"
					if parallel {
						modeLabel = "parallel"
					}
					subName := fmt.Sprintf("pool=%d/batch=%s/ack=%s/mode=%s", poolSize, bc.name, ackLabel, modeLabel)
					b.Run(subName, func(b *testing.B) {
						w, opened := newBenchmarkWriter(desc, poolSize, bc.maxRequestBytes, bc.maxInflightReqs, async)
						b.Cleanup(func() { closeManagedWriterBounded(b, w) })
						warmBenchmarkWriter(b, w, poolSize, warmRows, opened)

						if errMsg := runBenchmarkWriterAppend(ctx, b, w, opened, poolSize, rows, parallel); errMsg != "" {
							b.Fatal(errMsg)
						}
						closeManagedWriterRequired(b, w, "Writer.CloseContext()")
					})
				}
			}
		}
	}
}

type writerBenchToggleFailStream struct {
	fail        *atomic.Bool
	failedCalls *atomic.Int64
	err         error
}

func (s writerBenchToggleFailStream) AppendRows(context.Context, [][]byte, ...managedwriter.AppendOption) (appendResult, error) {
	if s.fail.Load() {
		s.failedCalls.Add(1)
		return nil, s.err
	}
	return writerBenchSyncResult{}, nil
}

func (writerBenchToggleFailStream) Close() error { return nil }

const (
	writerBenchGOMAXPROCSHelperEnv        = "BQ_OTEL_WRITER_BENCH_GOMAXPROCS_HELPER"
	writerBenchGOMAXPROCSHelperArgPrefix  = "bq-otel-writer-bench-helper-case="
	writerBenchGOMAXPROCSHelperAckPrefix  = "BQ_OTEL_WRITER_BENCH_GOMAXPROCS_HELPER_OK "
	writerBenchGOMAXPROCSHelperSkipPrefix = "BQ_OTEL_WRITER_BENCH_GOMAXPROCS_HELPER_SKIP "
	writerBenchHelperTimeout              = 30 * time.Second
	writerBenchHelperWaitDelay            = 2 * time.Second
	writerBenchGOMAXPROCSObserverInterval = 2 * time.Millisecond

	writerBenchHelperCaseClosedWriter     = "closed_writer"
	writerBenchHelperCaseStreamErrorDrain = "stream_error_drain"
)

// writerBenchActiveParentRuns tracks active in-process TestRunBenchmarkWriterAppend
// invocations so the GOMAXPROCS-mutating helper cases refuse to run inside the
// parent test process.
var writerBenchActiveParentRuns atomic.Int64

type writerBenchHelperResult struct {
	pid               int
	initialGOMAXPROCS int
	activeGOMAXPROCS  int
	skipped           bool
	skipReason        string
}

func writerBenchHelperCaseFromOptIn(envVal string, args []string) (string, bool) {
	if envVal != "1" {
		return "", false
	}
	for _, arg := range args {
		if mode, ok := strings.CutPrefix(arg, writerBenchGOMAXPROCSHelperArgPrefix); ok && mode != "" {
			return mode, true
		}
	}
	return "", false
}

func validateWriterBenchHelperPID(markerPID, childPID, parentPID int) error {
	if childPID <= 0 {
		return fmt.Errorf("missing valid child pid=%d", childPID)
	}
	if markerPID <= 0 || markerPID == parentPID || markerPID != childPID {
		return fmt.Errorf("reported pid=%d, want child pid=%d (parent pid=%d)", markerPID, childPID, parentPID)
	}
	return nil
}

// writerBenchSubprocessEnv returns a copy of base with any existing GOMAXPROCS
// or helper-control entries removed (case-insensitively for Windows
// compatibility) and extra entries appended.
func writerBenchSubprocessEnv(base []string, extra ...string) []string {
	out := make([]string, 0, len(base)+len(extra))
	for _, kv := range base {
		key, _, _ := strings.Cut(kv, "=")
		if strings.EqualFold(key, "GOMAXPROCS") ||
			strings.EqualFold(key, writerBenchGOMAXPROCSHelperEnv) {
			continue
		}
		out = append(out, kv)
	}
	return append(out, extra...)
}

func parseWriterBenchHelperMarker(rest string) (mode string, pid, initialProcs, activeProcs int, tail string, err error) {
	parts := strings.SplitN(strings.TrimSpace(rest), " ", 5)
	if len(parts) < 4 {
		return "", 0, 0, 0, "", fmt.Errorf("expected at least 4 fields, got %d", len(parts))
	}
	var ok bool
	mode, ok = strings.CutPrefix(parts[0], "mode=")
	if !ok || mode == "" {
		return "", 0, 0, 0, "", fmt.Errorf("missing mode= in %q", parts[0])
	}
	pidStr, ok := strings.CutPrefix(parts[1], "pid=")
	if !ok {
		return "", 0, 0, 0, "", fmt.Errorf("missing pid= in %q", parts[1])
	}
	pid, err = strconv.Atoi(pidStr)
	if err != nil {
		return "", 0, 0, 0, "", fmt.Errorf("invalid pid in %q: %w", parts[1], err)
	}
	initStr, ok := strings.CutPrefix(parts[2], "initial_gomaxprocs=")
	if !ok {
		return "", 0, 0, 0, "", fmt.Errorf("missing initial_gomaxprocs= in %q", parts[2])
	}
	initialProcs, err = strconv.Atoi(initStr)
	if err != nil {
		return "", 0, 0, 0, "", fmt.Errorf("invalid initial_gomaxprocs in %q: %w", parts[2], err)
	}
	activeStr, ok := strings.CutPrefix(parts[3], "gomaxprocs=")
	if !ok {
		return "", 0, 0, 0, "", fmt.Errorf("missing gomaxprocs= in %q", parts[3])
	}
	activeProcs, err = strconv.Atoi(activeStr)
	if err != nil {
		return "", 0, 0, 0, "", fmt.Errorf("invalid gomaxprocs in %q: %w", parts[3], err)
	}
	if len(parts) == 5 {
		tail = parts[4]
	}
	return mode, pid, initialProcs, activeProcs, tail, nil
}

func runWriterBenchGOMAXPROCSHelperSubprocess(
	t *testing.T,
	exe string,
	mode string,
	validChildProcs func(int) bool,
) writerBenchHelperResult {
	t.Helper()

	subCtx, cancel := context.WithTimeout(t.Context(), writerBenchHelperTimeout)
	defer cancel()

	cmd := exec.CommandContext(
		subCtx,
		exe,
		"-test.v",
		"-test.run=^TestRunBenchmarkWriterAppendHelperProcess$",
		"--",
		writerBenchGOMAXPROCSHelperArgPrefix+mode,
	)
	cmd.WaitDelay = writerBenchHelperWaitDelay
	cmd.Env = writerBenchSubprocessEnv(os.Environ(), writerBenchGOMAXPROCSHelperEnv+"=1")

	out, err := cmd.CombinedOutput()
	if err != nil {
		if ctxErr := subCtx.Err(); ctxErr != nil {
			t.Fatalf("helper subprocess %q timed out or was canceled (%v; err=%v):\n%s",
				mode, ctxErr, err, out)
		}
		if errors.Is(err, exec.ErrWaitDelay) {
			t.Fatalf("helper subprocess %q held stdout/stderr pipes open past WaitDelay (%v):\n%s",
				mode, err, out)
		}
		t.Fatalf("helper subprocess %q failed (%v):\n%s", mode, err, out)
	}

	var (
		markerCount int
		res         writerBenchHelperResult
	)
	for _, rawLine := range strings.Split(string(out), "\n") {
		line := strings.TrimSpace(rawLine)
		switch {
		case strings.HasPrefix(line, writerBenchGOMAXPROCSHelperAckPrefix):
			rest := strings.TrimPrefix(line, writerBenchGOMAXPROCSHelperAckPrefix)
			gotMode, pid, initProcs, activeProcs, tail, perr := parseWriterBenchHelperMarker(rest)
			if perr != nil || tail != "" {
				t.Fatalf("malformed helper ack marker %q (err=%v, tail=%q):\n%s", line, perr, tail, out)
			}
			if gotMode != mode {
				t.Fatalf("helper ack mode = %q, want %q:\n%s", gotMode, mode, out)
			}
			markerCount++
			res = writerBenchHelperResult{
				pid:               pid,
				initialGOMAXPROCS: initProcs,
				activeGOMAXPROCS:  activeProcs,
			}
		case strings.HasPrefix(line, writerBenchGOMAXPROCSHelperSkipPrefix):
			rest := strings.TrimPrefix(line, writerBenchGOMAXPROCSHelperSkipPrefix)
			gotMode, pid, initProcs, activeProcs, tail, perr := parseWriterBenchHelperMarker(rest)
			reason, hasReason := strings.CutPrefix(tail, "reason=")
			if perr != nil || !hasReason || reason == "" {
				t.Fatalf("malformed helper skip marker %q (err=%v, tail=%q):\n%s", line, perr, tail, out)
			}
			if gotMode != mode {
				t.Fatalf("helper skip mode = %q, want %q:\n%s", gotMode, mode, out)
			}
			markerCount++
			res = writerBenchHelperResult{
				pid:               pid,
				initialGOMAXPROCS: initProcs,
				activeGOMAXPROCS:  activeProcs,
				skipped:           true,
				skipReason:        reason,
			}
		}
	}

	if markerCount != 1 {
		t.Fatalf("helper subprocess %q emitted %d completion markers, want 1:\n%s", mode, markerCount, out)
	}
	var childPID int
	if cmd.Process != nil {
		childPID = cmd.Process.Pid
	}
	if err := validateWriterBenchHelperPID(res.pid, childPID, os.Getpid()); err != nil {
		t.Fatalf("helper subprocess %q %v:\n%s", mode, err, out)
	}
	if !validChildProcs(res.activeGOMAXPROCS) {
		t.Fatalf("helper subprocess %q ran with GOMAXPROCS=%d, unexpected for mode:\n%s",
			mode, res.activeGOMAXPROCS, out)
	}
	return res
}

func runWriterBenchHelperProcessIfSelected(t *testing.T, envVal string, args []string) bool {
	t.Helper()
	mode, ok := writerBenchHelperCaseFromOptIn(envVal, args)
	if !ok {
		return false
	}
	runWriterBenchGOMAXPROCSHelperCase(t, mode)
	return true
}

// TestRunBenchmarkWriterAppendHelperProcess executes the GOMAXPROCS-shaping
// BenchmarkWriterAppend runner assertions in an isolated child process so the
// parent package test binary never mutates process-wide GOMAXPROCS.
func TestRunBenchmarkWriterAppendHelperProcess(t *testing.T) {
	runWriterBenchHelperProcessIfSelected(t, os.Getenv(writerBenchGOMAXPROCSHelperEnv), flag.Args())
}

func runWriterBenchGOMAXPROCSHelperCase(t *testing.T, mode string) {
	t.Helper()
	if writerBenchActiveParentRuns.Load() > 0 {
		t.Fatalf("helper case %q must run in an isolated subprocess, not inside parent TestRunBenchmarkWriterAppend (pid=%d)",
			mode, os.Getpid())
	}

	initialProcs := runtime.GOMAXPROCS(0)
	desc := benchmarkSpansDescriptor(t)
	bc := writerBenchCases()[0]
	rows := makeBenchSerializedRows(bc.rowCount, bc.rowBytes)
	warmRows := makeBenchSerializedRows(1, 128)
	ctx := context.Background()

	switch mode {
	case writerBenchHelperCaseClosedWriter:
		// Pin GOMAXPROCS=1 inside this isolated helper subprocess so
		// RunParallel spawns 1 worker for b.N=1; returning after the first
		// failed Append without draining pb.Next() leaves n == b.N (<= b.N) and
		// triggers RunParallel's early-exit abort.
		prevProcs := runtime.GOMAXPROCS(1)
		t.Cleanup(func() { runtime.GOMAXPROCS(prevProcs) })
		activeProcs := runtime.GOMAXPROCS(0)
		if activeProcs != 1 {
			t.Fatalf("helper GOMAXPROCS = %d, want 1", activeProcs)
		}

		w, opened := newBenchmarkWriter(desc, 1, bc.maxRequestBytes, bc.maxInflightReqs, false)
		t.Cleanup(func() { closeManagedWriterBounded(t, w) })
		warmBenchmarkWriter(t, w, 1, warmRows, opened)
		closeManagedWriterRequired(t, w, "Writer.CloseContext()")

		var (
			returned bool
			gotErr   string
		)
		testing.Benchmark(func(b *testing.B) {
			gotErr = runBenchmarkWriterAppend(ctx, b, w, opened, 1, rows, true)
			returned = true
			if gotErr != "" {
				b.Fatal(gotErr)
			}
			b.Skip("single-pass error reporting check")
		})
		if !returned {
			t.Fatal("runBenchmarkWriterAppend aborted inside RunParallel before returning firstErr")
		}
		if !strings.Contains(gotErr, errWriterClosed.Error()) {
			t.Fatalf("runBenchmarkWriterAppend err = %q, want substring %q", gotErr, errWriterClosed.Error())
		}
		_, _ = fmt.Fprintf(os.Stdout, "%smode=%s pid=%d initial_gomaxprocs=%d gomaxprocs=%d\n",
			writerBenchGOMAXPROCSHelperAckPrefix, mode, os.Getpid(), initialProcs, activeProcs)

	case writerBenchHelperCaseStreamErrorDrain:
		targetProcs := min(initialProcs, 4)
		prevProcs := runtime.GOMAXPROCS(targetProcs)
		t.Cleanup(func() { runtime.GOMAXPROCS(prevProcs) })
		workers := runtime.GOMAXPROCS(0)
		if workers != targetProcs {
			t.Fatalf("helper GOMAXPROCS = %d, want %d", workers, targetProcs)
		}

		var (
			fail        atomic.Bool
			failedCalls atomic.Int64
			opened      atomic.Int64
		)
		sentinelErr := errors.New("bench injected append failure")
		w := NewWriter(context.Background(), nil, WriterOptions{
			Project:             "bench-project",
			Dataset:             "otel",
			Table:               "otel_spans",
			Signal:              "traces",
			Descriptor:          desc,
			MaxRequestBytes:     bc.maxRequestBytes,
			MaxInflightRequests: bc.maxInflightReqs,
			MaxInflightBytes:    64 * 1024 * 1024,
			StreamPoolSize:      1,
			TraceID:             "bq-otel-bench",
		})
		w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			opened.Add(1)
			return writerBenchToggleFailStream{
				fail:        &fail,
				failedCalls: &failedCalls,
				err:         sentinelErr,
			}, nil
		}
		t.Cleanup(func() { closeManagedWriterBounded(t, w) })
		warmBenchmarkWriter(t, w, 1, warmRows, &opened)

		var (
			started  bool
			returned bool
			gotErr   string
			benchN   int
		)
		testing.Benchmark(func(b *testing.B) {
			if b.N <= workers {
				// Let testing.Benchmark scale b.N above RunParallel's worker
				// count while keeping b.previousDuration >= 200us so
				// RunParallel computes grain=1 instead of a grain larger than
				// b.N, ensuring an undrained early return triggers the abort.
				time.Sleep(200 * time.Microsecond)
				return
			}
			started = true
			returned = false
			benchN = b.N
			fail.Store(true)
			gotErr = runBenchmarkWriterAppend(ctx, b, w, &opened, 1, rows, true)
			returned = true
			if gotErr != "" {
				b.Fatal(gotErr)
			}
			b.Skip("single-pass drain check")
		})
		if !started {
			skipMsg := fmt.Sprintf("testing.Benchmark did not scale b.N above %d workers", workers)
			_, _ = fmt.Fprintf(os.Stdout, "%smode=%s pid=%d initial_gomaxprocs=%d gomaxprocs=%d reason=%s\n",
				writerBenchGOMAXPROCSHelperSkipPrefix, mode, os.Getpid(), initialProcs, workers, skipMsg)
			t.Skip(skipMsg)
		}
		if !returned {
			t.Fatal("runBenchmarkWriterAppend aborted inside RunParallel before returning firstErr")
		}
		if !strings.Contains(gotErr, sentinelErr.Error()) {
			t.Fatalf("runBenchmarkWriterAppend err = %q, want substring %q", gotErr, sentinelErr.Error())
		}
		if gotCalls := failedCalls.Load(); gotCalls < 1 || gotCalls > int64(workers) {
			t.Fatalf("failed AppendRows calls = %d, want in [1, %d] (benchN=%d)", gotCalls, workers, benchN)
		}
		_, _ = fmt.Fprintf(os.Stdout, "%smode=%s pid=%d initial_gomaxprocs=%d gomaxprocs=%d\n",
			writerBenchGOMAXPROCSHelperAckPrefix, mode, os.Getpid(), initialProcs, workers)

	default:
		t.Fatalf("unknown helper mode %q", mode)
	}
}

func startWriterBenchGOMAXPROCSObserver(
	t *testing.T,
	want int,
	interval time.Duration,
	sample func() int,
) (observed *atomic.Int64, stop func()) {
	t.Helper()
	if sample == nil {
		sample = func() int { return runtime.GOMAXPROCS(0) }
	}
	var observedForeign atomic.Int64
	ready := make(chan struct{})
	stopCh := make(chan struct{})
	var (
		wg       sync.WaitGroup
		stopOnce sync.Once
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		if got := sample(); got != want {
			observedForeign.CompareAndSwap(0, int64(got))
		}
		close(ready)
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				if got := sample(); got != want {
					observedForeign.CompareAndSwap(0, int64(got))
				}
			}
		}
	}()
	stop = func() {
		stopOnce.Do(func() {
			close(stopCh)
			drainProbeWaitGroup(t, &wg, writerTestWaitTimeout, "GOMAXPROCS observer goroutine")
		})
	}
	timer := time.NewTimer(writerTestWaitTimeout)
	defer timer.Stop()
	select {
	case <-ready:
	case <-timer.C:
		stop()
		t.Fatalf("timed out after %v waiting for GOMAXPROCS observer startup", writerTestWaitTimeout)
	}
	return &observedForeign, stop
}

func TestRunBenchmarkWriterAppend(t *testing.T) {
	wantParentProcs := runtime.GOMAXPROCS(0)
	writerBenchActiveParentRuns.Add(1)
	t.Cleanup(func() { writerBenchActiveParentRuns.Add(-1) })

	observedForeignProcs, stopObserver := startWriterBenchGOMAXPROCSObserver(
		t,
		wantParentProcs,
		writerBenchGOMAXPROCSObserverInterval,
		nil,
	)

	assertParentGOMAXPROCSUnchanged := func(tb testing.TB) {
		tb.Helper()
		if got := runtime.GOMAXPROCS(0); got != wantParentProcs {
			tb.Fatalf("parent GOMAXPROCS = %d, want unchanged %d", got, wantParentProcs)
		}
		if foreign := observedForeignProcs.Load(); foreign != 0 {
			tb.Fatalf("parent GOMAXPROCS transiently changed to %d, want invariant %d", foreign, wantParentProcs)
		}
	}
	t.Cleanup(func() {
		stopObserver()
		if got := runtime.GOMAXPROCS(0); got != wantParentProcs {
			t.Errorf("parent GOMAXPROCS after TestRunBenchmarkWriterAppend = %d, want %d", got, wantParentProcs)
		}
		if foreign := observedForeignProcs.Load(); foreign != 0 {
			t.Errorf("parent GOMAXPROCS transiently changed to %d, want invariant %d", foreign, wantParentProcs)
		}
	})

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	desc := benchmarkSpansDescriptor(t)
	bc := writerBenchCases()[0]
	rows := makeBenchSerializedRows(bc.rowCount, bc.rowBytes)
	warmRows := makeBenchSerializedRows(1, 128)
	ctx := context.Background()

	t.Run("parallel_preserves_first_error_on_closed_writer", func(t *testing.T) {
		assertParentGOMAXPROCSUnchanged(t)
		res := runWriterBenchGOMAXPROCSHelperSubprocess(
			t,
			exe,
			writerBenchHelperCaseClosedWriter,
			func(procs int) bool { return procs == 1 },
		)
		assertParentGOMAXPROCSUnchanged(t)
		if res.skipped {
			t.Fatalf("closed-writer helper subprocess unexpectedly skipped: %s", res.skipReason)
		}
	})

	t.Run("parallel_drains_without_extra_appends_on_stream_error", func(t *testing.T) {
		assertParentGOMAXPROCSUnchanged(t)
		res := runWriterBenchGOMAXPROCSHelperSubprocess(
			t,
			exe,
			writerBenchHelperCaseStreamErrorDrain,
			func(procs int) bool { return procs >= 1 && procs <= 4 },
		)
		assertParentGOMAXPROCSUnchanged(t)
		if res.skipped {
			t.Skipf("helper subprocess skipped: %s", res.skipReason)
		}
	})

	for _, parallel := range []bool{false, true} {
		mode := "serial"
		if parallel {
			mode = "parallel"
		}
		t.Run("detects_extra_stream_opened_during_measurement/"+mode, func(t *testing.T) {
			// Configure 2 slots on the writer, warm only 1 (advancing round-robin
			// to slot 1), and assert poolSize=1 so the very first steady-state
			// append succeeds while opening a second stream.
			w, opened := newBenchmarkWriter(desc, 2, bc.maxRequestBytes, bc.maxInflightReqs, false)
			t.Cleanup(func() { closeManagedWriterBounded(t, w) })
			warmBenchmarkWriter(t, w, 1, warmRows, opened)

			var (
				returned bool
				gotErr   string
			)
			testing.Benchmark(func(b *testing.B) {
				gotErr = runBenchmarkWriterAppend(ctx, b, w, opened, 1, rows, parallel)
				returned = true
				if gotErr != "" {
					b.Fatal(gotErr)
				}
				b.Skip("single-pass stream count check")
			})
			if !returned {
				t.Fatal("runBenchmarkWriterAppend aborted before returning stream-count error")
			}
			const wantSub = "total opened streams = 2, want 1"
			if !strings.Contains(gotErr, wantSub) {
				t.Fatalf("runBenchmarkWriterAppend err = %q, want substring %q", gotErr, wantSub)
			}
			assertParentGOMAXPROCSUnchanged(t)
		})

		for _, poolSize := range []int{0, 2} {
			t.Run(fmt.Sprintf("steady_state_passes/pool=%d/%s", poolSize, mode), func(t *testing.T) {
				w, opened := newBenchmarkWriter(desc, poolSize, bc.maxRequestBytes, bc.maxInflightReqs, false)
				t.Cleanup(func() { closeManagedWriterBounded(t, w) })
				warmBenchmarkWriter(t, w, poolSize, warmRows, opened)

				var (
					returned bool
					gotErr   string
				)
				testing.Benchmark(func(b *testing.B) {
					returned = false
					gotErr = runBenchmarkWriterAppend(ctx, b, w, opened, poolSize, rows, parallel)
					returned = true
					if gotErr != "" {
						b.Fatal(gotErr)
					}
					if b.N > 1 {
						b.Skip("completed multi-iteration steady-state check")
					}
				})
				if !returned {
					t.Fatal("runBenchmarkWriterAppend aborted unexpectedly")
				}
				if gotErr != "" {
					t.Fatalf("runBenchmarkWriterAppend err = %q, want empty", gotErr)
				}
				if got, want := opened.Load(), int64(max(1, poolSize)); got != want {
					t.Fatalf("opened streams = %d, want %d", got, want)
				}
				assertParentGOMAXPROCSUnchanged(t)
			})
		}
	}
}

func TestWriterBenchGOMAXPROCSHelperEnvIsolation(t *testing.T) {
	t.Run("strips_gomaxprocs_and_helper_env_case_insensitively", func(t *testing.T) {
		got := writerBenchSubprocessEnv([]string{
			"PATH=/usr/bin",
			"GOMAXPROCS=1",
			"gomaxprocs=99",
			writerBenchGOMAXPROCSHelperEnv + "=0",
			strings.ToLower(writerBenchGOMAXPROCSHelperEnv) + "=0",
			"GOCOVERDIR=/tmp/cov",
		}, writerBenchGOMAXPROCSHelperEnv+"=1")

		want := []string{
			"PATH=/usr/bin",
			"GOCOVERDIR=/tmp/cov",
			writerBenchGOMAXPROCSHelperEnv + "=1",
		}
		if len(got) != len(want) {
			t.Fatalf("writerBenchSubprocessEnv len = %d (%v), want %d (%v)", len(got), got, len(want), want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("writerBenchSubprocessEnv[%d] = %q, want %q", i, got[i], want[i])
			}
		}
	})

	t.Run("helper_opt_in_requires_env_and_case_arg", func(t *testing.T) {
		cases := []struct {
			name     string
			envVal   string
			args     []string
			wantMode string
			wantOK   bool
		}{
			{
				name:     "positive_closed_writer",
				envVal:   "1",
				args:     []string{writerBenchGOMAXPROCSHelperArgPrefix + writerBenchHelperCaseClosedWriter},
				wantMode: writerBenchHelperCaseClosedWriter,
				wantOK:   true,
			},
			{
				name:     "positive_after_unrelated_args",
				envVal:   "1",
				args:     []string{"--", "other=val", writerBenchGOMAXPROCSHelperArgPrefix + writerBenchHelperCaseStreamErrorDrain},
				wantMode: writerBenchHelperCaseStreamErrorDrain,
				wantOK:   true,
			},
			{
				name:   "missing_env",
				envVal: "",
				args:   []string{writerBenchGOMAXPROCSHelperArgPrefix + writerBenchHelperCaseClosedWriter},
			},
			{
				name:   "wrong_env_value",
				envVal: "0",
				args:   []string{writerBenchGOMAXPROCSHelperArgPrefix + writerBenchHelperCaseClosedWriter},
			},
			{
				name:   "nil_args",
				envVal: "1",
				args:   nil,
			},
			{
				name:   "empty_case_suffix",
				envVal: "1",
				args:   []string{writerBenchGOMAXPROCSHelperArgPrefix},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				gotMode, gotOK := writerBenchHelperCaseFromOptIn(tc.envVal, tc.args)
				if gotMode != tc.wantMode || gotOK != tc.wantOK {
					t.Fatalf("writerBenchHelperCaseFromOptIn(%q, %v) = (%q, %v), want (%q, %v)",
						tc.envVal, tc.args, gotMode, gotOK, tc.wantMode, tc.wantOK)
				}
			})
		}
	})

	t.Run("helper_opt_in_without_case_arg_is_noop", func(t *testing.T) {
		before := runtime.GOMAXPROCS(0)
		// Pass explicit slices instead of reading os.Getenv/flag.Args so this test
		// remains hermetic even if the test binary is invoked with the helper case arg.
		if ran := runWriterBenchHelperProcessIfSelected(t, "1", nil); ran {
			t.Fatal("runWriterBenchHelperProcessIfSelected ran helper without case arg")
		}
		if ran := runWriterBenchHelperProcessIfSelected(
			t,
			"",
			[]string{writerBenchGOMAXPROCSHelperArgPrefix + writerBenchHelperCaseClosedWriter},
		); ran {
			t.Fatal("runWriterBenchHelperProcessIfSelected ran helper without env=1 opt-in")
		}
		if after := runtime.GOMAXPROCS(0); after != before {
			t.Fatalf("GOMAXPROCS changed from %d to %d on helper opt-in no-op", before, after)
		}
	})

	t.Run("validates_exact_child_pid", func(t *testing.T) {
		parentPID := os.Getpid()
		childPID := parentPID + 100
		if err := validateWriterBenchHelperPID(childPID, childPID, parentPID); err != nil {
			t.Fatalf("validateWriterBenchHelperPID(valid) = %v, want nil", err)
		}
		for _, tc := range []struct {
			name      string
			markerPID int
			childPID  int
		}{
			{name: "zero_marker", markerPID: 0, childPID: childPID},
			{name: "negative_marker", markerPID: -1, childPID: childPID},
			{name: "parent_pid", markerPID: parentPID, childPID: childPID},
			{name: "unrelated_positive_pid", markerPID: childPID + 1, childPID: childPID},
			{name: "missing_child_pid", markerPID: childPID, childPID: 0},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if err := validateWriterBenchHelperPID(tc.markerPID, tc.childPID, parentPID); err == nil {
					t.Fatalf("validateWriterBenchHelperPID(%d, %d, %d) = nil, want error",
						tc.markerPID, tc.childPID, parentPID)
				}
			})
		}
	})

	t.Run("polluted_ambient_env_does_not_leak_into_helper_subprocess", func(t *testing.T) {
		exe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		poisonProcs := runtime.NumCPU() + 37
		t.Setenv("GOMAXPROCS", strconv.Itoa(poisonProcs))
		t.Setenv(writerBenchGOMAXPROCSHelperEnv, "0")

		before := runtime.GOMAXPROCS(0)
		res := runWriterBenchGOMAXPROCSHelperSubprocess(
			t,
			exe,
			writerBenchHelperCaseClosedWriter,
			func(procs int) bool { return procs == 1 },
		)
		if after := runtime.GOMAXPROCS(0); after != before {
			t.Fatalf("parent GOMAXPROCS changed from %d to %d", before, after)
		}
		if res.skipped {
			t.Fatalf("closed-writer helper subprocess unexpectedly skipped: %s", res.skipReason)
		}
		if res.initialGOMAXPROCS == poisonProcs {
			t.Fatalf("child inherited poisoned ambient GOMAXPROCS=%d", res.initialGOMAXPROCS)
		}
	})
}

func TestWriterBenchGOMAXPROCSObserverDetectsDrift(t *testing.T) {
	const (
		baseline = 4
		drifted  = 1
	)
	var (
		sampleVal       atomic.Int64
		baselineSamples atomic.Int64
	)
	sampleVal.Store(baseline)

	observed, stop := startWriterBenchGOMAXPROCSObserver(
		t,
		baseline,
		writerBenchGOMAXPROCSObserverInterval,
		func() int {
			v := sampleVal.Load()
			if v == baseline {
				baselineSamples.Add(1)
			}
			return int(v)
		},
	)
	defer stop()

	if got := observed.Load(); got != 0 {
		t.Fatalf("initial observed foreign sample = %d, want 0", got)
	}

	sampleVal.Store(drifted)
	driftTimer := time.NewTimer(2 * time.Second)
	defer driftTimer.Stop()
	driftTick := time.NewTicker(time.Millisecond)
	defer driftTick.Stop()
	for observed.Load() != drifted {
		select {
		case <-driftTimer.C:
			if observed.Load() != drifted {
				t.Fatalf("observer did not record transient drift=%d (observed=%d, baseline=%d)",
					drifted, observed.Load(), baseline)
			}
		case <-driftTick.C:
		}
	}
	// Return to baseline, wait for at least 3 post-drift baseline samples, and
	// verify the first observed foreign sample is retained.
	wantBaselineSamples := baselineSamples.Load() + 3
	sampleVal.Store(baseline)
	retainTimer := time.NewTimer(2 * time.Second)
	defer retainTimer.Stop()
	retainTick := time.NewTicker(time.Millisecond)
	defer retainTick.Stop()
	for baselineSamples.Load() < wantBaselineSamples {
		select {
		case <-retainTimer.C:
			if baselineSamples.Load() < wantBaselineSamples {
				t.Fatalf("observer did not collect 3 post-drift baseline samples (got=%d, want>=%d)",
					baselineSamples.Load(), wantBaselineSamples)
			}
		case <-retainTick.C:
		}
	}
	stop()

	if got := observed.Load(); got != drifted {
		t.Fatalf("observed foreign sample = %d, want %d", got, drifted)
	}
}

// TestBenchmarkWriterAppendHelpers smoke-tests every BenchmarkWriterAppend
// configuration under -race, verifies that single_subreq stays within a single
// sub-request while multi_subreq exceeds MaxInflightRequests, and confirms
// warm-up opens every stream slot.
func TestBenchmarkWriterAppendHelpers(t *testing.T) {
	desc := benchmarkSpansDescriptor(t)
	warmRows := makeBenchSerializedRows(1, 128)

	for _, poolSize := range []int{1, 4} {
		for _, bc := range writerBenchCases() {
			rows := makeBenchSerializedRows(bc.rowCount, bc.rowBytes)
			for _, async := range []bool{false, true} {
				ackLabel := "sync"
				if async {
					ackLabel = "async"
				}
				name := fmt.Sprintf("pool=%d/batch=%s/ack=%s", poolSize, bc.name, ackLabel)
				t.Run(name, func(t *testing.T) {
					w, opened := newBenchmarkWriter(desc, poolSize, bc.maxRequestBytes, bc.maxInflightReqs, async)
					appendCtx, cancelAppends := context.WithCancel(context.Background())
					var wg sync.WaitGroup
					wgDone := false
					t.Cleanup(func() {
						cancelAppends()
						closeManagedWriterBounded(t, w)
						if !wgDone {
							drainProbeWaitGroup(t, &wg, 10*time.Second, "benchmark helper append workers")
						}
					})
					subReqs := splitRequestSlicesWithEnvelope(rows, w.EffectiveMaxRequestBytes(), w.envelopeOverheadBytes())
					t.Logf("split sub-requests = %d (maxReq=%d, envelope=%d, maxInflight=%d)",
						len(subReqs), w.EffectiveMaxRequestBytes(), w.envelopeOverheadBytes(), w.EffectiveMaxInflightRequests())
					if len(subReqs) < bc.wantMinSubReqs {
						t.Fatalf("split sub-requests = %d, want >= %d (maxReq=%d, envelope=%d)",
							len(subReqs), bc.wantMinSubReqs, w.EffectiveMaxRequestBytes(), w.envelopeOverheadBytes())
					}
					if bc.wantMaxSubReqs > 0 && len(subReqs) > bc.wantMaxSubReqs {
						t.Fatalf("split sub-requests = %d, want <= %d (maxReq=%d, envelope=%d)",
							len(subReqs), bc.wantMaxSubReqs, w.EffectiveMaxRequestBytes(), w.envelopeOverheadBytes())
					}
					if bc.wantExceedInflight && len(subReqs) <= w.EffectiveMaxInflightRequests() {
						t.Fatalf("split sub-requests = %d, want > maxInflightReqs (%d) (maxReq=%d, envelope=%d)",
							len(subReqs), w.EffectiveMaxInflightRequests(), w.EffectiveMaxRequestBytes(), w.envelopeOverheadBytes())
					}
					warmBenchmarkWriter(t, w, poolSize, warmRows, opened)

					const (
						workerCount    = 4
						appendsPerWork = 3
					)
					errCh := make(chan string, workerCount*appendsPerWork)
					for range workerCount {
						wg.Add(1)
						go func() {
							defer wg.Done()
							for range appendsPerWork {
								out := w.Append(appendCtx, rows)
								if out.Err != nil || out.AcknowledgedRows != len(rows) || len(out.AckedRanges) != len(subReqs) {
									errCh <- fmt.Sprintf("Append outcome = %+v, want %d acked rows across %d sub-requests and nil err",
										out, len(rows), len(subReqs))
								}
							}
						}()
					}
					awaitWriterWaitGroupTimeout(t, &wg, 10*time.Second, "benchmark helper append workers")
					wgDone = true
					close(errCh)
					for msg := range errCh {
						t.Error(msg)
					}
					if got, want := opened.Load(), int64(max(1, poolSize)); got != want {
						t.Fatalf("total opened streams = %d, want %d", got, want)
					}
					closeManagedWriterRequired(t, w, "Writer.CloseContext()")
				})
			}
		}
	}
}

func TestWriterBenchAsyncStreamConcurrentAppendAndClose(t *testing.T) {
	s := newWriterBenchAsyncStream()

	ctx := context.Background()
	workerCtx, cancelWorkers := context.WithCancel(ctx)
	const workers = 8
	var (
		startedWG     sync.WaitGroup
		doneWG        sync.WaitGroup
		doneWGDrained bool
	)
	t.Cleanup(func() {
		cancelWorkers()
		_ = s.Close()
		if !doneWGDrained {
			drainProbeWaitGroup(t, &doneWG, writerTestWaitTimeout, "async bench stream workers")
		}
	})
	errCh := make(chan string, workers)
	startedWG.Add(workers)
	for range workers {
		doneWG.Add(1)
		go func() {
			defer doneWG.Done()
			var signalStarted sync.Once
			defer signalStarted.Do(startedWG.Done)
			succeeded := false
			for {
				res, err := s.AppendRows(workerCtx, nil)
				if err != nil {
					if !succeeded {
						errCh <- fmt.Sprintf("AppendRows failed before first successful append: %v", err)
					} else if !errors.Is(err, errWriterClosed) {
						errCh <- fmt.Sprintf("AppendRows err = %v, want %v", err, errWriterClosed)
					}
					return
				}
				resCtx, cancelRes := context.WithTimeout(workerCtx, writerTestWaitTimeout)
				_, rerr := res.GetResult(resCtx)
				cancelRes()
				if rerr != nil {
					errCh <- fmt.Sprintf("GetResult err = %v, want nil", rerr)
					return
				}
				succeeded = true
				signalStarted.Do(startedWG.Done)
			}
		}()
	}

	awaitWriterWaitGroupTimeout(t, &startedWG, writerTestWaitTimeout, "async bench stream workers to complete first append")
	if err := s.Close(); err != nil {
		t.Fatalf("first Close() = %v, want nil", err)
	}
	awaitWriterWaitGroupTimeout(t, &doneWG, writerTestWaitTimeout, "async bench stream workers to exit after Close")
	doneWGDrained = true
	close(errCh)
	for msg := range errCh {
		t.Error(msg)
	}

	if err := s.Close(); err != nil {
		t.Fatalf("second Close() = %v, want nil", err)
	}
	if _, err := s.AppendRows(ctx, nil); !errors.Is(err, errWriterClosed) {
		t.Fatalf("AppendRows after Close() err = %v, want %v", err, errWriterClosed)
	}
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.AppendRows(canceledCtx, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("AppendRows with canceled ctx err = %v, want %v", err, context.Canceled)
	}
}
