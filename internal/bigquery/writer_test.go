// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigquery

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"cloud.google.com/go/bigquery/storage/managedwriter"
	"cloud.google.com/go/bigquery/storage/managedwriter/adapt"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestSplitRequests(t *testing.T) {
	row := func(n int) []byte { return make([]byte, n) }

	t.Run("groups rows under the threshold", func(t *testing.T) {
		got := SplitRequests([][]byte{row(400), row(400), row(400)}, 1000)
		if len(got) != 2 {
			t.Fatalf("got %d requests, want 2", len(got))
		}
		if len(got[0]) != 2 || len(got[1]) != 1 {
			t.Fatalf("unexpected grouping: %d then %d", len(got[0]), len(got[1]))
		}
	})

	t.Run("no request exceeds the threshold", func(t *testing.T) {
		rows := make([][]byte, 50)
		for i := range rows {
			rows[i] = row(300)
		}
		for _, req := range SplitRequests(rows, 1000) {
			total := 0
			for _, r := range req {
				total += len(r)
			}
			// A single oversized row is the documented exception; none here.
			if total > 1000 && len(req) > 1 {
				t.Fatalf("request of %d bytes exceeds the 1000-byte threshold", total)
			}
		}
	})

	// Oversized rows must not vanish. The caller rejects them earlier with a
	// count; dropping one here would lose data with no record of it.
	t.Run("an oversized row still goes out alone", func(t *testing.T) {
		got := SplitRequests([][]byte{row(5000)}, 1000)
		if len(got) != 1 || len(got[0]) != 1 {
			t.Fatalf("oversized row was not preserved: %v", got)
		}
	})

	t.Run("every row survives the split", func(t *testing.T) {
		rows := make([][]byte, 37)
		for i := range rows {
			rows[i] = row(100)
		}
		count := 0
		for _, req := range SplitRequests(rows, 250) {
			count += len(req)
		}
		if count != len(rows) {
			t.Fatalf("split produced %d rows from %d", count, len(rows))
		}
	})

	t.Run("accounts for protobuf wire framing and request envelope reserve", func(t *testing.T) {
		// Two 480-byte rows sum to 960 raw bytes (<= 1000), but with a 64-byte
		// envelope reserve and 3 bytes of ProtoRows tag+varint framing per row,
		// their wire size is 64 + 483 + 483 = 1030 > 1000, so they must split.
		got := SplitRequests([][]byte{row(480), row(480)}, 1000)
		if len(got) != 2 {
			t.Fatalf("got %d requests, want 2 when wire framing exceeds budget", len(got))
		}
	})
}

// --- bounded wait helpers ---

const writerTestWaitTimeout = 5 * time.Second

// awaitWriterSignal waits for ch to deliver a signal or close within
// writerTestWaitTimeout, failing the test if the timer expires.
func awaitWriterSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	awaitWriterSignalTimeout(t, ch, writerTestWaitTimeout, what)
}

// awaitWriterSignalTimeout waits for ch to deliver a signal or close within
// timeout, failing the test if the timer expires.
func awaitWriterSignalTimeout(t *testing.T, ch <-chan struct{}, timeout time.Duration, what string) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		t.Fatalf("timed out waiting for %s", what)
	}
}

// awaitWriterValue receives a single value from ch within
// writerTestWaitTimeout, failing the test if the channel is closed before
// delivering a value or if the timer expires.
func awaitWriterValue[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	return awaitWriterValueTimeout(t, ch, writerTestWaitTimeout, what)
}

// awaitWriterValueTimeout receives a single value from ch within timeout,
// failing the test if the channel is closed before delivering a value or if
// the timer expires.
func awaitWriterValueTimeout[T any](t *testing.T, ch <-chan T, timeout time.Duration, what string) T {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case v, ok := <-ch:
		if !ok {
			t.Fatalf("%s channel closed before delivering a value", what)
		}
		return v
	case <-timer.C:
		t.Fatalf("timed out waiting for %s", what)
		var zero T
		return zero
	}
}

// drainWriterValue receives a single value from ch within
// writerTestWaitTimeout during cleanup or error paths without calling t.Fatal,
// so callers can surface their primary failure and let remaining defers run.
// Callers invoke it inline or inside deferred closures (never as a bare defer),
// so t.Helper attributes any timeout to the exact call site.
func drainWriterValue[T any](t *testing.T, ch <-chan T, what string) (T, bool) {
	t.Helper()
	return drainWriterValueUntil(t, ch, time.Now().Add(writerTestWaitTimeout), what)
}

// drainWriterValueUntil receives a single value from ch before deadline during
// cleanup or error paths without calling t.Fatal, allowing multi-channel
// cleanup loops to share one overall deadline.
func drainWriterValueUntil[T any](t *testing.T, ch <-chan T, deadline time.Time, what string) (T, bool) {
	t.Helper()
	remaining := time.Until(deadline)
	if remaining <= 0 {
		select {
		case v, ok := <-ch:
			if !ok {
				t.Errorf("%s channel closed before delivering a value", what)
				var zero T
				return zero, false
			}
			return v, true
		default:
			t.Errorf("timed out draining %s", what)
			var zero T
			return zero, false
		}
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	select {
	case v, ok := <-ch:
		if !ok {
			t.Errorf("%s channel closed before delivering a value", what)
			var zero T
			return zero, false
		}
		return v, true
	case <-timer.C:
		t.Errorf("timed out draining %s", what)
		var zero T
		return zero, false
	}
}

// drainWriterRemaining drains remaining values from ch under one shared
// writerTestWaitTimeout deadline during cleanup or error paths.
func drainWriterRemaining[T any](t *testing.T, ch <-chan T, remaining int, what string) {
	t.Helper()
	if remaining <= 0 {
		return
	}
	timer := time.NewTimer(writerTestWaitTimeout)
	defer timer.Stop()
	for i := range remaining {
		select {
		case _, ok := <-ch:
			if !ok {
				t.Errorf("%s channel closed with %d/%d values remaining", what, remaining-i, remaining)
				return
			}
		case <-timer.C:
			t.Errorf("timed out draining %s (%d/%d remaining)", what, remaining-i, remaining)
			return
		}
	}
}

// drainWriterSignal waits for ch to deliver a signal or close within
// writerTestWaitTimeout during cleanup or error paths without calling t.Fatal,
// so callers can surface their primary failure and let remaining defers run.
func drainWriterSignal(t *testing.T, ch <-chan struct{}, what string) bool {
	t.Helper()
	return drainWriterSignalUntil(t, ch, time.Now().Add(writerTestWaitTimeout), what)
}

// drainWriterSignalUntil waits for ch to deliver a signal or close before
// deadline during cleanup or error paths without calling t.Fatal.
func drainWriterSignalUntil(t *testing.T, ch <-chan struct{}, deadline time.Time, what string) bool {
	t.Helper()
	remaining := time.Until(deadline)
	if remaining <= 0 {
		select {
		case <-ch:
			return true
		default:
			t.Errorf("timed out draining %s", what)
			return false
		}
	}
	timer := time.NewTimer(remaining)
	defer timer.Stop()
	select {
	case <-ch:
		return true
	case <-timer.C:
		t.Errorf("timed out draining %s", what)
		return false
	}
}

// awaitWriterWaitGroupTimeout waits for wg to reach zero within timeout,
// failing the test if the timer expires.
func awaitWriterWaitGroupTimeout(t *testing.T, wg *sync.WaitGroup, timeout time.Duration, what string) {
	t.Helper()
	awaitWriterWaitGroupTimeoutDetail(t, wg, timeout, func() string { return what })
}

// awaitWriterWaitGroupTimeoutDetail waits for wg to reach zero within timeout,
// evaluating detail only on timeout so failure messages report observed state.
func awaitWriterWaitGroupTimeoutDetail(t *testing.T, wg *sync.WaitGroup, timeout time.Duration, detail func() string) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		wg.Wait()
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		t.Fatalf("timed out waiting for %s", detail())
	}
}

// drainWriterWaitGroup waits for wg to reach zero within writerTestWaitTimeout
// during cleanup or error paths without calling t.Fatal.
func drainWriterWaitGroup(t *testing.T, wg *sync.WaitGroup, what string) bool {
	t.Helper()
	return drainWriterWaitGroupTimeout(t, wg, writerTestWaitTimeout, what)
}

// drainWriterWaitGroupTimeout waits for wg to reach zero within timeout
// during cleanup or error paths without calling t.Fatal.
func drainWriterWaitGroupTimeout(t *testing.T, wg *sync.WaitGroup, timeout time.Duration, what string) bool {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		wg.Wait()
	}()
	return drainWriterSignalUntil(t, done, time.Now().Add(timeout), what)
}

// pendingAppendOutcome pairs a human-readable caller label with its result
// channel so reverse-order cleanup drains report unambiguous caller names.
type pendingAppendOutcome struct {
	name string
	ch   chan AppendOutcome
}

// markPendingOutcomeDrained clears ch from pending so cleanup drains skip it,
// failing fast if ch is not registered so mismatches do not surface as a 5s
// cleanup drain timeout.
func markPendingOutcomeDrained(t testing.TB, pending []pendingAppendOutcome, ch chan AppendOutcome) {
	t.Helper()
	for i := range pending {
		if pending[i].ch == ch {
			pending[i].ch = nil
			return
		}
	}
	t.Errorf("markPendingOutcomeDrained: unmatched pending outcome channel")
}

// drainPendingAppendOutcomes drains any uncollected caller channels in reverse
// registration order under one shared writerTestWaitTimeout deadline.
func drainPendingAppendOutcomes(t *testing.T, pending []pendingAppendOutcome) {
	t.Helper()
	deadline := time.Now().Add(writerTestWaitTimeout)
	for i := len(pending) - 1; i >= 0; i-- {
		if pending[i].ch != nil {
			_, _ = drainWriterValueUntil(t, pending[i].ch, deadline, pending[i].name)
		}
	}
}

// awaitWriterCondition polls cond until it holds or timeout elapses,
// evaluating detail on timeout so failure messages include the observed state.
func awaitWriterCondition(t *testing.T, timeout time.Duration, cond func() bool, detail func() string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %v waiting for %s", timeout, detail())
		}
		time.Sleep(time.Millisecond)
	}
}

// --- fakes ---

var closedReadyCh = func() chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}()

type fakeResult struct {
	err  error
	resp *storagepb.AppendRowsResponse
}

func (f fakeResult) Ready() <-chan struct{}                   { return closedReadyCh }
func (f fakeResult) GetResult(context.Context) (int64, error) { return 0, f.err }
func (f fakeResult) FullResponse(context.Context) (*storagepb.AppendRowsResponse, error) {
	return f.resp, f.err
}

type fakeStream struct {
	results  []appendResult
	dispatch error
	calls    int
	closed   int
}

type fakeObserver struct {
	mu sync.Mutex

	inflight           int64
	unresolved         int64
	waits              int
	timeouts           int
	retirements        int
	backpressureEvents []string
	backpressureLevel  float64
	effectiveBytes     int64
}

func (o *fakeObserver) RecordInflightRequests(_ context.Context, delta int64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.inflight += delta
}

func (o *fakeObserver) RecordUnresolvedResults(_ context.Context, delta int64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.unresolved += delta
}

func (o *fakeObserver) RecordAppendResultWait(_ context.Context, _ time.Duration) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.waits++
}

func (o *fakeObserver) RecordTimeoutAfterDispatch(context.Context) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.timeouts++
}

func (o *fakeObserver) RecordStreamRetirement(context.Context) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.retirements++
}

func (o *fakeObserver) RecordBackpressureLevel(_ context.Context, _, _ string, level float64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.backpressureLevel = level
}

func (o *fakeObserver) RecordEffectiveRequestBytes(_ context.Context, _, _ string, bytes int64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.effectiveBytes = bytes
}

func (o *fakeObserver) RecordBackpressureEvent(_ context.Context, _, _, trigger string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.backpressureEvents = append(o.backpressureEvents, trigger)
}

func (o *fakeObserver) snapshot() (inflight, unresolved int64, waits, timeouts, retirements int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.inflight, o.unresolved, o.waits, o.timeouts, o.retirements
}

func (f *fakeStream) AppendRows(_ context.Context, _ [][]byte, _ ...managedwriter.AppendOption) (appendResult, error) {
	if f.dispatch != nil {
		return nil, f.dispatch
	}
	r := f.results[min(f.calls, len(f.results)-1)]
	f.calls++
	return r, nil
}

func (f *fakeStream) Close() error { f.closed++; return nil }

func newTestWriter(s *fakeStream) *Writer {
	return &Writer{
		opts: WriterOptions{Project: "p", Dataset: "d", Table: "t", MaxRequestBytes: 1000},
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			return s, nil
		},
	}
}

type controlledResult struct {
	started      chan struct{}
	ready        chan struct{}
	once         sync.Once
	completeOnce sync.Once

	mu       sync.Mutex
	getCalls int
	err      error
	resp     *storagepb.AppendRowsResponse
}

func newControlledResult() *controlledResult {
	return &controlledResult{
		started: make(chan struct{}),
		ready:   make(chan struct{}),
	}
}

func (r *controlledResult) Ready() <-chan struct{} {
	return r.ready
}

func (r *controlledResult) GetResult(ctx context.Context) (int64, error) {
	r.mu.Lock()
	r.getCalls++
	r.mu.Unlock()
	r.once.Do(func() { close(r.started) })
	select {
	case <-r.ready:
		r.mu.Lock()
		defer r.mu.Unlock()
		return 0, r.err
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (r *controlledResult) FullResponse(ctx context.Context) (*storagepb.AppendRowsResponse, error) {
	_, err := r.GetResult(ctx)
	r.mu.Lock()
	resp := r.resp
	r.mu.Unlock()
	return resp, err
}

func (r *controlledResult) calls() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.getCalls
}

func (r *controlledResult) complete(err error) {
	r.completeOnce.Do(func() {
		r.mu.Lock()
		r.err = err
		r.mu.Unlock()
		close(r.ready)
	})
}

func (r *controlledResult) waitForCalls(t *testing.T, want int) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if r.calls() >= want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("GetResult called %d times, want at least %d", r.calls(), want)
}

type scriptedStream struct {
	mu sync.Mutex

	results        []appendResult
	dispatchErrors []error
	calls          int
	closed         int
}

func (s *scriptedStream) AppendRows(
	_ context.Context, _ [][]byte, _ ...managedwriter.AppendOption,
) (appendResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := s.calls
	s.calls++
	if i < len(s.dispatchErrors) && s.dispatchErrors[i] != nil {
		return nil, s.dispatchErrors[i]
	}
	if i >= len(s.results) {
		return nil, errors.New("unexpected append")
	}
	return s.results[i], nil
}

func (s *scriptedStream) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed++
	return nil
}

func (s *scriptedStream) closeCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func newScriptedWriter(streams ...stream) (*Writer, *[]context.Context) {
	createdWith := []context.Context{}
	next := 0
	w := &Writer{
		opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "t",
			MaxRequestBytes:     1,
			MaxInflightRequests: 8,
		},
		factory: func(ctx context.Context, _ ...managedwriter.WriterOption) (stream, error) {
			createdWith = append(createdWith, ctx)
			if next >= len(streams) {
				return nil, errors.New("unexpected stream creation")
			}
			s := streams[next]
			next++
			return s, nil
		},
	}
	return w, &createdWith
}

type blockingFactory struct {
	mu sync.Mutex

	calls       int
	started     chan struct{}
	release     chan struct{}
	canceled    chan struct{}
	stream      stream
	once        sync.Once
	releaseOnce sync.Once
}

func newBlockingFactory(s stream) *blockingFactory {
	return &blockingFactory{
		started:  make(chan struct{}),
		release:  make(chan struct{}),
		canceled: make(chan struct{}),
		stream:   s,
	}
}

func (f *blockingFactory) create(ctx context.Context, _ ...managedwriter.WriterOption) (stream, error) {
	f.mu.Lock()
	f.calls++
	f.mu.Unlock()
	f.once.Do(func() { close(f.started) })
	select {
	case <-ctx.Done():
		close(f.canceled)
		return nil, ctx.Err()
	case <-f.release:
		return f.stream, nil
	}
}

func (f *blockingFactory) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *blockingFactory) unblock() {
	f.releaseOnce.Do(func() { close(f.release) })
}

type stickyNoACKStream struct {
	result *controlledResult

	mu     sync.Mutex
	closed int
}

func newStickyNoACKStream() *stickyNoACKStream {
	return &stickyNoACKStream{result: newControlledResult()}
}

func (s *stickyNoACKStream) AppendRows(
	context.Context, [][]byte, ...managedwriter.AppendOption,
) (appendResult, error) {
	return s.result, nil
}

func (s *stickyNoACKStream) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed++
	return nil
}

type flowWindowResult struct {
	once    sync.Once
	release func()
}

func (r *flowWindowResult) Ready() <-chan struct{} {
	return closedReadyCh
}

func (r *flowWindowResult) GetResult(context.Context) (int64, error) {
	r.once.Do(r.release)
	return 0, nil
}

func (r *flowWindowResult) FullResponse(ctx context.Context) (*storagepb.AppendRowsResponse, error) {
	_, err := r.GetResult(ctx)
	return nil, err
}

type flowWindowStream struct {
	slots     chan struct{}
	closed    chan struct{}
	closeOnce sync.Once
}

func newFlowWindowStream(size int) *flowWindowStream {
	return &flowWindowStream{slots: make(chan struct{}, size), closed: make(chan struct{})}
}

func (s *flowWindowStream) AppendRows(
	ctx context.Context, _ [][]byte, _ ...managedwriter.AppendOption,
) (appendResult, error) {
	select {
	case s.slots <- struct{}{}:
		return &flowWindowResult{release: func() { <-s.slots }}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.closed:
		return nil, context.Canceled
	}
}

func (s *flowWindowStream) Close() error {
	s.closeOnce.Do(func() { close(s.closed) })
	return nil
}

type concurrentFlowWindowStream struct {
	slots  chan struct{}
	closed chan struct{}

	mu         sync.Mutex
	firstByRow map[byte]bool
	firstsSeen chan struct{}
	firstsOnce sync.Once
	closeOnce  sync.Once
}

func newConcurrentFlowWindowStream(size int) *concurrentFlowWindowStream {
	return &concurrentFlowWindowStream{
		slots:      make(chan struct{}, size),
		closed:     make(chan struct{}),
		firstByRow: make(map[byte]bool),
		firstsSeen: make(chan struct{}),
	}
}

func (s *concurrentFlowWindowStream) AppendRows(
	ctx context.Context, rows [][]byte, _ ...managedwriter.AppendOption,
) (appendResult, error) {
	select {
	case s.slots <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.closed:
		return nil, context.Canceled
	}

	rowID := rows[0][0]
	s.mu.Lock()
	first := !s.firstByRow[rowID]
	s.firstByRow[rowID] = true
	if len(s.firstByRow) == 2 {
		s.firstsOnce.Do(func() { close(s.firstsSeen) })
	}
	s.mu.Unlock()
	if first {
		select {
		case <-s.firstsSeen:
		case <-ctx.Done():
			<-s.slots
			return nil, ctx.Err()
		case <-s.closed:
			<-s.slots
			return nil, context.Canceled
		}
	}
	return &flowWindowResult{release: func() { <-s.slots }}, nil
}

func (s *concurrentFlowWindowStream) Close() error {
	s.closeOnce.Do(func() { close(s.closed) })
	return nil
}

type closeCompletesStream struct {
	result *controlledResult
	once   sync.Once
}

func (s *closeCompletesStream) AppendRows(
	context.Context, [][]byte, ...managedwriter.AppendOption,
) (appendResult, error) {
	return s.result, nil
}

func (s *closeCompletesStream) Close() error {
	s.once.Do(func() { s.result.complete(context.Canceled) })
	return nil
}

type lifecycleBoundCloseStream struct {
	ctx context.Context
}

func (s *lifecycleBoundCloseStream) AppendRows(
	context.Context, [][]byte, ...managedwriter.AppendOption,
) (appendResult, error) {
	return fakeResult{}, nil
}

func (s *lifecycleBoundCloseStream) Close() error {
	timer := time.NewTimer(100 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-s.ctx.Done():
		return nil
	case <-timer.C:
		return errors.New("stream lifecycle was not canceled before Close")
	}
}

func TestAppendSuccess(t *testing.T) {
	s := &fakeStream{results: []appendResult{fakeResult{}}}
	out := newTestWriter(s).Append(context.Background(), [][]byte{{1}, {2}, {3}})

	if out.Err != nil {
		t.Fatalf("unexpected error: %v", out.Err)
	}
	if out.AcknowledgedRows != 3 {
		t.Fatalf("acknowledged %d rows, want 3", out.AcknowledgedRows)
	}
}

func TestAppendStopsWaitingForStreamCreationAndCloseCancelsConstructor(t *testing.T) {
	factory := newBlockingFactory(&scriptedStream{results: []appendResult{fakeResult{}}})
	w := &Writer{
		opts:        WriterOptions{Project: "p", Dataset: "d", Table: "t", MaxRequestBytes: 1},
		lifetimeCtx: context.Background(),
		factory:     factory.create,
	}
	defer closeWriterBounded(t, w)
	defer factory.unblock()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	appendDone := make(chan AppendOutcome, 1)
	appendDrained := false
	go func() { appendDone <- w.Append(ctx, [][]byte{{1}}) }()
	defer func() {
		cancel()
		if !appendDrained {
			factory.unblock()
			_, _ = drainWriterValue(t, appendDone, "timed-out append")
		}
	}()
	awaitWriterSignal(t, factory.started, "stream constructor start")

	out := awaitWriterValueTimeout(t, appendDone, 250*time.Millisecond, "timed-out append after attempt context expired")
	appendDrained = true
	if !errors.Is(out.Err, context.DeadlineExceeded) {
		t.Fatalf("append error = %v, want deadline exceeded", out.Err)
	}
	if out.Verdict.Class != Retryable || out.Verdict.Label == LabelUncertainAck {
		t.Fatalf("pre-dispatch verdict = %s/%s, want retryable and not uncertain",
			out.Verdict.Class, out.Verdict.Label)
	}

	closed := make(chan error, 1)
	closeDrained := false
	go func() { closed <- w.Close() }()
	defer func() {
		if !closeDrained {
			factory.unblock()
			_, _ = drainWriterValue(t, closed, "Writer.Close")
		}
	}()
	err := awaitWriterValueTimeout(t, closed, time.Second, "Close to cancel and join stream constructor")
	closeDrained = true
	if err != nil {
		t.Fatalf("Close returned %v", err)
	}
	select {
	case <-factory.canceled:
	default:
		t.Fatal("stream constructor context was not canceled by Close")
	}
}

func TestCloseJoinsAndDiscardsLateConstructedStream(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	releaseOnce := sync.OnceFunc(func() { close(release) })
	late := &scriptedStream{}
	w := &Writer{
		opts: WriterOptions{Project: "p", Dataset: "d", Table: "t", MaxRequestBytes: 1},
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			close(started)
			<-release
			return late, nil
		},
	}
	defer closeWriterBounded(t, w)
	// Registered after the CloseContext defer so an early failure releases the
	// blocked constructor before CloseContext waits for it to finish.
	defer releaseOnce()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	appendDone := make(chan AppendOutcome, 1)
	appendDrained := false
	go func() { appendDone <- w.Append(ctx, [][]byte{{1}}) }()
	defer func() {
		cancel()
		if !appendDrained {
			releaseOnce()
			_, _ = drainWriterValue(t, appendDone, "timed-out append")
		}
	}()
	awaitWriterSignal(t, started, "stream constructor start")
	out := awaitWriterValue(t, appendDone, "timed-out append")
	appendDrained = true
	if !errors.Is(out.Err, context.DeadlineExceeded) {
		t.Fatalf("append error = %v, want deadline exceeded", out.Err)
	}

	firstClose := make(chan error, 1)
	secondClose := make(chan error, 1)
	closeDrained := [2]bool{}
	go func() { firstClose <- w.Close() }()
	go func() { secondClose <- w.Close() }()
	defer func() {
		releaseOnce()
		for i, ch := range []<-chan error{firstClose, secondClose} {
			if !closeDrained[i] {
				_, _ = drainWriterValue(t, ch, fmt.Sprintf("Close %d", i+1))
			}
		}
	}()
	holdTimer := time.NewTimer(20 * time.Millisecond)
	defer holdTimer.Stop()
	select {
	case err := <-firstClose:
		closeDrained[0] = true
		t.Fatalf("Close returned before the in-progress constructor terminated (err=%v)", err)
	case err := <-secondClose:
		closeDrained[1] = true
		t.Fatalf("concurrent Close returned before the first Close completed (err=%v)", err)
	case <-holdTimer.C:
	}
	releaseOnce()
	for i, result := range []<-chan error{firstClose, secondClose} {
		err := awaitWriterValueTimeout(t, result, time.Second, fmt.Sprintf("Close %d to join constructor", i+1))
		closeDrained[i] = true
		if err != nil {
			t.Fatalf("Close %d returned %v", i+1, err)
		}
	}
	if got := late.closeCount(); got != 1 {
		t.Fatalf("late constructed stream closed %d times, want once", got)
	}
}

func TestConcurrentAppendsShareStreamCreation(t *testing.T) {
	s := &scriptedStream{results: []appendResult{fakeResult{}}}
	factory := newBlockingFactory(s)
	w := &Writer{
		opts:        WriterOptions{Project: "p", Dataset: "d", Table: "t", MaxRequestBytes: 1},
		lifetimeCtx: context.Background(),
		factory:     factory.create,
	}
	defer closeWriterBounded(t, w)
	defer factory.unblock()

	firstDone := make(chan AppendOutcome, 1)
	firstDrained := false
	go func() { firstDone <- w.Append(context.Background(), [][]byte{{1}}) }()
	defer func() {
		if !firstDrained {
			factory.unblock()
			closeWriterBounded(t, w)
			_, _ = drainWriterValue(t, firstDone, "first append")
		}
	}()
	awaitWriterSignal(t, factory.started, "stream creation start")

	waitCtx, cancelWait := context.WithTimeout(context.Background(), 20*time.Millisecond)
	waiterDone := make(chan AppendOutcome, 1)
	waiterDrained := false
	go func() { waiterDone <- w.Append(waitCtx, [][]byte{{2}}) }()
	defer func() {
		cancelWait()
		if !waiterDrained {
			factory.unblock()
			_, _ = drainWriterValue(t, waiterDone, "waiting append")
		}
	}()
	waiterOut := awaitWriterValueTimeout(t, waiterDone, 250*time.Millisecond, "concurrent waiter to honor attempt deadline")
	waiterDrained = true
	if !errors.Is(waiterOut.Err, context.DeadlineExceeded) {
		t.Fatalf("waiting append error = %v, want deadline exceeded", waiterOut.Err)
	}
	if got := factory.callCount(); got != 1 {
		t.Fatalf("stream factory called %d times while creation was shared, want 1", got)
	}

	factory.unblock()
	firstOut := awaitWriterValue(t, firstDone, "first append")
	firstDrained = true
	if firstOut.Err != nil {
		t.Fatalf("first append failed after shared creation: %v", firstOut.Err)
	}
	if got := factory.callCount(); got != 1 {
		t.Fatalf("stream factory called %d times, want 1", got)
	}
}

func TestRetiredGenerationWindowBoundsRepeatedNoACK(t *testing.T) {
	var mu sync.Mutex
	var streams []*stickyNoACKStream
	w := &Writer{
		opts:        WriterOptions{Project: "p", Dataset: "d", Table: "t", MaxRequestBytes: 1},
		lifetimeCtx: context.Background(),
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			s := newStickyNoACKStream()
			mu.Lock()
			streams = append(streams, s)
			mu.Unlock()
			return s, nil
		},
	}
	completeAll := func() {
		mu.Lock()
		owned := append([]*stickyNoACKStream(nil), streams...)
		mu.Unlock()
		for _, s := range owned {
			s.result.complete(nil)
		}
	}
	defer closeWriterBounded(t, w)
	defer completeAll()

	appendAndCancel := func() AppendOutcome {
		mu.Lock()
		before := len(streams)
		mu.Unlock()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan AppendOutcome, 1)
		drained := false
		go func() { done <- w.Append(ctx, [][]byte{{1}}) }()
		defer func() {
			cancel()
			if !drained {
				completeAll()
				_, _ = drainWriterValue(t, done, "canceled append")
			}
		}()
		deadline := time.NewTimer(writerTestWaitTimeout)
		defer deadline.Stop()
		for {
			mu.Lock()
			var latest *stickyNoACKStream
			if len(streams) > before {
				latest = streams[len(streams)-1]
			}
			mu.Unlock()
			if latest != nil {
				select {
				case <-latest.result.started:
					cancel()
					out := awaitWriterValue(t, done, "canceled append")
					drained = true
					return out
				default:
				}
			}
			select {
			case <-deadline.C:
				t.Fatal("timed out waiting for stream append to start")
			default:
			}
			time.Sleep(time.Millisecond)
		}
	}

	for range 2 {
		if out := appendAndCancel(); out.Verdict.Class != Uncertain {
			t.Fatalf("canceled append class = %s, want uncertain", out.Verdict.Class)
		}
	}

	w.mu.Lock()
	slot := w.slots[0]
	w.mu.Unlock()
	thirdCtx, expireThird, cancelThird := newTriggeredDeadlineContext(context.Background())
	thirdDone := make(chan AppendOutcome, 1)
	thirdDrained := false
	go func() { thirdDone <- w.Append(thirdCtx, [][]byte{{3}}) }()
	defer func() {
		cancelThird()
		if !thirdDrained {
			completeAll()
			closeWriterBounded(t, w)
			_, _ = drainWriterValue(t, thirdDone, "third append")
		}
	}()
	awaitCondition(t, "third append to register generation waiter", func() bool {
		slot.mu.Lock()
		waiting := slot.generationSignal != nil
		slot.mu.Unlock()
		return waiting
	})
	expireThird()
	third := awaitWriterValueTimeout(t, thirdDone, writerTestWaitTimeout, "third append while generation window is full")
	thirdDrained = true
	cancelThird()
	if !errors.Is(third.Err, context.DeadlineExceeded) {
		t.Fatalf("third append error = %v, want deadline while generation window is full", third.Err)
	}
	if third.Verdict.Class != Retryable || third.Verdict.Label == LabelUncertainAck {
		t.Fatalf("pre-dispatch verdict = %s/%s, want retryable and not uncertain",
			third.Verdict.Class, third.Verdict.Label)
	}

	mu.Lock()
	created := len(streams)
	mu.Unlock()
	completeAll()
	closeCtx, cancelClose := context.WithTimeout(context.Background(), writerTestWaitTimeout)
	defer cancelClose()
	if err := w.CloseContext(closeCtx); err != nil {
		t.Fatal(err)
	}
	if created != 2 {
		t.Fatalf("created %d unresolved stream generations, want hard bound 2", created)
	}
}

func TestAppendDrainsAtConfiguredFlowWindow(t *testing.T) {
	s := newFlowWindowStream(2)
	w := &Writer{
		opts: WriterOptions{
			Project: "p", Dataset: "d", Table: "t", MaxRequestBytes: 1, MaxInflightRequests: 2,
		},
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) { return s, nil },
	}
	defer closeWriterBounded(t, w)

	done := make(chan AppendOutcome, 1)
	drained := false
	go func() { done <- w.Append(context.Background(), [][]byte{{1}, {2}, {3}, {4}, {5}}) }()
	defer func() {
		if !drained {
			closeWriterBounded(t, w)
			_, _ = drainWriterValue(t, done, "flow-window append")
		}
	}()
	out := awaitWriterValueTimeout(t, done, time.Second, "Append to drain configured flow window")
	drained = true
	if out.Err != nil || out.AcknowledgedRows != 5 {
		t.Fatalf("append outcome = %+v, want all five rows acknowledged", out)
	}
	closeCtx, cancelClose := context.WithTimeout(context.Background(), writerTestWaitTimeout)
	defer cancelClose()
	if err := w.CloseContext(closeCtx); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentAppendsShareGenerationFlowWindow(t *testing.T) {
	s := newConcurrentFlowWindowStream(2)
	w := &Writer{
		opts: WriterOptions{
			Project: "p", Dataset: "d", Table: "t", MaxRequestBytes: 1, MaxInflightRequests: 2,
		},
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) { return s, nil },
	}
	defer closeWriterBounded(t, w)

	done := make(chan AppendOutcome, 2)
	drained := 0
	go func() { done <- w.Append(context.Background(), [][]byte{{1}, {1}}) }()
	go func() { done <- w.Append(context.Background(), [][]byte{{2}, {2}}) }()
	defer func() {
		if drained < 2 {
			closeWriterBounded(t, w)
			drainWriterRemaining(t, done, 2-drained, "concurrent flow-window append")
		}
	}()
	for range 2 {
		out := awaitWriterValueTimeout(t, done, time.Second, "concurrent Append on stream-wide flow window")
		drained++
		if out.Err != nil || out.AcknowledgedRows != 2 {
			t.Fatalf("append outcome = %+v, want two acknowledged rows", out)
		}
	}
	closeCtx, cancelClose := context.WithTimeout(context.Background(), writerTestWaitTimeout)
	defer cancelClose()
	if err := w.CloseContext(closeCtx); err != nil {
		t.Fatal(err)
	}
}

func TestAppendWaitingForGenerationSlotTimesOutBeforeDispatch(t *testing.T) {
	pending := newControlledResult()
	s := &scriptedStream{results: []appendResult{pending, fakeResult{}}}
	w, createdWith := newScriptedWriter(s)
	w.opts.MaxInflightRequests = 1
	defer closeWriterBounded(t, w)
	defer pending.complete(nil)

	firstDone := make(chan AppendOutcome, 1)
	firstDrained := false
	go func() { firstDone <- w.Append(context.Background(), [][]byte{{1}}) }()
	defer func() {
		if !firstDrained {
			pending.complete(nil)
			closeWriterBounded(t, w)
			_, _ = drainWriterValue(t, firstDone, "first append")
		}
	}()
	awaitWriterSignal(t, pending.started, "first append result start")

	w.mu.Lock()
	slot := w.slots[0]
	w.mu.Unlock()
	ctx, expire, cancel := newTriggeredDeadlineContext(context.Background())
	waitingDone := make(chan AppendOutcome, 1)
	waitingDrained := false
	go func() { waitingDone <- w.Append(ctx, [][]byte{{2}}) }()
	defer func() {
		cancel()
		if !waitingDrained {
			pending.complete(nil)
			closeWriterBounded(t, w)
			_, _ = drainWriterValue(t, waitingDone, "waiting append")
		}
	}()
	awaitCondition(t, "waiting append to register dispatch slot waiter", func() bool {
		slot.mu.Lock()
		waiting := slot.ms != nil && slot.ms.slotSignal != nil
		slot.mu.Unlock()
		return waiting
	})
	expire()
	waiting := awaitWriterValueTimeout(t, waitingDone, writerTestWaitTimeout, "waiting append before dispatch")
	waitingDrained = true
	cancel()
	if !errors.Is(waiting.Err, context.DeadlineExceeded) {
		t.Fatalf("waiting append error = %v, want deadline exceeded", waiting.Err)
	}
	if waiting.Verdict.Class != Retryable || waiting.Verdict.Label == LabelUncertainAck {
		t.Fatalf("pre-dispatch verdict = %s/%s, want retryable and not uncertain",
			waiting.Verdict.Class, waiting.Verdict.Label)
	}
	if s.calls != 1 {
		t.Fatalf("AppendRows calls = %d, want timed-out request not dispatched", s.calls)
	}

	pending.complete(nil)
	firstOut := awaitWriterValue(t, firstDone, "first append")
	firstDrained = true
	if firstOut.Err != nil {
		t.Fatalf("first append failed: %v", firstOut.Err)
	}
	if out := w.Append(context.Background(), [][]byte{{3}}); out.Err != nil {
		t.Fatalf("append after slot release failed: %v", out.Err)
	}
	if len(*createdWith) != 1 {
		t.Fatalf("created %d streams, want pre-dispatch timeout to keep the generation", len(*createdWith))
	}
	closeCtx, cancelClose := context.WithTimeout(context.Background(), writerTestWaitTimeout)
	defer cancelClose()
	if err := w.CloseContext(closeCtx); err != nil {
		t.Fatal(err)
	}
}

func TestCloseOverlappingActiveAppend(t *testing.T) {
	result := newControlledResult()
	s := &closeCompletesStream{result: result}
	w := &Writer{
		opts:    WriterOptions{Project: "p", Dataset: "d", Table: "t", MaxRequestBytes: 1},
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) { return s, nil },
	}
	defer closeWriterBounded(t, w)
	defer result.complete(context.Canceled)

	appendDone := make(chan AppendOutcome, 1)
	appendDrained := false
	go func() { appendDone <- w.Append(context.Background(), [][]byte{{1}}) }()
	defer func() {
		if !appendDrained {
			result.complete(context.Canceled)
			closeWriterBounded(t, w)
			_, _ = drainWriterValue(t, appendDone, "overlapping append")
		}
	}()
	awaitWriterSignal(t, result.started, "active append result start")
	closeDone := make(chan error, 1)
	closeDrained := false
	go func() { closeDone <- w.Close() }()
	defer func() {
		if !closeDrained {
			result.complete(context.Canceled)
			_, _ = drainWriterValue(t, closeDone, "overlapping Close")
		}
	}()

	_ = awaitWriterValueTimeout(t, appendDone, time.Second, "active Append after Close retired its stream")
	appendDrained = true
	err := awaitWriterValueTimeout(t, closeDone, time.Second, "Close overlapping active Append")
	closeDrained = true
	if err != nil {
		t.Fatal(err)
	}
	if out := w.Append(context.Background(), [][]byte{{2}}); out.Err == nil {
		t.Fatal("append after Close unexpectedly succeeded")
	}
}

// A caller that reaches the writer after shutdown began gets its batch handed
// back to exporterhelper, labeled as shutdown. A permanent verdict would drop
// telemetry the persistent queue could otherwise keep.
func TestAppendAfterCloseIsShutdownNotPermanent(t *testing.T) {
	w := newTestWriter(&fakeStream{results: []appendResult{fakeResult{}}})
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	out := w.Append(context.Background(), [][]byte{{1}})
	if out.Verdict.Class != Retryable || out.Verdict.Label != LabelShutdown {
		t.Fatalf("append after Close = %s/%s (%v), want retryable/%s",
			out.Verdict.Class, out.Verdict.Label, out.Err, LabelShutdown)
	}
}

func TestCloseCancelsOwnedContextBeforeClosingStream(t *testing.T) {
	w := &Writer{
		opts: WriterOptions{Project: "p", Dataset: "d", Table: "t", MaxRequestBytes: 1},
		factory: func(ctx context.Context, _ ...managedwriter.WriterOption) (stream, error) {
			return &lifecycleBoundCloseStream{ctx: ctx}, nil
		},
	}
	if out := w.Append(context.Background(), [][]byte{{1}}); out.Err != nil {
		t.Fatalf("creating the lifecycle-bound stream: %v", out.Err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
}

// A managed stream retains the context used to create it. An exporterhelper
// attempt context is canceled as soon as that attempt returns, so retaining it
// here would poison every later append on the same stream.
func TestStreamFactoryDoesNotRetainAttemptContext(t *testing.T) {
	s := &scriptedStream{results: []appendResult{fakeResult{}}}
	w, createdWith := newScriptedWriter(s)

	attemptCtx, cancelAttempt := context.WithCancel(context.Background())
	out := w.Append(attemptCtx, [][]byte{{1}})
	if out.Err != nil {
		t.Fatalf("append failed: %v", out.Err)
	}
	cancelAttempt()

	if len(*createdWith) != 1 {
		t.Fatalf("created %d streams, want 1", len(*createdWith))
	}
	select {
	case <-(*createdWith)[0].Done():
		t.Fatal("stream factory retained the canceled append-attempt context")
	default:
	}
}

// Every result already handed back by AppendRows must be observed even when
// an earlier split fails. Returning early leaves managedwriter flow-control
// capacity occupied by results the exporter never accounts for.
func TestAppendDrainsEveryDispatchedResultAfterResultFailure(t *testing.T) {
	failed := newControlledResult()
	succeeded := newControlledResult()
	failed.complete(status.Error(codes.Unavailable, "down"))
	succeeded.complete(nil)
	s := &scriptedStream{results: []appendResult{failed, succeeded}}
	w, _ := newScriptedWriter(s)
	w.opts.MaxInflightRequests = 2

	out := w.Append(context.Background(), [][]byte{{1}, {2}})
	if out.Verdict.Class != Retryable {
		t.Fatalf("class = %s, want retryable", out.Verdict.Class)
	}
	if failed.calls() != 1 || succeeded.calls() != 1 {
		t.Fatalf("GetResult calls = failed:%d succeeded:%d, want 1 each",
			failed.calls(), succeeded.calls())
	}
}

func TestAppendStopsDispatchingAfterWindowedResultFailure(t *testing.T) {
	failed := newControlledResult()
	succeeded := newControlledResult()
	failed.complete(status.Error(codes.Unavailable, "down"))
	succeeded.complete(nil)
	s := &scriptedStream{results: []appendResult{failed, succeeded, fakeResult{}}}
	w, _ := newScriptedWriter(s)
	w.opts.MaxInflightRequests = 2

	out := w.Append(context.Background(), [][]byte{{1}, {2}, {3}})
	if out.Verdict.Class != Retryable {
		t.Fatalf("class = %s, want retryable", out.Verdict.Class)
	}
	if s.calls != 2 {
		t.Fatalf("AppendRows calls = %d, want the two requests dispatched before the failure", s.calls)
	}
	if failed.calls() != 1 || succeeded.calls() != 1 {
		t.Fatalf("GetResult calls = failed:%d succeeded:%d, want every dispatched result once",
			failed.calls(), succeeded.calls())
	}
}

// A later dispatch can fail after earlier split requests have already been
// accepted. Those earlier append results still need to be drained.
func TestAppendDrainsDispatchedResultsAfterLaterDispatchFailure(t *testing.T) {
	dispatched := newControlledResult()
	dispatched.complete(nil)
	s := &scriptedStream{
		results:        []appendResult{dispatched, nil},
		dispatchErrors: []error{nil, status.Error(codes.Unavailable, "down")},
	}
	w, _ := newScriptedWriter(s)

	out := w.Append(context.Background(), [][]byte{{1}, {2}})
	if out.Verdict.Class != Retryable {
		t.Fatalf("class = %s, want retryable", out.Verdict.Class)
	}
	if dispatched.calls() != 1 {
		t.Fatalf("first dispatched result was observed %d times, want 1", dispatched.calls())
	}
}

func TestAppendPreservesFirstFailureWhileDrainingWindow(t *testing.T) {
	firstFailure := newControlledResult()
	firstFailure.complete(status.Error(codes.Unavailable, "first result failed"))
	s := &scriptedStream{results: []appendResult{
		firstFailure,
		fakeResult{err: status.Error(codes.InvalidArgument, "second result failed")},
	}}
	w, _ := newScriptedWriter(s)
	w.opts.MaxInflightRequests = 2

	out := w.Append(context.Background(), [][]byte{{1}, {2}})
	if got := status.Code(out.Err); got != codes.Unavailable {
		t.Fatalf("error code = %s, want first transport failure %s", got, codes.Unavailable)
	}
}

// Once AppendRows returns a result, cancellation makes the acknowledgement
// ambiguous. The affected stream generation must be retired before another
// exporterhelper attempt can reuse it.
func TestAppendRetiresGenerationWhenAttemptEndsAfterDispatch(t *testing.T) {
	for name, makeAttempt := range map[string]func() (context.Context, func()){
		"canceled": func() (context.Context, func()) {
			ctx, cancel := context.WithCancel(context.Background())
			return ctx, cancel
		},
		"deadline": func() (context.Context, func()) {
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			return ctx, cancel
		},
	} {
		t.Run(name, func(t *testing.T) {
			pending := newControlledResult()
			first := &scriptedStream{results: []appendResult{pending}}
			second := &scriptedStream{results: []appendResult{fakeResult{}}}
			w, createdWith := newScriptedWriter(first, second)
			defer closeWriterBounded(t, w)
			defer pending.complete(context.Canceled)

			ctx, stop := makeAttempt()
			done := make(chan AppendOutcome, 1)
			drained := false
			go func() { done <- w.Append(ctx, [][]byte{{1}}) }()
			defer func() {
				stop()
				if !drained {
					pending.complete(context.Canceled)
					_, _ = drainWriterValue(t, done, "retired append")
				}
			}()
			awaitWriterSignal(t, pending.started, "pending append result start")
			stop()
			out := awaitWriterValue(t, done, "retired append")
			drained = true

			if out.Verdict.Class != Uncertain || out.Verdict.Label != LabelUncertainAck {
				t.Fatalf("verdict = %s/%s, want uncertain/%s",
					out.Verdict.Class, out.Verdict.Label, LabelUncertainAck)
			}
			if first.closeCount() != 1 {
				t.Fatalf("retired stream was closed %d times, want 1", first.closeCount())
			}

			if next := w.Append(context.Background(), [][]byte{{2}}); next.Err != nil {
				t.Fatalf("next attempt failed: %v", next.Err)
			}
			if len(*createdWith) != 2 {
				t.Fatalf("created %d streams, want a fresh generation", len(*createdWith))
			}
		})
	}
}

// Two append attempts can still be awaiting results from the same generation.
// A late failure from that retired generation must never close the replacement
// stream another attempt has already created.
func TestLateOldGenerationFailureCannotRetireReplacement(t *testing.T) {
	late := newControlledResult()
	retireFirst := newControlledResult()
	retireFirst.complete(status.Error(codes.FailedPrecondition, "finalized"))
	old := &scriptedStream{results: []appendResult{late, retireFirst}}
	replacement := &scriptedStream{results: []appendResult{fakeResult{}}}
	w, _ := newScriptedWriter(old, replacement)
	defer closeWriterBounded(t, w)
	defer late.complete(context.Canceled)

	lateDone := make(chan AppendOutcome, 1)
	lateDrained := false
	go func() {
		lateDone <- w.Append(context.Background(), [][]byte{{1}})
	}()
	defer func() {
		if !lateDrained {
			late.complete(context.Canceled)
			closeWriterBounded(t, w)
			_, _ = drainWriterValue(t, lateDone, "late old-generation append")
		}
	}()
	awaitWriterSignal(t, late.started, "late old-generation append start")

	if out := w.Append(context.Background(), [][]byte{{2}}); !out.Verdict.StreamRecreate {
		t.Fatal("first failure should retire the old generation")
	}
	if out := w.Append(context.Background(), [][]byte{{3}}); out.Err != nil {
		t.Fatalf("replacement append failed: %v", out.Err)
	}

	late.complete(status.Error(codes.FailedPrecondition, "finalized"))
	_ = awaitWriterValueTimeout(t, lateDone, time.Second, "late old-generation append")
	lateDrained = true
	if replacement.closeCount() != 0 {
		t.Fatal("late failure from the old generation closed its replacement")
	}
}

// retiredMidDispatchStream holds the first AppendRows until released and then
// fails it the way managedwriter fails a call whose stream was closed during
// the call: with a plain error from its own writer bookkeeping. Later calls
// return a result that retires the generation.
type retiredMidDispatchStream struct {
	entered chan struct{}
	release chan struct{}

	mu    sync.Mutex
	calls int
}

func (s *retiredMidDispatchStream) AppendRows(
	context.Context, [][]byte, ...managedwriter.AppendOption,
) (appendResult, error) {
	s.mu.Lock()
	s.calls++
	call := s.calls
	s.mu.Unlock()
	if call == 1 {
		close(s.entered)
		<-s.release
		return nil, errors.New(`writer "w" unknown`)
	}
	return fakeResult{err: status.Error(codes.FailedPrecondition, "finalized")}, nil
}

func (s *retiredMidDispatchStream) Close() error { return nil }

// A dispatch that fails because another attempt retired its generation during
// the call failed on this writer's own teardown, not on a service verdict. The
// request may already be on the wire, so it is uncertain; a permanent verdict
// would drop the batch.
func TestDispatchFailureOnRetiredGenerationIsUncertain(t *testing.T) {
	s := &retiredMidDispatchStream{entered: make(chan struct{}), release: make(chan struct{})}
	releaseOnce := sync.OnceFunc(func() { close(s.release) })
	w, _ := newScriptedWriter(s)
	defer closeWriterBounded(t, w)
	defer releaseOnce()

	dispatching := make(chan AppendOutcome, 1)
	drained := false
	go func() { dispatching <- w.Append(context.Background(), [][]byte{{1}}) }()
	defer func() {
		if !drained {
			releaseOnce()
			closeWriterBounded(t, w)
			_, _ = drainWriterValue(t, dispatching, "retired mid-dispatch append")
		}
	}()
	awaitWriterSignal(t, s.entered, "mid-dispatch AppendRows entry")
	if out := w.Append(context.Background(), [][]byte{{2}}); !out.Verdict.StreamRecreate {
		t.Fatal("second append should retire the shared generation")
	}
	releaseOnce()

	out := awaitWriterValue(t, dispatching, "retired mid-dispatch append")
	drained = true
	if out.Verdict.Class != Uncertain || out.Verdict.Label != LabelUncertainAck {
		t.Fatalf("dispatch failed by a concurrent retirement = %s/%s, want uncertain/%s",
			out.Verdict.Class, out.Verdict.Label, LabelUncertainAck)
	}
}

// orphanedResultStream reproduces a race in managedwriter's AppendRows: when
// the call's context ends, or the stream closes, while the call is under way,
// AppendRows can still report success and hand back an AppendResult for a
// request it never sent. Nothing ever resolves that result.
type orphanedResultStream struct{}

func (orphanedResultStream) AppendRows(
	ctx context.Context, _ [][]byte, _ ...managedwriter.AppendOption,
) (appendResult, error) {
	<-ctx.Done()
	return newControlledResult(), nil
}

func (orphanedResultStream) Close() error { return nil }

// Tracking such a result pins its retired generation forever. After two
// attempts hit the race, the two-generation bound would leave no room for a
// replacement and every later append would fail until restart.
func TestOrphanedAppendResultsCannotWedgeWriter(t *testing.T) {
	healthy := &scriptedStream{results: []appendResult{fakeResult{}}}
	w, createdWith := newScriptedWriter(orphanedResultStream{}, orphanedResultStream{}, healthy)
	defer closeWriterBounded(t, w)

	for i := 1; i <= 2; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		out := w.Append(ctx, [][]byte{{byte(i)}})
		cancel()
		if out.Verdict.Class != Uncertain || out.Verdict.Label != LabelUncertainAck {
			t.Fatalf("append %d racing its deadline = %s/%s (%v), want uncertain/%s",
				i, out.Verdict.Class, out.Verdict.Label, out.Err, LabelUncertainAck)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if out := w.Append(ctx, [][]byte{{3}}); out.Err != nil {
		t.Fatalf("append after two orphaned results failed: %v (error_code=%s)", out.Err, out.Verdict.Label)
	}
	if len(*createdWith) != 3 {
		t.Fatalf("created %d stream generations, want a third after the two retired ones", len(*createdWith))
	}
}

// streamFinalizedErr is the stream-scoped FailedPrecondition the service
// returns for a finalized stream. Its StorageError detail names the stream as
// the culprit, so it keeps earning recreations however long the streak runs.
var streamFinalizedErr = func() error {
	st, err := status.New(codes.FailedPrecondition, "finalized").WithDetails(
		&storagepb.StorageError{Code: storagepb.StorageError_STREAM_FINALIZED})
	if err != nil {
		panic(err)
	}
	return st.Err()
}()

// closedUnderDispatchStream holds the first AppendRows until released while a
// sibling's call retires the generation, then reports success for a request
// it never sent: the stream-closure half of the managedwriter race above.
type closedUnderDispatchStream struct {
	entered chan struct{}
	release chan struct{}

	mu    sync.Mutex
	calls int
}

func (s *closedUnderDispatchStream) AppendRows(
	context.Context, [][]byte, ...managedwriter.AppendOption,
) (appendResult, error) {
	s.mu.Lock()
	s.calls++
	call := s.calls
	s.mu.Unlock()
	if call == 1 {
		close(s.entered)
		<-s.release
		return newControlledResult(), nil
	}
	return fakeResult{err: streamFinalizedErr}, nil
}

func (s *closedUnderDispatchStream) Close() error { return nil }

// A success reported after the generation was retired under the call, with
// the attempt still live, is ambiguous too. Tracking it would pin the retired
// generation exactly as an expired attempt's orphan does.
func TestRetiredDispatchSuccessCannotWedgeWriter(t *testing.T) {
	newStream := func() *closedUnderDispatchStream {
		return &closedUnderDispatchStream{entered: make(chan struct{}), release: make(chan struct{})}
	}
	first, second := newStream(), newStream()
	w, _ := newScriptedWriter(first, second, &scriptedStream{results: []appendResult{fakeResult{}}})
	observer := &fakeObserver{}
	w.opts.Observer = observer
	defer closeWriterBounded(t, w)

	for i, s := range []*closedUnderDispatchStream{first, second} {
		func(i int, s *closedUnderDispatchStream) {
			releaseOnce := sync.OnceFunc(func() { close(s.release) })
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			done := make(chan AppendOutcome, 1)
			drained := false
			go func() { done <- w.Append(ctx, [][]byte{{1}}) }()
			defer func() {
				cancel()
				releaseOnce()
				if !drained {
					_, _ = drainWriterValue(t, done, fmt.Sprintf("round %d closed-under-dispatch append", i+1))
				}
			}()
			awaitWriterSignal(t, s.entered, fmt.Sprintf("round %d AppendRows entry", i+1))
			if out := w.Append(context.Background(), [][]byte{{2}}); !out.Verdict.StreamRecreate {
				t.Fatalf("round %d: the sibling should retire the generation", i+1)
			}
			releaseOnce()
			out := awaitWriterValue(t, done, fmt.Sprintf("round %d closed-under-dispatch append", i+1))
			drained = true
			if out.Verdict.Class != Uncertain || out.Verdict.Label != LabelUncertainAck {
				t.Fatalf("round %d: success after retirement = %s/%s, want uncertain/%s",
					i+1, out.Verdict.Class, out.Verdict.Label, LabelUncertainAck)
			}
		}(i, s)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if out := w.Append(ctx, [][]byte{{3}}); out.Err != nil {
		t.Fatalf("append after two closed-under-dispatch successes failed: %v", out.Err)
	}
	if inflight, unresolved, _, _, _ := observer.snapshot(); inflight != 0 || unresolved != 0 {
		t.Fatalf("inflight=%d unresolved=%d, want 0/0", inflight, unresolved)
	}
}

// GetResult returning the canceled attempt context does not mean the
// managedwriter result itself is terminal. The writer must keep a bounded
// lifecycle owner for that result until it resolves or the writer shuts down.
func TestCanceledAttemptTracksResultToTerminalState(t *testing.T) {
	pending := newControlledResult()
	first := &scriptedStream{results: []appendResult{pending}}
	w, _ := newScriptedWriter(first)
	defer closeWriterBounded(t, w)
	defer pending.complete(nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan AppendOutcome, 1)
	drained := false
	go func() { done <- w.Append(ctx, [][]byte{{1}}) }()
	defer func() {
		cancel()
		if !drained {
			pending.complete(nil)
			_, _ = drainWriterValue(t, done, "canceled append")
		}
	}()
	awaitWriterSignal(t, pending.started, "pending append start")
	cancel()
	out := awaitWriterValue(t, done, "canceled append")
	drained = true
	if out.Verdict.Class != Uncertain {
		t.Fatalf("class = %s, want uncertain", out.Verdict.Class)
	}

	// One call belongs to the canceled attempt; the second is the retained
	// lifecycle owner. Without it the pending result is abandoned.
	pending.waitForCalls(t, 2)
	pending.complete(nil)
	closeCtx, cancelClose := context.WithTimeout(context.Background(), writerTestWaitTimeout)
	defer cancelClose()
	if err := w.CloseContext(closeCtx); err != nil {
		t.Fatalf("close failed: %v", err)
	}
}

func TestCanceledAttemptTelemetryReturnsToZero(t *testing.T) {
	pending := newControlledResult()
	first := &scriptedStream{results: []appendResult{pending}}
	observer := &fakeObserver{}
	w, _ := newScriptedWriter(first)
	w.opts.Observer = observer
	defer closeWriterBounded(t, w)
	defer pending.complete(nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan AppendOutcome, 1)
	drained := false
	go func() { done <- w.Append(ctx, [][]byte{{1}}) }()
	defer func() {
		cancel()
		if !drained {
			pending.complete(nil)
			_, _ = drainWriterValue(t, done, "canceled append")
		}
	}()
	awaitWriterSignal(t, pending.started, "pending append start")
	cancel()
	out := awaitWriterValue(t, done, "canceled append")
	drained = true
	if out.Verdict.Class != Uncertain {
		t.Fatalf("class = %s, want uncertain", out.Verdict.Class)
	}
	pending.waitForCalls(t, 2)

	inflight, unresolved, _, timeouts, retirements := observer.snapshot()
	if inflight != 1 || unresolved != 1 || timeouts != 1 || retirements != 1 {
		t.Fatalf("during drain: inflight=%d unresolved=%d timeouts=%d retirements=%d, want 1 each",
			inflight, unresolved, timeouts, retirements)
	}

	pending.complete(nil)
	closeCtx, cancelClose := context.WithTimeout(context.Background(), writerTestWaitTimeout)
	defer cancelClose()
	if err := w.CloseContext(closeCtx); err != nil {
		t.Fatal(err)
	}
	inflight, unresolved, waits, _, _ := observer.snapshot()
	if inflight != 0 || unresolved != 0 || waits != 1 {
		t.Fatalf("after drain: inflight=%d unresolved=%d waits=%d, want 0/0/1",
			inflight, unresolved, waits)
	}
}

// This matches the historical shipped relationship: ten queue consumers and
// eight managedwriter flow-control slots. All ten attempts must return after a
// no-ACK timeout, and a later append must recover on a fresh generation.
func TestTenConcurrentAttemptsRecoverFromEightSlotNoACK(t *testing.T) {
	stuck := newBoundedNoACKStream(8)
	replacement := &scriptedStream{results: []appendResult{fakeResult{}}}
	w, _ := newScriptedWriter(stuck, replacement)
	defer closeWriterBounded(t, w)

	const attempts = 10
	// The attempts end together, as a shared deadline would. Ending them one
	// at a time would let an attempt scheduled late start after the stuck
	// generation retired, with a live context, and consume the replacement's
	// only scripted result.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan AppendOutcome, attempts)
	drained := 0
	for range attempts {
		go func() { done <- w.Append(ctx, [][]byte{{1}}) }()
	}
	defer func() {
		cancel()
		if drained < attempts {
			closeWriterBounded(t, w)
			drainWriterRemaining(t, done, attempts-drained, "concurrent no-ACK append")
		}
	}()
	stuck.waitForCalls(t, 8)
	cancel()
	for range attempts {
		_ = awaitWriterValueTimeout(t, done, time.Second, "concurrent append to return after cancellation")
		drained++
	}

	if out := w.Append(context.Background(), [][]byte{{2}}); out.Err != nil {
		t.Fatalf("append after no-ACK generation failed: %v", out.Err)
	}
	if stuck.closeCount() != 1 {
		t.Fatalf("stuck generation closed %d times, want once", stuck.closeCount())
	}
	closeCtx, cancelClose := context.WithTimeout(context.Background(), writerTestWaitTimeout)
	defer cancelClose()
	if err := w.CloseContext(closeCtx); err != nil {
		t.Fatal(err)
	}
}

type boundedNoACKStream struct {
	mu      sync.Mutex
	calls   int
	closed  int
	slots   chan struct{}
	results []*controlledResult
}

func newBoundedNoACKStream(slots int) *boundedNoACKStream {
	return &boundedNoACKStream{slots: make(chan struct{}, slots)}
}

func (s *boundedNoACKStream) AppendRows(
	ctx context.Context, _ [][]byte, _ ...managedwriter.AppendOption,
) (appendResult, error) {
	s.mu.Lock()
	s.calls++
	s.mu.Unlock()
	select {
	case s.slots <- struct{}{}:
		result := newControlledResult()
		s.mu.Lock()
		s.results = append(s.results, result)
		s.mu.Unlock()
		return result, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (s *boundedNoACKStream) Close() error {
	s.mu.Lock()
	s.closed++
	results := append([]*controlledResult(nil), s.results...)
	s.mu.Unlock()
	for _, result := range results {
		result.complete(context.Canceled)
	}
	return nil
}

func (s *boundedNoACKStream) closeCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *boundedNoACKStream) waitForCalls(t *testing.T, want int) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		calls := s.calls
		s.mu.Unlock()
		if calls == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("AppendRows calls did not reach %d", want)
}

func TestCanceledManagedStreamIsDistinguishedFromShutdown(t *testing.T) {
	lifetimeCtx, cancelLifetime := context.WithCancel(context.Background())
	w := &Writer{lifetimeCtx: lifetimeCtx}

	req := requestSlice{rows: [][]byte{{1}}}
	v, ended := w.classifyAppendFailure(context.Background(), context.Canceled, req)
	if ended || v.Label != LabelCanceled {
		t.Fatalf("runtime cancellation = %s ended=%v, want %s/false", v.Label, ended, LabelCanceled)
	}

	cancelLifetime()
	v, ended = w.classifyAppendFailure(context.Background(), context.Canceled, req)
	if ended || v.Label != LabelShutdown {
		t.Fatalf("shutdown cancellation = %s ended=%v, want %s/false", v.Label, ended, LabelShutdown)
	}
}

// A backend may never resolve an abandoned result. Shutdown must cancel and
// join the lifecycle waiter rather than leak it indefinitely.
func TestCloseJoinsUnresolvedResultOwner(t *testing.T) {
	pending := newControlledResult()
	first := &scriptedStream{results: []appendResult{pending}}
	obs := &fakeObserver{}
	w, _ := newScriptedWriter(first)
	w.opts.Observer = obs
	defer closeWriterBounded(t, w)
	defer pending.complete(context.Canceled)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan AppendOutcome, 1)
	drained := false
	go func() { done <- w.Append(ctx, [][]byte{{1}}) }()
	defer func() {
		cancel()
		if !drained {
			pending.complete(context.Canceled)
			_, _ = drainWriterValue(t, done, "canceled append")
		}
	}()
	awaitWriterSignal(t, pending.started, "pending append start")
	cancel()
	_ = awaitWriterValue(t, done, "canceled append")
	drained = true
	pending.waitForCalls(t, 2)
	if _, unresolved, _, _, _ := obs.snapshot(); unresolved != 1 {
		t.Fatalf("unresolved results before Close = %d, want 1", unresolved)
	}

	closed := make(chan error, 1)
	closeDrained := false
	go func() { closed <- w.Close() }()
	defer func() {
		if !closeDrained {
			pending.complete(context.Canceled)
			_, _ = drainWriterValue(t, closed, "Writer.Close")
		}
	}()
	err := awaitWriterValueTimeout(t, closed, time.Second, "Close to cancel and join unresolved result owner")
	closeDrained = true
	if err != nil {
		t.Fatalf("close failed: %v", err)
	}
	if _, unresolved, _, _, _ := obs.snapshot(); unresolved != 0 {
		t.Fatalf("unresolved results after Close = %d, want 0", unresolved)
	}
}

// Acknowledged rows must only be counted after the service confirms them.
func TestAppendCountsNothingOnFailure(t *testing.T) {
	s := &fakeStream{results: []appendResult{fakeResult{err: status.Error(codes.Unavailable, "down")}}}
	out := newTestWriter(s).Append(context.Background(), [][]byte{{1}, {2}})

	if out.AcknowledgedRows != 0 {
		t.Fatalf("acknowledged %d rows on a failed append, want 0", out.AcknowledgedRows)
	}
	if out.Verdict.Class != Retryable {
		t.Fatalf("class = %s, want retryable", out.Verdict.Class)
	}
}

// Row errors are reported per row, with indices translated into the caller's
// batch coordinates rather than the request's.
func TestAppendReportsRowErrors(t *testing.T) {
	resp := &storagepb.AppendRowsResponse{
		RowErrors: []*storagepb.RowError{
			{Index: 1, Code: storagepb.RowError_FIELDS_ERROR, Message: "bad field body"},
		},
	}
	s := &fakeStream{results: []appendResult{fakeResult{err: errors.New("row errors"), resp: resp}}}

	out := newTestWriter(s).Append(context.Background(), [][]byte{{1}, {2}, {3}})
	if len(out.RowErrors) != 1 {
		t.Fatalf("got %d row errors, want 1", len(out.RowErrors))
	}
	if out.RowErrors[0].Index != 1 {
		t.Fatalf("row index = %d, want 1", out.RowErrors[0].Index)
	}
}

// An invalid stream must be torn down so the next append rebuilds it, rather
// than retrying forever against a stream the service has finalized.
func TestAppendRecreatesStreamOnInvalidStream(t *testing.T) {
	s := &fakeStream{results: []appendResult{fakeResult{err: status.Error(codes.FailedPrecondition, "finalized")}}}
	w := newTestWriter(s)

	out := w.Append(context.Background(), [][]byte{{1}})
	if !out.Verdict.StreamRecreate {
		t.Fatal("expected the verdict to call for a stream recreate")
	}
	if s.closed == 0 {
		t.Fatal("the stream should have been closed so the next append rebuilds it")
	}
	if w.hasCurrentStream() {
		t.Fatal("writer should have dropped its stream reference")
	}
}

func TestAppendEmptyIsNoop(t *testing.T) {
	s := &fakeStream{}
	out := newTestWriter(s).Append(context.Background(), nil)
	if out.Err != nil || out.AcknowledgedRows != 0 || s.calls != 0 {
		t.Fatalf("empty append should do nothing, got %+v after %d calls", out, s.calls)
	}
}

func TestWriterOptionsRefs(t *testing.T) {
	o := WriterOptions{Project: "p", Dataset: "d", Table: "t"}
	if got, want := o.TableRef(), "projects/p/datasets/d/tables/t"; got != want {
		t.Errorf("TableRef() = %q, want %q", got, want)
	}
	if got, want := o.TableID(), "p.d.t"; got != want {
		t.Errorf("TableID() = %q, want %q", got, want)
	}
}

// Retry ownership is a contract, not a default. If write retries were ever
// enabled here, managedwriter and exporterhelper would both replay and the
// at-most-N+1 duplicate bound would stop holding.
func TestWriteRetriesAreExplicitlyDisabled(t *testing.T) {
	w := newTestWriter(&fakeStream{})
	w.opts.Descriptor = nil
	managedStream := &managedwriter.ManagedStream{}
	opts := w.writerOptions()
	if len(opts) == 0 {
		t.Fatal("expected writer options")
	}
	// The retry-ownership option is deliberately last in writerOptions. Apply
	// it in isolation because the other options require a fully constructed
	// ManagedStream and are unrelated to this contract.
	opts[len(opts)-1](managedStream)

	// WriterOption intentionally exposes behavior rather than state. The
	// dependency is pinned, so inspecting its configured retry strategy here
	// gives us a direct regression assertion instead of counting opaque
	// options: EnableWriteRetries(true) makes this field non-nil.
	retry := reflect.ValueOf(managedStream).Elem().FieldByName("retry")
	if !retry.IsValid() {
		t.Fatal("managedwriter retry field changed; re-verify the pinned dependency's retry contract")
	}
	if !retry.IsNil() {
		t.Fatal("managedwriter write retries are enabled; exporterhelper must be the sole retry owner")
	}
}

func TestAppendTracksAckedRangesAcrossSplitRequests(t *testing.T) {
	first := newControlledResult()
	second := newControlledResult()
	first.complete(nil)
	second.complete(status.Error(codes.Unavailable, "second sub-request failed"))

	s := &scriptedStream{results: []appendResult{first, second}}
	w, _ := newScriptedWriter(s)
	w.opts.MaxRequestBytes = 250
	w.opts.MaxInflightRequests = 2

	row := make([]byte, 60)
	out := w.Append(context.Background(), [][]byte{row, row, row, row})
	if out.AcknowledgedRows != 2 {
		t.Fatalf("acknowledged %d rows, want 2 from first sub-request", out.AcknowledgedRows)
	}
	if len(out.AckedRanges) != 1 || out.AckedRanges[0] != [2]int{0, 2} {
		t.Fatalf("AckedRanges = %v, want [[0 2]]", out.AckedRanges)
	}
	for i, want := range []bool{true, true, false, false} {
		if got := out.IsAcked(i); got != want {
			t.Errorf("IsAcked(%d) = %v, want %v", i, got, want)
		}
	}
}

func TestAppendStreamRecreateOutranksPermanentAndStopsDispatch(t *testing.T) {
	t.Run("StreamRecreate outranks plain Permanent across concurrent sub-requests", func(t *testing.T) {
		first := newControlledResult()
		second := newControlledResult()
		first.complete(status.Error(codes.InvalidArgument, "malformed request"))
		second.complete(status.Error(codes.FailedPrecondition, "stream is finalized"))

		s := &scriptedStream{results: []appendResult{first, second}}
		w, _ := newScriptedWriter(s)
		w.opts.MaxRequestBytes = 100
		w.opts.MaxInflightRequests = 2

		row := make([]byte, 60)
		out := w.Append(context.Background(), [][]byte{row, row})
		if !out.Verdict.StreamRecreate || out.Verdict.Label != LabelInvalidStream {
			t.Fatalf("out.Verdict = %+v, want StreamRecreate=true with label=%s", out.Verdict, LabelInvalidStream)
		}
	})

	t.Run("StreamRecreate stops subsequent sub-request dispatch and preserves verdict label", func(t *testing.T) {
		first := newControlledResult()
		second := newControlledResult()
		first.complete(status.Error(codes.InvalidArgument, "Schema mismatch for field foo"))
		second.complete(nil)

		s := &scriptedStream{results: []appendResult{first, second}}
		w, _ := newScriptedWriter(s)
		w.opts.MaxRequestBytes = 100
		w.opts.MaxInflightRequests = 1

		row := make([]byte, 60)
		out := w.Append(context.Background(), [][]byte{row, row})
		if s.calls != 1 {
			t.Fatalf("AppendRows calls = %d, want 1 (replayOwed stops second sub-request dispatch)", s.calls)
		}
		if !out.Verdict.StreamRecreate || out.Verdict.Label != LabelSchemaMismatch {
			t.Fatalf("out.Verdict = %+v, want StreamRecreate=true and label=%s preserved without errStreamRetired overwrite",
				out.Verdict, LabelSchemaMismatch)
		}
	})
}

func TestWriterAdaptiveBackpressureThrottleAndRecovery(t *testing.T) {
	now := time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)
	bp := NewBackpressureController(BackpressureOptions{
		MinRequestBytes:     200,
		MaxRequestBytes:     800,
		MinInflightRequests: 1,
		MaxInflightRequests: 4,
		DecreaseFactor:      0.5,
		RecoveryInterval:    10 * time.Second,
		LatencyThreshold:    2 * time.Second,
		Now:                 func() time.Time { return now },
	})
	obs := &fakeObserver{}

	quotaErr := status.Error(codes.ResourceExhausted, throughputQuotaPrefix+" for project x")
	s := &fakeStream{
		results: []appendResult{
			fakeResult{err: quotaErr},
			fakeResult{},
			fakeResult{},
		},
	}
	w := &Writer{
		opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "otel_spans",
			Signal:              "spans",
			MaxRequestBytes:     800,
			MaxInflightRequests: 4,
			Observer:            obs,
			Backpressure:        bp,
		},
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			return s, nil
		},
	}
	defer closeWriterBounded(t, w)

	// 4 rows of 120 bytes each -> fits in one 800-byte request initially.
	row := make([]byte, 120)
	first := w.Append(context.Background(), [][]byte{row, row, row, row})
	if first.Err == nil || first.Verdict.Class != Retryable || first.Verdict.Label != LabelQuota {
		t.Fatalf("first Append outcome = %+v, want retryable quota_exhausted", first)
	}
	if s.calls != 1 {
		t.Fatalf("AppendRows calls on 1st attempt = %d, want 1 (no internal retry)", s.calls)
	}
	if got := bp.EffectiveRequestBytes(); got != 400 {
		t.Fatalf("EffectiveRequestBytes() after throttle = %d, want 400", got)
	}
	if got := bp.EffectiveInflightRequests(); got != 2 {
		t.Fatalf("EffectiveInflightRequests() after throttle = %d, want 2", got)
	}

	// Second attempt (simulating exporterhelper retry) splits the same 4 rows
	// under the 400-byte effective limit into 2 sub-requests of 2 rows each.
	now = now.Add(11 * time.Second)
	second := w.Append(context.Background(), [][]byte{row, row, row, row})
	if second.Err != nil || second.AcknowledgedRows != 4 {
		t.Fatalf("second Append outcome = %+v, want 4 acknowledged rows", second)
	}
	if s.calls != 3 {
		t.Fatalf("total AppendRows calls = %d, want 3 (1 failed + 2 split sub-requests)", s.calls)
	}
	// Clean ack after RecoveryInterval stepped effective bytes up from 400 to 460 (+10% of 600 span).
	if got := bp.EffectiveRequestBytes(); got != 460 {
		t.Fatalf("EffectiveRequestBytes() after recovery = %d, want 460", got)
	}

	obs.mu.Lock()
	events := append([]string(nil), obs.backpressureEvents...)
	obs.mu.Unlock()
	if !reflect.DeepEqual(events, []string{"throttle", "recovery"}) {
		t.Fatalf("backpressure events = %v, want [throttle recovery]", events)
	}
}

func TestWriterAdaptiveBackpressureOversizeMultiRowRetryable(t *testing.T) {
	now := time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)
	bp := NewBackpressureController(BackpressureOptions{
		MinRequestBytes:     200,
		MaxRequestBytes:     800,
		MinInflightRequests: 1,
		MaxInflightRequests: 4,
		DecreaseFactor:      0.5,
		RecoveryInterval:    10 * time.Second,
		Now:                 func() time.Time { return now },
	})
	oversizeErr := status.Error(codes.ResourceExhausted, "Request payload size exceeds the limit: 10485760 bytes.")
	s := &fakeStream{
		results: []appendResult{
			fakeResult{err: oversizeErr},
			fakeResult{err: oversizeErr},
			fakeResult{err: oversizeErr},
			fakeResult{err: oversizeErr},
		},
	}
	w := &Writer{
		opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "otel_spans",
			Signal:              "spans",
			MaxRequestBytes:     800,
			MaxInflightRequests: 4,
			Backpressure:        bp,
		},
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			return s, nil
		},
	}
	defer closeWriterBounded(t, w)

	row := make([]byte, 50)
	multiOut := w.Append(context.Background(), [][]byte{row, row})
	if multiOut.Verdict.Class != Retryable || multiOut.Verdict.Label != LabelOversizeRequest {
		t.Fatalf("multi-row oversize verdict above floor = %+v, want Retryable/oversize_request", multiOut.Verdict)
	}
	if got := bp.EffectiveRequestBytes(); got != 400 {
		t.Fatalf("EffectiveRequestBytes() after 1st multi-row oversize = %d, want 400", got)
	}

	// Step down to the floor (200 bytes).
	now = now.Add(300 * time.Millisecond)
	secondOut := w.Append(context.Background(), [][]byte{row, row})
	if secondOut.Verdict.Class != Retryable || secondOut.Verdict.Label != LabelOversizeRequest {
		t.Fatalf("2nd multi-row oversize verdict above floor = %+v, want Retryable/oversize_request", secondOut.Verdict)
	}
	if got := bp.EffectiveRequestBytes(); got != 200 {
		t.Fatalf("EffectiveRequestBytes() after 2nd multi-row oversize = %d, want 200 (floor)", got)
	}

	// Once at MinRequestBytes (200), a multi-row oversize error cannot split any
	// smaller and must stay permanent so retries do not spin without progress.
	now = now.Add(300 * time.Millisecond)
	atFloorOut := w.Append(context.Background(), [][]byte{row, row})
	if atFloorOut.Verdict.Class != Permanent || atFloorOut.Verdict.Label != LabelQuota {
		t.Fatalf("multi-row oversize verdict at floor = %+v, want Permanent/quota_exhausted", atFloorOut.Verdict)
	}

	singleOut := w.Append(context.Background(), [][]byte{row})
	if singleOut.Verdict.Class != Permanent || singleOut.Verdict.Label != LabelQuota {
		t.Fatalf("single-row oversize verdict = %+v, want Permanent/quota_exhausted", singleOut.Verdict)
	}
}

type virtualClockStream struct {
	mu          sync.Mutex
	now         time.Time
	ackLatency  time.Duration
	pendingAcks []*virtualClockAck
}

type virtualClockAck struct {
	readyAt time.Time
	ready   chan struct{}
	closed  bool
}

func (a *virtualClockAck) Ready() <-chan struct{} { return a.ready }

func (a *virtualClockAck) GetResult(context.Context) (int64, error) {
	return 0, nil
}

func (a *virtualClockAck) FullResponse(context.Context) (*storagepb.AppendRowsResponse, error) {
	return nil, nil
}

func newVirtualClockStream(start time.Time, ackLatency time.Duration) *virtualClockStream {
	return &virtualClockStream{now: start, ackLatency: ackLatency}
}

func (s *virtualClockStream) currentTime() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.now
}

func (s *virtualClockStream) advanceLocked(d time.Duration) {
	s.now = s.now.Add(d)
	for _, a := range s.pendingAcks {
		if !a.closed && !s.now.Before(a.readyAt) {
			a.closed = true
			close(a.ready)
		}
	}
}

func (s *virtualClockStream) AppendRows(
	_ context.Context, _ [][]byte, _ ...managedwriter.AppendOption,
) (appendResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ack := &virtualClockAck{
		readyAt: s.now.Add(s.ackLatency),
		ready:   make(chan struct{}),
	}
	s.pendingAcks = append(s.pendingAcks, ack)
	// Simulate 300ms of time passing per dispatch (or ackLatency when larger)
	// so earlier in-flight requests become ready while later ones are still
	// being dispatched.
	s.advanceLocked(s.ackLatency)
	return ack, nil
}

func (s *virtualClockStream) Close() error { return nil }

func TestWriterAckAgeExcludesSubsequentDispatchAndDrainDelay(t *testing.T) {
	t.Run("eight 300ms acks under 2.4s total dispatch stay healthy", func(t *testing.T) {
		start := time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)
		s := newVirtualClockStream(start, 300*time.Millisecond)
		bp := NewBackpressureController(BackpressureOptions{
			MinRequestBytes:     50,
			MaxRequestBytes:     200,
			MinInflightRequests: 1,
			MaxInflightRequests: 8,
			DecreaseFactor:      0.5,
			RecoveryInterval:    10 * time.Second,
			LatencyThreshold:    2 * time.Second,
			Now:                 s.currentTime,
		})
		obs := &fakeObserver{}
		w := &Writer{
			opts: WriterOptions{
				Project:             "p",
				Dataset:             "d",
				Table:               "otel_spans",
				Signal:              "spans",
				MaxRequestBytes:     200,
				MaxInflightRequests: 8,
				Observer:            obs,
				Backpressure:        bp,
			},
			factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
				return s, nil
			},
		}
		defer closeWriterBounded(t, w)

		row := make([]byte, 120)
		rows := make([][]byte, 8)
		for i := range rows {
			rows[i] = row
		}
		out := w.Append(context.Background(), rows)
		if out.Err != nil || out.AcknowledgedRows != 8 {
			t.Fatalf("Append outcome = %+v, want 8 acknowledged rows without error", out)
		}
		if got := bp.EffectiveRequestBytes(); got != 200 {
			t.Fatalf("EffectiveRequestBytes() = %d, want 200 (healthy 300ms acks must not trigger latency step-down)", got)
		}
		if got := bp.EffectiveInflightRequests(); got != 8 {
			t.Fatalf("EffectiveInflightRequests() = %d, want 8", got)
		}
		obs.mu.Lock()
		events := append([]string(nil), obs.backpressureEvents...)
		obs.mu.Unlock()
		if len(events) != 0 {
			t.Fatalf("backpressure events = %v, want none", events)
		}
	})

	t.Run("genuinely slow 2.5s ack triggers latency step-down", func(t *testing.T) {
		start := time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)
		s := newVirtualClockStream(start, 2500*time.Millisecond)
		bp := NewBackpressureController(BackpressureOptions{
			MinRequestBytes:     50,
			MaxRequestBytes:     200,
			MinInflightRequests: 1,
			MaxInflightRequests: 8,
			DecreaseFactor:      0.5,
			RecoveryInterval:    10 * time.Second,
			LatencyThreshold:    2 * time.Second,
			Now:                 s.currentTime,
		})
		obs := &fakeObserver{}
		w := &Writer{
			opts: WriterOptions{
				Project:             "p",
				Dataset:             "d",
				Table:               "otel_spans",
				Signal:              "spans",
				MaxRequestBytes:     200,
				MaxInflightRequests: 8,
				Observer:            obs,
				Backpressure:        bp,
			},
			factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
				return s, nil
			},
		}
		defer closeWriterBounded(t, w)

		out := w.Append(context.Background(), [][]byte{make([]byte, 120)})
		if out.Err != nil || out.AcknowledgedRows != 1 {
			t.Fatalf("Append outcome = %+v, want 1 acknowledged row", out)
		}
		if got := bp.EffectiveRequestBytes(); got != 100 {
			t.Fatalf("EffectiveRequestBytes() after 2.5s ack = %d, want 100", got)
		}
		if got := bp.EffectiveInflightRequests(); got != 4 {
			t.Fatalf("EffectiveInflightRequests() after 2.5s ack = %d, want 4", got)
		}
		obs.mu.Lock()
		events := append([]string(nil), obs.backpressureEvents...)
		obs.mu.Unlock()
		if !reflect.DeepEqual(events, []string{"latency"}) {
			t.Fatalf("backpressure events = %v, want [latency]", events)
		}
	})
}

type countingLatencyStream struct {
	ackLatency      time.Duration
	inflight        atomic.Int64
	peakOutstanding atomic.Int64
	closed          atomic.Int64
}

func (s *countingLatencyStream) AppendRows(
	_ context.Context, _ [][]byte, _ ...managedwriter.AppendOption,
) (appendResult, error) {
	cur := s.inflight.Add(1)
	for {
		peak := s.peakOutstanding.Load()
		if cur <= peak || s.peakOutstanding.CompareAndSwap(peak, cur) {
			break
		}
	}
	res := newControlledResult()
	time.AfterFunc(s.ackLatency, func() {
		s.inflight.Add(-1)
		res.complete(nil)
	})
	return res, nil
}

func (s *countingLatencyStream) Close() error {
	s.closed.Add(1)
	return nil
}

func TestWriterEffectiveInflightEnforcedAtFloor(t *testing.T) {
	now := time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)
	bp := NewBackpressureController(BackpressureOptions{
		MinRequestBytes:     100,
		MaxRequestBytes:     400,
		MinInflightRequests: 1,
		MaxInflightRequests: 4,
		DecreaseFactor:      0.5,
		RecoveryInterval:    10 * time.Second,
		Now:                 func() time.Time { return now },
	})
	// Step the controller down to its floor (1 in-flight).
	bp.OnThrottle()
	now = now.Add(300 * time.Millisecond)
	bp.OnThrottle()
	if got := bp.EffectiveInflightRequests(); got != 1 {
		t.Fatalf("EffectiveInflightRequests() = %d, want 1 at floor", got)
	}

	s := &countingLatencyStream{ackLatency: 2 * time.Millisecond}
	w := &Writer{
		opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "otel_spans",
			Signal:              "spans",
			MaxRequestBytes:     400,
			MaxInflightRequests: 4,
			Backpressure:        bp,
		},
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			return s, nil
		},
	}
	defer closeWriterBounded(t, w)

	const workers = 4
	row := make([]byte, 80)
	outcomes := make(chan AppendOutcome, workers)
	drained := 0
	for range workers {
		go func() {
			outcomes <- w.Append(context.Background(), [][]byte{row, row, row, row})
		}()
	}
	defer func() {
		if drained < workers {
			closeWriterBounded(t, w)
			drainWriterRemaining(t, outcomes, workers-drained, "floor-concurrency append")
		}
	}()
	for range workers {
		out := awaitWriterValue(t, outcomes, "floor-concurrency append")
		drained++
		if out.Err != nil || out.AcknowledgedRows != 4 {
			t.Errorf("Append outcome = %+v, want 4 acknowledged rows", out)
		}
	}

	if got := s.peakOutstanding.Load(); got != 1 {
		t.Fatalf("peak outstanding AppendRows = %d, want 1 at floor", got)
	}
}

type windowHoldStream struct {
	mu      sync.Mutex
	calls   int
	twoSeen chan struct{}
	results []*controlledResult
}

func newWindowHoldStream() *windowHoldStream {
	return &windowHoldStream{twoSeen: make(chan struct{})}
}

func (s *windowHoldStream) AppendRows(
	context.Context, [][]byte, ...managedwriter.AppendOption,
) (appendResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls++
	res := newControlledResult()
	s.results = append(s.results, res)
	if s.calls == 2 {
		close(s.twoSeen)
	}
	return res, nil
}

func (s *windowHoldStream) Close() error {
	s.mu.Lock()
	results := append([]*controlledResult(nil), s.results...)
	s.mu.Unlock()
	for _, r := range results {
		r.complete(context.Canceled)
	}
	return nil
}

func TestWriterAdaptiveWindowCloseWakesWaiters(t *testing.T) {
	bp := NewBackpressureController(BackpressureOptions{
		MinRequestBytes:     100,
		MaxRequestBytes:     400,
		MinInflightRequests: 1,
		MaxInflightRequests: 4,
		DecreaseFactor:      0.5,
		RecoveryInterval:    10 * time.Second,
	})
	// Reduce window from 4 to 2.
	bp.OnThrottle()
	if got := bp.EffectiveInflightRequests(); got != 2 {
		t.Fatalf("EffectiveInflightRequests() = %d, want 2", got)
	}

	s := newWindowHoldStream()
	w := &Writer{
		opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "otel_spans",
			Signal:              "spans",
			MaxRequestBytes:     400,
			MaxInflightRequests: 4,
			Backpressure:        bp,
		},
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			return s, nil
		},
	}

	const callers = 12
	outcomes := make(chan AppendOutcome, callers)
	received := 0
	defer func() {
		closeWriterBounded(t, w)
		drainWriterRemaining(t, outcomes, callers-received, "adaptive-window close outcome")
	}()
	for range callers {
		go func() {
			outcomes <- w.Append(context.Background(), [][]byte{{1}})
		}()
	}

	awaitWriterSignalTimeout(t, s.twoSeen, time.Second, "2 calls to enter AppendRows under reduced window")
	time.Sleep(15 * time.Millisecond)

	s.mu.Lock()
	dispatchedBeforeClose := s.calls
	s.mu.Unlock()
	if dispatchedBeforeClose != 2 {
		t.Fatalf("AppendRows calls before Close = %d, want 2 (effective window)", dispatchedBeforeClose)
	}

	closeCtx, cancelClose := context.WithTimeout(context.Background(), writerTestWaitTimeout)
	defer cancelClose()
	if err := w.CloseContext(closeCtx); err != nil {
		t.Fatalf("CloseContext() failed: %v", err)
	}

	var dispatchedShutdown, queuedShutdown int
	for i := range callers {
		out := awaitWriterValue(t, outcomes, fmt.Sprintf("adaptive-window close outcome %d", i+1))
		received++
		if out.AcknowledgedRows != 0 {
			t.Fatalf("AcknowledgedRows = %d, want 0", out.AcknowledgedRows)
		}
		if out.Verdict.Label != LabelShutdown {
			t.Fatalf("Verdict = %+v, want Label=%s", out.Verdict, LabelShutdown)
		}
		switch out.Verdict.Class {
		case Uncertain:
			dispatchedShutdown++
		case Retryable:
			queuedShutdown++
		default:
			t.Fatalf("unexpected Verdict class during Close: %+v", out.Verdict)
		}
	}
	if dispatchedShutdown != 2 || queuedShutdown != callers-2 {
		t.Fatalf("shutdown classes = (uncertain=%d, retryable=%d), want (2, %d)",
			dispatchedShutdown, queuedShutdown, callers-2)
	}
}

type attemptExpiryVirtualResult struct {
	mu            sync.Mutex
	calls         int
	elapsed       time.Duration
	advanceClock  func(time.Duration)
	cancelAttempt context.CancelFunc
}

func (r *attemptExpiryVirtualResult) Ready() <-chan struct{} { return nil }

func (r *attemptExpiryVirtualResult) GetResult(ctx context.Context) (int64, error) {
	r.mu.Lock()
	r.calls++
	call := r.calls
	r.mu.Unlock()
	if call == 1 {
		r.advanceClock(r.elapsed)
		r.cancelAttempt()
		return 0, ctx.Err()
	}
	return 0, nil
}

func (r *attemptExpiryVirtualResult) FullResponse(ctx context.Context) (*storagepb.AppendRowsResponse, error) {
	_, err := r.GetResult(ctx)
	return nil, err
}

type attemptExpiryVirtualStream struct {
	mu            sync.Mutex
	now           time.Time
	elapsed       time.Duration
	cancelAttempt context.CancelFunc
}

func (s *attemptExpiryVirtualStream) currentTime() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.now
}

func (s *attemptExpiryVirtualStream) advance(d time.Duration) {
	s.mu.Lock()
	s.now = s.now.Add(d)
	s.mu.Unlock()
}

func (s *attemptExpiryVirtualStream) AppendRows(
	_ context.Context, _ [][]byte, _ ...managedwriter.AppendOption,
) (appendResult, error) {
	return &attemptExpiryVirtualResult{
		elapsed:       s.elapsed,
		advanceClock:  s.advance,
		cancelAttempt: s.cancelAttempt,
	}, nil
}

func (s *attemptExpiryVirtualStream) Close() error { return nil }

func TestWriterAttemptEndedFeedbackUsesSlowAckNotThrottle(t *testing.T) {
	for _, tc := range []struct {
		name         string
		elapsed      time.Duration
		wantBytes    int
		wantInflight int
		wantEvents   []string
	}{
		{
			name:         "fast attempt expiry below latency threshold does not throttle",
			elapsed:      100 * time.Millisecond,
			wantBytes:    200,
			wantInflight: 8,
			wantEvents:   nil,
		},
		{
			name:         "slow attempt expiry above latency threshold steps down via latency",
			elapsed:      2500 * time.Millisecond,
			wantBytes:    100,
			wantInflight: 4,
			wantEvents:   []string{"latency"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)
			attemptCtx, cancelAttempt := context.WithCancel(context.Background())
			defer cancelAttempt()

			s := &attemptExpiryVirtualStream{
				now:           start,
				elapsed:       tc.elapsed,
				cancelAttempt: cancelAttempt,
			}
			bp := NewBackpressureController(BackpressureOptions{
				MinRequestBytes:     50,
				MaxRequestBytes:     200,
				MinInflightRequests: 1,
				MaxInflightRequests: 8,
				DecreaseFactor:      0.5,
				RecoveryInterval:    10 * time.Second,
				LatencyThreshold:    2 * time.Second,
				Now:                 s.currentTime,
			})
			obs := &fakeObserver{}
			w := &Writer{
				opts: WriterOptions{
					Project:             "p",
					Dataset:             "d",
					Table:               "otel_spans",
					Signal:              "spans",
					MaxRequestBytes:     200,
					MaxInflightRequests: 8,
					Observer:            obs,
					Backpressure:        bp,
				},
				factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
					return s, nil
				},
			}
			defer closeWriterBounded(t, w)

			out := w.Append(attemptCtx, [][]byte{make([]byte, 120)})
			if out.Verdict.Class != Uncertain || out.Verdict.Label != LabelUncertainAck {
				t.Fatalf("Verdict = %+v, want Uncertain/%s", out.Verdict, LabelUncertainAck)
			}
			if got := bp.EffectiveRequestBytes(); got != tc.wantBytes {
				t.Fatalf("EffectiveRequestBytes() = %d, want %d", got, tc.wantBytes)
			}
			if got := bp.EffectiveInflightRequests(); got != tc.wantInflight {
				t.Fatalf("EffectiveInflightRequests() = %d, want %d", got, tc.wantInflight)
			}
			obs.mu.Lock()
			events := append([]string(nil), obs.backpressureEvents...)
			obs.mu.Unlock()
			if !reflect.DeepEqual(events, tc.wantEvents) {
				t.Fatalf("backpressure events = %v, want %v", events, tc.wantEvents)
			}
		})
	}
}

func TestWriterFloorRecoveryUnderConcurrentLoad(t *testing.T) {
	stepToFloor := func(bp *BackpressureController, advance func(time.Duration)) {
		t.Helper()
		for range 4 {
			bp.OnThrottle()
			advance(300 * time.Millisecond)
		}
		if got := bp.EffectiveInflightRequests(); got != 1 {
			t.Fatalf("EffectiveInflightRequests() = %d, want 1 at floor", got)
		}
	}

	t.Run("virtual-clock stale slow ack does not abandon multi-sub-request batch", func(t *testing.T) {
		start := time.Now().Add(time.Hour)
		s := newVirtualClockStream(start, 20*time.Millisecond)
		bp := NewBackpressureController(BackpressureOptions{
			MinRequestBytes:     200,
			MaxRequestBytes:     1600,
			MinInflightRequests: 1,
			MaxInflightRequests: 8,
			DecreaseFactor:      0.5,
			RecoveryInterval:    time.Second,
			LatencyThreshold:    500 * time.Millisecond,
			Now:                 s.currentTime,
		})
		stepToFloor(bp, s.advanceLocked)
		bp.OnSlowAck(800 * time.Millisecond)

		obs := &fakeObserver{}
		w := &Writer{
			opts: WriterOptions{
				Project:             "p",
				Dataset:             "d",
				Table:               "otel_spans",
				Signal:              "spans",
				MaxRequestBytes:     1600,
				MaxInflightRequests: 8,
				Observer:            obs,
				Backpressure:        bp,
			},
			factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
				return s, nil
			},
		}
		defer closeWriterBounded(t, w)

		row := make([]byte, 120)
		rows := [][]byte{row, row, row}
		attemptStart := s.currentTime()
		deadline := attemptStart.Add(time.Second)
		ctx, cancel := context.WithDeadline(context.Background(), deadline)
		defer cancel()

		out := w.Append(ctx, rows)
		if out.Err != nil {
			t.Fatalf("Append outcome error = %v (verdict %+v), want nil", out.Err, out.Verdict)
		}
		if out.AcknowledgedRows != 3 {
			t.Fatalf("AcknowledgedRows = %d, want 3", out.AcknowledgedRows)
		}
		if elapsed := s.currentTime().Sub(attemptStart); elapsed != 60*time.Millisecond {
			t.Fatalf("virtual elapsed = %v, want 60ms", elapsed)
		}
		if remaining := deadline.Sub(s.currentTime()); remaining != 940*time.Millisecond {
			t.Fatalf("remaining deadline = %v, want 940ms", remaining)
		}
		if _, _, _, _, retirements := obs.snapshot(); retirements != 0 {
			t.Fatalf("stream retirements = %d, want 0", retirements)
		}
	})

	t.Run("default-threshold 3.4s slow ack delivers multi-request batch on 5s deadline", func(t *testing.T) {
		bp := NewBackpressureController(BackpressureOptions{
			MinRequestBytes:     256,
			MaxRequestBytes:     1024,
			MinInflightRequests: 1,
			MaxInflightRequests: 8,
			DecreaseFactor:      0.5,
			RecoveryInterval:    10 * time.Second,
			LatencyThreshold:    2 * time.Second,
		})
		bp.OnSlowAck(3400 * time.Millisecond)
		if got := bp.EffectiveRequestBytes(); got != 512 {
			t.Fatalf("EffectiveRequestBytes() after 3.4s ack = %d, want 512", got)
		}
		if got := bp.EffectiveInflightRequests(); got != 4 {
			t.Fatalf("EffectiveInflightRequests() after 3.4s ack = %d, want 4", got)
		}

		var dispatches atomic.Int32
		s := &funcStream{
			appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
				dispatches.Add(1)
				return fakeResult{}, nil
			},
		}
		w := &Writer{
			opts: WriterOptions{
				Project:             "p",
				Dataset:             "d",
				Table:               "otel_spans",
				Signal:              "spans",
				MaxRequestBytes:     1024,
				MaxInflightRequests: 8,
				Backpressure:        bp,
			},
			factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
				return s, nil
			},
		}
		defer closeWriterBounded(t, w)

		row := make([]byte, 180)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		out := w.Append(ctx, [][]byte{row, row, row, row})
		if out.Err != nil {
			t.Fatalf("Append outcome error = %v (verdict %+v), want nil", out.Err, out.Verdict)
		}
		if out.AcknowledgedRows != 4 {
			t.Fatalf("AcknowledgedRows = %d, want 4", out.AcknowledgedRows)
		}
		if got := dispatches.Load(); got != 2 {
			t.Fatalf("dispatched sub-requests = %d, want 2", got)
		}
	})

	t.Run("reduced-window caller waits for slot after 3.4s slow ack and delivers", func(t *testing.T) {
		bp := NewBackpressureController(BackpressureOptions{
			MinRequestBytes:     256,
			MaxRequestBytes:     1024,
			MinInflightRequests: 1,
			MaxInflightRequests: 8,
			DecreaseFactor:      0.5,
			RecoveryInterval:    time.Minute,
			LatencyThreshold:    2 * time.Second,
		})
		bp.effectiveInflight.Store(1)
		bp.OnSlowAck(3400 * time.Millisecond)

		slotTaken := make(chan struct{})
		var calls atomic.Int32
		s := &funcStream{
			appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
				if calls.Add(1) == 1 {
					close(slotTaken)
					return newDelayedAppendResult(100*time.Millisecond, nil), nil
				}
				return fakeResult{}, nil
			},
		}
		w := &Writer{
			opts: WriterOptions{
				Project:             "p",
				Dataset:             "d",
				Table:               "otel_spans",
				Signal:              "spans",
				MaxRequestBytes:     1024,
				MaxInflightRequests: 8,
				Backpressure:        bp,
			},
			factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
				return s, nil
			},
		}
		done1 := make(chan AppendOutcome, 1)
		done1Drained := false
		defer func() {
			closeWriterBounded(t, w)
			if !done1Drained {
				drainWriterValue(t, done1, "first caller outcome")
			}
		}()
		go func() {
			done1 <- w.Append(context.Background(), [][]byte{make([]byte, 64)})
		}()
		awaitWriterSignal(t, slotTaken, "first caller to acquire slot")

		start := time.Now()
		ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel2()
		out2 := w.Append(ctx2, [][]byte{make([]byte, 64)})
		waited := time.Since(start)

		if out2.Err != nil || out2.AcknowledgedRows != 1 {
			t.Fatalf("second caller outcome = %+v, want 1 acknowledged row without error", out2)
		}
		if waited < 50*time.Millisecond {
			t.Fatalf("second caller waited %v, want ~100ms while first caller held slot", waited)
		}
		out1 := awaitWriterValue(t, done1, "first caller outcome")
		done1Drained = true
		if out1.Err != nil || out1.AcknowledgedRows != 1 {
			t.Fatalf("first caller outcome = %+v, want 1 acknowledged row", out1)
		}
	})

	t.Run("pre-dispatch slot wait context expiry returns retryable without stream retirement", func(t *testing.T) {
		bp := NewBackpressureController(BackpressureOptions{
			MinRequestBytes:     256,
			MaxRequestBytes:     1024,
			MinInflightRequests: 1,
			MaxInflightRequests: 8,
			DecreaseFactor:      0.5,
			RecoveryInterval:    time.Minute,
			LatencyThreshold:    2 * time.Second,
		})
		bp.effectiveInflight.Store(1)

		slotTaken := make(chan struct{})
		releaseSlot := make(chan struct{})
		var calls atomic.Int32
		obs := &fakeObserver{}
		s := &funcStream{
			appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
				if calls.Add(1) == 1 {
					close(slotTaken)
					return &blockingAppendResult{release: releaseSlot}, nil
				}
				return fakeResult{}, nil
			},
		}
		w := &Writer{
			opts: WriterOptions{
				Project:             "p",
				Dataset:             "d",
				Table:               "otel_spans",
				Signal:              "spans",
				MaxRequestBytes:     1024,
				MaxInflightRequests: 8,
				Observer:            obs,
				Backpressure:        bp,
			},
			factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
				return s, nil
			},
		}
		defer closeWriterBounded(t, w)
		done1 := make(chan AppendOutcome, 1)
		done2 := make(chan AppendOutcome, 1)
		var done1Started, done1Drained, done2Started, done2Drained bool
		defer func() {
			deadline := time.Now().Add(writerTestWaitTimeout)
			if done2Started && !done2Drained {
				drainWriterValueUntil(t, done2, deadline, "slot waiter outcome")
			}
			if done1Started && !done1Drained {
				drainWriterValueUntil(t, done1, deadline, "first caller outcome")
			}
		}()
		// Registered after the Close and drain defers so it runs first: when an
		// assertion below fails, the first request is released before drains
		// and Close wait for it, so the test reports the failure instead of hanging.
		releaseOnce := sync.OnceFunc(func() { close(releaseSlot) })
		defer releaseOnce()

		done1Started = true
		go func() {
			done1 <- w.Append(context.Background(), [][]byte{make([]byte, 64)})
		}()
		awaitWriterSignal(t, slotTaken, "first caller to acquire slot")

		ctx2, cancel2 := context.WithTimeout(context.Background(), 25*time.Millisecond)
		defer cancel2()
		done2Started = true
		go func() {
			done2 <- w.Append(ctx2, [][]byte{make([]byte, 64)})
		}()
		out2 := awaitWriterValue(t, done2, "slot waiter to return after its context expired")
		done2Drained = true

		if out2.Verdict.Class != Retryable || out2.Verdict.Label != LabelCanceled {
			t.Fatalf("expired slot-waiter verdict = %+v, want Retryable/%s", out2.Verdict, LabelCanceled)
		}
		if !errors.Is(out2.Err, context.DeadlineExceeded) {
			t.Fatalf("expired slot-waiter err = %v, want context.DeadlineExceeded", out2.Err)
		}
		if out2.Verdict.Class == Uncertain || out2.Verdict.Label == LabelUncertainAck {
			t.Fatalf("expired slot-waiter must not get uncertain verdict: %+v", out2.Verdict)
		}
		if _, _, _, _, retirements := obs.snapshot(); retirements != 0 {
			t.Fatalf("stream retirements = %d, want 0", retirements)
		}

		releaseOnce()
		out1 := awaitWriterValue(t, done1, "first caller to finish after its slot was released")
		done1Drained = true
		if out1.Err != nil || out1.AcknowledgedRows != 1 {
			t.Fatalf("first caller outcome = %+v, want 1 acknowledged row", out1)
		}
	})

	t.Run("exporterhelper-style concurrent consumers recover from floor to ceiling", func(t *testing.T) {
		bp := NewBackpressureController(BackpressureOptions{
			MinRequestBytes:     200,
			MaxRequestBytes:     1600,
			MinInflightRequests: 1,
			MaxInflightRequests: 8,
			DecreaseFactor:      0.5,
			RecoveryInterval:    15 * time.Millisecond,
			LatencyThreshold:    2 * time.Second,
		})
		bp.effectiveBytes.Store(200)
		bp.effectiveInflight.Store(1)

		s := &countingLatencyStream{ackLatency: 2 * time.Millisecond}
		obs := &fakeObserver{}
		w := &Writer{
			opts: WriterOptions{
				Project:             "p",
				Dataset:             "d",
				Table:               "otel_spans",
				Signal:              "spans",
				MaxRequestBytes:     1600,
				MaxInflightRequests: 8,
				Observer:            obs,
				Backpressure:        bp,
			},
			factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
				return s, nil
			},
		}
		defer closeWriterBounded(t, w)

		ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()

		const consumers = 8
		var uncertainCount atomic.Int64
		workerDone := make(chan struct{}, consumers)
		drained := 0
		defer func() {
			stop()
			drainWriterRemaining(t, workerDone, consumers-drained, "floor-recovery consumer")
		}()
		for range consumers {
			go func() {
				defer func() { workerDone <- struct{}{} }()
				row := make([]byte, 120)
				pending := [][]byte{row, row, row, row}
				backoff := 3 * time.Millisecond
				for ctx.Err() == nil {
					if bp.EffectiveInflightRequests() == 8 && bp.EffectiveRequestBytes() == 1600 {
						return
					}
					attemptCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
					out := w.Append(attemptCtx, pending)
					cancel()
					if out.Verdict.Class == Uncertain || out.Verdict.Label == LabelUncertainAck {
						uncertainCount.Add(1)
						return
					}
					if out.Err == nil {
						pending = [][]byte{row, row, row, row}
						backoff = 3 * time.Millisecond
						continue
					}
					var remaining [][]byte
					for i := range pending {
						if !out.IsAcked(i) {
							remaining = append(remaining, pending[i])
						}
					}
					if len(remaining) > 0 {
						pending = remaining
					}
					backoffTimer := time.NewTimer(backoff)
					select {
					case <-ctx.Done():
						backoffTimer.Stop()
						return
					case <-backoffTimer.C:
					}
					if backoff < 12*time.Millisecond {
						backoff = backoff * 3 / 2
					}
				}
			}()
		}
		waitTimer := time.NewTimer(10 * time.Second)
		defer waitTimer.Stop()
		for range consumers {
			select {
			case _, ok := <-workerDone:
				if !ok {
					t.Fatal("floor-recovery consumer channel closed unexpectedly")
				}
				drained++
			case <-waitTimer.C:
				t.Fatalf("timed out waiting for floor-recovery consumers (%d/%d finished)", drained, consumers)
			}
		}

		if got := uncertainCount.Load(); got != 0 {
			t.Fatalf("uncertain verdicts during floor recovery = %d, want 0", got)
		}
		if _, _, _, _, retirements := obs.snapshot(); retirements != 0 {
			t.Fatalf("stream retirements during floor recovery = %d, want 0", retirements)
		}
		if got := bp.EffectiveInflightRequests(); got != 8 {
			t.Fatalf("final EffectiveInflightRequests() = %d, want 8 (ceiling)", got)
		}
		if got := bp.EffectiveRequestBytes(); got != 1600 {
			t.Fatalf("final EffectiveRequestBytes() = %d, want 1600 (ceiling)", got)
		}
	})
}

func TestWriterOversizeInflightRemainsRetryableAfterSiblingReachesFloor(t *testing.T) {
	bp := NewBackpressureController(BackpressureOptions{
		MinRequestBytes:     256,
		MaxRequestBytes:     1024,
		MinInflightRequests: 1,
		MaxInflightRequests: 8,
		DecreaseFactor:      0.5,
		RecoveryInterval:    time.Minute,
		LatencyThreshold:    time.Minute,
	})

	req1Sent := make(chan struct{})
	releaseReq1 := make(chan struct{})
	oversizeErr := status.Error(codes.ResourceExhausted, "Request payload size exceeds the limit")

	var callNum atomic.Int32
	s := &funcStream{
		appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
			if callNum.Add(1) == 1 {
				close(req1Sent)
				return &blockingAppendResult{
					release: releaseReq1,
					err:     oversizeErr,
				}, nil
			}
			return fakeResult{err: oversizeErr}, nil
		},
	}

	w := &Writer{
		opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "otel_spans",
			Signal:              "spans",
			MaxRequestBytes:     1024,
			MaxInflightRequests: 8,
			Backpressure:        bp,
		},
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			return s, nil
		},
	}
	defer closeWriterBounded(t, w)
	done := make(chan AppendOutcome, 1)
	doneDrained := false
	defer func() {
		if !doneDrained {
			drainWriterValue(t, done, "Call 1 outcome")
		}
	}()
	releaseOnce := sync.OnceFunc(func() { close(releaseReq1) })
	defer releaseOnce()

	row := make([]byte, 200)
	go func() {
		done <- w.Append(context.Background(), [][]byte{row, row, row})
	}()

	awaitWriterSignal(t, req1Sent, "Call 1 to be sent")
	// Sibling throttles drive the controller down to the 256-byte floor while
	// Call 1's 600-byte request (split under the old 1024-byte limit) is still
	// in flight.
	bp.effectiveBytes.Store(256)
	bp.effectiveInflight.Store(1)
	releaseOnce()

	out := awaitWriterValue(t, done, "Call 1 to finish after release")
	doneDrained = true
	if out.Verdict.Class != Retryable || out.Verdict.Label != LabelOversizeRequest {
		t.Fatalf("inflight oversize sub-request verdict = %+v, want Retryable/%s", out.Verdict, LabelOversizeRequest)
	}
	if out.Verdict.Owner != OwnerExporterHelper {
		t.Fatalf("inflight oversize sub-request owner = %v, want %v", out.Verdict.Owner, OwnerExporterHelper)
	}

	// A multi-row sub-request sent after the floor is reached cannot be split
	// any smaller (splitLimitBytes == floor == 256), so it remains Permanent.
	outAtFloor := w.Append(context.Background(), [][]byte{make([]byte, 90), make([]byte, 90)})
	if outAtFloor.Verdict.Class != Permanent || outAtFloor.Verdict.Label != LabelQuota {
		t.Fatalf("already-at-floor sub-request verdict = %+v, want Permanent/%s", outAtFloor.Verdict, LabelQuota)
	}
}

// A multi-row sub-request whose AppendRows call fails synchronously with an
// oversize ResourceExhausted error, after a sibling has driven the controller
// to its byte floor, is classified with the split limit it was formed under,
// as on the asynchronous result path: it can still be split smaller, so it is
// retryable rather than a permanent quota failure.
func TestWriterSyncAppendRowsOversizeUsesFrozenSplitLimit(t *testing.T) {
	bp := NewBackpressureController(BackpressureOptions{
		MinRequestBytes:     256,
		MaxRequestBytes:     1024,
		MinInflightRequests: 1,
		MaxInflightRequests: 8,
		DecreaseFactor:      0.5,
		RecoveryInterval:    time.Minute,
		LatencyThreshold:    time.Minute,
	})
	oversizeErr := status.Error(codes.ResourceExhausted, "Request payload size exceeds the limit")

	var calls atomic.Int32
	s := &funcStream{
		appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
			calls.Add(1)
			// Sibling throttles reach the 256-byte floor after this request
			// was split under the 1024-byte limit and before AppendRows
			// reports the oversize error.
			bp.effectiveBytes.Store(256)
			bp.effectiveInflight.Store(1)
			return nil, oversizeErr
		},
	}
	w := &Writer{
		opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "otel_spans",
			Signal:              "spans",
			MaxRequestBytes:     1024,
			MaxInflightRequests: 8,
			Backpressure:        bp,
		},
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			return s, nil
		},
	}
	defer closeWriterBounded(t, w)

	row := make([]byte, 200)
	out := w.Append(context.Background(), [][]byte{row, row, row})
	if got := calls.Load(); got != 1 {
		t.Fatalf("AppendRows calls = %d, want 1 (three rows fit one request under the 1024-byte limit)", got)
	}
	if out.Verdict.Class != Retryable || out.Verdict.Label != LabelOversizeRequest {
		t.Fatalf("synchronous oversize sub-request verdict = %+v, want Retryable/%s", out.Verdict, LabelOversizeRequest)
	}
	if out.Verdict.Owner != OwnerExporterHelper {
		t.Fatalf("synchronous oversize sub-request owner = %v, want %v", out.Verdict.Owner, OwnerExporterHelper)
	}

	// A multi-row sub-request formed at the floor cannot be split any smaller
	// (splitLimitBytes == floor == 256), so the same synchronous error stays
	// Permanent. Two 55-byte rows plus the TableRef envelope fit within 256B.
	outAtFloor := w.Append(context.Background(), [][]byte{make([]byte, 55), make([]byte, 55)})
	if got := calls.Load(); got != 2 {
		t.Fatalf("AppendRows calls = %d, want 2", got)
	}
	if outAtFloor.Verdict.Class != Permanent || outAtFloor.Verdict.Label != LabelQuota {
		t.Fatalf("already-at-floor synchronous sub-request verdict = %+v, want Permanent/%s", outAtFloor.Verdict, LabelQuota)
	}
}

func TestWriterRecoveryWakesBlockedSlotWaiter(t *testing.T) {
	var clockMu sync.Mutex
	now := time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)
	bp := NewBackpressureController(BackpressureOptions{
		MinRequestBytes:     256,
		MaxRequestBytes:     1024,
		MinInflightRequests: 1,
		MaxInflightRequests: 4,
		DecreaseFactor:      0.5,
		RecoveryInterval:    50 * time.Millisecond,
		LatencyThreshold:    time.Second,
		Now: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		},
	})
	bp.effectiveBytes.Store(1024)
	bp.effectiveInflight.Store(1)

	req1Sent := make(chan struct{})
	releaseReq1 := make(chan struct{})
	req2Dispatched := make(chan struct{})
	var calls atomic.Int32

	s := &funcStream{
		appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
			switch calls.Add(1) {
			case 1:
				close(req1Sent)
				return &blockingAppendResult{release: releaseReq1}, nil
			case 2:
				close(req2Dispatched)
				return fakeResult{}, nil
			default:
				return fakeResult{}, nil
			}
		},
	}

	w := &Writer{
		opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "otel_spans",
			Signal:              "spans",
			MaxRequestBytes:     1024,
			MaxInflightRequests: 4,
			Backpressure:        bp,
		},
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			return s, nil
		},
	}
	defer closeWriterBounded(t, w)
	done1 := make(chan AppendOutcome, 1)
	done2 := make(chan AppendOutcome, 1)
	var done1Started, done1Drained, done2Started, done2Drained bool
	defer func() {
		deadline := time.Now().Add(writerTestWaitTimeout)
		if done2Started && !done2Drained {
			drainWriterValueUntil(t, done2, deadline, "Request 2 outcome")
		}
		if done1Started && !done1Drained {
			drainWriterValueUntil(t, done1, deadline, "Request 1 outcome")
		}
	}()
	// Registered after the Close and drain defers so it runs first: when an
	// assertion below fails, Request 1 is released before drains and Close wait
	// for it, so the test reports the failure instead of hanging.
	releaseOnce := sync.OnceFunc(func() { close(releaseReq1) })
	defer releaseOnce()

	done1Started = true
	go func() {
		done1 <- w.Append(context.Background(), [][]byte{make([]byte, 64)})
	}()
	awaitWriterSignal(t, req1Sent, "Request 1 to be sent")

	done2Started = true
	go func() {
		done2 <- w.Append(context.Background(), [][]byte{make([]byte, 64)})
	}()

	w.mu.Lock()
	slot0 := w.slots[0]
	w.mu.Unlock()

	// Wait until Goroutine 2 is registered as a slot waiter while Request 1 holds slot 1/1.
	waitDeadline := time.Now().Add(time.Second)
	for {
		slot0.mu.Lock()
		gen := slot0.ms
		waiting := gen != nil && gen.slotSignal != nil
		slot0.mu.Unlock()
		if waiting {
			break
		}
		if time.Now().After(waitDeadline) {
			t.Fatal("timed out waiting for second caller to block on slotSignal")
		}
		time.Sleep(time.Millisecond)
	}

	clockMu.Lock()
	now = now.Add(100 * time.Millisecond)
	clockMu.Unlock()

	slot0.mu.Lock()
	gen := slot0.ms
	slot0.mu.Unlock()
	w.recordCleanOrSlowAck(5*time.Millisecond, gen)
	if got := bp.EffectiveInflightRequests(); got != 2 {
		t.Fatalf("EffectiveInflightRequests() after clean ack = %d, want 2", got)
	}

	// Goroutine 2 must wake up and dispatch Request 2 BEFORE Request 1 finishes.
	awaitWriterSignalTimeout(t, req2Dispatched, 500*time.Millisecond, "blocked slot waiter to wake when window stepped up from 1 to 2")

	releaseOnce()
	out1 := awaitWriterValue(t, done1, "Request 1 to finish after Request 1 was released")
	done1Drained = true
	if out1.Err != nil {
		t.Fatalf("Request 1 outcome error = %v, want nil", out1.Err)
	}
	out2 := awaitWriterValue(t, done2, "Request 2 to finish after Request 1 was released")
	done2Drained = true
	if out2.Err != nil {
		t.Fatalf("Request 2 outcome error = %v, want nil", out2.Err)
	}
}

// A clean acknowledgement that grows the window must wake callers waiting for
// a slot on the current generation, even when the acknowledged request belongs
// to an older generation that was retired and is still draining.
func TestWriterRecoveryOnRetiredGenerationWakesCurrentGenerationWaiter(t *testing.T) {
	var clockMu sync.Mutex
	now := time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)
	bp := NewBackpressureController(BackpressureOptions{
		MinRequestBytes:     256,
		MaxRequestBytes:     1024,
		MinInflightRequests: 1,
		MaxInflightRequests: 4,
		DecreaseFactor:      0.5,
		RecoveryInterval:    50 * time.Millisecond,
		LatencyThreshold:    time.Second,
		Now: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return now
		},
	})
	bp.effectiveInflight.Store(1)

	req1Sent := make(chan struct{})
	releaseReq1 := make(chan struct{})
	req2Sent := make(chan struct{})
	releaseReq2 := make(chan struct{})
	req3Dispatched := make(chan struct{})
	var calls atomic.Int32
	s := &funcStream{
		appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
			switch calls.Add(1) {
			case 1:
				close(req1Sent)
				return &blockingAppendResult{release: releaseReq1}, nil
			case 2:
				close(req2Sent)
				return &blockingAppendResult{release: releaseReq2}, nil
			case 3:
				close(req3Dispatched)
				return fakeResult{}, nil
			default:
				return fakeResult{}, nil
			}
		},
	}
	w := &Writer{
		opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "otel_spans",
			Signal:              "spans",
			MaxRequestBytes:     1024,
			MaxInflightRequests: 4,
			Backpressure:        bp,
		},
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			return s, nil
		},
	}
	defer closeWriterBounded(t, w)
	var pending []chan AppendOutcome
	defer func() {
		deadline := time.Now().Add(writerTestWaitTimeout)
		for i, ch := range pending {
			if ch != nil {
				drainWriterValueUntil(t, ch, deadline, fmt.Sprintf("Request %d outcome", i+1))
			}
		}
	}()
	// Registered after the Close and drain defers so they run first: when an
	// assertion below fails, both blocked requests are released before drains
	// and Close wait for them, so the test reports the failure instead of hanging.
	releaseOnce1 := sync.OnceFunc(func() { close(releaseReq1) })
	defer releaseOnce1()
	releaseOnce2 := sync.OnceFunc(func() { close(releaseReq2) })
	defer releaseOnce2()

	appendAsync := func() {
		done := make(chan AppendOutcome, 1)
		pending = append(pending, done)
		go func() {
			done <- w.Append(context.Background(), [][]byte{make([]byte, 64)})
		}()
	}

	// Request 1 holds the only slot of generation A, which is then retired
	// while the request is still in flight, as a sibling's failure would.
	appendAsync()
	awaitWriterSignal(t, req1Sent, "Request 1 to be sent")
	w.mu.Lock()
	slot0 := w.slots[0]
	w.mu.Unlock()
	var genA *streamGeneration
	waitInflight := time.Now().Add(time.Second)
	for {
		slot0.mu.Lock()
		genA = slot0.ms
		registered := genA != nil && genA.pending == 1
		slot0.mu.Unlock()
		if registered {
			break
		}
		if time.Now().After(waitInflight) {
			t.Fatal("timed out waiting for Request 1 result registration on generation A")
		}
		time.Sleep(time.Millisecond)
	}
	w.retireStream(slot0, genA)

	// Request 2 opens generation B and holds its only slot, so Request 3
	// waits for a slot on B.
	appendAsync()
	awaitWriterSignal(t, req2Sent, "Request 2 to be sent")
	appendAsync()
	waitDeadline := time.Now().Add(5 * time.Second)
	for {
		slot0.mu.Lock()
		genB := slot0.ms
		waiting := genB != nil && genB != genA && genB.slotSignal != nil
		slot0.mu.Unlock()
		if waiting {
			break
		}
		if time.Now().After(waitDeadline) {
			t.Fatal("timed out waiting for Request 3 to block on generation B's slot")
		}
		time.Sleep(time.Millisecond)
	}

	clockMu.Lock()
	now = now.Add(100 * time.Millisecond)
	clockMu.Unlock()

	// Request 1's clean acknowledgement on retired generation A steps the
	// window up from 1 to 2, which must wake Request 3 on generation B before
	// Request 2 releases B's slot.
	releaseOnce1()
	awaitWriterSignalTimeout(t, req3Dispatched, 2*time.Second, "slot waiter on the current generation to wake when retired generation ack grew window from 1 to 2")
	if got := bp.EffectiveInflightRequests(); got != 2 {
		t.Fatalf("EffectiveInflightRequests() after clean ack = %d, want 2", got)
	}

	releaseOnce2()
	for i := range pending {
		ch := pending[i]
		out := awaitWriterValue(t, ch, fmt.Sprintf("Request %d to finish", i+1))
		pending[i] = nil
		if out.Err != nil {
			t.Fatalf("Request %d outcome error = %v, want nil", i+1, out.Err)
		}
	}
}

func TestWriterAsyncReadyWatcherExcludesHeadOfLineDrainDelay(t *testing.T) {
	bp := NewBackpressureController(BackpressureOptions{
		MinRequestBytes:     256,
		MaxRequestBytes:     256,
		MinInflightRequests: 1,
		MaxInflightRequests: 4,
		DecreaseFactor:      0.5,
		RecoveryInterval:    time.Minute,
		LatencyThreshold:    100 * time.Millisecond,
	})

	obs := &fakeObserver{}
	var calls atomic.Int32
	s := &funcStream{
		appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
			switch calls.Add(1) {
			case 1:
				// Sub-request 0 takes 220ms and fails with a non-throttle error
				// (LabelInternal), holding drainOne at the head of the line.
				return newDelayedAppendResult(220*time.Millisecond, status.Error(codes.Internal, "transient internal failure")), nil
			default:
				// Sub-request 1 finishes in 10ms (< 100ms LatencyThreshold) while
				// drainOne is still blocked on Sub-request 0.
				return newDelayedAppendResult(10*time.Millisecond, nil), nil
			}
		},
	}

	w := &Writer{
		opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "otel_spans",
			Signal:              "spans",
			MaxRequestBytes:     256,
			MaxInflightRequests: 4,
			Observer:            obs,
			Backpressure:        bp,
		},
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			return s, nil
		},
	}
	defer closeWriterBounded(t, w)

	row := make([]byte, 200)
	out := w.Append(context.Background(), [][]byte{row, row})
	if out.AcknowledgedRows != 1 {
		t.Fatalf("AcknowledgedRows = %d, want 1 (second sub-request acked)", out.AcknowledgedRows)
	}
	if got := bp.EffectiveInflightRequests(); got != 4 {
		t.Fatalf("EffectiveInflightRequests() = %d, want 4 (Sub-request 1 ready at 10ms must not count 220ms head-of-line delay)", got)
	}
	obs.mu.Lock()
	events := append([]string(nil), obs.backpressureEvents...)
	obs.mu.Unlock()
	if len(events) != 0 {
		t.Fatalf("backpressure events = %v, want none", events)
	}
}

func TestWriterSiblingTeardownDoesNotThrottleController(t *testing.T) {
	bp := NewBackpressureController(BackpressureOptions{
		MinRequestBytes:     256,
		MaxRequestBytes:     1024,
		MinInflightRequests: 1,
		MaxInflightRequests: 4,
		DecreaseFactor:      0.5,
		RecoveryInterval:    time.Minute,
		LatencyThreshold:    time.Minute,
	})

	obs := &fakeObserver{}
	bothDispatched := make(chan struct{})
	streamRetired := make(chan struct{})
	bothDispatchedOnce := sync.OnceFunc(func() { close(bothDispatched) })
	retireOnce := sync.OnceFunc(func() { close(streamRetired) })
	var calls atomic.Int32

	s := &funcStream{
		appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
			n := calls.Add(1)
			if n == 2 {
				bothDispatchedOnce()
			}
			return &callbackAppendResult{
				getFn: func(ctx context.Context) (int64, error) {
					select {
					case <-bothDispatched:
					case <-ctx.Done():
						return 0, ctx.Err()
					}
					if n == 1 {
						// Non-throttle stream failure retires the generation.
						return 0, status.Error(codes.FailedPrecondition, "stream is closed")
					}
					// Sibling waits until Call 1 retires the stream, then sees
					// local stream teardown (codes.Canceled -> siblingTeardown).
					select {
					case <-streamRetired:
					case <-ctx.Done():
						return 0, ctx.Err()
					}
					return 0, status.Error(codes.Canceled, "canceled by stream teardown")
				},
			}, nil
		},
		closeFn: func() error {
			retireOnce()
			return nil
		},
	}

	w := &Writer{
		opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "otel_spans",
			Signal:              "spans",
			MaxRequestBytes:     1024,
			MaxInflightRequests: 4,
			Observer:            obs,
			Backpressure:        bp,
		},
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			return s, nil
		},
	}
	defer closeWriterBounded(t, w)

	outcomes := make(chan AppendOutcome, 2)
	received := 0
	defer func() {
		drainWriterRemaining(t, outcomes, 2-received, "sibling teardown outcome")
	}()
	// Registered after Close and drain defers so both gates open first on early failure.
	defer retireOnce()
	defer bothDispatchedOnce()
	for range 2 {
		go func() {
			outcomes <- w.Append(context.Background(), [][]byte{make([]byte, 64)})
		}()
	}

	var sawUncertain bool
	for i := range 2 {
		out := awaitWriterValue(t, outcomes, fmt.Sprintf("sibling teardown outcome %d", i+1))
		received++
		if out.Verdict.Label == LabelUncertainAck {
			sawUncertain = true
		}
	}
	if !sawUncertain {
		t.Fatal("expected sibling teardown call to receive LabelUncertainAck")
	}
	if got := bp.EffectiveInflightRequests(); got != 4 {
		t.Fatalf("EffectiveInflightRequests() = %d, want 4 (sibling teardown must not throttle controller)", got)
	}
	if got := bp.EffectiveRequestBytes(); got != 1024 {
		t.Fatalf("EffectiveRequestBytes() = %d, want 1024", got)
	}
	obs.mu.Lock()
	events := append([]string(nil), obs.backpressureEvents...)
	obs.mu.Unlock()
	if len(events) != 0 {
		t.Fatalf("backpressure events = %v, want none", events)
	}
}

type funcStream struct {
	appendFn func(context.Context, [][]byte) (appendResult, error)
	closeFn  func() error
}

func (f *funcStream) AppendRows(ctx context.Context, rows [][]byte, _ ...managedwriter.AppendOption) (appendResult, error) {
	return f.appendFn(ctx, rows)
}

func (f *funcStream) Close() error {
	if f.closeFn != nil {
		return f.closeFn()
	}
	return nil
}

type blockingAppendResult struct {
	release     <-chan struct{}
	err         error
	onReadyOnce sync.Once
	// onReady, when non-nil, runs at most once per blockingAppendResult instance
	// (via onReadyOnce) on the first Ready() poll after Append registers the
	// result, signaling dispatch so a test can wait before cancelling rather than
	// racing ahead of the ctx.Err() check on the AppendRows return path.
	onReady func()
}

func (r *blockingAppendResult) Ready() <-chan struct{} {
	if r.onReady != nil {
		r.onReadyOnce.Do(r.onReady)
	}
	return r.release
}

func (r *blockingAppendResult) GetResult(ctx context.Context) (int64, error) {
	select {
	case <-r.release:
		return 0, r.err
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (r *blockingAppendResult) FullResponse(ctx context.Context) (*storagepb.AppendRowsResponse, error) {
	_, err := r.GetResult(ctx)
	return nil, err
}

type callbackAppendResult struct {
	ready <-chan struct{}
	getFn func(context.Context) (int64, error)
}

func (r *callbackAppendResult) Ready() <-chan struct{} {
	if r.ready != nil {
		return r.ready
	}
	ch := make(chan struct{})
	close(ch)
	return ch
}

func (r *callbackAppendResult) GetResult(ctx context.Context) (int64, error) {
	return r.getFn(ctx)
}

func (r *callbackAppendResult) FullResponse(ctx context.Context) (*storagepb.AppendRowsResponse, error) {
	_, err := r.GetResult(ctx)
	return nil, err
}

func newDelayedAppendResult(delay time.Duration, err error) appendResult {
	ready := make(chan struct{})
	go func() {
		time.Sleep(delay)
		close(ready)
	}()
	return &blockingAppendResult{release: ready, err: err}
}

type poolCountingStream struct {
	calls  atomic.Int64
	closed atomic.Int64
}

func (s *poolCountingStream) AppendRows(
	context.Context, [][]byte, ...managedwriter.AppendOption,
) (appendResult, error) {
	s.calls.Add(1)
	return fakeResult{}, nil
}

func (s *poolCountingStream) Close() error {
	s.closed.Add(1)
	return nil
}

func TestWriterStreamPoolOpensNStreamsAndBalancesLoad(t *testing.T) {
	const poolSize = 4
	var (
		mu      sync.Mutex
		streams []*poolCountingStream
	)
	w := &Writer{
		opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "t",
			MaxRequestBytes:     150,
			MaxInflightRequests: 4,
			MaxInflightBytes:    64 * 1024,
			StreamPoolSize:      poolSize,
		},
		lifetimeCtx: context.Background(),
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			s := &poolCountingStream{}
			mu.Lock()
			streams = append(streams, s)
			mu.Unlock()
			return s, nil
		},
	}
	defer closeWriterBounded(t, w)

	row := make([]byte, 60)
	rows := make([][]byte, 16)
	for i := range rows {
		rows[i] = row
	}
	out := w.Append(context.Background(), rows)
	if out.Err != nil || out.AcknowledgedRows != 16 {
		t.Fatalf("Append outcome = %+v, want 16 acknowledged rows and nil error", out)
	}
	closeCtx, cancelClose := context.WithTimeout(context.Background(), writerTestWaitTimeout)
	defer cancelClose()
	if err := w.CloseContext(closeCtx); err != nil {
		t.Fatalf("CloseContext: %v", err)
	}

	mu.Lock()
	created := append([]*poolCountingStream(nil), streams...)
	mu.Unlock()
	if len(created) != poolSize {
		t.Fatalf("created %d streams, want %d", len(created), poolSize)
	}
	var total int64
	for i, s := range created {
		calls := s.calls.Load()
		if calls != 4 {
			t.Errorf("slot %d AppendRows calls = %d, want 4", i, calls)
		}
		if s.closed.Load() != 1 {
			t.Errorf("slot %d Close calls = %d, want 1", i, s.closed.Load())
		}
		total += calls
	}
	if total != 16 {
		t.Fatalf("total AppendRows calls = %d, want 16", total)
	}
}

// INV-P2-2: retiring a stream generation on one slot must never close or
// disturb an in-flight append on another slot in the pool.
func TestWriterStreamPoolPerSlotRetirementIsolation(t *testing.T) {
	slot0Pending := newControlledResult()
	slot0Initial := &scriptedStream{results: []appendResult{slot0Pending}}
	slot0Replacement := &scriptedStream{results: []appendResult{fakeResult{}}}

	slot1Inflight := newControlledResult()
	slot1Initial := &scriptedStream{results: []appendResult{slot1Inflight, fakeResult{}}}

	var (
		mu      sync.Mutex
		created []stream
		nextIdx int
	)
	script := []stream{slot0Initial, slot1Initial, slot0Replacement}
	obs := &fakeObserver{}
	w := &Writer{
		opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "t",
			MaxRequestBytes:     1024,
			MaxInflightRequests: 2,
			MaxInflightBytes:    64 * 1024,
			StreamPoolSize:      2,
			Observer:            obs,
		},
		lifetimeCtx: context.Background(),
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			mu.Lock()
			defer mu.Unlock()
			s := script[nextIdx]
			nextIdx++
			created = append(created, s)
			return s, nil
		},
	}
	defer closeWriterBounded(t, w)
	slot0Done := make(chan AppendOutcome, 1)
	slot1Done := make(chan AppendOutcome, 1)
	var slot0Started, slot0Drained, slot1Started, slot1Drained bool
	defer func() {
		deadline := time.Now().Add(writerTestWaitTimeout)
		if slot1Started && !slot1Drained {
			drainWriterValueUntil(t, slot1Done, deadline, "slot 1 append outcome")
		}
		if slot0Started && !slot0Drained {
			drainWriterValueUntil(t, slot0Done, deadline, "slot 0 append outcome")
		}
	}()
	// Guard both blocked results with sync.OnceFunc deferred after Close and
	// drain defers so they run first on early test failure and prevent drains
	// and Close from hanging.
	completeSlot0 := sync.OnceFunc(func() {
		slot0Pending.complete(status.Error(codes.FailedPrecondition, "stream is finalized"))
	})
	defer completeSlot0()
	completeSlot1 := sync.OnceFunc(func() {
		slot1Inflight.complete(nil)
	})
	defer completeSlot1()

	// Hold slot 0's append in flight until slot 1 also has an in-flight append,
	// then fail slot 0 with FailedPrecondition so slot 0 retires while slot 1
	// is mid-append.
	slot0Started = true
	go func() {
		slot0Done <- w.Append(context.Background(), [][]byte{{1}})
	}()
	awaitWriterSignalTimeout(t, slot0Pending.started, 2*time.Second, "slot 0 append to start")

	slot1Started = true
	go func() {
		slot1Done <- w.Append(context.Background(), [][]byte{{2}})
	}()
	awaitWriterSignalTimeout(t, slot1Inflight.started, 2*time.Second, "slot 1 append to start")

	// Now fail slot 0 with FailedPrecondition ("stream is finalized").
	completeSlot0()
	out0 := awaitWriterValueTimeout(t, slot0Done, 2*time.Second, "slot 0 append outcome")
	slot0Drained = true
	if !out0.Verdict.StreamRecreate || out0.Verdict.Label != LabelInvalidStream {
		t.Fatalf("slot 0 verdict = %+v, want StreamRecreate=true with label=%s", out0.Verdict, LabelInvalidStream)
	}
	if slot0Initial.closeCount() != 1 {
		t.Fatalf("slot 0 initial stream close count = %d, want 1", slot0Initial.closeCount())
	}
	if slot1Initial.closeCount() != 0 {
		t.Fatalf("slot 1 initial stream close count = %d while slot 0 retired, want 0 (INV-P2-2)", slot1Initial.closeCount())
	}

	// Complete slot 1's in-flight request cleanly and verify AckedRanges.
	completeSlot1()
	out1 := awaitWriterValueTimeout(t, slot1Done, 2*time.Second, "slot 1 append outcome")
	slot1Drained = true
	if out1.Err != nil || out1.AcknowledgedRows != 1 {
		t.Fatalf("slot 1 outcome = %+v, want 1 acknowledged row and nil error", out1)
	}
	if len(out1.AckedRanges) != 1 || out1.AckedRanges[0] != ([2]int{0, 1}) {
		t.Fatalf("slot 1 AckedRanges = %v, want [[0 1]]", out1.AckedRanges)
	}

	// Subsequent appends open slot 0's replacement stream and succeed on both slots.
	for i := range 2 {
		if out := w.Append(context.Background(), [][]byte{{byte(i + 3)}}); out.Err != nil {
			t.Fatalf("post-retirement append %d failed: %v", i, out.Err)
		}
	}
	mu.Lock()
	totalCreated := len(created)
	mu.Unlock()
	if totalCreated != 3 {
		t.Fatalf("created %d streams total, want 3 (slot 0 initial, slot 1 initial, slot 0 replacement)", totalCreated)
	}
	if slot1Initial.closeCount() != 0 {
		t.Fatalf("slot 1 initial stream close count before Writer.Close = %d, want 0", slot1Initial.closeCount())
	}
	if _, _, _, _, retirements := obs.snapshot(); retirements != 1 {
		t.Fatalf("stream retirements = %d, want 1", retirements)
	}
}

func TestWriterStreamPoolSelectsSlotWithOpenWindowOverLowerPendingFullSlot(t *testing.T) {
	bp := NewBackpressureController(BackpressureOptions{
		MinRequestBytes:     256,
		MaxRequestBytes:     1024,
		MinInflightRequests: 1,
		MaxInflightRequests: 2,
		DecreaseFactor:      0.5,
		RecoveryInterval:    time.Minute,
		LatencyThreshold:    time.Minute,
	})

	slot0Sent := make(chan struct{})
	releaseSlot0 := make(chan struct{})
	slot0Stream := &funcStream{
		appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
			close(slot0Sent)
			return &blockingAppendResult{release: releaseSlot0}, nil
		},
	}

	slot1Sent1 := make(chan struct{})
	slot1Sent2 := make(chan struct{})
	releaseSlot1A := make(chan struct{})
	var slot1ACalls atomic.Int32
	slot1GenAStream := &funcStream{
		appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
			switch slot1ACalls.Add(1) {
			case 1:
				close(slot1Sent1)
			case 2:
				close(slot1Sent2)
			}
			return &blockingAppendResult{release: releaseSlot1A}, nil
		},
	}

	var slot1BCalls atomic.Int32
	slot1GenBStream := &funcStream{
		appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
			slot1BCalls.Add(1)
			return fakeResult{}, nil
		},
	}

	var (
		mu      sync.Mutex
		nextIdx int
	)
	script := []stream{slot0Stream, slot1GenAStream, slot1GenBStream}
	w := &Writer{
		opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "t",
			MaxRequestBytes:     1024,
			MaxInflightRequests: 2,
			MaxInflightBytes:    64 * 1024,
			StreamPoolSize:      2,
			Backpressure:        bp,
		},
		lifetimeCtx: context.Background(),
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			mu.Lock()
			defer mu.Unlock()
			s := script[nextIdx]
			nextIdx++
			return s, nil
		},
	}
	defer closeWriterBounded(t, w)
	var pending []chan AppendOutcome
	defer func() {
		deadline := time.Now().Add(writerTestWaitTimeout)
		for i, ch := range pending {
			if ch != nil {
				drainWriterValueUntil(t, ch, deadline, fmt.Sprintf("caller %d outcome", i+1))
			}
		}
	}()
	release0Once := sync.OnceFunc(func() { close(releaseSlot0) })
	defer release0Once()
	release1AOnce := sync.OnceFunc(func() { close(releaseSlot1A) })
	defer release1AOnce()

	startAppend := func() chan AppendOutcome {
		done := make(chan AppendOutcome, 1)
		pending = append(pending, done)
		go func() {
			done <- w.Append(context.Background(), [][]byte{make([]byte, 32)})
		}()
		return done
	}

	// Caller 1 takes slot 0 (1/2 in flight on slot 0).
	_ = startAppend()
	awaitWriterSignalTimeout(t, slot0Sent, 2*time.Second, "slot 0 request")

	// Caller 2 takes slot 1 (1/2 in flight on slot 1 generation A).
	_ = startAppend()
	awaitWriterSignalTimeout(t, slot1Sent1, 2*time.Second, "slot 1 generation A request 1")

	// Caller 3 also goes to slot 1 (2/2 in flight on slot 1 generation A).
	w.nextSlot.Store(1)
	_ = startAppend()
	awaitWriterSignalTimeout(t, slot1Sent2, 2*time.Second, "slot 1 generation A request 2")

	// Retire slot 1 generation A while both of its requests remain draining,
	// then shrink the effective per-slot window to 1. Slot 0 now has lower
	// pending (1) but its live generation is full (dispatched == 1), whereas
	// slot 1 has higher pending (2 draining on retired genA) but open window
	// capacity for a new generation (activeGenerations == 1 < 2).
	w.mu.Lock()
	slot0 := w.slots[0]
	slot1 := w.slots[1]
	w.mu.Unlock()
	var genA *streamGeneration
	waitInflight := time.Now().Add(time.Second)
	for {
		slot0.mu.Lock()
		s0Ready := slot0.ms != nil && slot0.ms.pending == 1
		slot0.mu.Unlock()
		slot1.mu.Lock()
		genA = slot1.ms
		s1Ready := genA != nil && genA.pending == 2
		slot1.mu.Unlock()
		if s0Ready && s1Ready {
			break
		}
		if time.Now().After(waitInflight) {
			t.Fatal("timed out waiting for slot 0 and slot 1 results to register")
		}
		time.Sleep(time.Millisecond)
	}
	w.retireStream(slot1, genA)

	bp.effectiveInflight.Store(1)
	w.nextSlot.Store(0) // Start scan at slot 0 so lower pending alone would pick slot 0.

	if got := slot0.pending.Load(); got != 1 {
		t.Fatalf("slot 0 pending = %d, want 1", got)
	}
	if got := slot1.pending.Load(); got != 2 {
		t.Fatalf("slot 1 pending = %d, want 2", got)
	}
	if slotHasOpenWindow(slot0, 1) {
		t.Fatal("slot 0 should not have an open window at effectiveInflight=1")
	}
	if !slotHasOpenWindow(slot1, 1) {
		t.Fatal("slot 1 should have an open window for its replacement generation")
	}

	// Caller 4 must select slot 1 (open window) and finish immediately without
	// blocking on slot 0's full window.
	done4 := startAppend()
	out4 := awaitWriterValueTimeout(t, done4, 2*time.Second, "caller 4 to select slot 1 with an open window")
	pending[3] = nil
	if out4.Err != nil || out4.AcknowledgedRows != 1 {
		t.Fatalf("caller 4 outcome = %+v, want 1 acknowledged row and nil error", out4)
	}
	if got := slot1BCalls.Load(); got != 1 {
		t.Fatalf("slot 1 generation B AppendRows calls = %d, want 1", got)
	}

	release0Once()
	release1AOnce()
	for i := range 3 {
		out := awaitWriterValueTimeout(t, pending[i], 2*time.Second, fmt.Sprintf("caller %d to finish after release", i+1))
		pending[i] = nil
		if out.Err != nil {
			t.Fatalf("caller %d outcome error = %v, want nil", i+1, out.Err)
		}
	}
}

type byteTrackingResult struct {
	ready   chan struct{}
	release func()
	once    sync.Once
}

func (r *byteTrackingResult) Ready() <-chan struct{} { return r.ready }

func (r *byteTrackingResult) GetResult(ctx context.Context) (int64, error) {
	select {
	case <-r.ready:
		r.once.Do(r.release)
		return 0, nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (r *byteTrackingResult) FullResponse(ctx context.Context) (*storagepb.AppendRowsResponse, error) {
	_, err := r.GetResult(ctx)
	return nil, err
}

type byteTrackingStream struct {
	inflight  *atomic.Int64
	peak      *atomic.Int64
	hold      time.Duration
	wireBytes func([][]byte) int
}

func (s *byteTrackingStream) AppendRows(
	_ context.Context, req [][]byte, _ ...managedwriter.AppendOption,
) (appendResult, error) {
	n := int64(s.wireBytes(req))
	cur := s.inflight.Add(n)
	for {
		old := s.peak.Load()
		if cur <= old || s.peak.CompareAndSwap(old, cur) {
			break
		}
	}
	ready := make(chan struct{})
	res := &byteTrackingResult{
		ready:   ready,
		release: func() { s.inflight.Add(-n) },
	}
	time.AfterFunc(s.hold, func() { close(ready) })
	return res, nil
}

func (s *byteTrackingStream) Close() error { return nil }

func TestWriterStreamPoolEnforcesPoolWideMaxInflightBytes(t *testing.T) {
	// A single 84-byte row has rowWireBytes = 86, plus 64-byte base framing
	// and 55-byte table stream path ("projects/p/datasets/d/tables/t/streams/_default")
	// = 205 wire bytes per sub-request. Setting MaxInflightBytes = 410 allows
	// at most 2 sub-requests in flight across all 4 slots simultaneously.
	const (
		poolSize         = 4
		maxInflightBytes = 410
		rowSize          = 84
	)
	var (
		inflight atomic.Int64
		peak     atomic.Int64
	)
	w := &Writer{
		opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "t",
			MaxRequestBytes:     200,
			MaxInflightRequests: 8,
			MaxInflightBytes:    maxInflightBytes,
			StreamPoolSize:      poolSize,
		},
		lifetimeCtx: context.Background(),
	}
	w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
		return &byteTrackingStream{
			inflight:  &inflight,
			peak:      &peak,
			hold:      5 * time.Millisecond,
			wireBytes: w.requestWireBytes,
		}, nil
	}
	defer closeWriterBounded(t, w)

	callCtx, cancelCalls := context.WithCancel(context.Background())
	defer cancelCalls()

	const callers = 8
	outcomes := make(chan AppendOutcome, callers)
	received := 0
	defer func() {
		if received < callers {
			cancelCalls()
			closeWriterBounded(t, w)
			drainWriterRemaining(t, outcomes, callers-received, "pool-wide byte-budget append outcome")
		}
	}()
	for range callers {
		go func() {
			row := make([]byte, rowSize)
			outcomes <- w.Append(callCtx, [][]byte{row, row})
		}()
	}
	for i := range callers {
		out := awaitWriterValue(t, outcomes, fmt.Sprintf("pool-wide byte-budget caller %d outcome", i+1))
		received++
		if out.Err != nil || out.AcknowledgedRows != 2 {
			t.Fatalf("Append outcome = %+v, want 2 rows and nil error", out)
		}
	}
	if got := peak.Load(); got > maxInflightBytes {
		t.Fatalf("peak concurrent wire bytes across pool = %d, exceeded MaxInflightBytes %d", got, maxInflightBytes)
	}
	if got := peak.Load(); got < 205 {
		t.Fatalf("peak concurrent wire bytes = %d, want at least one 205-byte request", got)
	}
	if got := inflight.Load(); got != 0 {
		t.Fatalf("final in-flight wire bytes = %d, want 0", got)
	}
}

func TestWriterStreamPoolSizeOneMatchesSingleStream(t *testing.T) {
	firstFailed := newControlledResult()
	firstFailed.complete(status.Error(codes.FailedPrecondition, "stream is finalized"))
	first := &scriptedStream{results: []appendResult{fakeResult{}, firstFailed}}
	second := &scriptedStream{results: []appendResult{fakeResult{}}}
	w, createdWith := newScriptedWriter(first, second)
	w.opts.StreamPoolSize = 1
	w.opts.MaxRequestBytes = 150
	w.opts.MaxInflightBytes = 1024
	defer closeWriterBounded(t, w)

	row := make([]byte, 60)
	if out := w.Append(context.Background(), [][]byte{row}); out.Err != nil || out.AcknowledgedRows != 1 {
		t.Fatalf("first append = %+v, want 1 acknowledged row", out)
	}
	if out := w.Append(context.Background(), [][]byte{row}); !out.Verdict.StreamRecreate {
		t.Fatalf("second append verdict = %+v, want StreamRecreate=true", out.Verdict)
	}
	if out := w.Append(context.Background(), [][]byte{row}); out.Err != nil || out.AcknowledgedRows != 1 {
		t.Fatalf("third append = %+v, want recovery on replacement stream", out)
	}
	if len(*createdWith) != 2 {
		t.Fatalf("created %d streams, want 2 (initial + replacement)", len(*createdWith))
	}
}

func TestWriterStreamPoolDrainsInflightInsteadOfBlockingOnExhaustedSlotGenerations(t *testing.T) {
	var created atomic.Int32
	w := &Writer{
		opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "t",
			MaxRequestBytes:     200, // one 100-byte row per request
			MaxInflightRequests: 1,   // per-slot window
			MaxInflightBytes:    221, // pool-wide budget == one request (102 + 64 + 55)
			StreamPoolSize:      2,
		},
		lifetimeCtx: context.Background(),
	}
	w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
		created.Add(1)
		return &funcStream{
			appendFn: func(context.Context, [][]byte) (appendResult, error) {
				return fakeResult{}, nil
			},
		}, nil
	}
	defer closeWriterBounded(t, w)

	slots, err := w.beginAppend()
	if err != nil {
		t.Fatal(err)
	}
	w.appendWG.Done()
	slotB := slots[1]
	ctx := context.Background()

	// Pin both generation slots on slot B with retired generations held by
	// simulated concurrent callers so slot B has ms == nil and activeGenerations == 2.
	genB1, err := w.ensureSlotStream(ctx, slotB)
	if err != nil {
		t.Fatal(err)
	}
	w.retireStream(slotB, genB1)
	defer w.releaseGenerationUser(slotB, genB1)

	genB2, err := w.ensureSlotStream(ctx, slotB)
	if err != nil {
		t.Fatal(err)
	}
	w.retireStream(slotB, genB2)
	defer w.releaseGenerationUser(slotB, genB2)

	slotB.mu.Lock()
	bExhausted := slotB.ms == nil && slotB.creation == nil && slotB.activeGenerations == maxActiveStreamGenerations
	slotB.mu.Unlock()
	if !bExhausted {
		t.Fatal("slot B did not reach exhausted generation state")
	}

	row := make([]byte, 100)
	// Caller O sends two 166-byte requests. Request 1 goes to slot A; Request 2
	// sees slot B exhausted while Request 1 is still in flight, drains Request 1,
	// frees slot A's window and the 166-byte pool budget, and finishes on slot A
	// without blocking on slot B's generationSignal.
	w.nextSlot.Store(0)
	ctxO, cancelO := context.WithTimeout(ctx, time.Second)
	defer cancelO()
	outO := w.Append(ctxO, [][]byte{row, row})
	if outO.Err != nil || outO.AcknowledgedRows != 2 {
		t.Fatalf("caller O outcome = %+v, want 2 acknowledged rows and nil error while slot B is exhausted", outO)
	}

	ctxU, cancelU := context.WithTimeout(ctx, time.Second)
	defer cancelU()
	outU := w.Append(ctxU, [][]byte{row})
	if outU.Err != nil || outU.AcknowledgedRows != 1 {
		t.Fatalf("caller U outcome = %+v, want 1 acknowledged row and nil error", outU)
	}
}

func TestWriterStreamPoolReleasesRetiredCachedGenerationBeforeBlockingWait(t *testing.T) {
	rA1 := newControlledResult()
	rB1 := newControlledResult()
	var streamsMade atomic.Int32
	w := &Writer{
		opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "t",
			MaxRequestBytes:     200,
			MaxInflightRequests: 1,
			MaxInflightBytes:    1 << 20,
			StreamPoolSize:      2,
		},
		lifetimeCtx: context.Background(),
	}
	w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
		switch streamsMade.Add(1) {
		case 1:
			// Slot A initial stream: held by Caller A1 so slot A's window stays full.
			return &funcStream{
				appendFn: func(context.Context, [][]byte) (appendResult, error) {
					return rA1, nil
				},
			}, nil
		case 2:
			// Slot B generation 1: first request blocks on rB1.
			return &funcStream{
				appendFn: func(context.Context, [][]byte) (appendResult, error) {
					return rB1, nil
				},
			}, nil
		default:
			return &funcStream{
				appendFn: func(context.Context, [][]byte) (appendResult, error) {
					return fakeResult{}, nil
				},
			}, nil
		}
	}
	defer closeWriterBounded(t, w)
	var pending []pendingAppendOutcome
	defer func() {
		drainPendingAppendOutcomes(t, pending)
	}()
	completeA1 := sync.OnceFunc(func() { rA1.complete(nil) })
	defer completeA1()
	completeB1 := sync.OnceFunc(func() { rB1.complete(nil) })
	defer completeB1()

	slots, err := w.beginAppend()
	if err != nil {
		t.Fatal(err)
	}
	w.appendWG.Done()
	slotB := slots[1]
	ctx := context.Background()

	// Caller A1 occupies slot A's single window slot.
	w.nextSlot.Store(0)
	doneA1 := make(chan AppendOutcome, 1)
	pending = append(pending, pendingAppendOutcome{name: "caller A1 outcome", ch: doneA1})
	go func() {
		doneA1 <- w.Append(ctx, [][]byte{make([]byte, 100)})
	}()
	rA1.waitForCalls(t, 1)

	// Caller P sends 2 requests starting at slot B: Request 1 dispatches on
	// slot B (genB1) and blocks in drainOne(rB1) when Request 2 finds both
	// slots' windows full.
	w.nextSlot.Store(1)
	doneP := make(chan AppendOutcome, 1)
	pending = append(pending, pendingAppendOutcome{name: "caller P outcome", ch: doneP})
	go func() {
		row := make([]byte, 100)
		doneP <- w.Append(ctx, [][]byte{row, row})
	}()
	rB1.waitForCalls(t, 1)

	slotB.mu.Lock()
	genB1 := slotB.ms
	slotB.mu.Unlock()
	if genB1 == nil {
		t.Fatal("slot B generation 1 was not created")
	}

	// Retire genB1, then open and retire genB2 with a pinned user ref.
	// Slot B now has activeGenerations == 2: genB1 is held by Caller P's
	// cached slotGens[1] + rB1, and genB2 is held by this test.
	w.retireStream(slotB, genB1)
	genB2, err := w.ensureSlotStream(ctx, slotB)
	if err != nil {
		t.Fatal(err)
	}
	w.retireStream(slotB, genB2)
	defer w.releaseGenerationUser(slotB, genB2)

	// Complete rB1: Caller P finishes draining Request 1, releases its retired
	// cached slotGens[1] (genB1) before its next slot selection/wait, freeing
	// one generation slot on slot B so Request 2 opens genB3 and completes
	// while slot A is still blocked by Caller A1.
	completeB1()
	outP := awaitWriterValueTimeout(t, doneP, 2*time.Second, "caller P to release retired cached slotGens[1] before blocking on full slot A")
	markPendingOutcomeDrained(t, pending, doneP)
	if outP.Err != nil || outP.AcknowledgedRows != 2 {
		t.Fatalf("caller P outcome = %+v, want 2 acknowledged rows and nil error", outP)
	}

	completeA1()
	outA1 := awaitWriterValueTimeout(t, doneA1, 2*time.Second, "caller A1 to finish")
	markPendingOutcomeDrained(t, pending, doneA1)
	if outA1.Err != nil || outA1.AcknowledgedRows != 1 {
		t.Fatalf("caller A1 outcome = %+v, want 1 acknowledged row", outA1)
	}
}

func TestWriterStreamPoolRefreshesRetiredCachedGenerationOnHealthyReplacement(t *testing.T) {
	rA1 := newControlledResult()
	rB1 := newControlledResult()
	var streamsMade atomic.Int32
	w := &Writer{
		opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "t",
			MaxRequestBytes:     200, // one 100-byte row per request
			MaxInflightRequests: 1,
			MaxInflightBytes:    1 << 20,
			StreamPoolSize:      2,
		},
		lifetimeCtx: context.Background(),
	}
	w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
		switch streamsMade.Add(1) {
		case 1:
			// Slot A initial stream: held by Caller 1A so slot A's window stays full.
			return &funcStream{
				appendFn: func(context.Context, [][]byte) (appendResult, error) {
					return rA1, nil
				},
			}, nil
		case 2:
			// Slot B generation 1: held by Caller 1B so slot B's window stays full.
			return &funcStream{
				appendFn: func(context.Context, [][]byte) (appendResult, error) {
					return rB1, nil
				},
			}, nil
		default:
			// Healthy replacement stream on Slot B.
			return &funcStream{
				appendFn: func(context.Context, [][]byte) (appendResult, error) {
					return fakeResult{}, nil
				},
			}, nil
		}
	}
	defer closeWriterBounded(t, w)
	var pending []pendingAppendOutcome
	defer func() {
		drainPendingAppendOutcomes(t, pending)
	}()
	completeA1 := sync.OnceFunc(func() { rA1.complete(nil) })
	defer completeA1()
	completeB1 := sync.OnceFunc(func() { rB1.complete(nil) })
	defer completeB1()

	slots, err := w.beginAppend()
	if err != nil {
		t.Fatal(err)
	}
	w.appendWG.Done()
	slotB := slots[1]
	ctx := context.Background()
	row := make([]byte, 100)

	// Fill slot A and slot B so both slots' 1-request windows are full.
	w.nextSlot.Store(0)
	done1A := make(chan AppendOutcome, 1)
	pending = append(pending, pendingAppendOutcome{name: "caller 1A outcome", ch: done1A})
	go func() { done1A <- w.Append(ctx, [][]byte{row}) }()
	rA1.waitForCalls(t, 1)

	w.nextSlot.Store(1)
	done1B := make(chan AppendOutcome, 1)
	pending = append(pending, pendingAppendOutcome{name: "caller 1B outcome", ch: done1B})
	go func() { done1B <- w.Append(ctx, [][]byte{row}) }()
	rB1.waitForCalls(t, 1)

	slotB.mu.Lock()
	genB1 := slotB.ms
	slotB.mu.Unlock()
	if genB1 == nil {
		t.Fatal("slot B has no generation")
	}

	// Start Caller 2 pointing at Slot B. With len(inflight) == 0 and both
	// windows full, Caller 2 caches slotGens[1] = genB1 and parks inside
	// waitForDispatchSlot(ctx, slotB, genB1, reqBytes).
	w.nextSlot.Store(1)
	done2 := make(chan AppendOutcome, 1)
	pending = append(pending, pendingAppendOutcome{name: "caller 2 outcome", ch: done2})
	go func() { done2 <- w.Append(ctx, [][]byte{row, row}) }()

	deadline := time.Now().Add(2 * time.Second)
	for {
		slotB.mu.Lock()
		waiting := genB1.slotSignal != nil
		slotB.mu.Unlock()
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Caller 2 did not block in waitForDispatchSlot on genB1")
		}
		time.Sleep(time.Millisecond)
	}

	// Retire genB1 while Caller 2 is parked inside waitForDispatchSlot on it.
	// Retiring genB1 wakes waitForDispatchSlot with errStreamRetired; Caller 2
	// must hit the pre-dispatch errors.Is(acquireErr, errStreamRetired) retry
	// branch, release its retired cached slotGens[1], open healthy replacement
	// genB2 on Slot B, and finish both rows while Slot A is still blocked.
	w.retireStream(slotB, genB1)

	out2 := awaitWriterValueTimeout(t, done2, 2*time.Second, "Caller 2 to recover from errStreamRetired on healthy replacement")
	markPendingOutcomeDrained(t, pending, done2)
	if out2.Err != nil || out2.AcknowledgedRows != 2 {
		t.Fatalf("Caller 2 outcome = %+v, want 2 acknowledged rows and nil error", out2)
	}
	if got := streamsMade.Load(); got != 3 {
		t.Fatalf("streamsMade = %d, want 3 (slot A + slot B initial + slot B replacement)", got)
	}

	completeA1()
	completeB1()
	out1A := awaitWriterValue(t, done1A, "Caller 1A outcome")
	markPendingOutcomeDrained(t, pending, done1A)
	if out1A.Err != nil || out1A.AcknowledgedRows != 1 {
		t.Fatalf("Caller 1A outcome = %+v, want 1 acknowledged row", out1A)
	}
	out1B := awaitWriterValue(t, done1B, "Caller 1B outcome")
	markPendingOutcomeDrained(t, pending, done1B)
	if out1B.Err != nil || out1B.AcknowledgedRows != 1 {
		t.Fatalf("Caller 1B outcome = %+v, want 1 acknowledged row", out1B)
	}
}

func TestWriterStreamPoolBackpressureRecoveryWakesOtherSlotWaiter(t *testing.T) {
	var (
		clockMu sync.Mutex
		now     = time.Date(2026, 8, 12, 16, 0, 0, 0, time.UTC)
	)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	bp := NewBackpressureController(BackpressureOptions{
		MinRequestBytes:     100,
		MaxRequestBytes:     200,
		MinInflightRequests: 1,
		MaxInflightRequests: 2,
		DecreaseFactor:      0.5,
		RecoveryInterval:    10 * time.Millisecond,
		Now:                 nowFn,
	})
	if !bp.OnThrottle() || bp.EffectiveInflightRequests() != 1 {
		t.Fatalf("bp.EffectiveInflightRequests() = %d after OnThrottle, want 1", bp.EffectiveInflightRequests())
	}

	rA1 := newControlledResult()
	rB1 := newControlledResult()
	var streamsMade atomic.Int32
	w := &Writer{
		opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "t",
			MaxRequestBytes:     200,
			MaxInflightRequests: 2,
			MaxInflightBytes:    1 << 20,
			StreamPoolSize:      2,
			Backpressure:        bp,
		},
		lifetimeCtx: context.Background(),
	}
	w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
		switch streamsMade.Add(1) {
		case 1:
			return &funcStream{
				appendFn: func(context.Context, [][]byte) (appendResult, error) {
					return rA1, nil
				},
			}, nil
		default:
			var slotBCalls atomic.Int32
			return &funcStream{
				appendFn: func(context.Context, [][]byte) (appendResult, error) {
					if slotBCalls.Add(1) == 1 {
						return rB1, nil
					}
					return fakeResult{}, nil
				},
			}, nil
		}
	}
	defer closeWriterBounded(t, w)
	var pending []pendingAppendOutcome
	defer func() {
		drainPendingAppendOutcomes(t, pending)
	}()
	completeA1 := sync.OnceFunc(func() { rA1.complete(nil) })
	defer completeA1()
	completeB1 := sync.OnceFunc(func() { rB1.complete(nil) })
	defer completeB1()

	slots, err := w.beginAppend()
	if err != nil {
		t.Fatal(err)
	}
	w.appendWG.Done()
	slotB := slots[1]
	ctx := context.Background()
	row := make([]byte, 50)

	// Fill Slot 0 (rA1) and Slot 1 (rB1) under the reduced effective window of 1.
	w.nextSlot.Store(0)
	doneA1 := make(chan AppendOutcome, 1)
	pending = append(pending, pendingAppendOutcome{name: "caller A1 outcome", ch: doneA1})
	go func() { doneA1 <- w.Append(ctx, [][]byte{row}) }()
	rA1.waitForCalls(t, 1)

	w.nextSlot.Store(1)
	doneB1 := make(chan AppendOutcome, 1)
	pending = append(pending, pendingAppendOutcome{name: "caller B1 outcome", ch: doneB1})
	go func() { doneB1 <- w.Append(ctx, [][]byte{row}) }()
	rB1.waitForCalls(t, 1)

	slotB.mu.Lock()
	genB1 := slotB.ms
	slotB.mu.Unlock()
	if genB1 == nil {
		t.Fatal("slot B has no generation")
	}

	// Caller W targets Slot 1 and blocks in waitForDispatchSlot because
	// EffectiveMaxInflightRequests() == 1 on both slots.
	w.nextSlot.Store(1)
	doneW := make(chan AppendOutcome, 1)
	pending = append(pending, pendingAppendOutcome{name: "caller W outcome", ch: doneW})
	go func() { doneW <- w.Append(ctx, [][]byte{row}) }()

	deadline := time.Now().Add(2 * time.Second)
	for {
		slotB.mu.Lock()
		waiting := genB1.slotSignal != nil
		slotB.mu.Unlock()
		if waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Caller W did not block in waitForDispatchSlot on Slot 1")
		}
		time.Sleep(time.Millisecond)
	}

	// Advance past RecoveryInterval and complete rA1 on Slot 0 cleanly while rB1
	// on Slot 1 remains pending. The clean ack on Slot 0 raises
	// EffectiveInflightRequests() to 2 and must wake Caller W on Slot 1.
	advance(20 * time.Millisecond)
	completeA1()

	outW := awaitWriterValueTimeout(t, doneW, 2*time.Second, "Caller W on Slot 1 to wake on backpressure recovery from Slot 0")
	markPendingOutcomeDrained(t, pending, doneW)
	if outW.Err != nil || outW.AcknowledgedRows != 1 {
		t.Fatalf("Caller W outcome = %+v, want 1 acknowledged row", outW)
	}

	completeB1()
	outA1 := awaitWriterValue(t, doneA1, "Caller A1 outcome")
	markPendingOutcomeDrained(t, pending, doneA1)
	if outA1.Err != nil || outA1.AcknowledgedRows != 1 {
		t.Fatalf("Caller A1 outcome = %+v, want 1 acknowledged row", outA1)
	}
	outB1 := awaitWriterValue(t, doneB1, "Caller B1 outcome")
	markPendingOutcomeDrained(t, pending, doneB1)
	if outB1.Err != nil || outB1.AcknowledgedRows != 1 {
		t.Fatalf("Caller B1 outcome = %+v, want 1 acknowledged row", outB1)
	}
}

func TestWriterStreamPoolReleasesBytesOnSyncAppendRowsError(t *testing.T) {
	var calls atomic.Int32
	w := &Writer{
		opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "t",
			MaxRequestBytes:     250,
			MaxInflightRequests: 2,
			MaxInflightBytes:    221, // exact wire bytes for one 100-byte row
			StreamPoolSize:      2,
		},
		lifetimeCtx: context.Background(),
	}
	w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
		return &funcStream{
			appendFn: func(context.Context, [][]byte) (appendResult, error) {
				if calls.Add(1) == 1 {
					return nil, status.Error(codes.Unavailable, "sync append failure")
				}
				return fakeResult{}, nil
			},
		}, nil
	}
	defer closeWriterBounded(t, w)

	row := make([]byte, 100)
	first := w.Append(context.Background(), [][]byte{row})
	if status.Code(first.Err) != codes.Unavailable {
		t.Fatalf("first Append error = %v, want Unavailable", first.Err)
	}

	w.mu.Lock()
	inflight := w.inflightBytes
	w.mu.Unlock()
	if inflight != 0 {
		t.Fatalf("inflightBytes after sync AppendRows error = %d, want 0", inflight)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	second := w.Append(ctx, [][]byte{row})
	if second.Err != nil || second.AcknowledgedRows != 1 {
		t.Fatalf("second Append after sync error = %+v, want 1 acknowledged row and nil error", second)
	}
}

func TestWriterStreamPoolSyncCancellationKeepsNativeBytesReservedUntilTeardown(t *testing.T) {
	for _, tc := range []struct {
		name            string
		returnNilErrRes bool
	}{
		{name: "sync_error", returnNilErrRes: false},
		{name: "ambiguous_res_with_canceled_ctx", returnNilErrRes: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			closeEntered := make(chan struct{})
			allowClose := make(chan struct{})
			allowCloseOnce := sync.OnceFunc(func() { close(allowClose) })
			var (
				streamsMade     atomic.Int32
				slot1Dispatched atomic.Int32
			)

			w := &Writer{
				opts: WriterOptions{
					Project:             "p",
					Dataset:             "d",
					Table:               "t",
					MaxRequestBytes:     250,
					MaxInflightRequests: 2,
					MaxInflightBytes:    221, // exact wire bytes for one 100-byte row
					StreamPoolSize:      2,
				},
				lifetimeCtx: context.Background(),
			}
			w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
				if streamsMade.Add(1) == 1 {
					var closeOnce sync.Once
					return &funcStream{
						appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
							if tc.returnNilErrRes {
								return newControlledResult(), nil
							}
							return nil, context.Canceled
						},
						closeFn: func() error {
							closeOnce.Do(func() { close(closeEntered) })
							holdTimer := time.NewTimer(writerTestWaitTimeout)
							defer holdTimer.Stop()
							select {
							case <-allowClose:
							case <-holdTimer.C:
							}
							return nil
						},
					}, nil
				}
				return &funcStream{
					appendFn: func(context.Context, [][]byte) (appendResult, error) {
						slot1Dispatched.Add(1)
						return fakeResult{}, nil
					},
				}, nil
			}
			defer closeWriterBounded(t, w)
			done0 := make(chan AppendOutcome, 1)
			done1 := make(chan AppendOutcome, 1)
			var done0Started, done0Drained, done1Started, done1Drained bool
			defer func() {
				deadline := time.Now().Add(writerTestWaitTimeout)
				if done1Started && !done1Drained {
					drainWriterValueUntil(t, done1, deadline, "slot 1 Append outcome")
				}
				if done0Started && !done0Drained {
					drainWriterValueUntil(t, done0, deadline, "slot 0 Append outcome")
				}
			}()
			defer allowCloseOnce()

			// Warm both slots so slot 1 already has a live stream generation before
			// slot 0's synchronous cancellation races teardown.
			slots, err := w.beginAppend()
			if err != nil {
				t.Fatal(err)
			}
			w.appendWG.Done()
			for i, s := range slots {
				gen, serr := w.ensureSlotStream(context.Background(), s)
				if serr != nil {
					t.Fatalf("warming slot %d: %v", i, serr)
				}
				w.releaseGenerationUser(s, gen)
			}

			row := make([]byte, 100)
			ctx0, cancel0 := context.WithCancel(context.Background())
			cancel0()
			// Create a child context that is still live during pre-dispatch acquisition
			// and canceled inside AppendRows.
			ctx0Live, cancel0Live := context.WithCancel(context.Background())
			defer cancel0Live()
			slots[0].mu.Lock()
			slot0Stream := slots[0].ms.stream.(*funcStream)
			origAppend := slot0Stream.appendFn
			slot0Stream.appendFn = func(_ context.Context, data [][]byte) (appendResult, error) {
				cancel0Live()
				return origAppend(ctx0, data)
			}
			slots[0].mu.Unlock()

			w.nextSlot.Store(0)
			done0Started = true
			go func() {
				done0 <- w.Append(ctx0Live, [][]byte{row})
			}()

			awaitWriterSignalTimeout(t, closeEntered, 2*time.Second, "slot 0 Close() to enter during synchronous failure retirement")

			// While slot 0's stream Close() is blocked in teardown, the 221-byte
			// reservation must remain held in w.inflightBytes.
			w.mu.Lock()
			heldBytes := w.inflightBytes
			w.mu.Unlock()
			if heldBytes != 221 {
				t.Fatalf("inflightBytes during slot 0 Close() teardown = %d, want 221", heldBytes)
			}

			// Launch a concurrent append on slot 1; it must wait on the pool-wide
			// byte gate while slot 0's teardown is still in progress.
			w.nextSlot.Store(1)
			ctx1, cancel1 := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel1()
			done1Started = true
			go func() {
				done1 <- w.Append(ctx1, [][]byte{row})
			}()

			deadline := time.Now().Add(2 * time.Second)
			for {
				w.mu.Lock()
				waitingOnBytes := w.byteSignal != nil
				w.mu.Unlock()
				if waitingOnBytes {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("slot 1 did not block on w.byteSignal while slot 0 teardown was in progress")
				}
				time.Sleep(time.Millisecond)
			}
			if got := slot1Dispatched.Load(); got != 0 {
				t.Fatalf("slot 1 dispatched %d requests before slot 0 Close() completed, want 0", got)
			}

			allowCloseOnce()

			out0 := awaitWriterValueTimeout(t, done0, 2*time.Second, "slot 0 Append to return after Close() completed")
			done0Drained = true
			if !errors.Is(out0.Err, context.Canceled) {
				t.Fatalf("slot 0 outcome = %+v, want context.Canceled", out0)
			}

			out1 := awaitWriterValueTimeout(t, done1, 2*time.Second, "slot 1 Append to complete after slot 0 released bytes")
			done1Drained = true
			if out1.Err != nil || out1.AcknowledgedRows != 1 {
				t.Fatalf("slot 1 outcome = %+v, want 1 acknowledged row and nil error", out1)
			}

			w.mu.Lock()
			finalBytes := w.inflightBytes
			w.mu.Unlock()
			if finalBytes != 0 {
				t.Fatalf("final inflightBytes = %d, want 0", finalBytes)
			}
		})
	}
}

func TestWriterStreamPoolSimplexDelayedResultOwnerDoesNotRetireSiblings(t *testing.T) {
	const poolSize = 4
	results := make([]*controlledResult, poolSize)
	var (
		completeOnce [poolSize]sync.Once
		closed       [poolSize]atomic.Int32
	)
	for i := range poolSize {
		results[i] = newControlledResult()
	}
	completeResult := func(i int, err error) {
		completeOnce[i].Do(func() {
			results[i].complete(err)
		})
	}

	obs := &fakeObserver{}
	var (
		streamsMade  atomic.Int32
		closeDelayWG sync.WaitGroup
	)
	w := &Writer{
		opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "t",
			MaxRequestBytes:     250,
			MaxInflightRequests: 2,
			MaxInflightBytes:    1 << 20,
			StreamPoolSize:      poolSize,
			Observer:            obs,
		},
		lifetimeCtx: context.Background(),
	}
	w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
		idx := int(streamsMade.Add(1) - 1)
		if idx >= poolSize {
			return &funcStream{
				appendFn: func(context.Context, [][]byte) (appendResult, error) {
					return fakeResult{}, nil
				},
			}, nil
		}
		return &funcStream{
			appendFn: func(context.Context, [][]byte) (appendResult, error) {
				return results[idx], nil
			},
			closeFn: func() error {
				closed[idx].Add(1)
				// Simulate a result-owner goroutine that takes 20ms (> 5ms) after
				// stream Close() to observe the closed connection and resolve.
				closeDelayWG.Add(1)
				go func(slotIdx int) {
					defer closeDelayWG.Done()
					time.Sleep(20 * time.Millisecond)
					completeResult(slotIdx, status.Error(codes.Canceled, "simplex stream closed"))
				}(idx)
				return nil
			},
		}, nil
	}
	defer func() {
		drainWriterWaitGroup(t, &closeDelayWG, "delayed simplex close callbacks")
	}()
	defer closeWriterBounded(t, w)
	siblingDone := make([]chan AppendOutcome, poolSize)
	defer func() {
		deadline := time.Now().Add(writerTestWaitTimeout)
		for i := poolSize - 1; i >= 1; i-- {
			if siblingDone[i] != nil {
				drainWriterValueUntil(t, siblingDone[i], deadline, fmt.Sprintf("sibling slot %d outcome", i))
			}
		}
	}()
	defer func() {
		for i := range poolSize {
			completeResult(i, nil)
		}
	}()

	slots, err := w.beginAppend()
	if err != nil {
		t.Fatal(err)
	}
	w.appendWG.Done()
	for i, s := range slots {
		gen, serr := w.ensureSlotStream(context.Background(), s)
		if serr != nil {
			t.Fatalf("warming slot %d: %v", i, serr)
		}
		w.releaseGenerationUser(s, gen)
	}

	row := make([]byte, 60)
	for i := 1; i < poolSize; i++ {
		siblingDone[i] = make(chan AppendOutcome, 1)
		w.nextSlot.Store(uint64(i))
		go func(slotIdx int) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			siblingDone[slotIdx] <- w.Append(ctx, [][]byte{row})
		}(i)
		results[i].waitForCalls(t, 1)
	}

	// Slot 0 times out after 30ms; its Close() takes 20ms to resolve results[0].
	// Because this is a non-multiplexed pool, slots 1..3 must not be retired.
	w.nextSlot.Store(0)
	ctx0, cancel0 := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel0()
	out0 := w.Append(ctx0, [][]byte{row})
	if !errors.Is(out0.Err, context.DeadlineExceeded) {
		t.Fatalf("slot 0 outcome = %+v, want context.DeadlineExceeded", out0)
	}

	if got := closed[0].Load(); got != 1 {
		t.Fatalf("slot 0 close count = %d, want 1", got)
	}
	for i := 1; i < poolSize; i++ {
		if got := closed[i].Load(); got != 0 {
			t.Fatalf("healthy sibling slot %d close count = %d, want 0", i, got)
		}
		completeResult(i, nil)
		out := awaitWriterValueTimeout(t, siblingDone[i], 2*time.Second, fmt.Sprintf("sibling slot %d completion", i))
		siblingDone[i] = nil
		if out.Err != nil || out.AcknowledgedRows != 1 {
			t.Fatalf("sibling slot %d outcome = %+v, want 1 acknowledged row and nil error", i, out)
		}
	}
	obs.mu.Lock()
	retirements := obs.retirements
	obs.mu.Unlock()
	if retirements != 1 {
		t.Fatalf("stream retirements = %d, want 1 (only the timed-out slot)", retirements)
	}
}

func TestWriterStreamPoolOverlapRetirementKeepsReservation(t *testing.T) {
	for _, tc := range []struct {
		name           string
		cancelSendCtx  bool
		waitSendReturn bool
	}{
		{name: "canceled_append_returns_while_teardown_held", cancelSendCtx: true, waitSendReturn: true},
		{name: "non_canceled_append_joins_teardown", cancelSendCtx: false, waitSendReturn: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			appendEntered := make(chan struct{})
			releaseAppend := make(chan struct{})
			closeEntered := make(chan struct{})
			allowClose := make(chan struct{})

			var (
				streamsMade     atomic.Int32
				nativeBytes     atomic.Int64
				peakNativeBytes atomic.Int64
				slot1Dispatched atomic.Int32
			)
			recordNative := func(delta int64) {
				cur := nativeBytes.Add(delta)
				for {
					prev := peakNativeBytes.Load()
					if cur <= prev || peakNativeBytes.CompareAndSwap(prev, cur) {
						break
					}
				}
			}

			w := &Writer{
				opts: WriterOptions{
					Project:             "p",
					Dataset:             "d",
					Table:               "t",
					MaxRequestBytes:     200,
					MaxInflightRequests: 2,
					MaxInflightBytes:    221, // exact wire bytes for one 100-byte row
					StreamPoolSize:      2,
				},
				lifetimeCtx: context.Background(),
			}
			w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
				if streamsMade.Add(1) == 1 {
					var (
						appendOnce sync.Once
						closeOnce  sync.Once
					)
					return &funcStream{
						appendFn: func(ctx context.Context, _ [][]byte) (appendResult, error) {
							recordNative(221)
							appendOnce.Do(func() { close(appendEntered) })
							<-releaseAppend
							if tc.cancelSendCtx {
								return nil, ctx.Err()
							}
							return nil, status.Error(codes.Canceled, "stream closing")
						},
						closeFn: func() error {
							closeOnce.Do(func() { close(closeEntered) })
							<-allowClose
							recordNative(-221)
							return nil
						},
					}, nil
				}
				return &funcStream{
					appendFn: func(context.Context, [][]byte) (appendResult, error) {
						slot1Dispatched.Add(1)
						recordNative(221)
						recordNative(-221)
						return fakeResult{}, nil
					},
				}, nil
			}
			defer closeWriterBounded(t, w)
			var (
				sendPending   chan AppendOutcome
				retirePending chan struct{}
				slot1Pending  chan AppendOutcome
			)
			defer func() {
				deadline := time.Now().Add(writerTestWaitTimeout)
				if slot1Pending != nil {
					drainWriterValueUntil(t, slot1Pending, deadline, "slot 1 Append outcome")
				}
				if retirePending != nil {
					drainWriterSignalUntil(t, retirePending, deadline, "concurrent retirement completion")
				}
				if sendPending != nil {
					drainWriterValueUntil(t, sendPending, deadline, "slot 0 Append outcome")
				}
			}()
			allowCloseOnce := sync.OnceFunc(func() { close(allowClose) })
			defer allowCloseOnce()
			releaseAppendOnce := sync.OnceFunc(func() { close(releaseAppend) })
			defer releaseAppendOnce()

			slots, err := w.beginAppend()
			if err != nil {
				t.Fatal(err)
			}
			w.appendWG.Done()
			for i, s := range slots {
				gen, serr := w.ensureSlotStream(context.Background(), s)
				if serr != nil {
					t.Fatalf("warming slot %d: %v", i, serr)
				}
				w.releaseGenerationUser(s, gen)
			}

			slots[0].mu.Lock()
			gen0 := slots[0].ms
			slots[0].mu.Unlock()

			row := make([]byte, 100)
			sendCtx, cancelSend := context.WithCancel(context.Background())
			defer cancelSend()

			w.nextSlot.Store(0)
			sendDone := make(chan AppendOutcome, 1)
			sendPending = sendDone
			go func() {
				sendDone <- w.Append(sendCtx, [][]byte{row})
			}()

			awaitWriterSignalTimeout(t, appendEntered, 2*time.Second, "slot 0 AppendRows entry")

			// Start a concurrent retirement on slot 0 while the send is still
			// inside AppendRows, and wait until gen0.Close() is entered and held.
			retireDone := make(chan struct{})
			retirePending = retireDone
			go func() {
				defer close(retireDone)
				w.retireStream(slots[0], gen0)
			}()

			awaitWriterSignalTimeout(t, closeEntered, 2*time.Second, "concurrent retirement Close() entry")

			// Now fail the in-flight AppendRows while Close() is still held.
			if tc.cancelSendCtx {
				cancelSend()
			}
			releaseAppendOnce()

			if tc.waitSendReturn {
				out0 := awaitWriterValueTimeout(t, sendDone, 2*time.Second, "canceled Append to return while teardown was held")
				sendPending = nil
				if !errors.Is(out0.Err, context.Canceled) {
					t.Fatalf("canceled slot 0 outcome = %+v, want context.Canceled", out0)
				}
			} else {
				holdTimer := time.NewTimer(20 * time.Millisecond)
				select {
				case out0 := <-sendDone:
					holdTimer.Stop()
					sendPending = nil
					t.Fatalf("non-canceled Append returned %+v before overlapping Close() completed", out0)
				case <-holdTimer.C:
				}
			}

			// Even after the overlapping AppendRows has returned while Close()
			// is still held, the 221-byte reservation must remain held until
			// Close() finishes so a sibling slot cannot raise native residency
			// above MaxInflightBytes (221).
			w.mu.Lock()
			heldBytes := w.inflightBytes
			w.mu.Unlock()
			if heldBytes != 221 {
				t.Fatalf("inflightBytes while overlapping Close() is held = %d, want 221", heldBytes)
			}

			w.nextSlot.Store(1)
			slot1Done := make(chan AppendOutcome, 1)
			slot1Pending = slot1Done
			go func() {
				ctx1, cancel1 := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel1()
				slot1Done <- w.Append(ctx1, [][]byte{row})
			}()

			awaitCondition(t, "slot 1 to block on w.byteSignal while overlapping Close() was held", func() bool {
				w.mu.Lock()
				waitingOnBytes := w.byteSignal != nil
				w.mu.Unlock()
				return waitingOnBytes
			})
			if got := slot1Dispatched.Load(); got != 0 {
				t.Fatalf("slot 1 dispatched %d requests while Close() was held, want 0", got)
			}
			if peak := peakNativeBytes.Load(); peak > 221 {
				t.Fatalf("peak modeled native residency while Close() was held = %d, want <= 221", peak)
			}

			// Release Close(); deferred bytes must now be refunded and wake slot 1.
			allowCloseOnce()
			awaitWriterSignal(t, retireDone, "concurrent retirement completion")
			retirePending = nil

			if !tc.waitSendReturn {
				out0 := awaitWriterValueTimeout(t, sendDone, 2*time.Second, "overlapping slot 0 Append after Close()")
				sendPending = nil
				if out0.Err == nil {
					t.Fatalf("overlapping slot 0 outcome = %+v, want non-nil error", out0)
				}
			}

			out1 := awaitWriterValueTimeout(t, slot1Done, 2*time.Second, "slot 1 Append after overlapping Close()")
			slot1Pending = nil
			if out1.Err != nil || out1.AcknowledgedRows != 1 {
				t.Fatalf("slot 1 outcome = %+v, want 1 acknowledged row and nil error", out1)
			}

			if peak := peakNativeBytes.Load(); peak > 221 {
				t.Fatalf("peak modeled native residency = %d, want <= 221", peak)
			}
			w.mu.Lock()
			finalBytes := w.inflightBytes
			w.mu.Unlock()
			if finalBytes != 0 {
				t.Fatalf("final inflightBytes = %d, want 0", finalBytes)
			}
		})
	}
}

type slowGetWriteStreamServer struct {
	storagepb.UnimplementedBigQueryWriteServer

	delay          time.Duration
	getStreamCalls atomic.Int32
	canceledCalls  atomic.Int32
}

func (s *slowGetWriteStreamServer) GetWriteStream(
	ctx context.Context, req *storagepb.GetWriteStreamRequest,
) (*storagepb.WriteStream, error) {
	s.getStreamCalls.Add(1)
	timer := time.NewTimer(s.delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return &storagepb.WriteStream{Name: req.GetName(), Location: "us"}, nil
	case <-ctx.Done():
		s.canceledCalls.Add(1)
		return nil, ctx.Err()
	}
}

func (s *slowGetWriteStreamServer) AppendRows(srv storagepb.BigQueryWrite_AppendRowsServer) error {
	for {
		if _, err := srv.Recv(); err != nil {
			return nil
		}
		resp := &storagepb.AppendRowsResponse{
			Response: &storagepb.AppendRowsResponse_AppendResult_{
				AppendResult: &storagepb.AppendRowsResponse_AppendResult{},
			},
		}
		if err := srv.Send(resp); err != nil {
			return nil
		}
	}
}

func TestWriterStreamPoolCreationLatencyExceedsAttemptTimeout(t *testing.T) {
	t.Run("fake_constructor", func(t *testing.T) {
		var (
			factoryCalls  atomic.Int32
			canceledCalls atomic.Int32
		)
		w := &Writer{
			opts: WriterOptions{
				Project:             "p",
				Dataset:             "d",
				Table:               "t",
				MaxRequestBytes:     1 << 20,
				MaxInflightRequests: 8,
				MaxInflightBytes:    64 << 20,
			},
			lifetimeCtx: context.Background(),
		}
		w.factory = func(ctx context.Context, _ ...managedwriter.WriterOption) (stream, error) {
			factoryCalls.Add(1)
			timer := time.NewTimer(150 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-timer.C:
				return &funcStream{
					appendFn: func(context.Context, [][]byte) (appendResult, error) {
						return fakeResult{}, nil
					},
				}, nil
			case <-ctx.Done():
				canceledCalls.Add(1)
				return nil, ctx.Err()
			}
		}
		defer closeWriterBounded(t, w)

		var succeeded int
		for range 10 {
			out := appendWithin(w, 100*time.Millisecond, [][]byte{{1}})
			if out.Err == nil && out.AcknowledgedRows == 1 {
				succeeded++
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if succeeded == 0 {
			t.Fatalf("0 of 10 attempts succeeded (factoryCalls=%d, canceledCalls=%d); stream creation livelocked",
				factoryCalls.Load(), canceledCalls.Load())
		}
		if got := factoryCalls.Load(); got != 1 {
			t.Fatalf("factoryCalls = %d, want 1", got)
		}
		if got := canceledCalls.Load(); got != 0 {
			t.Fatalf("canceledCalls = %d, want 0", got)
		}
	})

	t.Run("real_managedwriter", func(t *testing.T) {
		lis := bufconn.Listen(1 << 20)
		backend := &slowGetWriteStreamServer{delay: 150 * time.Millisecond}
		server := grpc.NewServer()
		storagepb.RegisterBigQueryWriteServer(server, backend)
		served := make(chan struct{})
		go func() {
			defer close(served)
			_ = server.Serve(lis)
		}()
		t.Cleanup(func() {
			server.Stop()
			drainWriterSignal(t, served, "slow GetWriteStream gRPC server shutdown")
		})

		conn, err := grpc.NewClient("passthrough:///slow-get-write-stream",
			grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
				return lis.DialContext(ctx)
			}),
			grpc.WithTransportCredentials(insecure.NewCredentials()),
		)
		if err != nil {
			t.Fatal(err)
		}
		lifetimeCtx, cancelLifetime := context.WithCancel(context.Background())
		client, err := managedwriter.NewClient(lifetimeCtx, "p",
			option.WithGRPCConn(conn),
			option.WithoutAuthentication(),
		)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = client.Close()
			cancelLifetime()
			_ = conn.Close()
		})

		w := NewWriter(lifetimeCtx, client, WriterOptions{
			Project: "p", Dataset: "d", Table: "t",
			Descriptor:          testRowDescriptor(),
			MaxRequestBytes:     1 << 20,
			MaxInflightRequests: 8,
			MaxInflightBytes:    64 << 20,
			TraceID:             "writer-test",
		})
		t.Cleanup(func() { closeWriterBounded(t, w) })

		var succeeded int
		for range 10 {
			out := appendWithin(w, 100*time.Millisecond, rowsOf(1))
			if out.Err == nil && out.AcknowledgedRows == 1 {
				succeeded++
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if succeeded == 0 {
			t.Fatalf("0 of 10 attempts succeeded (getStreamCalls=%d, canceledCalls=%d); stream creation livelocked",
				backend.getStreamCalls.Load(), backend.canceledCalls.Load())
		}
		if got := backend.getStreamCalls.Load(); got != 1 {
			t.Fatalf("GetWriteStream calls = %d, want 1", got)
		}
		if got := backend.canceledCalls.Load(); got != 0 {
			t.Fatalf("canceled GetWriteStream calls = %d, want 0", got)
		}
	})
}

type twoRequestsBeforeAckServer struct {
	storagepb.UnimplementedBigQueryWriteServer

	streamsOpened         atomic.Int32
	bothReceivedBeforeAck atomic.Bool
}

func (s *twoRequestsBeforeAckServer) GetWriteStream(
	_ context.Context, req *storagepb.GetWriteStreamRequest,
) (*storagepb.WriteStream, error) {
	return &storagepb.WriteStream{Name: req.GetName(), Location: "us"}, nil
}

func (s *twoRequestsBeforeAckServer) AppendRows(srv storagepb.BigQueryWrite_AppendRowsServer) error {
	s.streamsOpened.Add(1)
	// Require two requests to arrive on the same stream before sending the first ack.
	if _, err := srv.Recv(); err != nil {
		return nil
	}
	if _, err := srv.Recv(); err != nil {
		return nil
	}
	s.bothReceivedBeforeAck.Store(true)
	ack := &storagepb.AppendRowsResponse{
		Response: &storagepb.AppendRowsResponse_AppendResult_{
			AppendResult: &storagepb.AppendRowsResponse_AppendResult{},
		},
	}
	for range 2 {
		if err := srv.Send(ack); err != nil {
			return nil
		}
	}
	for {
		if _, err := srv.Recv(); err != nil {
			return nil
		}
		if err := srv.Send(ack); err != nil {
			return nil
		}
	}
}

func TestWriterStreamPoolMultipleRequestsOnSingleSlotDoNotBlockInManagedWriter(t *testing.T) {
	lis := bufconn.Listen(1 << 20)
	backend := &twoRequestsBeforeAckServer{}
	server := grpc.NewServer()
	storagepb.RegisterBigQueryWriteServer(server, backend)
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = server.Serve(lis)
	}()
	t.Cleanup(func() {
		server.Stop()
		drainWriterSignal(t, served, "single-slot two-requests gRPC server shutdown")
	})

	conn, err := grpc.NewClient("passthrough:///single-slot-two-requests",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatal(err)
	}
	lifetimeCtx, cancelLifetime := context.WithCancel(context.Background())
	client, err := managedwriter.NewClient(lifetimeCtx, "p",
		option.WithGRPCConn(conn),
		option.WithoutAuthentication(),
		managedwriter.WithDefaultInflightRequests(2),
		managedwriter.WithDefaultInflightBytes(3000),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = client.Close()
		cancelLifetime()
		_ = conn.Close()
	})

	w := NewWriter(lifetimeCtx, client, WriterOptions{
		Project: "p", Dataset: "d", Table: "t",
		Descriptor:          testRowDescriptor(),
		MaxRequestBytes:     1200,
		MaxInflightRequests: 2,
		MaxInflightBytes:    3000,
		StreamPoolSize:      2,
		TraceID:             "writer-test",
	})
	t.Cleanup(func() { closeWriterBounded(t, w) })

	// Mark slot 1 as having higher pending work so selectSlot places both
	// ~1.1 KB sub-requests (total ~2.3 KB <= MaxInflightBytes 3000) onto slot 0.
	w.mu.Lock()
	slots := w.ensureSlotsLocked()
	w.mu.Unlock()
	slots[1].pending.Store(2)
	defer slots[1].pending.Store(0)

	row1000 := make([]byte, 1000)
	row1000[0] = 0x0a
	row1000[1] = 0xe4
	row1000[2] = 0x07

	w.nextSlot.Store(0)
	out := appendWithin(w, 500*time.Millisecond, [][]byte{row1000, row1000})
	if out.Err != nil || out.AcknowledgedRows != 2 {
		t.Fatalf("Append outcome = %+v, want 2 acknowledged rows and nil error", out)
	}
	if !backend.bothReceivedBeforeAck.Load() {
		t.Fatal("both sub-requests did not reach the wire on slot 0 before the first ack")
	}
	if got := backend.streamsOpened.Load(); got != 1 {
		t.Fatalf("streamsOpened = %d, want 1 (both requests placed on slot 0)", got)
	}
}

func TestWriterStreamPoolSlowCreationDoesNotLivelockMultiRequestBatches(t *testing.T) {
	const poolSize = 4
	var (
		factoryCalls atomic.Int32
		slowDelay    = 500 * time.Millisecond
		attemptLimit = 200 * time.Millisecond
	)

	obs := &fakeObserver{}
	w := &Writer{
		opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "t",
			MaxRequestBytes:     100, // 2 rows of 60 bytes split into 2 sub-requests
			MaxInflightRequests: 8,
			MaxInflightBytes:    64 * 1024,
			StreamPoolSize:      poolSize,
			Observer:            obs,
		},
		lifetimeCtx: context.Background(),
	}

	w.factory = func(ctx context.Context, _ ...managedwriter.WriterOption) (stream, error) {
		call := factoryCalls.Add(1)
		// Call 5 is the replacement stream for the retired slot. Simulate slow metadata RPC.
		if call == 5 {
			timer := time.NewTimer(slowDelay)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}

		return &funcStream{
			appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
				return fakeResult{}, nil
			},
		}, nil
	}
	defer closeWriterBounded(t, w)

	// Step 1: Warm up all 4 slots so they each have a live stream.
	row := make([]byte, 60)
	twoRowBatch := [][]byte{row, row}

	for i := 0; i < poolSize; i++ {
		out := w.Append(context.Background(), twoRowBatch)
		if out.Err != nil || out.AcknowledgedRows != 2 {
			t.Fatalf("warmup append %d failed: %+v", i, out)
		}
	}

	if got := factoryCalls.Load(); got != poolSize {
		t.Fatalf("factoryCalls after warmup = %d, want %d", got, poolSize)
	}

	// Step 2: Deliberately retire slot 1 to trigger replacement creation.
	w.mu.Lock()
	slots := w.ensureSlotsLocked()
	w.mu.Unlock()
	targetSlot := slots[1]
	targetSlot.mu.Lock()
	targetGen := targetSlot.ms
	targetSlot.mu.Unlock()
	w.retireStream(targetSlot, targetGen)

	obs.mu.Lock()
	initialRetirements := obs.retirements
	obs.mu.Unlock()

	// Step 3: Run concurrent callers sending 2-subrequest batches with attemptLimit timeout.
	const numCallers = 6
	const batchesPerCaller = 5
	callerCtx, cancelCallers := context.WithCancel(context.Background())
	defer cancelCallers()
	var wg sync.WaitGroup
	wgDone := false
	defer func() {
		if !wgDone {
			cancelCallers()
			closeWriterBounded(t, w)
			drainWriterWaitGroup(t, &wg, "slow-creation concurrent callers")
		}
	}()
	var successCount atomic.Int32

	for c := 0; c < numCallers; c++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for b := 0; b < batchesPerCaller; b++ {
				for attempt := 0; attempt < 15; attempt++ {
					if callerCtx.Err() != nil {
						return
					}
					attemptCtx, cancelAttempt := context.WithTimeout(callerCtx, attemptLimit)
					out := w.Append(attemptCtx, twoRowBatch)
					cancelAttempt()
					if out.Err == nil && out.AcknowledgedRows == 2 {
						successCount.Add(1)
						break
					}
					sleepTimer := time.NewTimer(10 * time.Millisecond)
					select {
					case <-sleepTimer.C:
					case <-callerCtx.Done():
						sleepTimer.Stop()
						return
					}
				}
			}
		}()
	}
	awaitWriterWaitGroupTimeoutDetail(t, &wg, 10*time.Second, func() string {
		return fmt.Sprintf("slow-creation concurrent callers (successCount=%d/%d, factoryCalls=%d)",
			successCount.Load(), numCallers*batchesPerCaller, factoryCalls.Load())
	})
	wgDone = true

	if got := successCount.Load(); got != numCallers*batchesPerCaller {
		t.Fatalf("successCount = %d, want %d", got, numCallers*batchesPerCaller)
	}

	// Step 4: Healthy slots must NOT have been retired during the slow recreation.
	obs.mu.Lock()
	extraRetirements := obs.retirements - initialRetirements
	obs.mu.Unlock()
	if extraRetirements != 0 {
		t.Fatalf("observed %d extra retirements on healthy slots, want 0", extraRetirements)
	}

	// Exactly 5 factory calls (4 initial + 1 recreation for slot 1).
	if got := factoryCalls.Load(); got != 5 {
		t.Fatalf("factoryCalls = %d, want 5", got)
	}
}

func TestWriterAppendAccountsForEnvelopeOverhead(t *testing.T) {
	fields := make([]*descriptorpb.FieldDescriptorProto, 0, 10)
	for i := int32(1); i <= 10; i++ {
		fields = append(fields, &descriptorpb.FieldDescriptorProto{
			Name:   proto.String(fmt.Sprintf("attribute_field_%02d", i)),
			Number: proto.Int32(i),
			Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
			Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
		})
	}
	desc := &descriptorpb.DescriptorProto{
		Name:  proto.String("SpanRow"),
		Field: fields,
	}

	var requests [][]int
	s := &funcStream{
		appendFn: func(_ context.Context, rows [][]byte) (appendResult, error) {
			sizes := make([]int, len(rows))
			for i, r := range rows {
				sizes[i] = len(r)
			}
			requests = append(requests, sizes)
			return fakeResult{}, nil
		},
	}

	w := &Writer{
		opts: WriterOptions{
			Project:    "p",
			Dataset:    "d",
			Table:      "otel_spans",
			TraceID:    "otel-bigqueryexporter",
			Descriptor: desc,
		},
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			return s, nil
		},
	}
	defer closeWriterBounded(t, w)

	envelope := w.envelopeOverheadBytes()
	if envelope <= requestEnvelopeOverheadBytes {
		t.Fatalf("envelopeOverheadBytes() = %d, expected > %d", envelope, requestEnvelopeOverheadBytes)
	}
	// Budget fits envelope + 1 row (82B) cleanly, while envelope + 2 rows overflows.
	w.opts.MaxRequestBytes = envelope + 120

	row := make([]byte, 80)
	out := w.Append(context.Background(), [][]byte{row, row})
	if out.Err != nil {
		t.Fatalf("Append error = %v, want nil", out.Err)
	}
	if out.AcknowledgedRows != 2 {
		t.Fatalf("AcknowledgedRows = %d, want 2", out.AcknowledgedRows)
	}
	if len(requests) != 2 {
		t.Fatalf("sub-request count = %d, want 2 so envelope + rows never exceed MaxRequestBytes", len(requests))
	}
}

func TestWriterOptionsMultiplexedOverridesReflection(t *testing.T) {
	tr := true
	w := NewWriter(context.Background(), nil, WriterOptions{Multiplexed: &tr})
	defer closeWriterBounded(t, w)
	if !w.multiplexed {
		t.Fatal("expected NewWriter with Multiplexed=&true to set w.multiplexed=true even with nil client")
	}

	fa := false
	w2 := NewWriter(context.Background(), nil, WriterOptions{Multiplexed: &fa})
	defer closeWriterBounded(t, w2)
	if w2.multiplexed {
		t.Fatal("expected NewWriter with Multiplexed=&false to set w.multiplexed=false")
	}
}

func TestWriterSingleSlotReacquiresRetiredGenerationDuringDispatch(t *testing.T) {
	t.Run("multi-request batch re-acquires replacement generation after drain", func(t *testing.T) {
		var factoryCalls atomic.Int32
		var gen0Dispatches atomic.Int32
		gen0Dispatched := make(chan struct{})
		gen0DispatchedOnce := sync.OnceFunc(func() { close(gen0Dispatched) })
		release0 := make(chan struct{})

		s0 := &funcStream{
			appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
				gen0Dispatches.Add(1)
				gen0DispatchedOnce()
				return &blockingAppendResult{release: release0}, nil
			},
		}
		s1 := &funcStream{
			appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
				return fakeResult{}, nil
			},
		}

		w := &Writer{
			opts: WriterOptions{
				MaxRequestBytes:     700,
				MaxInflightRequests: 1,
				StreamPoolSize:      1,
			},
			factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
				if factoryCalls.Add(1) == 1 {
					return s0, nil
				}
				return s1, nil
			},
		}
		defer closeWriterBounded(t, w)
		done := make(chan AppendOutcome, 1)
		doneDrained := false
		defer func() {
			if !doneDrained {
				_, _ = drainWriterValue(t, done, "multi-request append across retired and replacement generations")
			}
		}()
		// Registered after the CloseContext and drain defers so an early failure
		// releases the blocked append before drains and CloseContext wait for it.
		release0Once := sync.OnceFunc(func() { close(release0) })
		defer release0Once()

		go func() {
			done <- w.Append(context.Background(), [][]byte{make([]byte, 400), make([]byte, 400)})
		}()
		awaitWriterSignal(t, gen0Dispatched, "gen0 dispatch")

		w.mu.Lock()
		slot0 := w.slots[0]
		w.mu.Unlock()
		slot0.mu.Lock()
		gen0 := slot0.ms
		slot0.mu.Unlock()

		// Wait until sub-request 0 has registered its pending result before retiring
		// gen0 so sub-request 1 drains req 0 cleanly and re-acquires gen1.
		var lastPending int
		awaitWriterCondition(t, 10*time.Second, func() bool {
			slot0.mu.Lock()
			lastPending = gen0.pending
			slot0.mu.Unlock()
			return lastPending == 1
		}, func() string {
			return fmt.Sprintf("gen0.pending == 1 (got %d)", lastPending)
		})

		w.retireStream(slot0, gen0)
		release0Once()

		out := awaitWriterValue(t, done, "multi-request append across retired and replacement generations")
		doneDrained = true
		if out.Err != nil || out.AcknowledgedRows != 2 {
			t.Fatalf("outcome = %+v, want 2 rows acked across retired+replacement generations", out)
		}
		if got := gen0Dispatches.Load(); got != 1 {
			t.Fatalf("gen0Dispatches = %d, want 1", got)
		}
		if got := factoryCalls.Load(); got != 2 {
			t.Fatalf("factoryCalls = %d, want 2", got)
		}
		slot0.mu.Lock()
		active := slot0.activeGenerations
		slot0.mu.Unlock()
		if active != 1 {
			t.Fatalf("slot0.activeGenerations = %d, want 1 (gen0 fully released)", active)
		}
	})

	t.Run("tryAcquireDispatchSlot releases gen0 retired before waitForDispatchSlot", func(t *testing.T) {
		w := &Writer{
			opts: WriterOptions{
				MaxRequestBytes:     1024,
				MaxInflightRequests: 2,
				StreamPoolSize:      1,
			},
			factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
				return &funcStream{
					appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
						return fakeResult{}, nil
					},
				}, nil
			},
		}
		defer closeWriterBounded(t, w)

		slots, err := w.beginAppend()
		if err != nil {
			t.Fatalf("beginAppend() error = %v", err)
		}
		defer w.appendWG.Done()

		slot0 := slots[0]
		gen0, err := w.ensureSlotStream(context.Background(), slot0)
		if err != nil {
			t.Fatalf("ensureSlotStream() error = %v", err)
		}
		slotGens := []*streamGeneration{gen0}
		w.retireStream(slot0, gen0)

		acquired, acquireErr := w.tryAcquireDispatchSlot(context.Background(), slot0, gen0, 32)
		if acquired || !errors.Is(acquireErr, errStreamRetired) {
			t.Fatalf("tryAcquireDispatchSlot() = (%v, %v), want (false, errStreamRetired)", acquired, acquireErr)
		}
		w.releaseRetiredSlotGens(slots, slotGens)
		if slotGens[0] != nil {
			t.Fatalf("slotGens[0] = %v, want nil after releasing retired generation", slotGens[0])
		}
		slot0.mu.Lock()
		active := slot0.activeGenerations
		slot0.mu.Unlock()
		if active != 0 {
			t.Fatalf("slot0.activeGenerations = %d, want 0", active)
		}
	})
}

func TestWriterSingleSlotSaturatedWaitReturnsRetryablePreDispatch(t *testing.T) {
	var factoryCalls atomic.Int32
	var gen0Dispatches atomic.Int32
	gen0Dispatched := make(chan struct{})
	gen0DispatchedOnce := sync.OnceFunc(func() { close(gen0Dispatched) })
	release0 := make(chan struct{})

	s0 := &funcStream{
		appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
			gen0Dispatches.Add(1)
			gen0DispatchedOnce()
			return &blockingAppendResult{release: release0}, nil
		},
	}

	w := &Writer{
		opts: WriterOptions{
			MaxRequestBytes:     1024,
			MaxInflightRequests: 1,
			StreamPoolSize:      1,
		},
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			factoryCalls.Add(1)
			return s0, nil
		},
	}
	defer closeWriterBounded(t, w)
	var pending []pendingAppendOutcome
	defer func() {
		drainPendingAppendOutcomes(t, pending)
	}()
	// Registered after the CloseContext and drain defers so an early failure
	// releases the blocked append before drains and CloseContext wait for it.
	release0Once := sync.OnceFunc(func() { close(release0) })
	defer release0Once()

	callerBDone := make(chan AppendOutcome, 1)
	pending = append(pending, pendingAppendOutcome{name: "caller B outcome", ch: callerBDone})
	go func() {
		callerBDone <- w.Append(context.Background(), [][]byte{make([]byte, 32)})
	}()
	awaitWriterSignal(t, gen0Dispatched, "gen0 dispatch")

	w.mu.Lock()
	slot0 := w.slots[0]
	w.mu.Unlock()
	slot0.mu.Lock()
	gen0 := slot0.ms
	slot0.mu.Unlock()

	callerADone := make(chan AppendOutcome, 1)
	pending = append(pending, pendingAppendOutcome{name: "caller A outcome", ch: callerADone})
	go func() {
		callerADone <- w.Append(context.Background(), [][]byte{make([]byte, 32)})
	}()

	awaitCondition(t, "caller B pending and caller A blocking in waitForDispatchSlot", func() bool {
		slot0.mu.Lock()
		ready := gen0.pending == 1 && gen0.slotSignal != nil
		slot0.mu.Unlock()
		return ready
	})

	// Callers held back by a saturated single-slot window must fail pre-dispatch
	// with Retryable when that generation retires rather than opening gen1 mid-wave.
	w.retireStream(slot0, gen0)
	release0Once()

	outB := awaitWriterValue(t, callerBDone, "caller B append")
	markPendingOutcomeDrained(t, pending, callerBDone)
	if outB.Err != nil || outB.AcknowledgedRows != 1 {
		t.Fatalf("caller B outcome = %+v, want 1 row acked", outB)
	}
	outA := awaitWriterValue(t, callerADone, "caller A append")
	markPendingOutcomeDrained(t, pending, callerADone)
	if outA.Verdict.Class != Retryable || outA.Verdict.Label != LabelInvalidStream || !errors.Is(outA.Err, errStreamRetired) {
		t.Fatalf("caller A outcome = %+v, want Retryable/LabelInvalidStream (errStreamRetired)", outA)
	}
	if got := factoryCalls.Load(); got != 1 {
		t.Fatalf("factoryCalls = %d, want 1 (must not open replacement stream while saturated)", got)
	}
	if got := gen0Dispatches.Load(); got != 1 {
		t.Fatalf("gen0Dispatches = %d, want 1", got)
	}
}

func TestWriterRetireSharedMultiplexedPoolDrainsPast20msAndUnblocksOnClose(t *testing.T) {
	waitForDispatch := func(t *testing.T, dispatched <-chan struct{}, appendDone <-chan AppendOutcome, appendDrained *bool) {
		t.Helper()
		timer := time.NewTimer(1 * time.Second)
		defer timer.Stop()
		select {
		case <-dispatched:
		case out := <-appendDone:
			*appendDrained = true
			t.Fatalf("Append returned before dispatch: %+v", out)
		case <-timer.C:
			t.Fatal("timed out waiting for Append to poll Ready() after dispatch")
		}
	}
	captureActiveGeneration := func(t *testing.T, w *Writer) (*streamSlot, *streamGeneration) {
		t.Helper()
		w.mu.Lock()
		slots := append([]*streamSlot(nil), w.slots...)
		w.mu.Unlock()
		for _, slot := range slots {
			slot.mu.Lock()
			gen := slot.ms
			slot.mu.Unlock()
			if gen != nil {
				return slot, gen
			}
		}
		t.Fatal("expected an active stream generation after dispatch")
		return nil, nil
	}
	waitForRetirementDrain := func(
		t *testing.T, slot *streamSlot, gen *streamGeneration, appendDone <-chan AppendOutcome, appendDrained *bool,
	) {
		t.Helper()
		deadline := time.NewTimer(1 * time.Second)
		defer deadline.Stop()
		ticker := time.NewTicker(1 * time.Millisecond)
		defer ticker.Stop()
		for {
			slot.mu.Lock()
			// Relies on waitGenerationUnresolved lazily creating gen.unresolvedDone upon entering the drain wait.
			inDrain := slot.retiring && gen.unresolvedDone != nil
			slot.mu.Unlock()
			if inDrain {
				return
			}
			select {
			case out := <-appendDone:
				*appendDrained = true
				t.Fatalf("Append (including retirement) returned prematurely before drain finished: %+v", out)
			case <-deadline.C:
				t.Fatal("timed out waiting for slot to enter retirement drain")
			case <-ticker.C:
			}
		}
	}

	t.Run("drains slow unresolved result past 20ms", func(t *testing.T) {
		release := make(chan struct{})
		releaseOnce := sync.OnceFunc(func() { close(release) })
		dispatched := make(chan struct{})
		var streamCloses atomic.Int32
		s := &funcStream{
			appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
				// Signal on the first Ready() poll after Append registers the result
				// so waitForDispatch holds cancelAttempt() past the ctx.Err() check
				// on the AppendRows return path.
				return &blockingAppendResult{
					release: release,
					onReady: func() { close(dispatched) },
				}, nil
			},
			closeFn: func() error {
				streamCloses.Add(1)
				return nil
			},
		}

		tr := true
		w := NewWriter(context.Background(), nil, WriterOptions{
			MaxRequestBytes:     1024,
			MaxInflightRequests: 4,
			StreamPoolSize:      2,
			Multiplexed:         &tr,
		})
		w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			return s, nil
		}
		defer closeWriterBounded(t, w)

		appendDone := make(chan AppendOutcome, 1)
		appendDrained := false
		defer func() {
			if !appendDrained {
				_, _ = drainWriterValue(t, appendDone, "multiplexed retirement append outcome")
			}
		}()
		defer releaseOnce()
		attemptCtx, cancelAttempt := context.WithCancel(context.Background())
		defer cancelAttempt()
		go func() {
			appendDone <- w.Append(attemptCtx, [][]byte{make([]byte, 32)})
		}()
		waitForDispatch(t, dispatched, appendDone, &appendDrained)
		retiredSlot, retiredGen := captureActiveGeneration(t, w)
		start := time.Now()
		cancelAttempt()
		waitForRetirementDrain(t, retiredSlot, retiredGen, appendDone, &appendDrained)

		// Hold unresolved beyond the old 20ms cap; retireSharedMultiplexedPool must wait.
		time.Sleep(55 * time.Millisecond)
		select {
		case out := <-appendDone:
			appendDrained = true
			t.Fatalf("Append (including retirement) returned prematurely after %v: %+v", time.Since(start), out)
		default:
		}

		releaseOnce()
		out := awaitWriterValueTimeout(t, appendDone, time.Second, "Append/retire after releasing unresolved result")
		appendDrained = true
		elapsed := time.Since(start)
		if !errors.Is(out.Err, context.Canceled) {
			t.Fatalf("Append err = %v, want context.Canceled", out.Err)
		}
		if elapsed < 50*time.Millisecond {
			t.Fatalf("Append+retire elapsed = %v, expected wait >=50ms", elapsed)
		}
		if !w.isRetired(retiredSlot, retiredGen) {
			t.Fatal("expected captured generation to be retired")
		}
		retiredSlot.mu.Lock()
		currentGen := retiredSlot.ms
		stillRetiring := retiredSlot.retiring
		retiredSlot.mu.Unlock()
		if currentGen != nil {
			t.Fatalf("expected retired slot to detach stream generation, got %p", currentGen)
		}
		if stillRetiring {
			t.Fatal("expected retired slot retiring flag to reset to false after drain")
		}
		if got := streamCloses.Load(); got != 1 {
			t.Fatalf("retired stream close count = %d, want 1", got)
		}
		if got := w.generationUnresolved(retiredSlot, retiredGen); got != 0 {
			t.Fatalf("unexpected residual unresolved on retired generation = %d", got)
		}
	})

	t.Run("unblocks immediately when Writer closes", func(t *testing.T) {
		neverRelease := make(chan struct{})
		dispatched := make(chan struct{})
		s := &funcStream{
			appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
				return &blockingAppendResult{
					release: neverRelease,
					onReady: func() { close(dispatched) },
				}, nil
			},
		}

		tr := true
		w := NewWriter(context.Background(), nil, WriterOptions{
			MaxRequestBytes:     1024,
			MaxInflightRequests: 4,
			StreamPoolSize:      2,
			Multiplexed:         &tr,
		})
		w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			return s, nil
		}

		appendDone := make(chan AppendOutcome, 1)
		closeDone := make(chan error, 1)
		var appendDrained, closeStarted, closeDrained bool
		attemptCtx, cancelAttempt := context.WithCancel(context.Background())
		defer func() {
			cancelAttempt()
			if !closeStarted {
				closeWriterBounded(t, w)
			}
			deadline := time.Now().Add(writerTestWaitTimeout)
			if !appendDrained {
				_, _ = drainWriterValueUntil(t, appendDone, deadline, "Append/retire outcome")
			}
			if closeStarted && !closeDrained {
				_, _ = drainWriterValueUntil(t, closeDone, deadline, "Writer.Close result")
			}
		}()

		go func() {
			appendDone <- w.Append(attemptCtx, [][]byte{make([]byte, 32)})
		}()
		waitForDispatch(t, dispatched, appendDone, &appendDrained)
		retiredSlot, retiredGen := captureActiveGeneration(t, w)
		cancelAttempt()
		waitForRetirementDrain(t, retiredSlot, retiredGen, appendDone, &appendDrained)
		// Hold past the old 20ms cap after entering retirement drain before closing.
		time.Sleep(30 * time.Millisecond)

		select {
		case out := <-appendDone:
			appendDrained = true
			t.Fatalf("Append (including retirement) returned prematurely before Writer.Close: %+v", out)
		default:
		}
		retiredSlot.mu.Lock()
		stillRetiring := retiredSlot.retiring
		retiredSlot.mu.Unlock()
		if !stillRetiring {
			t.Fatal("expected slot to remain in retirement drain before Writer.Close")
		}

		closeStarted = true
		go func() {
			closeDone <- w.Close()
		}()

		_ = awaitWriterValueTimeout(t, appendDone, time.Second, "Append/retire after Writer.Close")
		appendDrained = true
		err := awaitWriterValueTimeout(t, closeDone, time.Second, "Writer.Close completion")
		closeDrained = true
		if err != nil {
			t.Fatalf("Writer.Close error = %v", err)
		}
	})
}

func TestPostDispatchTeardownsClassifyAsUncertainAndRetireStream(t *testing.T) {
	reconnectCanceled := status.Error(codes.Canceled, "client connection context was canceled")
	for _, tc := range []struct {
		name      string
		err       error
		wantLabel string
	}{
		{
			name:      "io.EOF on unretired pending write",
			err:       io.EOF,
			wantLabel: LabelConnection,
		},
		{
			name:      "io.ErrUnexpectedEOF on unretired pending write",
			err:       io.ErrUnexpectedEOF,
			wantLabel: LabelConnection,
		},
		{
			name:      "codes.Canceled from graceful reconnect on unretired pending write",
			err:       reconnectCanceled,
			wantLabel: LabelCanceled,
		},
		{
			name:      "context.Canceled on unretired pending write",
			err:       context.Canceled,
			wantLabel: LabelCanceled,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			obs := &fakeObserver{}
			var streamCalls atomic.Int32
			w := NewWriter(context.Background(), nil, WriterOptions{
				MaxRequestBytes:     1024,
				MaxInflightRequests: 4,
				Observer:            obs,
			})
			w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
				call := streamCalls.Add(1)
				if call == 1 {
					return &fakeStream{results: []appendResult{fakeResult{err: tc.err}}}, nil
				}
				return &fakeStream{results: []appendResult{fakeResult{}}}, nil
			}
			defer closeWriterBounded(t, w)

			out := w.Append(context.Background(), [][]byte{{1}})
			if out.Verdict.Class != Uncertain || out.Verdict.Label != tc.wantLabel {
				t.Fatalf("post-dispatch %v = %+v, want Class=Uncertain Label=%s",
					tc.err, out.Verdict, tc.wantLabel)
			}

			obs.mu.Lock()
			retirements := obs.retirements
			obs.mu.Unlock()
			if retirements != 1 {
				t.Fatalf("stream retirements = %d, want 1", retirements)
			}

			// Next append must open a fresh stream and succeed.
			if next := w.Append(context.Background(), [][]byte{{2}}); next.Err != nil {
				t.Fatalf("next append after retirement failed: %v", next.Err)
			}
			if got := streamCalls.Load(); got != 2 {
				t.Fatalf("created %d streams, want fresh stream after post-dispatch teardown", got)
			}
		})
	}
}

func TestPreDispatchStreamOpenErrorsRemainRetryable(t *testing.T) {
	for _, tc := range []struct {
		name      string
		err       error
		wantLabel string
	}{
		{name: "io.EOF", err: io.EOF, wantLabel: LabelConnection},
		{name: "io.ErrUnexpectedEOF", err: io.ErrUnexpectedEOF, wantLabel: LabelConnection},
		{name: "codes.Canceled", err: status.Error(codes.Canceled, "canceled before dispatch"), wantLabel: LabelCanceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := NewWriter(context.Background(), nil, WriterOptions{
				MaxRequestBytes:     1024,
				MaxInflightRequests: 4,
			})
			w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
				return nil, tc.err
			}
			defer closeWriterBounded(t, w)

			out := w.Append(context.Background(), [][]byte{{1}})
			if out.Verdict.Class != Retryable || out.Verdict.Label != tc.wantLabel {
				t.Fatalf("pre-dispatch %v = %+v, want Class=Retryable Label=%s",
					tc.err, out.Verdict, tc.wantLabel)
			}
		})
	}
}

func TestPreDispatchShutdownStaysRetryableWhilePostDispatchIsUncertain(t *testing.T) {
	t.Run("classifyFailure respects postDispatch during shutdown", func(t *testing.T) {
		lifetimeCtx, cancelLifetime := context.WithCancel(context.Background())
		cancelLifetime()
		w := &Writer{lifetimeCtx: lifetimeCtx}
		req := requestSlice{rows: [][]byte{{1}}}

		pre, _, _, _ := w.classifyFailure(context.Background(), context.Canceled, nil, nil, req, false)
		if pre.Class != Retryable || pre.Label != LabelShutdown {
			t.Fatalf("pre-dispatch shutdown = %+v, want Class=Retryable Label=%s", pre, LabelShutdown)
		}

		post, _, _, _ := w.classifyFailure(context.Background(), context.Canceled, nil, nil, req, true)
		if post.Class != Uncertain || post.Label != LabelShutdown {
			t.Fatalf("post-dispatch shutdown = %+v, want Class=Uncertain Label=%s", post, LabelShutdown)
		}
	})

	t.Run("factory cancellation on writer close stays retryable shutdown", func(t *testing.T) {
		entered := make(chan struct{})
		w := NewWriter(context.Background(), nil, WriterOptions{
			MaxRequestBytes:     1024,
			MaxInflightRequests: 4,
		})
		w.factory = func(createCtx context.Context, _ ...managedwriter.WriterOption) (stream, error) {
			close(entered)
			<-createCtx.Done()
			return nil, createCtx.Err()
		}

		outcomeCh := make(chan AppendOutcome, 1)
		outcomeDrained := false
		defer func() {
			closeWriterBounded(t, w)
			if !outcomeDrained {
				_, _ = drainWriterValue(t, outcomeCh, "factory shutdown append outcome")
			}
		}()
		go func() { outcomeCh <- w.Append(context.Background(), [][]byte{{1}}) }()
		awaitWriterSignal(t, entered, "stream factory entry")

		closeCtx, cancelClose := context.WithTimeout(context.Background(), writerTestWaitTimeout)
		defer cancelClose()
		if err := w.CloseContext(closeCtx); err != nil {
			t.Fatalf("CloseContext() failed: %v", err)
		}
		out := awaitWriterValue(t, outcomeCh, "factory shutdown append outcome")
		outcomeDrained = true
		if out.Verdict.Class != Retryable || out.Verdict.Label != LabelShutdown {
			t.Fatalf("factory shutdown outcome = %+v (err=%v), want Class=Retryable Label=%s",
				out.Verdict, out.Err, LabelShutdown)
		}
	})
}

// Writer.Close does not wait for a call that is already inside AppendRows: it
// retires the generation, cancels the lifecycle context, and closes the stream
// under the call. Whatever AppendRows then reports, the request may already
// have reached the service, so the batch is an uncertain replay; only a
// shutdown before AppendRows is a certain retry.
func TestShutdownDuringAppendRowsIsUncertain(t *testing.T) {
	for _, tc := range []struct {
		name   string
		result func() (appendResult, error)
	}{
		{
			name:   "success on the generation Close retired",
			result: func() (appendResult, error) { return fakeResult{}, nil },
		},
		{
			name:   "io.EOF from the closed stream",
			result: func() (appendResult, error) { return nil, io.EOF },
		},
		{
			name:   "canceled lifecycle context",
			result: func() (appendResult, error) { return nil, context.Canceled },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			appendEntered := make(chan struct{})
			closeEntered := make(chan struct{})
			var appendOnce sync.Once
			unblockAppend := sync.OnceFunc(func() { close(closeEntered) })
			w := NewWriter(context.Background(), nil, WriterOptions{
				MaxRequestBytes:     1024,
				MaxInflightRequests: 4,
			})
			w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
				return &funcStream{
					appendFn: func(context.Context, [][]byte) (appendResult, error) {
						appendOnce.Do(func() { close(appendEntered) })
						// Return only once Close has retired the generation,
						// canceled the lifecycle context, and is closing the
						// stream under this call.
						<-closeEntered
						return tc.result()
					},
					closeFn: func() error {
						unblockAppend()
						return nil
					},
				}, nil
			}

			outcome := make(chan AppendOutcome, 1)
			closed := make(chan error, 1)
			var outcomeDrained, closeStarted, closeDrained bool
			defer func() {
				unblockAppend()
				if !closeStarted {
					closeWriterBounded(t, w)
				}
				deadline := time.Now().Add(writerTestWaitTimeout)
				if !outcomeDrained {
					_, _ = drainWriterValueUntil(t, outcome, deadline, "shutdown append outcome")
				}
				if closeStarted && !closeDrained {
					_, _ = drainWriterValueUntil(t, closed, deadline, "Writer.Close result")
				}
			}()

			go func() { outcome <- w.Append(context.Background(), [][]byte{{1}}) }()
			awaitWriterSignal(t, appendEntered, "AppendRows call")
			closeStarted = true
			go func() { closed <- w.Close() }()

			out := awaitWriterValue(t, outcome, "Append after Close")
			outcomeDrained = true
			if out.Verdict.Class != Uncertain || out.Verdict.Label != LabelShutdown {
				t.Errorf("append closed under AppendRows = %+v (err=%v), want Class=Uncertain Label=%s",
					out.Verdict, out.Err, LabelShutdown)
			}
			err := awaitWriterValue(t, closed, "Close return")
			closeDrained = true
			if err != nil {
				t.Errorf("Close() = %v, want nil", err)
			}
		})
	}

	// Close marks the writer closed and retires its generations before it
	// cancels the lifecycle context, so an AppendRows success that returns in
	// between reaches classification with a live context. That is still the
	// writer's own shutdown, not a sibling's retirement.
	t.Run("generation retired by Close before the lifecycle context is canceled", func(t *testing.T) {
		w := &Writer{lifetimeCtx: context.Background(), closed: true}
		slot := &streamSlot{}
		gen := &streamGeneration{slot: slot, retired: true}
		v, attemptEnded, siblingTeardown, shouldRetire := w.classifyDispatchFailure(
			context.Background(), errStreamRetired, slot, gen, requestSlice{rows: [][]byte{{1}}})
		if v.Class != Uncertain || v.Label != LabelShutdown || attemptEnded || siblingTeardown || !shouldRetire {
			t.Fatalf("classifyDispatchFailure = %+v (attemptEnded=%v siblingTeardown=%v shouldRetire=%v), want Class=Uncertain Label=%s from the writer's own shutdown, retiring the stream",
				v, attemptEnded, siblingTeardown, shouldRetire, LabelShutdown)
		}
	})
}

func TestWriterObservesAndDeduplicatesUpdatedSchema(t *testing.T) {
	core, recorded := observer.New(zap.InfoLevel)
	logger := zap.New(core)
	obs := &fakeObserver{}

	initialDesc := &descriptorpb.DescriptorProto{
		Name: proto.String("root"),
		Field: []*descriptorpb.FieldDescriptorProto{
			{Name: proto.String("event_id"), Number: proto.Int32(1), Type: descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum()},
			{Name: proto.String("body"), Number: proto.Int32(2), Type: descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum()},
		},
	}

	schemaV1 := &storagepb.TableSchema{
		Fields: []*storagepb.TableFieldSchema{
			{Name: "event_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
			{Name: "body", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
			{Name: "tenant_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
		},
	}
	schemaV2 := &storagepb.TableSchema{
		Fields: []*storagepb.TableFieldSchema{
			{Name: "event_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
			{Name: "body", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
			{Name: "tenant_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
			{Name: "region", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
		},
	}

	respWithSchema := func(ts *storagepb.TableSchema) *storagepb.AppendRowsResponse {
		return &storagepb.AppendRowsResponse{
			Response: &storagepb.AppendRowsResponse_AppendResult_{
				AppendResult: &storagepb.AppendRowsResponse_AppendResult{},
			},
			UpdatedSchema: proto.CloneOf(ts),
		}
	}

	var events []UpdatedSchemaEvent
	s := &fakeStream{
		results: []appendResult{
			fakeResult{}, // 1. normal ack without UpdatedSchema
			fakeResult{resp: respWithSchema(schemaV1)}, // 2. first additive schema update (v1)
			fakeResult{resp: respWithSchema(schemaV1)}, // 3. duplicate v1 notification
			fakeResult{resp: respWithSchema(schemaV1)}, // 4. duplicate v1 notification
			fakeResult{ // 5. failed row-error response must NOT record UpdatedSchema
				err: errors.New("row error"),
				resp: &storagepb.AppendRowsResponse{
					RowErrors:     []*storagepb.RowError{{Index: 0, Code: storagepb.RowError_FIELDS_ERROR, Message: "bad"}},
					UpdatedSchema: proto.CloneOf(schemaV2),
				},
			},
			fakeResult{resp: respWithSchema(schemaV2)}, // 6. second distinct additive schema update (v2)
		},
	}

	w := &Writer{
		opts: WriterOptions{
			Project:         "proj",
			Dataset:         "ds",
			Table:           "otel_logs",
			Signal:          "logs",
			Descriptor:      initialDesc,
			MaxRequestBytes: 4096,
			Observer:        obs,
			Logger:          logger,
			OnSchemaUpdate: func(ev UpdatedSchemaEvent) {
				events = append(events, ev)
			},
		},
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			return s, nil
		},
	}
	defer closeWriterBounded(t, w)

	ctx := context.Background()

	// 1. Normal append without UpdatedSchema.
	if out := w.Append(ctx, [][]byte{{1}}); out.Err != nil || out.AcknowledgedRows != 1 {
		t.Fatalf("append #1 = %+v", out)
	}
	if w.LastUpdatedSchema() != nil || w.LastUpdatedDescriptor() != nil || w.UpdatedSchemaCount() != 0 || w.UpdatedSchemaNotifications() != 0 {
		t.Fatalf("unexpected schema update state after normal ack: count=%d notifications=%d",
			w.UpdatedSchemaCount(), w.UpdatedSchemaNotifications())
	}

	// 2. First additive UpdatedSchema (v1).
	if out := w.Append(ctx, [][]byte{{2}}); out.Err != nil || out.AcknowledgedRows != 1 {
		t.Fatalf("append #2 = %+v", out)
	}
	gotV1 := w.LastUpdatedSchema()
	if !proto.Equal(gotV1, schemaV1) {
		t.Fatalf("LastUpdatedSchema = %v, want %v", gotV1, schemaV1)
	}
	// Mutating caller's returned clone must not corrupt writer's cached snapshot.
	gotV1.Fields[0].Name = "mutated_by_caller"
	if !proto.Equal(w.LastUpdatedSchema(), schemaV1) {
		t.Fatal("LastUpdatedSchema returned an uncloned internal pointer")
	}
	if desc := w.LastUpdatedDescriptor(); desc == nil || len(desc.GetField()) != 3 {
		t.Fatalf("LastUpdatedDescriptor = %v, want 3 fields", desc)
	}
	if w.UpdatedSchemaCount() != 1 || w.UpdatedSchemaNotifications() != 1 {
		t.Fatalf("counts after v1 = (distinct=%d, total=%d), want (1, 1)",
			w.UpdatedSchemaCount(), w.UpdatedSchemaNotifications())
	}

	// 3 & 4. Duplicate v1 notifications increment raw notifications but do not re-log or re-fire OnSchemaUpdate.
	for i := 3; i <= 4; i++ {
		if out := w.Append(ctx, [][]byte{{byte(i)}}); out.Err != nil || out.AcknowledgedRows != 1 {
			t.Fatalf("append #%d = %+v", i, out)
		}
	}
	if w.UpdatedSchemaCount() != 1 || w.UpdatedSchemaNotifications() != 3 {
		t.Fatalf("counts after duplicate v1 = (distinct=%d, total=%d), want (1, 3)",
			w.UpdatedSchemaCount(), w.UpdatedSchemaNotifications())
	}
	if len(events) != 1 || recorded.Len() != 1 {
		t.Fatalf("events=%d logs=%d after duplicate v1, want 1 each", len(events), recorded.Len())
	}

	// 5. Failed row-error response does not advance UpdatedSchema to v2.
	if out := w.Append(ctx, [][]byte{{5}}); len(out.RowErrors) != 1 {
		t.Fatalf("append #5 row errors = %+v, want 1 row error", out)
	}
	if w.UpdatedSchemaCount() != 1 || !proto.Equal(w.LastUpdatedSchema(), schemaV1) {
		t.Fatalf("failed append mutated UpdatedSchema state: count=%d", w.UpdatedSchemaCount())
	}

	// 6. Second distinct additive UpdatedSchema (v2).
	if out := w.Append(ctx, [][]byte{{6}}); out.Err != nil || out.AcknowledgedRows != 1 {
		t.Fatalf("append #6 = %+v", out)
	}
	if w.UpdatedSchemaCount() != 2 || w.UpdatedSchemaNotifications() != 4 || !proto.Equal(w.LastUpdatedSchema(), schemaV2) {
		t.Fatalf("state after v2 = (distinct=%d, total=%d, schema=%v), want (2, 4, schemaV2)",
			w.UpdatedSchemaCount(), w.UpdatedSchemaNotifications(), w.LastUpdatedSchema())
	}
	if len(events) != 2 || recorded.Len() != 2 {
		t.Fatalf("events=%d logs=%d after v2, want 2 each", len(events), recorded.Len())
	}
	if !reflect.DeepEqual(events[0].AddedFields, []string{"tenant_id"}) {
		t.Errorf("events[0].AddedFields = %v, want [tenant_id]", events[0].AddedFields)
	}
	if !reflect.DeepEqual(events[1].AddedFields, []string{"region"}) {
		t.Errorf("events[1].AddedFields = %v, want [region]", events[1].AddedFields)
	}
	_, _, _, _, retirements := obs.snapshot()
	if retirements != 0 || s.closed != 0 {
		t.Fatalf("retirements=%d stream.closed=%d, want 0", retirements, s.closed)
	}
}

func TestWriterObservesUpdatedSchemaFromLateTrackedResultAfterAttemptTimeout(t *testing.T) {
	pending := newControlledResult()
	replacement := &scriptedStream{results: []appendResult{fakeResult{}}}
	first := &scriptedStream{results: []appendResult{pending}}

	w, _ := newScriptedWriter(first, replacement)
	defer closeWriterBounded(t, w)

	attemptCtx, cancelAttempt := context.WithCancel(context.Background())
	done := make(chan AppendOutcome, 1)
	doneDrained := false
	defer func() {
		if !doneDrained {
			_, _ = drainWriterValue(t, done, "timed-out append outcome")
		}
	}()
	completePending := sync.OnceFunc(func() { pending.complete(nil) })
	defer completePending()
	defer cancelAttempt()

	go func() {
		done <- w.Append(attemptCtx, [][]byte{{1}})
	}()
	awaitWriterSignal(t, pending.started, "pending append result start")
	cancelAttempt()
	out := awaitWriterValue(t, done, "timed-out append outcome")
	doneDrained = true
	if out.Verdict.Class != Uncertain {
		t.Fatalf("timed-out append verdict = %+v, want Uncertain", out.Verdict)
	}

	evolved := &storagepb.TableSchema{
		Fields: []*storagepb.TableFieldSchema{
			{Name: "event_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
			{Name: "late_col", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
		},
	}
	pending.mu.Lock()
	pending.resp = &storagepb.AppendRowsResponse{
		Response: &storagepb.AppendRowsResponse_AppendResult_{
			AppendResult: &storagepb.AppendRowsResponse_AppendResult{},
		},
		UpdatedSchema: proto.CloneOf(evolved),
	}
	pending.mu.Unlock()
	completePending()

	awaitWriterCondition(t, 10*time.Second, func() bool {
		return w.UpdatedSchemaCount() == 1
	}, func() string {
		return fmt.Sprintf("late tracked result UpdatedSchemaCount == 1 (count=%d schema=%v)",
			w.UpdatedSchemaCount(), w.LastUpdatedSchema())
	})
	if w.UpdatedSchemaCount() != 1 || !proto.Equal(w.LastUpdatedSchema(), evolved) {
		t.Fatalf("late tracked result did not record UpdatedSchema: count=%d schema=%v",
			w.UpdatedSchemaCount(), w.LastUpdatedSchema())
	}
}

func TestWriterRejectsStaleOutOfOrderUpdatedSchemaAndABAPingPong(t *testing.T) {
	respWithSchema := func(ts *storagepb.TableSchema) *storagepb.AppendRowsResponse {
		return &storagepb.AppendRowsResponse{
			Response: &storagepb.AppendRowsResponse_AppendResult_{
				AppendResult: &storagepb.AppendRowsResponse_AppendResult{},
			},
			UpdatedSchema: proto.CloneOf(ts),
		}
	}

	t.Run("V2 -> V3 -> stale V2 -> V3 suppresses ABA regression and supports re-entrant OnSchemaUpdate", func(t *testing.T) {
		core, recorded := observer.New(zap.InfoLevel)
		schemaV2 := &storagepb.TableSchema{
			Fields: []*storagepb.TableFieldSchema{
				{Name: "event_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
				{Name: "tenant_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
			},
		}
		schemaV3 := &storagepb.TableSchema{
			Fields: []*storagepb.TableFieldSchema{
				{Name: "event_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
				{Name: "tenant_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
				{Name: "region", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
			},
		}
		// Case-insensitive stale V2 ("TENANT_ID" vs "tenant_id") must also be covered by V3.
		staleV2MixedCase := &storagepb.TableSchema{
			Fields: []*storagepb.TableFieldSchema{
				{Name: "EVENT_ID", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
				{Name: "TENANT_ID", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
			},
		}

		s := &fakeStream{
			results: []appendResult{
				fakeResult{resp: respWithSchema(schemaV2)},
				fakeResult{resp: respWithSchema(schemaV3)},
				fakeResult{resp: respWithSchema(staleV2MixedCase)},
				fakeResult{resp: respWithSchema(schemaV3)},
			},
		}

		var (
			w      *Writer
			events []UpdatedSchemaEvent
		)
		w = &Writer{
			opts: WriterOptions{
				Project:         "proj",
				Dataset:         "ds",
				Table:           "otel_logs",
				Signal:          "logs",
				MaxRequestBytes: 4096,
				Logger:          zap.New(core),
				OnSchemaUpdate: func(ev UpdatedSchemaEvent) {
					// Re-entrant reads inside OnSchemaUpdate must never deadlock
					// and must reflect the newly stored snapshot.
					if !proto.Equal(w.LastUpdatedSchema(), ev.Schema) {
						t.Errorf("re-entrant LastUpdatedSchema mismatch inside OnSchemaUpdate")
					}
					if w.LastUpdatedDescriptor() == nil {
						t.Errorf("re-entrant LastUpdatedDescriptor == nil inside OnSchemaUpdate")
					}
					if w.UpdatedSchemaCount() != ev.Version {
						t.Errorf("re-entrant UpdatedSchemaCount = %d, want %d", w.UpdatedSchemaCount(), ev.Version)
					}
					if w.UpdatedSchemaNotifications() < ev.Version {
						t.Errorf("re-entrant UpdatedSchemaNotifications = %d, want >= %d", w.UpdatedSchemaNotifications(), ev.Version)
					}
					events = append(events, ev)
				},
			},
			factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
				return s, nil
			},
		}
		defer closeWriterBounded(t, w)

		ctx := context.Background()
		for i := range 4 {
			if out := w.Append(ctx, [][]byte{{byte(i + 1)}}); out.Err != nil || out.AcknowledgedRows != 1 {
				t.Fatalf("append #%d = %+v", i+1, out)
			}
		}

		if !proto.Equal(w.LastUpdatedSchema(), schemaV3) {
			t.Fatalf("LastUpdatedSchema = %v, want schemaV3 (%v)", w.LastUpdatedSchema(), schemaV3)
		}
		if desc := w.LastUpdatedDescriptor(); desc == nil || len(desc.GetField()) != 3 {
			t.Fatalf("LastUpdatedDescriptor = %v, want 3 fields (schemaV3)", desc)
		}
		if w.UpdatedSchemaCount() != 2 || w.UpdatedSchemaNotifications() != 4 {
			t.Fatalf("counts = (distinct=%d, notifications=%d), want (2, 4)",
				w.UpdatedSchemaCount(), w.UpdatedSchemaNotifications())
		}
		if len(events) != 2 || recorded.Len() != 2 {
			t.Fatalf("events=%d logs=%d, want 2 each (V2, V3)", len(events), recorded.Len())
		}
	})

	t.Run("V3 observed first ignores never-seen stale V2 from late trackResult drain", func(t *testing.T) {
		lateV2 := newControlledResult()
		first := &scriptedStream{results: []appendResult{lateV2}}
		schemaV2 := &storagepb.TableSchema{
			Fields: []*storagepb.TableFieldSchema{
				{Name: "event_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
				{Name: "col_v2", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
			},
		}
		schemaV3 := &storagepb.TableSchema{
			Fields: []*storagepb.TableFieldSchema{
				{Name: "event_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
				{Name: "col_v2", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
				{Name: "col_v3", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_NULLABLE},
			},
		}
		second := &scriptedStream{results: []appendResult{fakeResult{resp: respWithSchema(schemaV3)}}}

		w, _ := newScriptedWriter(first, second)
		defer closeWriterBounded(t, w)

		// 1. Dispatch on first generation and let attempt expire so trackResult owns lateV2.
		attemptCtx, cancelAttempt := context.WithCancel(context.Background())
		done := make(chan AppendOutcome, 1)
		doneDrained := false
		defer func() {
			if !doneDrained {
				_, _ = drainWriterValue(t, done, "first generation append outcome")
			}
		}()
		completeLateV2 := sync.OnceFunc(func() { lateV2.complete(nil) })
		defer completeLateV2()
		defer cancelAttempt()

		go func() {
			done <- w.Append(attemptCtx, [][]byte{{1}})
		}()
		awaitWriterSignal(t, lateV2.started, "lateV2 result start")
		cancelAttempt()
		_ = awaitWriterValue(t, done, "first generation append outcome")
		doneDrained = true

		// 2. Replacement stream observes V3 first.
		if out := w.Append(context.Background(), [][]byte{{2}}); out.Err != nil || out.AcknowledgedRows != 1 {
			t.Fatalf("append V3 = %+v", out)
		}
		if w.UpdatedSchemaCount() != 1 || !proto.Equal(w.LastUpdatedSchema(), schemaV3) {
			t.Fatalf("after V3: count=%d schema=%v", w.UpdatedSchemaCount(), w.LastUpdatedSchema())
		}

		// 3. Late tracked result from retired stream resolves with never-seen stale V2.
		lateV2.mu.Lock()
		lateV2.resp = respWithSchema(schemaV2)
		lateV2.mu.Unlock()
		completeLateV2()

		awaitWriterCondition(t, 10*time.Second, func() bool {
			return w.UpdatedSchemaNotifications() == 2
		}, func() string {
			return fmt.Sprintf("UpdatedSchemaNotifications == 2 (got=%d count=%d schema=%v)",
				w.UpdatedSchemaNotifications(), w.UpdatedSchemaCount(), w.LastUpdatedSchema())
		})
		if w.UpdatedSchemaCount() != 1 || !proto.Equal(w.LastUpdatedSchema(), schemaV3) {
			t.Fatalf("stale late V2 regressed writer schema: count=%d schema=%v, want (1, schemaV3)",
				w.UpdatedSchemaCount(), w.LastUpdatedSchema())
		}
	})

	t.Run("nested STRUCT subfield evolution and non-additive field attribute changes", func(t *testing.T) {
		nestedV2 := &storagepb.TableSchema{
			Fields: []*storagepb.TableFieldSchema{
				{Name: "event_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
				{
					Name: "meta",
					Type: storagepb.TableFieldSchema_STRUCT,
					Mode: storagepb.TableFieldSchema_NULLABLE,
					Fields: []*storagepb.TableFieldSchema{
						{Name: "cluster", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
					},
				},
			},
		}
		nestedV3 := &storagepb.TableSchema{
			Fields: []*storagepb.TableFieldSchema{
				{Name: "event_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
				{
					Name: "meta",
					Type: storagepb.TableFieldSchema_STRUCT,
					Mode: storagepb.TableFieldSchema_NULLABLE,
					Fields: []*storagepb.TableFieldSchema{
						{Name: "cluster", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
						{Name: "zone", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
					},
				},
			},
		}
		// Non-additive changes on an existing column (mode, type, max_length, precision, timestamp_precision, range_element_type)
		// must NOT be treated as covered by nestedV3.
		modeChanged := proto.CloneOf(nestedV3)
		modeChanged.Fields[0].Mode = storagepb.TableFieldSchema_NULLABLE // REQUIRED -> NULLABLE

		typeChanged := proto.CloneOf(modeChanged)
		typeChanged.Fields[1].Fields[0].Type = storagepb.TableFieldSchema_BYTES // STRING -> BYTES

		constraintChanged := proto.CloneOf(typeChanged)
		constraintChanged.Fields[1].Fields[0].MaxLength = 256
		constraintChanged.Fields = append(constraintChanged.Fields,
			&storagepb.TableFieldSchema{
				Name:               "ingested_at",
				Type:               storagepb.TableFieldSchema_TIMESTAMP,
				Mode:               storagepb.TableFieldSchema_NULLABLE,
				TimestampPrecision: wrapperspb.Int64(6),
			},
			&storagepb.TableFieldSchema{
				Name: "valid_window",
				Type: storagepb.TableFieldSchema_RANGE,
				Mode: storagepb.TableFieldSchema_NULLABLE,
				RangeElementType: &storagepb.TableFieldSchema_FieldElementType{
					Type: storagepb.TableFieldSchema_DATE,
				},
			},
		)

		tsPrecisionChanged := proto.CloneOf(constraintChanged)
		tsPrecisionChanged.Fields[2].TimestampPrecision = wrapperspb.Int64(12)

		s := &fakeStream{
			results: []appendResult{
				fakeResult{resp: respWithSchema(nestedV2)},           // 1 -> distinct #1
				fakeResult{resp: respWithSchema(nestedV3)},           // 2 -> distinct #2 (nested subfield added)
				fakeResult{resp: respWithSchema(nestedV2)},           // 3 -> stale nestedV2 (ignored!)
				fakeResult{resp: respWithSchema(modeChanged)},        // 4 -> distinct #3 (REQUIRED -> NULLABLE)
				fakeResult{resp: respWithSchema(typeChanged)},        // 5 -> distinct #4 (STRING -> BYTES)
				fakeResult{resp: respWithSchema(constraintChanged)},  // 6 -> distinct #5 (MaxLength + TS + RANGE)
				fakeResult{resp: respWithSchema(tsPrecisionChanged)}, // 7 -> distinct #6 (TimestampPrecision 6 -> 12)
			},
		}
		var events []UpdatedSchemaEvent
		w := &Writer{
			opts: WriterOptions{
				Project:         "proj",
				Dataset:         "ds",
				Table:           "events",
				Signal:          "traces",
				MaxRequestBytes: 4096,
				OnSchemaUpdate: func(ev UpdatedSchemaEvent) {
					events = append(events, ev)
				},
			},
			factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
				return s, nil
			},
		}
		defer closeWriterBounded(t, w)

		ctx := context.Background()
		for i := range 7 {
			if out := w.Append(ctx, [][]byte{{byte(i + 1)}}); out.Err != nil || out.AcknowledgedRows != 1 {
				t.Fatalf("append #%d = %+v", i+1, out)
			}
		}
		if w.UpdatedSchemaNotifications() != 7 || w.UpdatedSchemaCount() != 6 {
			t.Fatalf("counts = (distinct=%d, notifications=%d), want (6, 7)",
				w.UpdatedSchemaCount(), w.UpdatedSchemaNotifications())
		}
		if !proto.Equal(w.LastUpdatedSchema(), tsPrecisionChanged) {
			t.Fatalf("LastUpdatedSchema = %v, want tsPrecisionChanged", w.LastUpdatedSchema())
		}
		if len(events) != 6 || !reflect.DeepEqual(events[1].AddedFields, []string{"meta.zone"}) {
			t.Fatalf("events[1].AddedFields = %v (len=%d), want [meta.zone]", events[1].AddedFields, len(events))
		}
	})

	t.Run("wide table (>8 fields) map lookup path and Precision/Scale/DefaultValueExpression checks", func(t *testing.T) {
		buildWide := func(extraCols int, scale int64, defExpr string) *storagepb.TableSchema {
			fields := make([]*storagepb.TableFieldSchema, 0, 10+extraCols)
			for i := range 9 {
				fields = append(fields, &storagepb.TableFieldSchema{
					Name: fmt.Sprintf("col_%02d", i),
					Type: storagepb.TableFieldSchema_STRING,
					Mode: storagepb.TableFieldSchema_NULLABLE,
				})
			}
			fields = append(fields, &storagepb.TableFieldSchema{
				Name:                   "amount",
				Type:                   storagepb.TableFieldSchema_NUMERIC,
				Mode:                   storagepb.TableFieldSchema_MODE_UNSPECIFIED,
				Precision:              20,
				Scale:                  scale,
				DefaultValueExpression: defExpr,
			})
			for i := range extraCols {
				fields = append(fields, &storagepb.TableFieldSchema{
					Name: fmt.Sprintf("added_%02d", i),
					Type: storagepb.TableFieldSchema_INT64,
					Mode: storagepb.TableFieldSchema_NULLABLE,
				})
			}
			return &storagepb.TableSchema{Fields: fields}
		}

		wideV3 := buildWide(2, 4, "0")
		staleWideV2 := buildWide(1, 4, "0")
		staleWideV2.Fields[9].Mode = storagepb.TableFieldSchema_NULLABLE // MODE_UNSPECIFIED == NULLABLE
		scaleChanged := buildWide(2, 6, "0")
		defaultExprChanged := buildWide(2, 6, "1")

		if !isSchemaCoveredBy(staleWideV2, wideV3) {
			t.Fatal("expected staleWideV2 (>8 fields, MODE_UNSPECIFIED==NULLABLE) to be covered by wideV3")
		}
		if isSchemaCoveredBy(scaleChanged, wideV3) {
			t.Fatal("expected scale change to NOT be covered")
		}
		if isSchemaCoveredBy(defaultExprChanged, scaleChanged) {
			t.Fatal("expected DefaultValueExpression change to NOT be covered")
		}
		// Duplicate candidate field names must fail closed.
		dupCand := &storagepb.TableSchema{
			Fields: []*storagepb.TableFieldSchema{
				{Name: "col_00", Type: storagepb.TableFieldSchema_STRING},
				{Name: "COL_00", Type: storagepb.TableFieldSchema_STRING},
			},
		}
		if isSchemaCoveredBy(dupCand, wideV3) {
			t.Fatal("expected duplicate candidate field names (>8 fields) to fail closed")
		}
	})
}

func TestWriterUpdatedSchemaDescriptorNormalizesNestedStructAndRange(t *testing.T) {
	evolved := &storagepb.TableSchema{
		Fields: []*storagepb.TableFieldSchema{
			{Name: "trace_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
			{
				Name: "resource",
				Type: storagepb.TableFieldSchema_STRUCT,
				Mode: storagepb.TableFieldSchema_NULLABLE,
				Fields: []*storagepb.TableFieldSchema{
					{Name: "service_name", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
					{
						Name: "nested",
						Type: storagepb.TableFieldSchema_STRUCT,
						Mode: storagepb.TableFieldSchema_NULLABLE,
						Fields: []*storagepb.TableFieldSchema{
							{Name: "zone", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
						},
					},
				},
			},
			{
				Name: "events",
				Type: storagepb.TableFieldSchema_STRUCT,
				Mode: storagepb.TableFieldSchema_REPEATED,
				Fields: []*storagepb.TableFieldSchema{
					{Name: "name", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
				},
			},
			{
				Name: "active_window",
				Type: storagepb.TableFieldSchema_RANGE,
				Mode: storagepb.TableFieldSchema_NULLABLE,
				RangeElementType: &storagepb.TableFieldSchema_FieldElementType{
					Type: storagepb.TableFieldSchema_DATE,
				},
			},
		},
	}

	var gotEvent UpdatedSchemaEvent
	s := &fakeStream{
		results: []appendResult{
			fakeResult{
				resp: &storagepb.AppendRowsResponse{
					Response: &storagepb.AppendRowsResponse_AppendResult_{
						AppendResult: &storagepb.AppendRowsResponse_AppendResult{},
					},
					UpdatedSchema: proto.CloneOf(evolved),
				},
			},
		},
	}
	w := &Writer{
		opts: WriterOptions{
			Project:         "proj",
			Dataset:         "ds",
			Table:           "otel_spans",
			Signal:          "traces",
			MaxRequestBytes: 4096,
			OnSchemaUpdate: func(ev UpdatedSchemaEvent) {
				gotEvent = ev
			},
		},
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			return s, nil
		},
	}
	defer closeWriterBounded(t, w)

	if out := w.Append(context.Background(), [][]byte{{1}}); out.Err != nil || out.AcknowledgedRows != 1 {
		t.Fatalf("Append = %+v", out)
	}

	assertSelfContained := func(label string, dp *descriptorpb.DescriptorProto) {
		t.Helper()
		if dp == nil {
			t.Fatalf("%s descriptor is nil", label)
		}
		if len(dp.GetNestedType()) == 0 {
			t.Fatalf("%s descriptor has empty NestedType; expected inlined STRUCT/RANGE types", label)
		}
		fd, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{
			Name:        proto.String(label + ".proto"),
			Syntax:      proto.String("proto2"),
			MessageType: []*descriptorpb.DescriptorProto{proto.CloneOf(dp)},
		}, nil)
		if err != nil {
			t.Fatalf("%s descriptor failed protodesc.NewFile: %v", label, err)
		}
		md := fd.Messages().ByName(protoreflect.Name(dp.GetName()))
		if md == nil {
			t.Fatalf("%s descriptor missing root message %q", label, dp.GetName())
		}
		resFD := md.Fields().ByName("resource")
		if resFD == nil || resFD.Kind() != protoreflect.MessageKind {
			t.Fatalf("%s missing message field resource", label)
		}
		nestedFD := resFD.Message().Fields().ByName("nested")
		if nestedFD == nil || nestedFD.Kind() != protoreflect.MessageKind || nestedFD.Message().Fields().ByName("zone") == nil {
			t.Fatalf("%s missing nested resource.nested.zone field", label)
		}
		evFD := md.Fields().ByName("events")
		if evFD == nil || !evFD.IsList() || evFD.Kind() != protoreflect.MessageKind || evFD.Message().Fields().ByName("name") == nil {
			t.Fatalf("%s missing repeated events.name field", label)
		}
		rangeFD := md.Fields().ByName("active_window")
		if rangeFD == nil || rangeFD.Kind() != protoreflect.MessageKind ||
			rangeFD.Message().Fields().ByName("start") == nil || rangeFD.Message().Fields().ByName("end") == nil {
			t.Fatalf("%s missing normalized RANGE active_window.{start,end}", label)
		}
	}

	assertSelfContained("LastUpdatedDescriptor", w.LastUpdatedDescriptor())
	assertSelfContained("UpdatedSchemaEvent.Descriptor", gotEvent.Descriptor)
}

func TestWriterFirstUpdateAddedFieldsIncludesNestedStructSubfields(t *testing.T) {
	initialSchema := &storagepb.TableSchema{
		Fields: []*storagepb.TableFieldSchema{
			{Name: "event_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
			{
				Name: "resource",
				Type: storagepb.TableFieldSchema_STRUCT,
				Mode: storagepb.TableFieldSchema_NULLABLE,
				Fields: []*storagepb.TableFieldSchema{
					{Name: "service_name", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
					{
						Name: "nested",
						Type: storagepb.TableFieldSchema_STRUCT,
						Mode: storagepb.TableFieldSchema_NULLABLE,
						Fields: []*storagepb.TableFieldSchema{
							{Name: "region", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
						},
					},
				},
			},
			{
				Name: "events",
				Type: storagepb.TableFieldSchema_STRUCT,
				Mode: storagepb.TableFieldSchema_REPEATED,
				Fields: []*storagepb.TableFieldSchema{
					{Name: "name", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
				},
			},
		},
	}

	rawDesc, err := adapt.StorageSchemaToProto2Descriptor(initialSchema, "root")
	if err != nil {
		t.Fatalf("StorageSchemaToProto2Descriptor: %v", err)
	}
	normalizedInitial, err := adapt.NormalizeDescriptor(rawDesc.(protoreflect.MessageDescriptor))
	if err != nil {
		t.Fatalf("NormalizeDescriptor: %v", err)
	}

	evolvedSchema := &storagepb.TableSchema{
		Fields: []*storagepb.TableFieldSchema{
			{Name: "event_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
			{
				Name: "resource",
				Type: storagepb.TableFieldSchema_STRUCT,
				Mode: storagepb.TableFieldSchema_NULLABLE,
				Fields: []*storagepb.TableFieldSchema{
					{Name: "service_name", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
					{Name: "cluster", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
					{
						Name: "nested",
						Type: storagepb.TableFieldSchema_STRUCT,
						Mode: storagepb.TableFieldSchema_NULLABLE,
						Fields: []*storagepb.TableFieldSchema{
							{Name: "region", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
							{Name: "tier", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
						},
					},
				},
			},
			{
				Name: "events",
				Type: storagepb.TableFieldSchema_STRUCT,
				Mode: storagepb.TableFieldSchema_REPEATED,
				Fields: []*storagepb.TableFieldSchema{
					{Name: "name", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
					{Name: "code", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_NULLABLE},
				},
			},
			{Name: "tenant_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
		},
	}

	// Minimal hand-constructed DescriptorProto without explicit Field.Label
	// (protodesc.NewFile rejects proto2 fields without Label, exercising fallback).
	minimalInitial := &descriptorpb.DescriptorProto{
		Name: proto.String("root"),
		Field: []*descriptorpb.FieldDescriptorProto{
			{Name: proto.String("event_id"), Number: proto.Int32(1), Type: descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum()},
			{Name: proto.String("resource"), Number: proto.Int32(2), Type: descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum(), TypeName: proto.String(".root.Resource")},
			{Name: proto.String("events"), Number: proto.Int32(3), Type: descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum(), TypeName: proto.String("Event")},
		},
		NestedType: []*descriptorpb.DescriptorProto{
			{
				Name: proto.String("Resource"),
				Field: []*descriptorpb.FieldDescriptorProto{
					{Name: proto.String("service_name"), Number: proto.Int32(1), Type: descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum()},
					{Name: proto.String("nested"), Number: proto.Int32(2), Type: descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum(), TypeName: proto.String("Nested")},
				},
				NestedType: []*descriptorpb.DescriptorProto{
					{
						Name: proto.String("Nested"),
						Field: []*descriptorpb.FieldDescriptorProto{
							{Name: proto.String("region"), Number: proto.Int32(1), Type: descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum()},
						},
					},
				},
			},
			{
				Name: proto.String("Event"),
				Field: []*descriptorpb.FieldDescriptorProto{
					{Name: proto.String("name"), Number: proto.Int32(1), Type: descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum()},
				},
			},
		},
	}

	wantAdded := []string{"resource.cluster", "resource.nested.tier", "events.code", "tenant_id"}
	for _, tc := range []struct {
		name string
		desc *descriptorpb.DescriptorProto
	}{
		{name: "normalized_initial_descriptor", desc: normalizedInitial},
		{name: "minimal_labelless_descriptor", desc: minimalInitial},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gotEvent UpdatedSchemaEvent
			s := &fakeStream{
				results: []appendResult{
					fakeResult{
						resp: &storagepb.AppendRowsResponse{
							Response: &storagepb.AppendRowsResponse_AppendResult_{
								AppendResult: &storagepb.AppendRowsResponse_AppendResult{},
							},
							UpdatedSchema: proto.CloneOf(evolvedSchema),
						},
					},
				},
			}
			w := &Writer{
				opts: WriterOptions{
					Project:         "proj",
					Dataset:         "ds",
					Table:           "otel_spans",
					Signal:          "traces",
					Descriptor:      tc.desc,
					MaxRequestBytes: 4096,
					OnSchemaUpdate: func(ev UpdatedSchemaEvent) {
						gotEvent = ev
					},
				},
				factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
					return s, nil
				},
			}
			defer closeWriterBounded(t, w)

			if out := w.Append(context.Background(), [][]byte{{1}}); out.Err != nil || out.AcknowledgedRows != 1 {
				t.Fatalf("Append = %+v", out)
			}
			if !reflect.DeepEqual(gotEvent.AddedFields, wantAdded) {
				t.Fatalf("AddedFields = %v, want %v", gotEvent.AddedFields, wantAdded)
			}
		})
	}
}

func TestWriterTrackResultReleasesFlowControlBeforeOnSchemaUpdate(t *testing.T) {
	pending := newControlledResult()
	first := &scriptedStream{results: []appendResult{pending}}
	second := &scriptedStream{results: []appendResult{fakeResult{}}}

	callbackEntered := make(chan struct{})
	releaseCallback := make(chan struct{})
	var closeCallbackOnce sync.Once
	unblockCallback := func() { closeCallbackOnce.Do(func() { close(releaseCallback) }) }

	obs := &fakeObserver{}
	var idx atomic.Int32
	streams := []stream{first, second}
	w := &Writer{
		opts: WriterOptions{
			Project:             "proj",
			Dataset:             "ds",
			Table:               "events",
			Signal:              "logs",
			MaxRequestBytes:     4096,
			MaxInflightRequests: 1,
			MaxInflightBytes:    1, // tight budget so any retained bytes block the next append
			Observer:            obs,
			OnSchemaUpdate: func(UpdatedSchemaEvent) {
				close(callbackEntered)
				<-releaseCallback
			},
		},
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			i := int(idx.Add(1)) - 1
			return streams[i], nil
		},
	}
	defer closeWriterBounded(t, w)

	attemptCtx, cancelAttempt := context.WithCancel(context.Background())
	done := make(chan AppendOutcome, 1)
	doneDrained := false
	defer func() {
		if !doneDrained {
			_, _ = drainWriterValue(t, done, "timed-out append outcome")
		}
	}()
	defer unblockCallback()
	completePending := sync.OnceFunc(func() { pending.complete(nil) })
	defer completePending()
	defer cancelAttempt()

	go func() {
		done <- w.Append(attemptCtx, [][]byte{{1}})
	}()
	awaitWriterSignal(t, pending.started, "pending append result start")
	cancelAttempt()
	out := awaitWriterValue(t, done, "timed-out append outcome")
	doneDrained = true
	if out.Verdict.Class != Uncertain {
		t.Fatalf("timed-out append verdict = %+v, want Uncertain", out.Verdict)
	}

	evolved := &storagepb.TableSchema{
		Fields: []*storagepb.TableFieldSchema{
			{Name: "event_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
			{Name: "late_col", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
		},
	}
	pending.mu.Lock()
	pending.resp = &storagepb.AppendRowsResponse{
		Response: &storagepb.AppendRowsResponse_AppendResult_{
			AppendResult: &storagepb.AppendRowsResponse_AppendResult{},
		},
		UpdatedSchema: proto.CloneOf(evolved),
	}
	pending.mu.Unlock()
	completePending()

	awaitWriterSignalTimeout(t, callbackEntered, 2*time.Second, "OnSchemaUpdate callback from trackResult")

	// While OnSchemaUpdate is still running, flow-control and unresolved
	// accounting must already be released.
	inflight, unresolved, waits, _, _ := obs.snapshot()
	if inflight != 0 || unresolved != 0 || waits != 1 {
		t.Fatalf("inside OnSchemaUpdate: inflight=%d unresolved=%d waits=%d, want 0/0/1", inflight, unresolved, waits)
	}
	w.mu.Lock()
	gotBytes := w.inflightBytes
	slot0 := w.slots[0]
	w.mu.Unlock()
	if gotBytes != 0 {
		t.Fatalf("inside OnSchemaUpdate: inflightBytes=%d, want 0", gotBytes)
	}
	if gotPending := slot0.pending.Load(); gotPending != 0 {
		t.Fatalf("inside OnSchemaUpdate: slot0.pending=%d, want 0", gotPending)
	}

	// A new Append must not block on the byte budget while OnSchemaUpdate runs.
	appendCtx, cancelNew := context.WithTimeout(context.Background(), time.Second)
	defer cancelNew()
	if nextOut := w.Append(appendCtx, [][]byte{{2}}); nextOut.Err != nil || nextOut.AcknowledgedRows != 1 {
		t.Fatalf("Append while trackResult OnSchemaUpdate blocked = %+v, want success", nextOut)
	}

	unblockCallback()
}

func TestWriterObserveUpdatedSchemaMonotonicUnderConcurrentNonAdditiveUpdates(t *testing.T) {
	const workers = 16
	const rounds = 50
	for round := range rounds {
		var (
			mu        sync.Mutex
			versions  = make(map[int64]int, workers)
			workerErr atomic.Pointer[string]
		)
		var w *Writer
		w = &Writer{
			opts: WriterOptions{
				Project:         "proj",
				Dataset:         "ds",
				Table:           "events",
				Signal:          "logs",
				MaxRequestBytes: 4096,
				OnSchemaUpdate: func(ev UpdatedSchemaEvent) {
					if got := w.UpdatedSchemaNotifications(); got < ev.Version {
						msg := fmt.Sprintf("round %d: UpdatedSchemaNotifications = %d, want >= ev.Version (%d)", round, got, ev.Version)
						workerErr.CompareAndSwap(nil, &msg)
					}
					mu.Lock()
					versions[ev.Version]++
					mu.Unlock()
				},
			},
		}

		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range workers {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				<-start
				ts := &storagepb.TableSchema{
					Fields: []*storagepb.TableFieldSchema{
						{
							Name:      "col",
							Type:      storagepb.TableFieldSchema_STRING,
							Mode:      storagepb.TableFieldSchema_NULLABLE,
							MaxLength: int64(idx + 1),
						},
					},
				}
				w.observeUpdatedSchema(&streamGeneration{slot: &streamSlot{index: idx % 4}}, ts)
			}(i)
		}
		close(start)
		joined := drainWriterWaitGroup(t, &wg, fmt.Sprintf("round %d concurrent schema update workers", round))
		if msg := workerErr.Load(); msg != nil {
			t.Fatal(*msg)
		}
		if !joined {
			t.FailNow()
		}

		if got := w.UpdatedSchemaCount(); got != workers {
			t.Fatalf("round %d: UpdatedSchemaCount = %d, want %d", round, got, workers)
		}
		if got := w.UpdatedSchemaNotifications(); got != workers {
			t.Fatalf("round %d: UpdatedSchemaNotifications = %d, want %d", round, got, workers)
		}
		if st := w.latestSchema.Load(); st == nil || st.version != workers {
			t.Fatalf("round %d: latestSchema.version = %v, want %d", round, st, workers)
		}
		for v := int64(1); v <= workers; v++ {
			if versions[v] != 1 {
				t.Fatalf("round %d: OnSchemaUpdate count for version %d = %d, want 1", round, v, versions[v])
			}
		}
	}
}

func TestWriterSkipsEmptyUpdatedSchema(t *testing.T) {
	populated := &storagepb.TableSchema{
		Fields: []*storagepb.TableFieldSchema{
			{Name: "event_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
			{Name: "tenant_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_NULLABLE},
		},
	}
	respWith := func(ts *storagepb.TableSchema) *storagepb.AppendRowsResponse {
		return &storagepb.AppendRowsResponse{
			Response: &storagepb.AppendRowsResponse_AppendResult_{
				AppendResult: &storagepb.AppendRowsResponse_AppendResult{},
			},
			UpdatedSchema: ts,
		}
	}

	s := &fakeStream{
		results: []appendResult{
			fakeResult{resp: respWith(&storagepb.TableSchema{})},
			fakeResult{resp: respWith(proto.CloneOf(populated))},
			fakeResult{resp: respWith(&storagepb.TableSchema{})},
			fakeResult{resp: respWith(&storagepb.TableSchema{Fields: []*storagepb.TableFieldSchema{}})},
			fakeResult{resp: respWith(proto.CloneOf(populated))},
		},
	}
	var events []UpdatedSchemaEvent
	w := &Writer{
		opts: WriterOptions{
			Project:         "proj",
			Dataset:         "ds",
			Table:           "events",
			Signal:          "logs",
			MaxRequestBytes: 4096,
			OnSchemaUpdate: func(ev UpdatedSchemaEvent) {
				events = append(events, ev)
			},
		},
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			return s, nil
		},
	}
	defer closeWriterBounded(t, w)

	ctx := context.Background()
	// 1. Empty UpdatedSchema before any populated schema is ignored.
	if out := w.Append(ctx, [][]byte{{1}}); out.Err != nil || out.AcknowledgedRows != 1 {
		t.Fatalf("append #1 = %+v", out)
	}
	if w.UpdatedSchemaCount() != 0 || w.UpdatedSchemaNotifications() != 0 || w.LastUpdatedSchema() != nil || w.LastUpdatedDescriptor() != nil {
		t.Fatalf("empty initial schema mutated state: count=%d notif=%d schema=%v desc=%v",
			w.UpdatedSchemaCount(), w.UpdatedSchemaNotifications(), w.LastUpdatedSchema(), w.LastUpdatedDescriptor())
	}

	// 2. Populated schema advances to v1.
	if out := w.Append(ctx, [][]byte{{2}}); out.Err != nil || out.AcknowledgedRows != 1 {
		t.Fatalf("append #2 = %+v", out)
	}
	if w.UpdatedSchemaCount() != 1 || w.UpdatedSchemaNotifications() != 1 || !proto.Equal(w.LastUpdatedSchema(), populated) {
		t.Fatalf("after populated: count=%d notif=%d schema=%v",
			w.UpdatedSchemaCount(), w.UpdatedSchemaNotifications(), w.LastUpdatedSchema())
	}

	// 3-4. Empty non-nil schemas must not clobber populated latestSchema.
	for i := 3; i <= 4; i++ {
		if out := w.Append(ctx, [][]byte{{byte(i)}}); out.Err != nil || out.AcknowledgedRows != 1 {
			t.Fatalf("append #%d = %+v", i, out)
		}
		if w.UpdatedSchemaCount() != 1 || w.UpdatedSchemaNotifications() != 1 ||
			!proto.Equal(w.LastUpdatedSchema(), populated) || w.LastUpdatedDescriptor() == nil {
			t.Fatalf("empty schema at append #%d clobbered state: count=%d notif=%d schema=%v desc=%v",
				i, w.UpdatedSchemaCount(), w.UpdatedSchemaNotifications(), w.LastUpdatedSchema(), w.LastUpdatedDescriptor())
		}
	}

	// 5. Repeated populated schema remains covered (no ABA churn).
	if out := w.Append(ctx, [][]byte{{5}}); out.Err != nil || out.AcknowledgedRows != 1 {
		t.Fatalf("append #5 = %+v", out)
	}
	if w.UpdatedSchemaCount() != 1 || w.UpdatedSchemaNotifications() != 2 || len(events) != 1 {
		t.Fatalf("post-empty duplicate caused churn: count=%d notif=%d events=%d",
			w.UpdatedSchemaCount(), w.UpdatedSchemaNotifications(), len(events))
	}
}

func TestWriterUpdatedSchemaCountAndSnapshotMoveAtomically(t *testing.T) {
	schemaFor := func(maxLen int64) *storagepb.TableSchema {
		return &storagepb.TableSchema{
			Fields: []*storagepb.TableFieldSchema{
				{
					Name:      "col",
					Type:      storagepb.TableFieldSchema_STRING,
					Mode:      storagepb.TableFieldSchema_NULLABLE,
					MaxLength: maxLen,
				},
			},
		}
	}

	// Phase 1: 0 -> 1 transitions across fresh writers; polling UpdatedSchemaCount()
	// must never observe count > 0 paired with nil LastUpdatedSchema or nil
	// LastUpdatedDescriptor.
	for iter := range 200 {
		w := &Writer{
			opts: WriterOptions{Project: "proj", Dataset: "ds", Table: "events", Signal: "logs"},
		}
		start := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			<-start
			w.observeUpdatedSchema(nil, schemaFor(int64(iter+1)))
		}()
		close(start)
		assertSnapshot := func(c int64) {
			t.Helper()
			wantLen := int64(iter + 1)
			if s := w.LastUpdatedSchema(); s == nil || len(s.GetFields()) != 1 || s.GetFields()[0].GetMaxLength() != wantLen {
				drainWriterSignal(t, done, fmt.Sprintf("iter %d schema observer", iter))
				t.Fatalf("iter %d: UpdatedSchemaCount=%d while LastUpdatedSchema()=%v, want 1 field with MaxLength=%d", iter, c, s, wantLen)
			}
			if d := w.LastUpdatedDescriptor(); d == nil {
				drainWriterSignal(t, done, fmt.Sprintf("iter %d schema observer", iter))
				t.Fatalf("iter %d: UpdatedSchemaCount=%d while LastUpdatedDescriptor()==nil, want non-nil", iter, c)
			}
		}
		deadline := time.Now().Add(5 * time.Second)
	pollLoop:
		for spins := 0; ; spins++ {
			if c := w.UpdatedSchemaCount(); c > 0 {
				assertSnapshot(c)
				break
			}
			select {
			case <-done:
				c := w.UpdatedSchemaCount()
				if c > 0 {
					assertSnapshot(c)
					break pollLoop
				}
				t.Fatalf("iter %d: observer finished without publishing positive UpdatedSchemaCount (got %d)", iter, c)
			default:
				if spins&63 == 63 {
					runtime.Gosched()
				}
			}
			if spins&1023 == 0 && time.Now().After(deadline) {
				drainWriterSignal(t, done, fmt.Sprintf("iter %d schema observer", iter))
				t.Fatalf("iter %d: timed out waiting for positive UpdatedSchemaCount", iter)
			}
		}
		awaitWriterSignal(t, done, fmt.Sprintf("iter %d schema observer", iter))
	}

	// Phase 2: monotonic multi-version updates; both UpdatedSchemaNotifications()
	// and UpdatedSchemaCount() must never outpace the committed LastUpdatedSchema()
	// or LastUpdatedDescriptor().
	w := &Writer{
		opts: WriterOptions{Project: "proj", Dataset: "ds", Table: "events", Signal: "logs"},
	}
	const updates = 64
	stopReaders := make(chan struct{})
	var readerSamples atomic.Int64
	var readerErr atomic.Pointer[string]
	var readerWG sync.WaitGroup
	stopAllReaders := sync.OnceFunc(func() {
		close(stopReaders)
		drainWriterWaitGroup(t, &readerWG, "atomic schema snapshot readers")
	})
	defer stopAllReaders()
	for range 4 {
		readerWG.Add(1)
		go func() {
			defer readerWG.Done()
			for spins := 0; ; spins++ {
				select {
				case <-stopReaders:
					return
				default:
					if spins&63 == 63 {
						runtime.Gosched()
					}
				}
				n := w.UpdatedSchemaNotifications()
				c := w.UpdatedSchemaCount()
				if n == 0 && c == 0 {
					continue
				}
				if c < n {
					msg := fmt.Sprintf("notifications outpaced count: notif=%d count=%d", n, c)
					readerErr.CompareAndSwap(nil, &msg)
					return
				}
				s := w.LastUpdatedSchema()
				d := w.LastUpdatedDescriptor()
				reqMin := max(n, c)
				if s == nil || d == nil || len(s.GetFields()) != 1 || s.GetFields()[0].GetMaxLength() < reqMin {
					msg := fmt.Sprintf("inconsistent snapshot: notif=%d count=%d schema=%v desc=%v", n, c, s, d)
					readerErr.CompareAndSwap(nil, &msg)
					return
				}
				// Require an in-flight snapshot so
				// final-version reads do not pass.
				if s.GetFields()[0].GetMaxLength() < updates {
					readerSamples.Add(1)
				}
			}
		}()
	}

	for v := int64(1); v <= updates; v++ {
		w.observeUpdatedSchema(nil, schemaFor(v))
		if v%8 == 0 {
			runtime.Gosched()
		}
		// Yield at midpoint so single-core readers sample live updates.
		if v == updates/2 {
			deadline := time.Now().Add(5 * time.Second)
			for spins := 0; readerSamples.Load() == 0 && readerErr.Load() == nil; spins++ {
				if time.Now().After(deadline) {
					stopAllReaders()
					if msg := readerErr.Load(); msg != nil {
						t.Fatal(*msg)
					}
					t.Fatalf("Phase 2 readerSamples = 0, want > 0")
				}
				runtime.Gosched()
				if spins&63 == 63 {
					time.Sleep(100 * time.Microsecond)
				}
			}
		}
	}
	stopAllReaders()
	if msg := readerErr.Load(); msg != nil {
		t.Fatal(*msg)
	}
	if got := readerSamples.Load(); got == 0 {
		t.Fatalf("Phase 2 readerSamples = %d, want > 0", got)
	}
	if got := w.UpdatedSchemaCount(); got != updates {
		t.Fatalf("UpdatedSchemaCount() = %d, want %d", got, updates)
	}
	if got := w.UpdatedSchemaNotifications(); got != updates {
		t.Fatalf("UpdatedSchemaNotifications() = %d, want %d", got, updates)
	}
	s := w.LastUpdatedSchema()
	if s == nil || len(s.GetFields()) != 1 || s.GetFields()[0].GetMaxLength() != updates {
		t.Fatalf("LastUpdatedSchema() = %v, want 1 field with MaxLength=%d", s, updates)
	}
	if d := w.LastUpdatedDescriptor(); d == nil {
		t.Fatalf("LastUpdatedDescriptor() = nil, want non-nil")
	}
}

func TestWriterUpdatedSchemaDerivesDescriptorWithUnspecifiedMode(t *testing.T) {
	inputSchema := &storagepb.TableSchema{
		Fields: []*storagepb.TableFieldSchema{
			{Name: "event_id", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_REQUIRED},
			{Name: "top_unspecified", Type: storagepb.TableFieldSchema_STRING, Mode: storagepb.TableFieldSchema_MODE_UNSPECIFIED},
			{
				Name: "attrs",
				Type: storagepb.TableFieldSchema_STRUCT,
				Mode: storagepb.TableFieldSchema_MODE_UNSPECIFIED,
				Fields: []*storagepb.TableFieldSchema{
					{Name: "nested_unspecified", Type: storagepb.TableFieldSchema_INT64, Mode: storagepb.TableFieldSchema_MODE_UNSPECIFIED},
					{
						Name: "deep",
						Type: storagepb.TableFieldSchema_STRUCT,
						Mode: storagepb.TableFieldSchema_MODE_UNSPECIFIED,
						Fields: []*storagepb.TableFieldSchema{
							{Name: "leaf_unspecified", Type: storagepb.TableFieldSchema_BOOL},
						},
					},
				},
			},
		},
	}

	var gotEvent UpdatedSchemaEvent
	s := &fakeStream{
		results: []appendResult{
			fakeResult{
				resp: &storagepb.AppendRowsResponse{
					Response: &storagepb.AppendRowsResponse_AppendResult_{
						AppendResult: &storagepb.AppendRowsResponse_AppendResult{},
					},
					UpdatedSchema: proto.CloneOf(inputSchema),
				},
			},
		},
	}
	w := &Writer{
		opts: WriterOptions{
			Project:         "proj",
			Dataset:         "ds",
			Table:           "events",
			Signal:          "logs",
			MaxRequestBytes: 4096,
			OnSchemaUpdate: func(ev UpdatedSchemaEvent) {
				gotEvent = ev
			},
		},
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			return s, nil
		},
	}
	defer closeWriterBounded(t, w)

	if out := w.Append(context.Background(), [][]byte{{1}}); out.Err != nil || out.AcknowledgedRows != 1 {
		t.Fatalf("Append = %+v", out)
	}

	// LastUpdatedSchema() and UpdatedSchemaEvent.Schema preserve MODE_UNSPECIFIED verbatim.
	if got := w.LastUpdatedSchema(); !proto.Equal(got, inputSchema) {
		t.Fatalf("LastUpdatedSchema() mutated input modes: got=%v want=%v", got, inputSchema)
	}
	if !proto.Equal(gotEvent.Schema, inputSchema) {
		t.Fatalf("UpdatedSchemaEvent.Schema mutated input modes: got=%v want=%v", gotEvent.Schema, inputSchema)
	}

	// Derived descriptors normalize MODE_UNSPECIFIED -> NULLABLE (proto2 optional).
	assertDesc := func(label string, dp *descriptorpb.DescriptorProto) {
		t.Helper()
		if dp == nil {
			t.Fatalf("%s descriptor is nil (MODE_UNSPECIFIED adaptation failed)", label)
		}
		fd, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{
			Name:        proto.String(label + ".proto"),
			Syntax:      proto.String("proto2"),
			MessageType: []*descriptorpb.DescriptorProto{proto.CloneOf(dp)},
		}, nil)
		if err != nil {
			t.Fatalf("%s protodesc.NewFile: %v", label, err)
		}
		md := fd.Messages().ByName(protoreflect.Name(dp.GetName()))
		if md == nil {
			t.Fatalf("%s missing root message %q", label, dp.GetName())
		}
		topFD := md.Fields().ByName("top_unspecified")
		if topFD == nil || topFD.Cardinality() != protoreflect.Optional {
			t.Fatalf("%s top_unspecified = %v, want optional", label, topFD)
		}
		attrsFD := md.Fields().ByName("attrs")
		if attrsFD == nil || attrsFD.Cardinality() != protoreflect.Optional || attrsFD.Kind() != protoreflect.MessageKind {
			t.Fatalf("%s attrs = %v, want optional message", label, attrsFD)
		}
		nestedFD := attrsFD.Message().Fields().ByName("nested_unspecified")
		if nestedFD == nil || nestedFD.Cardinality() != protoreflect.Optional {
			t.Fatalf("%s attrs.nested_unspecified = %v, want optional", label, nestedFD)
		}
		deepFD := attrsFD.Message().Fields().ByName("deep")
		if deepFD == nil || deepFD.Cardinality() != protoreflect.Optional || deepFD.Kind() != protoreflect.MessageKind {
			t.Fatalf("%s attrs.deep = %v, want optional message", label, deepFD)
		}
		leafFD := deepFD.Message().Fields().ByName("leaf_unspecified")
		if leafFD == nil || leafFD.Cardinality() != protoreflect.Optional {
			t.Fatalf("%s attrs.deep.leaf_unspecified = %v, want optional", label, leafFD)
		}
	}

	assertDesc("LastUpdatedDescriptor", w.LastUpdatedDescriptor())
	assertDesc("UpdatedSchemaEvent.Descriptor", gotEvent.Descriptor)
}

type blockingCloseStream struct {
	lifecycleCtx  context.Context
	closeEntered  chan struct{}
	releaseClose  chan struct{}
	closeExited   chan struct{}
	closeErr      error
	result        appendResult
	lifecycleSeen atomic.Bool
	closeOnce     sync.Once
	exitOnce      sync.Once
}

func (s *blockingCloseStream) AppendRows(
	context.Context, [][]byte, ...managedwriter.AppendOption,
) (appendResult, error) {
	if s.result != nil {
		return s.result, nil
	}
	return fakeResult{}, nil
}

func (s *blockingCloseStream) Close() error {
	s.lifecycleSeen.Store(s.lifecycleCtx.Err() != nil)
	s.closeOnce.Do(func() { close(s.closeEntered) })
	<-s.releaseClose
	if s.closeExited != nil {
		s.exitOnce.Do(func() { close(s.closeExited) })
	}
	return s.closeErr
}

type stalledDrainerResult struct {
	ready          chan struct{}
	drainerEntered chan struct{}
	release        chan struct{}
	err            error
	calls          atomic.Int32
	enterOnce      sync.Once
}

func (r *stalledDrainerResult) Ready() <-chan struct{} {
	return r.ready
}

func (r *stalledDrainerResult) GetResult(ctx context.Context) (int64, error) {
	// First call comes from the caller's Append (respects caller timeout so
	// trackResult takes over). Subsequent call comes from the background
	// drainer in w.drainWG and stalls until release is closed.
	if r.calls.Add(1) == 1 {
		select {
		case <-r.ready:
			return 0, r.err
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
	r.enterOnce.Do(func() { close(r.drainerEntered) })
	<-r.release
	return 0, r.err
}

func (r *stalledDrainerResult) FullResponse(ctx context.Context) (*storagepb.AppendRowsResponse, error) {
	_, err := r.GetResult(ctx)
	return nil, err
}

func TestWriterCloseContext(t *testing.T) {
	t.Run("stalled_drainer_respects_deadline_and_cleans_up_without_leak", func(t *testing.T) {
		res := &stalledDrainerResult{
			ready:          make(chan struct{}),
			drainerEntered: make(chan struct{}),
			release:        make(chan struct{}),
			err:            context.Canceled,
		}
		var streamCtx context.Context
		st := &fakeStream{results: []appendResult{res}}
		w := &Writer{
			opts: WriterOptions{
				Project:             "p",
				Dataset:             "d",
				Table:               "t",
				MaxRequestBytes:     1000,
				MaxInflightRequests: 2,
			},
			lifetimeCtx: context.Background(),
			factory: func(ctx context.Context, _ ...managedwriter.WriterOption) (stream, error) {
				streamCtx = ctx
				return st, nil
			},
		}
		defer closeWriterBounded(t, w)
		releaseOnce := sync.OnceFunc(func() { close(res.release) })
		defer releaseOnce()

		// Time out the caller append so the writer hands ownership to an async
		// drainer blocked in w.drainWG.
		appendCtx, appendCancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer appendCancel()
		out := w.Append(appendCtx, [][]byte{{1}})
		if out.Err == nil {
			t.Fatal("expected caller append timeout")
		}
		if streamCtx == nil {
			t.Fatal("stream factory was not invoked")
		}
		awaitWriterSignalTimeout(t, res.drainerEntered, time.Second, "background drainer to enter GetResult")

		closeCtx, closeCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer closeCancel()
		start := time.Now()
		err := w.CloseContext(closeCtx)
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("CloseContext(100ms) = %v, want context.DeadlineExceeded", err)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("CloseContext(100ms) took %v, expected prompt return near 100ms", elapsed)
		}
		// Even after deadline expiry, stream lifecycle cancellation must have
		// fired synchronously before CloseContext returned.
		if streamCtx.Err() == nil {
			t.Fatal("stream lifecycle context was not canceled before CloseContext returned")
		}

		// Unblock the stalled drainer and join completion so no goroutines leak.
		releaseOnce()
		followUpDone := make(chan error, 1)
		go func() { followUpDone <- w.Close() }()
		if err := awaitWriterValue(t, followUpDone, "follow-up Close() after unblock"); err != nil {
			t.Fatalf("follow-up Close() after unblock = %v, want nil", err)
		}
	})

	t.Run("stalled_stream_close_respects_deadline_and_concurrent_waiter", func(t *testing.T) {
		releaseClose := make(chan struct{})
		releaseCloseOnce := sync.OnceFunc(func() { close(releaseClose) })
		closeEntered := make(chan struct{})
		var bcs *blockingCloseStream
		w := &Writer{
			opts:        WriterOptions{Project: "p", Dataset: "d", Table: "t", MaxRequestBytes: 1000},
			lifetimeCtx: context.Background(),
			factory: func(ctx context.Context, _ ...managedwriter.WriterOption) (stream, error) {
				bcs = &blockingCloseStream{
					lifecycleCtx: ctx,
					closeEntered: closeEntered,
					releaseClose: releaseClose,
				}
				return bcs, nil
			},
		}
		defer closeWriterBounded(t, w)
		defer releaseCloseOnce()

		if out := w.Append(context.Background(), [][]byte{{1}}); out.Err != nil {
			t.Fatalf("Append() = %v, want nil", out.Err)
		}

		closeCtx, closeCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer closeCancel()
		start := time.Now()
		err := w.CloseContext(closeCtx)
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("CloseContext(100ms) = %v, want context.DeadlineExceeded", err)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("CloseContext(100ms) took %v, expected prompt return near 100ms", elapsed)
		}
		awaitWriterSignalTimeout(t, closeEntered, time.Second, "stream.Close() start")
		if !bcs.lifecycleSeen.Load() {
			t.Fatal("stream lifecycle context was not canceled before stream.Close()")
		}

		// A concurrent/subsequent caller with an already-canceled context must
		// also return promptly without blocking.
		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := w.CloseContext(canceledCtx); !errors.Is(err, context.Canceled) {
			t.Fatalf("second CloseContext(canceled) = %v, want context.Canceled", err)
		}

		releaseCloseOnce()
		followUpDone := make(chan error, 1)
		go func() { followUpDone <- w.Close() }()
		if err := awaitWriterValue(t, followUpDone, "follow-up Close() after unblock"); err != nil {
			t.Fatalf("follow-up Close() after unblock = %v, want nil", err)
		}
	})

	t.Run("already_expired_context_still_cancels_stream_lifecycle", func(t *testing.T) {
		releaseClose := make(chan struct{})
		releaseCloseOnce := sync.OnceFunc(func() { close(releaseClose) })
		closeEntered := make(chan struct{})
		var streamCtx context.Context
		w := &Writer{
			opts:        WriterOptions{Project: "p", Dataset: "d", Table: "t", MaxRequestBytes: 1000},
			lifetimeCtx: context.Background(),
			factory: func(ctx context.Context, _ ...managedwriter.WriterOption) (stream, error) {
				streamCtx = ctx
				return &blockingCloseStream{
					lifecycleCtx: ctx,
					closeEntered: closeEntered,
					releaseClose: releaseClose,
				}, nil
			},
		}
		defer closeWriterBounded(t, w)
		defer releaseCloseOnce()

		if out := w.Append(context.Background(), [][]byte{{1}}); out.Err != nil {
			t.Fatalf("Append() = %v, want nil", out.Err)
		}

		expiredCtx, cancel := context.WithCancel(context.Background())
		cancel()
		err := w.CloseContext(expiredCtx)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("CloseContext(expired) = %v, want context.Canceled", err)
		}
		if streamCtx.Err() == nil {
			t.Fatal("stream lifecycle context was not canceled synchronously on expired CloseContext")
		}
		awaitWriterSignalTimeout(t, closeEntered, time.Second, "stream.Close() initiation on expired CloseContext")

		releaseCloseOnce()
		followUpDone := make(chan error, 1)
		go func() { followUpDone <- w.Close() }()
		if err := awaitWriterValue(t, followUpDone, "follow-up Close() after unblock"); err != nil {
			t.Fatalf("follow-up Close() = %v, want nil", err)
		}
	})

	t.Run("nil_context_and_normal_close_succeed", func(t *testing.T) {
		w1 := newTestWriter(&fakeStream{results: []appendResult{fakeResult{}}})
		if out := w1.Append(context.Background(), [][]byte{{1}}); out.Err != nil {
			t.Fatalf("w1.Append() = %v", out.Err)
		}
		//nolint:staticcheck // SA1012: intentionally exercising nil-context normalization.
		if err := w1.CloseContext(nil); err != nil {
			t.Fatalf("w1.CloseContext(nil) = %v, want nil", err)
		}

		w2 := newTestWriter(&fakeStream{results: []appendResult{fakeResult{}}})
		if out := w2.Append(context.Background(), [][]byte{{1}}); out.Err != nil {
			t.Fatalf("w2.Append() = %v", out.Err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := w2.CloseContext(ctx); err != nil {
			t.Fatalf("w2.CloseContext(5s) = %v, want nil", err)
		}
	})

	// Pin existing three-slot pool teardown (concurrent slot close and
	// deterministic slot error ordering); concurrent_close_waits_for_phase_one_cancellation
	// covers the phase-one cancelDone barrier.
	t.Run("multi_slot_concurrent_close_and_deterministic_error_joining", func(t *testing.T) {
		errSlot0 := errors.New("slot 0 close failed")
		errSlot2 := errors.New("slot 2 close failed")

		releaseSlots := [3]chan struct{}{
			make(chan struct{}),
			make(chan struct{}),
			make(chan struct{}),
		}
		var releaseOnce [3]sync.Once
		releaseSlot := func(idx int) {
			releaseOnce[idx].Do(func() {
				close(releaseSlots[idx])
			})
		}

		streams := make([]*blockingCloseStream, 3)
		var nextIdx atomic.Int32
		w := &Writer{
			opts: WriterOptions{
				Project:         "p",
				Dataset:         "d",
				Table:           "t",
				MaxRequestBytes: 1000,
				StreamPoolSize:  3,
			},
			lifetimeCtx: context.Background(),
			factory: func(ctx context.Context, _ ...managedwriter.WriterOption) (stream, error) {
				idx := int(nextIdx.Add(1) - 1)
				if idx >= len(streams) {
					return nil, fmt.Errorf("unexpected stream index %d", idx)
				}
				var closeErr error
				switch idx {
				case 0:
					closeErr = errSlot0
				case 2:
					closeErr = errSlot2
				}
				st := &blockingCloseStream{
					lifecycleCtx: ctx,
					closeEntered: make(chan struct{}),
					releaseClose: releaseSlots[idx],
					closeExited:  make(chan struct{}),
					closeErr:     closeErr,
				}
				streams[idx] = st
				return st, nil
			},
		}
		defer func() {
			closeCtx, cancel := context.WithTimeout(context.Background(), writerTestWaitTimeout)
			defer cancel()
			if err := w.CloseContext(closeCtx); errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("cleanup CloseContext() timed out: %v", err)
			}
		}()
		var (
			closePending    chan error
			followUpPending chan error
			secondPending   chan error
		)
		defer func() {
			deadline := time.Now().Add(writerTestWaitTimeout)
			if secondPending != nil {
				_, _ = drainWriterValueUntil(t, secondPending, deadline, "second follow-up Close()")
			}
			if followUpPending != nil {
				_, _ = drainWriterValueUntil(t, followUpPending, deadline, "follow-up Close()")
			}
			if closePending != nil {
				_, _ = drainWriterValueUntil(t, closePending, deadline, "CloseContext(200ms)")
			}
		}()
		defer func() {
			for i := range releaseSlots {
				releaseSlot(i)
			}
		}()

		// Three sequential appends rotate across all three slots, opening slots 0, 1, and 2.
		for i := range 3 {
			if out := w.Append(context.Background(), [][]byte{{byte(i + 1)}}); out.Err != nil {
				t.Fatalf("Append(%d) = %v, want nil", i, out.Err)
			}
		}
		if got := nextIdx.Load(); got != 3 {
			t.Fatalf("opened %d streams, want 3", got)
		}

		closeCtx, closeCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer closeCancel()
		start := time.Now()
		closeDone := make(chan error, 1)
		closePending = closeDone
		go func() {
			closeDone <- w.CloseContext(closeCtx)
		}()

		// Wait for ALL three slots to enter stream.Close() before releasing any
		// of them. A serial teardown in either order (0,1,2 or 2,1,0) deadlocks
		// at this barrier and fails.
		for idx, st := range streams {
			awaitWriterSignalTimeout(t, st.closeEntered, time.Second, fmt.Sprintf("slot %d stream.Close() concurrent entry", idx))
		}
		for idx, st := range streams {
			select {
			case <-st.closeExited:
				t.Fatalf("slot %d stream.Close() exited before its release gate opened", idx)
			default:
			}
			if !st.lifecycleSeen.Load() {
				t.Fatalf("slot %d lifecycle context was not canceled before stream.Close()", idx)
			}
		}

		// Release slots 1 and 2 while slot 0 stays blocked, proving healthy slots
		// complete concurrently while slot 0 remains stalled.
		releaseSlot(1)
		releaseSlot(2)
		for _, idx := range []int{1, 2} {
			awaitWriterSignalTimeout(t, streams[idx].closeExited, time.Second, fmt.Sprintf("slot %d stream.Close() completion while slot 0 blocked", idx))
		}

		closeTimer := time.NewTimer(2 * time.Second)
		defer closeTimer.Stop()
		var err error
		select {
		case v, ok := <-closeDone:
			if !ok {
				t.Fatal("CloseContext(200ms) channel closed without delivering an error")
			}
			err = v
		case <-closeTimer.C:
			t.Fatalf("timed out waiting for CloseContext(200ms) while slot 0 was blocked (closeCtx.Err()=%v)", closeCtx.Err())
		}
		closePending = nil
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("CloseContext(200ms) = %v, want context.DeadlineExceeded", err)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("CloseContext(200ms) took %v, expected prompt return near 200ms", elapsed)
		}

		// Unblock slot 0 and verify deterministic fixed slot error ordering
		// (slot 0 before slot 2, even though slot 2 returned before slot 0).
		releaseSlot(0)
		followUpDone := make(chan error, 1)
		followUpPending = followUpDone
		go func() {
			followUpDone <- w.Close()
		}()
		joinedErr := awaitWriterValueTimeout(t, followUpDone, 2*time.Second, "follow-up Close() after releasing slot 0")
		followUpPending = nil
		if !errors.Is(joinedErr, errSlot0) || !errors.Is(joinedErr, errSlot2) {
			t.Fatalf("follow-up Close() = %v, want both %v and %v", joinedErr, errSlot0, errSlot2)
		}
		wantJoined := errors.Join(errSlot0, errSlot2).Error()
		if joinedErr.Error() != wantJoined {
			t.Fatalf("follow-up Close() error order = %q, want %q", joinedErr.Error(), wantJoined)
		}
		secondDone := make(chan error, 1)
		secondPending = secondDone
		go func() {
			secondDone <- w.Close()
		}()
		again := awaitWriterValueTimeout(t, secondDone, 2*time.Second, "second follow-up Close()")
		secondPending = nil
		if again == nil || again.Error() != wantJoined {
			t.Fatalf("second follow-up Close() = %v, want %q", again, wantJoined)
		}
	})

	t.Run("concurrent_close_waits_for_phase_one_cancellation", func(t *testing.T) {
		releaseClose := make(chan struct{})
		releaseCloseOnce := sync.OnceFunc(func() { close(releaseClose) })
		closeEntered := make(chan struct{})
		var streamCtx context.Context
		w := &Writer{
			opts:        WriterOptions{Project: "p", Dataset: "d", Table: "t", MaxRequestBytes: 1000},
			lifetimeCtx: context.Background(),
			factory: func(ctx context.Context, _ ...managedwriter.WriterOption) (stream, error) {
				streamCtx = ctx
				return &blockingCloseStream{
					lifecycleCtx: ctx,
					closeEntered: closeEntered,
					releaseClose: releaseClose,
				}, nil
			},
		}
		defer closeWriterBounded(t, w)
		var err1Pending, err2Pending chan error
		defer func() {
			deadline := time.Now().Add(writerTestWaitTimeout)
			if err2Pending != nil {
				_, _ = drainWriterValueUntil(t, err2Pending, deadline, "second CloseContext")
			}
			if err1Pending != nil {
				_, _ = drainWriterValueUntil(t, err1Pending, deadline, "first CloseContext")
			}
		}()
		defer releaseCloseOnce()

		if out := w.Append(context.Background(), [][]byte{{1}}); out.Err != nil {
			t.Fatalf("Append() = %v, want nil", out.Err)
		}

		// Intercept phase-one cancellation at both slot closure (via slot.mu) and
		// generation createCancel to prove a concurrent canceled CloseContext
		// waits for all of phase one before returning.
		slot := w.slots[0]
		createCancelEntered := make(chan struct{})
		releaseCreateCancel := make(chan struct{})
		releaseCreateCancelOnce := sync.OnceFunc(func() { close(releaseCreateCancel) })
		defer releaseCreateCancelOnce()
		var createCancelOnce sync.Once
		slot.mu.Lock()
		unlockSlotOnce := sync.OnceFunc(func() { slot.mu.Unlock() })
		defer unlockSlotOnce()
		origCreateCancel := slot.ms.createCancel
		slot.ms.createCancel = func() {
			createCancelOnce.Do(func() { close(createCancelEntered) })
			<-releaseCreateCancel
			if origCreateCancel != nil {
				origCreateCancel()
			}
		}

		err1Ch := make(chan error, 1)
		err1Pending = err1Ch
		go func() {
			err1Ch <- w.CloseContext(context.Background())
		}()

		// Wait until the first caller has set w.closed and released w.mu, so it
		// is now paused inside phase one waiting for slot.mu.
		awaitCondition(t, "first CloseContext to mark writer closed", func() bool {
			w.mu.Lock()
			closed := w.closed
			w.mu.Unlock()
			return closed
		})

		canceledCtx, cancel := context.WithCancel(context.Background())
		cancel()
		err2Ch := make(chan error, 1)
		err2Pending = err2Ch
		go func() {
			err2Ch <- w.CloseContext(canceledCtx)
		}()

		// Second caller must NOT return while slot closure is blocked.
		holdTimer1 := time.NewTimer(30 * time.Millisecond)
		select {
		case err := <-err2Ch:
			holdTimer1.Stop()
			err2Pending = nil
			t.Fatalf("concurrent canceled CloseContext returned early (%v) before slot closure completed", err)
		case <-holdTimer1.C:
		}
		if streamCtx.Err() != nil {
			t.Fatal("stream lifecycle context canceled unexpectedly while slot.mu was held")
		}

		// Allow slot closure to proceed, pausing inside gen.createCancel().
		unlockSlotOnce()
		awaitWriterSignalTimeout(t, createCancelEntered, 2*time.Second, "first CloseContext to reach gen.createCancel")

		// Second caller must STILL not return before gen.createCancel finishes.
		holdTimer2 := time.NewTimer(30 * time.Millisecond)
		select {
		case err := <-err2Ch:
			holdTimer2.Stop()
			err2Pending = nil
			t.Fatalf("concurrent canceled CloseContext returned early (%v) before createCancel completed", err)
		case <-holdTimer2.C:
		}

		// Finish phase one; second caller must now return context.Canceled
		// without waiting for the blocked phase-two stream.Close().
		releaseCreateCancelOnce()
		err := awaitWriterValueTimeout(t, err2Ch, 2*time.Second, "concurrent canceled CloseContext after phase-one cancellation")
		err2Pending = nil
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("concurrent canceled CloseContext = %v, want context.Canceled", err)
		}

		if streamCtx.Err() == nil {
			t.Fatal("stream lifecycle context was not canceled before concurrent CloseContext returned")
		}
		slot.mu.Lock()
		slotClosed := slot.closed
		slot.mu.Unlock()
		if !slotClosed {
			t.Fatal("slot was not marked closed before concurrent CloseContext returned")
		}

		awaitWriterSignalTimeout(t, closeEntered, 2*time.Second, "stream.Close() start after phase-one cancellation")
		releaseCloseOnce()
		err = awaitWriterValueTimeout(t, err1Ch, 2*time.Second, "first CloseContext after unblocking stream.Close()")
		err1Pending = nil
		if err != nil {
			t.Fatalf("first CloseContext = %v, want nil", err)
		}
	})
}

type firstMsgMultiErr struct {
	errs []error
}

func (e firstMsgMultiErr) Error() string {
	if len(e.errs) == 0 || e.errs[0] == nil {
		return ""
	}
	return e.errs[0].Error()
}

func (e firstMsgMultiErr) Unwrap() []error { return e.errs }

type detachTextMultiErr struct {
	errs []error
}

func (e *detachTextMultiErr) Error() string { return errMsgWriterNotAttached }

func (e *detachTextMultiErr) Unwrap() []error { return e.errs }

type customIsErr struct {
	target error
	inner  error
}

func (e *customIsErr) Error() string { return "custom close error" }

func (e *customIsErr) Is(target error) bool { return target == e.target }

func (e *customIsErr) Unwrap() error { return e.inner }

type multiAndIsErr struct {
	errs []error
}

func (e *multiAndIsErr) Error() string { return "multi and is" }

func (e *multiAndIsErr) Unwrap() []error { return e.errs }

func (e *multiAndIsErr) Is(error) bool { return true }

type cyclicErr struct {
	next error
}

func (e *cyclicErr) Error() string { return errMsgWriterNotAttached }

func (e *cyclicErr) Unwrap() error { return e.next }

func TestNormalizeStreamCloseError(t *testing.T) {
	otherErr := errors.New("transport reset")
	detachErr := errors.New("writer not currently attached")
	emptyMulti := &detachTextMultiErr{}
	allNilMulti := &detachTextMultiErr{errs: []error{nil, nil}}
	cyclic := &cyclicErr{}
	cyclic.next = cyclic
	customEOF := &customIsErr{target: io.EOF, inner: errors.New("underlying detail")}
	customCanceled := &customIsErr{target: context.Canceled, inner: errors.New("underlying detail")}
	customMissOverEOF := &customIsErr{target: otherErr, inner: io.EOF}
	customEOFOverJoin := &customIsErr{target: io.EOF, inner: errors.Join(io.EOF, otherErr)}
	customMissOverJoin := &customIsErr{target: errors.New("unrelated"), inner: errors.Join(io.EOF, otherErr)}
	multiAndIs := &multiAndIsErr{errs: []error{io.EOF, otherErr}}

	for _, tc := range []struct {
		name    string
		in      error
		wantErr error
		bounded bool
	}{
		{name: "nil", in: nil, wantErr: nil},
		{name: "eof", in: io.EOF, wantErr: nil},
		{name: "wrapped_eof", in: fmt.Errorf("stream closed: %w", io.EOF), wantErr: nil},
		{name: "canceled", in: context.Canceled, wantErr: nil},
		{name: "custom_is_eof_with_inner", in: fmt.Errorf("wrap: %w", customEOF), wantErr: nil},
		{name: "custom_is_canceled_with_inner", in: fmt.Errorf("wrap: %w", customCanceled), wantErr: nil},
		{name: "custom_is_canceled", in: &customIsErr{target: context.Canceled}, wantErr: nil},
		{name: "custom_is_miss_over_expected_leaf_returns_nil", in: customMissOverEOF, wantErr: nil},
		{name: "custom_is_eof_over_join_returns_nil", in: customEOFOverJoin, wantErr: nil},
		{name: "wrapped_custom_is_eof_over_join_returns_nil", in: fmt.Errorf("close: %w", customEOFOverJoin), wantErr: nil},
		{name: "wrapped_custom_is_miss_over_join_preserves_other_error", in: fmt.Errorf("close: %w", customMissOverJoin), wantErr: otherErr},
		{name: "multi_and_custom_is_preserves_other_error", in: multiAndIs, wantErr: otherErr},
		{name: "simplex_already_detached", in: detachErr, wantErr: nil},
		{name: "wrapped_simplex_already_detached", in: fmt.Errorf("detach: %w", detachErr), wantErr: nil},
		{name: "multi_wrapped_simplex_already_detached", in: fmt.Errorf("outer: %w", fmt.Errorf("detach: %w", detachErr)), wantErr: nil},
		{name: "joined_wrapped_detach_with_nil", in: errors.Join(fmt.Errorf("detach: %w", detachErr), nil), wantErr: nil},
		{name: "joined_all_expected_sentinels", in: errors.Join(detachErr, io.EOF, context.Canceled), wantErr: nil},
		{name: "first_msg_multi_only_detach", in: firstMsgMultiErr{errs: []error{fmt.Errorf("detach: %w", detachErr)}}, wantErr: nil},
		{name: "first_msg_multi_detach_with_nil", in: firstMsgMultiErr{errs: []error{detachErr, nil}}, wantErr: nil},
		{name: "first_msg_multi_with_other_error_preserved", in: firstMsgMultiErr{errs: []error{detachErr, otherErr}}, wantErr: otherErr},
		{name: "wrapped_first_msg_multi_with_other_error_preserved", in: fmt.Errorf("%w", firstMsgMultiErr{errs: []error{detachErr, otherErr}}), wantErr: otherErr},
		{name: "multi_wrap_fmt_with_other_error_preserved", in: fmt.Errorf("wrap: %w: %w", detachErr, otherErr), wantErr: otherErr},
		{name: "joined_detach_with_other_error_preserved", in: errors.Join(detachErr, otherErr), wantErr: otherErr},
		{name: "joined_detach_eof_with_other_error_preserved", in: errors.Join(detachErr, io.EOF, otherErr), wantErr: otherErr},
		{name: "joined_detach_canceled_with_other_error_preserved", in: errors.Join(detachErr, context.Canceled, otherErr), wantErr: otherErr},
		{name: "wrapped_joined_detach_with_other_error_preserved", in: fmt.Errorf("close: %w", errors.Join(detachErr, otherErr)), wantErr: otherErr},
		{name: "wrapped_joined_eof_with_other_error_preserved", in: fmt.Errorf("close: %w", errors.Join(io.EOF, otherErr)), wantErr: otherErr},
		{name: "empty_multi_with_detach_msg_preserved", in: emptyMulti, wantErr: emptyMulti},
		{name: "all_nil_multi_with_detach_msg_preserved", in: allNilMulti, wantErr: allNilMulti},
		{name: "cyclic_detach_msg_preserved", in: cyclic, wantErr: cyclic, bounded: true},
		{name: "substring_detach_without_exact_match_preserved", in: fmt.Errorf("prefix: writer not currently attached: %w", otherErr), wantErr: otherErr},
		{name: "unexpected_error_preserved", in: otherErr, wantErr: otherErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got error
			if tc.bounded {
				done := make(chan error, 1)
				go func() {
					done <- normalizeStreamCloseError(tc.in)
				}()
				got = awaitWriterValueTimeout(t, done, 2*time.Second, fmt.Sprintf("normalizeStreamCloseError(%v)", tc.in))
			} else {
				got = normalizeStreamCloseError(tc.in)
			}
			if !errors.Is(got, tc.wantErr) {
				t.Fatalf("normalizeStreamCloseError(%v) = %v, want %v", tc.in, got, tc.wantErr)
			}
			if tc.wantErr == nil && got != nil {
				t.Fatalf("normalizeStreamCloseError(%v) = %v, want nil", tc.in, got)
			}
		})
	}
}

type readyCountingResult struct {
	*controlledResult
	readyCalls atomic.Int32
}

func newReadyCountingResult() *readyCountingResult {
	return &readyCountingResult{controlledResult: newControlledResult()}
}

func (r *readyCountingResult) Ready() <-chan struct{} {
	r.readyCalls.Add(1)
	return r.controlledResult.Ready()
}

type recordingWaitObserver struct {
	fakeObserver
	waitDurations []time.Duration
}

func (o *recordingWaitObserver) RecordAppendResultWait(_ context.Context, d time.Duration) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.waits++
	o.waitDurations = append(o.waitDurations, d)
}

func (o *recordingWaitObserver) durations() []time.Duration {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]time.Duration(nil), o.waitDurations...)
}

func countWriterAppendGoroutines() (total int, appendStacks []string) {
	buf := make([]byte, 64*1024)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, len(buf)*2)
	}
	for _, block := range strings.Split(string(buf), "\n\n") {
		if strings.Contains(block, "(*Writer).Append") {
			total++
			appendStacks = append(appendStacks, block)
		}
	}
	return total, appendStacks
}

func TestWriterAppend_StalledSlotDoesNotBlockHealthySiblings(t *testing.T) {
	t.Run("multi_subrequest_batch_bypasses_stalled_slot0_and_drains_healthy_siblings", func(t *testing.T) {
		const poolSize = 4
		var (
			slotIdx         atomic.Int32
			armStall        atomic.Bool
			stalledOnce     sync.Once
			slot0Dispatched = make(chan struct{})
			stalledRes      = newControlledResult()
			healthyCalls    [poolSize]atomic.Int32
			totalHealthy    atomic.Int32
			healthyWG       sync.WaitGroup
		)
		releaseStalled := sync.OnceFunc(func() { stalledRes.complete(nil) })

		w := NewWriter(context.Background(), nil, WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "t",
			MaxRequestBytes:     200, // one 100-byte row per sub-request
			MaxInflightRequests: 1,
			MaxInflightBytes:    64 * 1024,
			StreamPoolSize:      poolSize,
		})
		w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			idx := int(slotIdx.Add(1) - 1)
			return &funcStream{
				appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
					if idx == 0 && armStall.Load() {
						stalledOnce.Do(func() { close(slot0Dispatched) })
						return stalledRes, nil
					}
					if armStall.Load() {
						if idx < len(healthyCalls) {
							healthyCalls[idx].Add(1)
						}
						res := newControlledResult()
						healthyWG.Add(1)
						go func() {
							defer healthyWG.Done()
							time.Sleep(time.Millisecond)
							res.complete(nil)
							totalHealthy.Add(1)
						}()
						return res, nil
					}
					return fakeResult{}, nil
				},
			}, nil
		}
		defer func() {
			drainWriterWaitGroup(t, &healthyWG, "healthy sibling completion goroutines")
		}()
		defer closeWriterBounded(t, w)
		var appendPending chan AppendOutcome
		defer func() {
			if appendPending != nil {
				_, _ = drainWriterValue(t, appendPending, "stalled-slot multi-subrequest Append")
			}
		}()
		defer releaseStalled()

		// Warm up all 4 slots before arming the slot-0 stall.
		row := make([]byte, 100)
		for i := range poolSize {
			if out := w.Append(context.Background(), [][]byte{row}); out.Err != nil || out.AcknowledgedRows != 1 {
				t.Fatalf("warmup append %d = %+v, want 1 acked row", i, out)
			}
		}
		if got := slotIdx.Load(); got != poolSize {
			t.Fatalf("opened %d streams during warmup, want %d", got, poolSize)
		}

		// Arm slot 0 stall and start a 12-subrequest batch beginning on slot 0.
		armStall.Store(true)
		w.nextSlot.Store(0)
		const totalSubReqs = 12
		rows := make([][]byte, totalSubReqs)
		for i := range rows {
			rows[i] = row
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		appendDone := make(chan AppendOutcome, 1)
		appendPending = appendDone
		go func() {
			appendDone <- w.Append(ctx, rows)
		}()

		awaitWriterSignalTimeout(t, slot0Dispatched, time.Second, "slot 0 stalled sub-request dispatch")

		// All 11 healthy sub-requests must complete across slots 1..3 while slot 0
		// remains stalled and unacknowledged.
		wantHealthy := int32(totalSubReqs - 1)
		deadline := time.Now().Add(time.Second)
		for {
			if totalHealthy.Load() >= wantHealthy {
				allHealthyDrained := true
				w.mu.Lock()
				slots := w.slots
				w.mu.Unlock()
				for i := 1; i < poolSize; i++ {
					if slots[i].pending.Load() != 0 {
						allHealthyDrained = false
						break
					}
				}
				if allHealthyDrained {
					break
				}
			}
			if time.Now().After(deadline) {
				beforeTotal := totalHealthy.Load()
				s1, s2, s3 := healthyCalls[1].Load(), healthyCalls[2].Load(), healthyCalls[3].Load()
				t.Fatalf("stalled slot 0 blocked healthy siblings: completed=%d/%d (slot1=%d slot2=%d slot3=%d)",
					beforeTotal, wantHealthy, s1, s2, s3)
			}
			time.Sleep(time.Millisecond)
		}

		for i := 1; i < poolSize; i++ {
			if got := healthyCalls[i].Load(); got == 0 {
				t.Errorf("healthy slot %d received 0 dispatches, want > 0", i)
			}
		}

		releaseStalled()
		out := awaitWriterValueTimeout(t, appendDone, 2*time.Second, "Append after releasing stalled slot 0")
		appendPending = nil
		if out.Err != nil || out.AcknowledgedRows != totalSubReqs || len(out.AckedRanges) != totalSubReqs {
			t.Fatalf("Append outcome = %+v, want %d acked rows across %d ranges", out, totalSubReqs, totalSubReqs)
		}
		if got := slotIdx.Load(); got != poolSize {
			t.Fatalf("opened %d streams total, want %d", got, poolSize)
		}
	})

	t.Run("concurrent_sibling_batches_sustain_throughput_while_slot0_stalled", func(t *testing.T) {
		const poolSize = 4
		obs := &fakeObserver{}
		var (
			slotIdx         atomic.Int32
			armStall        atomic.Bool
			stalledOnce     sync.Once
			slot0Dispatched = make(chan struct{})
			stalledRes      = newControlledResult()
			healthyCalls    [poolSize]atomic.Int32
			healthyWG       sync.WaitGroup
		)
		releaseStalled := sync.OnceFunc(func() { stalledRes.complete(nil) })

		w := NewWriter(context.Background(), nil, WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "t",
			MaxRequestBytes:     200,
			MaxInflightRequests: 1,
			MaxInflightBytes:    64 * 1024,
			StreamPoolSize:      poolSize,
			Observer:            obs,
		})
		w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			idx := int(slotIdx.Add(1) - 1)
			return &funcStream{
				appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
					if idx == 0 && armStall.Load() {
						stalledOnce.Do(func() { close(slot0Dispatched) })
						return stalledRes, nil
					}
					if armStall.Load() {
						if idx < len(healthyCalls) {
							healthyCalls[idx].Add(1)
						}
						res := newControlledResult()
						healthyWG.Add(1)
						go func() {
							defer healthyWG.Done()
							time.Sleep(time.Millisecond)
							res.complete(nil)
						}()
						return res, nil
					}
					return fakeResult{}, nil
				},
			}, nil
		}
		defer func() {
			drainWriterWaitGroup(t, &healthyWG, "healthy sibling completion goroutines")
		}()
		defer closeWriterBounded(t, w)
		var mixedPending chan AppendOutcome
		defer func() {
			if mixedPending != nil {
				_, _ = drainWriterValue(t, mixedPending, "mixed caller Append")
			}
		}()
		callerCtx, cancelCallers := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		wgDone := false
		defer func() {
			cancelCallers()
			if !wgDone {
				drainWriterWaitGroup(t, &wg, "concurrent sibling batch callers")
			}
		}()
		defer releaseStalled()

		row := make([]byte, 100)
		for i := range poolSize {
			if out := w.Append(context.Background(), [][]byte{row}); out.Err != nil || out.AcknowledgedRows != 1 {
				t.Fatalf("warmup append %d = %+v, want 1 acked row", i, out)
			}
		}

		armStall.Store(true)
		w.nextSlot.Store(0)

		// Mixed caller sends 6 sub-requests; sub-request 0 stalls on slot 0 while
		// sub-requests 1..5 must drain promptly from slots 1..3 so sibling callers
		// never time out waiting on healthy slots.
		mixedRows := [][]byte{row, row, row, row, row, row}
		// Budget strictly exceeds slot0Dispatched (1s) + sibling WaitGroup (10s) +
		// mixedDone drain (2s) so slow sibling batches cannot expire mixedCtx
		// before releaseStalled().
		mixedCtx, cancelMixed := context.WithTimeout(context.Background(), 20*time.Second)
		// Release the stalled slot 0 result before canceling mixedCtx so
		// failure-path teardown does not retire slot 0 while siblings run.
		defer func() {
			releaseStalled()
			cancelMixed()
		}()
		mixedDone := make(chan AppendOutcome, 1)
		mixedPending = mixedDone
		go func() {
			mixedDone <- w.Append(mixedCtx, mixedRows)
		}()

		awaitWriterSignalTimeout(t, slot0Dispatched, time.Second, "slot 0 stalled sub-request dispatch")

		const (
			numCallers       = 3
			batchesPerCaller = 10
		)
		var (
			succeeded atomic.Int32
			failures  atomic.Int32
		)
		twoRows := [][]byte{row, row}
		for range numCallers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range batchesPerCaller {
					if callerCtx.Err() != nil {
						return
					}
					cctx, ccancel := context.WithTimeout(callerCtx, 500*time.Millisecond)
					out := w.Append(cctx, twoRows)
					ccancel()
					if out.Err == nil && out.AcknowledgedRows == 2 {
						succeeded.Add(1)
					} else {
						failures.Add(1)
					}
				}
			}()
		}
		awaitWriterWaitGroupTimeout(t, &wg, 10*time.Second, "concurrent sibling batch callers")
		wgDone = true

		releaseStalled()
		out := awaitWriterValueTimeout(t, mixedDone, 2*time.Second, "mixed caller after releasing stalled slot 0")
		mixedPending = nil
		if out.Err != nil || out.AcknowledgedRows != len(mixedRows) {
			t.Fatalf("mixed caller outcome = %+v, want %d acked rows", out, len(mixedRows))
		}

		if got, want := succeeded.Load(), int32(numCallers*batchesPerCaller); got != want || failures.Load() != 0 {
			t.Fatalf("concurrent sibling batches succeeded=%d/%d failures=%d (healthy slot calls: %d, %d, %d)",
				got, want, failures.Load(),
				healthyCalls[1].Load(), healthyCalls[2].Load(), healthyCalls[3].Load())
		}
		if _, _, _, _, retirements := obs.snapshot(); retirements != 0 {
			t.Fatalf("stream retirements = %d, want 0", retirements)
		}
		if got := slotIdx.Load(); got != poolSize {
			t.Fatalf("opened %d streams total, want %d", got, poolSize)
		}
	})

	t.Run("multiplexed_wait_over_eight_inflight_uses_ready_first", func(t *testing.T) {
		const (
			poolSize     = 4
			maxInflight  = 3 // 12 total concurrent in-flight slots (> 8 fast-path cap)
			totalSubReqs = 15
		)
		var (
			slotIdx         atomic.Int32
			armStall        atomic.Bool
			slot0Calls      atomic.Int32
			slot0Dispatched = make(chan struct{})
			stalledRes      = newControlledResult()
			healthyDone     atomic.Int32
			healthyWG       sync.WaitGroup
		)
		releaseStalled := sync.OnceFunc(func() { stalledRes.complete(nil) })

		w := NewWriter(context.Background(), nil, WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "t",
			MaxRequestBytes:     200,
			MaxInflightRequests: maxInflight,
			MaxInflightBytes:    64 * 1024,
			StreamPoolSize:      poolSize,
		})
		w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			idx := int(slotIdx.Add(1) - 1)
			return &funcStream{
				appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
					if idx == 0 && armStall.Load() && slot0Calls.Add(1) == 1 {
						close(slot0Dispatched)
						return stalledRes, nil
					}
					if armStall.Load() {
						res := newControlledResult()
						healthyWG.Add(1)
						go func() {
							defer healthyWG.Done()
							time.Sleep(2 * time.Millisecond)
							res.complete(nil)
							healthyDone.Add(1)
						}()
						return res, nil
					}
					return fakeResult{}, nil
				},
			}, nil
		}
		defer func() {
			drainWriterWaitGroup(t, &healthyWG, "healthy sibling completion goroutines")
		}()
		defer closeWriterBounded(t, w)
		var appendPending chan AppendOutcome
		defer func() {
			if appendPending != nil {
				_, _ = drainWriterValue(t, appendPending, "multiplexed-wait Append")
			}
		}()
		defer releaseStalled()

		row := make([]byte, 100)
		for i := range poolSize {
			if out := w.Append(context.Background(), [][]byte{row}); out.Err != nil || out.AcknowledgedRows != 1 {
				t.Fatalf("warmup append %d = %+v", i, out)
			}
		}

		armStall.Store(true)
		w.nextSlot.Store(0)
		rows := make([][]byte, totalSubReqs)
		for i := range rows {
			rows[i] = row
		}

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		appendDone := make(chan AppendOutcome, 1)
		appendPending = appendDone
		go func() {
			appendDone <- w.Append(ctx, rows)
		}()

		awaitWriterSignalTimeout(t, slot0Dispatched, time.Second, "slot 0 stalled sub-request dispatch")

		wantHealthy := int32(totalSubReqs - 1)
		deadline := time.Now().Add(time.Second)
		for healthyDone.Load() < wantHealthy {
			if time.Now().After(deadline) {
				beforeDone := healthyDone.Load()
				t.Fatalf("healthy sub-requests completed = %d/%d while slot 0 stalled (>8 inflight)",
					beforeDone, wantHealthy)
			}
			time.Sleep(time.Millisecond)
		}

		releaseStalled()
		out := awaitWriterValueTimeout(t, appendDone, 2*time.Second, "Append after releasing stalled slot 0")
		appendPending = nil
		if out.Err != nil || out.AcknowledgedRows != totalSubReqs {
			t.Fatalf("Append outcome = %+v, want %d acked rows", out, totalSubReqs)
		}
		if got := slotIdx.Load(); got != poolSize {
			t.Fatalf("factory calls = %d, want %d (must not recreate healthy or stalled slots)", got, poolSize)
		}
	})

	t.Run("multiplexed_wait_respects_context_cancellation_and_preserves_ready_sibling", func(t *testing.T) {
		stalled0 := newReadyCountingResult()
		fast1 := newReadyCountingResult()
		stalled2 := newReadyCountingResult()
		releaseAll := sync.OnceFunc(func() {
			stalled0.complete(nil)
			fast1.complete(nil)
			stalled2.complete(nil)
		})

		s := &scriptedStream{results: []appendResult{stalled0, fast1, stalled2}}
		w := NewWriter(context.Background(), nil, WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "t",
			MaxRequestBytes:     200,
			MaxInflightRequests: 4,
			StreamPoolSize:      1,
		})
		w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			return s, nil
		}
		defer closeWriterBounded(t, w)
		var donePending chan AppendOutcome
		defer func() {
			if donePending != nil {
				_, _ = drainWriterValue(t, donePending, "multiplexed wait Append outcome")
			}
		}()
		defer releaseAll()

		row := make([]byte, 100)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		done := make(chan AppendOutcome, 1)
		donePending = done
		go func() {
			done <- w.Append(ctx, [][]byte{row, row, row})
		}()

		// Wait until all 3 sub-requests are in flight and polled.
		deadline := time.Now().Add(time.Second)
		for stalled2.readyCalls.Load() < 3 {
			if time.Now().After(deadline) {
				t.Fatalf("sub-request 2 Ready() calls = %d, want >= 3", stalled2.readyCalls.Load())
			}
			time.Sleep(time.Millisecond)
		}

		// Complete middle sibling first; it must be harvested before cancellation.
		fast1.complete(nil)
		fast1.waitForCalls(t, 1)

		// Cancel ctx while stalled0 and stalled2 remain unready.
		cancel()
		out := awaitWriterValueTimeout(t, done, time.Second, "Append on context cancellation")
		donePending = nil
		if !errors.Is(out.Err, context.Canceled) {
			t.Fatalf("out.Err = %v, want context.Canceled", out.Err)
		}
		if out.Verdict.Class != Uncertain {
			t.Fatalf("out.Verdict = %+v, want Uncertain", out.Verdict)
		}
		if out.AcknowledgedRows != 1 || !out.IsAcked(1) || out.IsAcked(0) || out.IsAcked(2) {
			t.Fatalf("acked = %d ranges=%v, want only row 1 acked", out.AcknowledgedRows, out.AckedRanges)
		}

		releaseAll()
		closeCtx, cancelClose := context.WithTimeout(context.Background(), writerTestWaitTimeout)
		defer cancelClose()
		if err := w.CloseContext(closeCtx); err != nil {
			t.Fatalf("Writer.CloseContext() = %v", err)
		}
	})

	t.Run("poll_ready_preserves_append_result_wait_and_aimd_latency_under_stall", func(t *testing.T) {
		bp := NewBackpressureController(BackpressureOptions{
			MinRequestBytes:     256,
			MaxRequestBytes:     256,
			MinInflightRequests: 1,
			MaxInflightRequests: 4,
			DecreaseFactor:      0.5,
			RecoveryInterval:    time.Minute,
			LatencyThreshold:    100 * time.Millisecond,
		})
		obs := &recordingWaitObserver{}
		var calls atomic.Int32
		s := &funcStream{
			appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
				if calls.Add(1) == 1 {
					return newDelayedAppendResult(180*time.Millisecond, status.Error(codes.Internal, "slow internal error")), nil
				}
				return newDelayedAppendResult(10*time.Millisecond, nil), nil
			},
		}
		w := NewWriter(context.Background(), nil, WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "otel_spans",
			Signal:              "spans",
			MaxRequestBytes:     256,
			MaxInflightRequests: 4,
			Observer:            obs,
			Backpressure:        bp,
		})
		w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			return s, nil
		}
		defer closeWriterBounded(t, w)

		row := make([]byte, 200)
		out := w.Append(context.Background(), [][]byte{row, row})
		if out.AcknowledgedRows != 1 {
			t.Fatalf("AcknowledgedRows = %d, want 1", out.AcknowledgedRows)
		}
		if got := bp.EffectiveInflightRequests(); got != 4 {
			t.Fatalf("EffectiveInflightRequests() = %d, want 4 (fast sibling must not trigger AIMD latency step-down)", got)
		}
		waits := obs.durations()
		if len(waits) != 2 {
			t.Fatalf("recorded %d append_result_wait samples, want 2", len(waits))
		}
		// Fast sibling finishes at ~10ms and must be recorded well below the 100ms
		// latency threshold rather than inflated by the 180ms slow sibling.
		minWait := min(waits[0], waits[1])
		if minWait >= 100*time.Millisecond {
			t.Fatalf("fast sibling append_result_wait = %v (all=%v), want < 100ms", minWait, waits)
		}
	})
}

func TestWriterAppend_ZeroWatcherGoroutines(t *testing.T) {
	const numSubReqs = 16
	results := make([]*readyCountingResult, numSubReqs)
	for i := range results {
		results[i] = newReadyCountingResult()
	}
	releaseAll := sync.OnceFunc(func() {
		for i := numSubReqs - 1; i >= 0; i-- {
			results[i].complete(nil)
		}
	})

	var calls atomic.Int32
	w := NewWriter(context.Background(), nil, WriterOptions{
		Project:             "p",
		Dataset:             "d",
		Table:               "t",
		MaxRequestBytes:     200,
		MaxInflightRequests: numSubReqs,
		MaxInflightBytes:    64 * 1024,
		StreamPoolSize:      1,
	})
	w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
		return &funcStream{
			appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
				n := calls.Add(1)
				if n == 1 {
					return fakeResult{}, nil // warmup
				}
				return results[n-2], nil
			},
		}, nil
	}
	defer closeWriterBounded(t, w)
	var appendPending chan AppendOutcome
	defer func() {
		if appendPending != nil {
			_, _ = drainWriterValue(t, appendPending, "zero-watcher Append outcome")
		}
	}()
	defer releaseAll()

	row := make([]byte, 100)
	if out := w.Append(context.Background(), [][]byte{row}); out.Err != nil || out.AcknowledgedRows != 1 {
		t.Fatalf("warmup append = %+v", out)
	}

	rows := make([][]byte, numSubReqs)
	for i := range rows {
		rows[i] = row
	}
	appendDone := make(chan AppendOutcome, 1)
	appendPending = appendDone
	go func() {
		appendDone <- w.Append(context.Background(), rows)
	}()

	// Wait until all 16 unready sub-requests have been dispatched and entered the
	// drain/wait phase.
	deadline := time.Now().Add(2 * time.Second)
	for results[numSubReqs-1].readyCalls.Load() < 3 {
		if time.Now().After(deadline) {
			t.Fatalf("last sub-request Ready() calls = %d, want >= 3", results[numSubReqs-1].readyCalls.Load())
		}
		time.Sleep(time.Millisecond)
	}

	gotGoroutines, stacks := countWriterAppendGoroutines()
	releaseAll()

	out := awaitWriterValueTimeout(t, appendDone, 2*time.Second, "Append after releasing all results")
	appendPending = nil
	if out.Err != nil || out.AcknowledgedRows != numSubReqs {
		t.Fatalf("Append outcome = %+v, want %d acked rows", out, numSubReqs)
	}

	// Only the single goroutine executing Writer.Append may be present; zero
	// per-subrequest readiness watcher goroutines are permitted.
	if gotGoroutines != 1 {
		t.Fatalf("found %d goroutines in (*Writer).Append (want 1 caller + 0 watchers):\n%s",
			gotGoroutines, strings.Join(stacks, "\n---\n"))
	}
}

func TestWriterAppend_CachedDescriptorSize(t *testing.T) {
	makeFields := func(start, count int32) []*descriptorpb.FieldDescriptorProto {
		fields := make([]*descriptorpb.FieldDescriptorProto, 0, count)
		for i := start; i < start+count; i++ {
			fields = append(fields, &descriptorpb.FieldDescriptorProto{
				Name:   proto.String(fmt.Sprintf("attribute_field_%03d", i)),
				Number: proto.Int32(i),
				Type:   descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
				Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
			})
		}
		return fields
	}

	desc := &descriptorpb.DescriptorProto{
		Name:  proto.String("SpanRow"),
		Field: makeFields(1, 10),
	}
	initialDescSize := proto.Size(desc)

	var requests [][]int
	s := &funcStream{
		appendFn: func(_ context.Context, rows [][]byte) (appendResult, error) {
			sizes := make([]int, len(rows))
			for i, r := range rows {
				sizes[i] = len(r)
			}
			requests = append(requests, sizes)
			return fakeResult{}, nil
		},
	}

	opts := WriterOptions{
		Project:             "p",
		Dataset:             "d",
		Table:               "otel_spans",
		TraceID:             "otel-bigqueryexporter",
		Descriptor:          desc,
		MaxInflightRequests: 4,
		MaxInflightBytes:    64 * 1024,
	}

	origSizeFn := descriptorProtoSize
	var sizeCalls atomic.Int64
	descriptorProtoSize = func(d *descriptorpb.DescriptorProto) int {
		sizeCalls.Add(1)
		return origSizeFn(d)
	}
	t.Cleanup(func() { descriptorProtoSize = origSizeFn })

	w := NewWriter(context.Background(), nil, opts)
	if got := sizeCalls.Load(); got != 1 {
		t.Fatalf("descriptorProtoSize calls during NewWriter = %d, want 1", got)
	}
	w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
		return s, nil
	}
	defer closeWriterBounded(t, w)

	wantEnvelope := requestEnvelopeOverheadBytes +
		initialDescSize + 16 +
		len(opts.TableRef()) + len("/streams/_default") + 8 +
		len(opts.TraceID) + 8
	if got := w.envelopeOverheadBytes(); got != wantEnvelope {
		t.Fatalf("initial envelopeOverheadBytes() = %d, want %d", got, wantEnvelope)
	}

	// Mutating the caller's DescriptorProto after NewWriter must not change the
	// cached wire size used by envelopeOverheadBytes or Append splitting.
	desc.Field = append(desc.Field, makeFields(11, 40)...)
	if proto.Size(desc) <= initialDescSize+500 {
		t.Fatalf("mutated proto.Size(desc) = %d, want > %d", proto.Size(desc), initialDescSize+500)
	}
	if got := w.envelopeOverheadBytes(); got != wantEnvelope {
		t.Fatalf("envelopeOverheadBytes() after descriptor mutation = %d, want cached %d", got, wantEnvelope)
	}

	// Budget fits cached envelope + two 80-byte rows (164 wire bytes) in a single
	// sub-request, but would overflow if proto.Size were recomputed on Append.
	w.opts.MaxRequestBytes = wantEnvelope + 200
	row := make([]byte, 80)
	for range 5 {
		out := w.Append(context.Background(), [][]byte{row, row})
		if out.Err != nil || out.AcknowledgedRows != 2 {
			t.Fatalf("Append outcome = %+v, want 2 acked rows", out)
		}
	}
	if len(requests) != 5 {
		t.Fatalf("sub-request count = %d, want 5 (1 per Append using cached descriptor size)", len(requests))
	}
	if got := sizeCalls.Load(); got != 1 {
		t.Fatalf("descriptorProtoSize calls after 5 Appends = %d, want 1 (0 per-append proto.Size calls)", got)
	}

	// envelopeOverheadBytes must not allocate on the hot path.
	if allocs := testing.AllocsPerRun(100, func() { _ = w.envelopeOverheadBytes() }); allocs != 0 {
		t.Fatalf("envelopeOverheadBytes() allocs/run = %.1f, want 0", allocs)
	}

	// Nil descriptor omits descriptor overhead cleanly and does not call proto.Size.
	wNil := NewWriter(context.Background(), nil, WriterOptions{
		Project: "p",
		Dataset: "d",
		Table:   "otel_spans",
		TraceID: "otel-bigqueryexporter",
	})
	defer closeWriterBounded(t, wNil)
	wantNilEnvelope := requestEnvelopeOverheadBytes +
		len(wNil.opts.TableRef()) + len("/streams/_default") + 8 +
		len(wNil.opts.TraceID) + 8
	if got := wNil.envelopeOverheadBytes(); got != wantNilEnvelope {
		t.Fatalf("nil-descriptor envelopeOverheadBytes() = %d, want %d", got, wantNilEnvelope)
	}
	if got := sizeCalls.Load(); got != 1 {
		t.Fatalf("descriptorProtoSize calls after nil-descriptor NewWriter = %d, want 1", got)
	}

	// Bare struct-literal Writer (bypassing NewWriter in internal tests) still
	// computes exact descriptor overhead via the fallback path.
	desc2 := &descriptorpb.DescriptorProto{
		Name:  proto.String("FallbackRow"),
		Field: makeFields(1, 5),
	}
	wBare := &Writer{
		opts: WriterOptions{
			Project:    "p",
			Dataset:    "d",
			Table:      "otel_spans",
			TraceID:    "t",
			Descriptor: desc2,
		},
	}
	wantBare := requestEnvelopeOverheadBytes +
		proto.Size(desc2) + 16 +
		len(wBare.opts.TableRef()) + len("/streams/_default") + 8 +
		len(wBare.opts.TraceID) + 8
	if got := wBare.envelopeOverheadBytes(); got != wantBare {
		t.Fatalf("bare-struct envelopeOverheadBytes() = %d, want %d", got, wantBare)
	}
}

// --- stream recreation governor ---

// recreateClock is a virtual clock for the stream recreation tests. Time moves
// only when a test advances it, so an outage of many minutes runs in
// milliseconds without a single real sleep.
type recreateClock struct {
	mu  sync.Mutex
	now time.Time
}

func newRecreateClock() *recreateClock {
	return &recreateClock{now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
}

func (c *recreateClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *recreateClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// outageFactory opens streams whose appends all fail with appendErr, or fails
// stream creation itself with createErr, and records the virtual time of
// every creation that reached it. When next is set, the next append on any
// stream returns it instead, once.
type outageFactory struct {
	clock *recreateClock

	mu        sync.Mutex
	appendErr error
	createErr error
	next      appendResult
	created   []time.Time
}

func (f *outageFactory) create(context.Context, ...managedwriter.WriterOption) (stream, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.created = append(f.created, f.clock.Now())
	if f.createErr != nil {
		return nil, f.createErr
	}
	return &funcStream{appendFn: func(context.Context, [][]byte) (appendResult, error) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r := f.next; r != nil {
			f.next = nil
			return r, nil
		}
		return fakeResult{err: f.appendErr}, nil
	}}, nil
}

func (f *outageFactory) setAppendErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.appendErr = err
}

func (f *outageFactory) setCreateErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.createErr = err
}

func (f *outageFactory) setNext(r appendResult) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.next = r
}

func (f *outageFactory) creations() []time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]time.Time(nil), f.created...)
}

func newOutageWriter(clock *recreateClock, f *outageFactory, horizon time.Duration) *Writer {
	return &Writer{
		opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "t",
			MaxRequestBytes:     1000,
			MaxInflightRequests: 1,
			Now:                 clock.Now,
			RetryHorizon:        horizon,
		},
		factory: f.create,
	}
}

func tableNotFoundErr(t *testing.T) error {
	t.Helper()
	return mustStatusWithStorageError(t, codes.NotFound, "table missing", storagepb.StorageError_TABLE_NOT_FOUND)
}

type outageCase struct {
	err   error
	label string
}

// sustainedOutageErrors are the failures a table outage produces: the table
// is gone, or it is back with a schema the stream's descriptor does not
// match. Each keeps earning stream recreations for the whole retry horizon.
func sustainedOutageErrors(t *testing.T) map[string]outageCase {
	t.Helper()
	return map[string]outageCase{
		"table not found": {tableNotFoundErr(t), LabelInvalidStream},
		"not found":       {status.Error(codes.NotFound, "not found"), LabelInvalidStream},
		"schema mismatch extra fields": {
			mustStatusWithStorageError(t, codes.InvalidArgument, "extra fields present", storagepb.StorageError_SCHEMA_MISMATCH_EXTRA_FIELDS),
			LabelSchemaMismatch,
		},
	}
}

// exporterDefaultRetryHorizon is the horizon the exporter derives from its
// default retry settings: the 900s budget less the longest jittered retry
// wait (30s max interval scaled by 1.5) and two 5s attempt timeouts.
const exporterDefaultRetryHorizon = 845 * time.Second

// isRecreateRefusal reports a batch the cooldown sent back to exporterhelper
// before it reached stream creation.
func isRecreateRefusal(v Verdict) bool {
	return v.Class == Retryable && v.Owner == OwnerExporterHelper && !v.StreamRecreate
}

// isTerminal reports a verdict the exporter drops or quarantines at once.
func isTerminal(v Verdict) bool {
	return v.Class == Permanent && v.Owner == OwnerExporter && !v.StreamRecreate
}

// exhaustedPrecondition is the verdict a batch gets once a bare
// FailedPrecondition has failed the streak's single fresh stream too: a
// permanent failure when the caller quarantines the batch, and otherwise a
// retry, so a precondition that clears within the batch's retry budget
// loses no data.
type exhaustedPrecondition struct {
	name       string
	quarantine bool
	verdict    Verdict
}

// forEachExhaustedPrecondition runs test with and without quarantine.
func forEachExhaustedPrecondition(t *testing.T, test func(*testing.T, exhaustedPrecondition)) {
	t.Helper()
	for _, tc := range []exhaustedPrecondition{
		{"quarantine", true, Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelInvalidStream}},
		{"no quarantine", false, Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelInvalidStream}},
	} {
		t.Run(tc.name, func(t *testing.T) { test(t, tc) })
	}
}

// The first two recreations of a failure streak are immediate. From the third
// on, each waits twice as long as the one before, starting at one second and
// capped at thirty.
func TestStreamRecreateCooldownProgression(t *testing.T) {
	want := []time.Duration{
		0, 0, time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second,
		16 * time.Second, 30 * time.Second, 30 * time.Second, 30 * time.Second,
	}
	for i, d := range want {
		if got := streamRecreateCooldown(i + 1); got != d {
			t.Errorf("cooldown after %d consecutive failures = %v, want %v", i+1, got, d)
		}
	}
	for _, failures := range []int{-1, 0} {
		if got := streamRecreateCooldown(failures); got != 0 {
			t.Errorf("cooldown after %d consecutive failures = %v, want 0", failures, got)
		}
	}
	for _, failures := range []int{64, 1000, 1 << 30} {
		if got := streamRecreateCooldown(failures); got != 30*time.Second {
			t.Errorf("cooldown after %d consecutive failures = %v, want the 30s cap", failures, got)
		}
	}
}

// A ten-minute table outage under the exporter's default retry budget must
// never drop a batch, and must not rebuild the stream for every batch either:
// past the first two immediate recreations, attempts follow the cooldown, and
// every batch in between is refused before it reaches stream creation.
func TestWriterStreamRecreateCooldownBoundsTenMinuteOutage(t *testing.T) {
	// Creations land at 0s, 1s and 2s; the failures from the third on start
	// cooldowns of 1s, 2s, 4s, 8s and 16s, and 30s from then on.
	wantCreated := []time.Duration{
		0, time.Second, 2 * time.Second, 3 * time.Second, 5 * time.Second,
		9 * time.Second, 17 * time.Second, 33 * time.Second,
	}
	for at := 63 * time.Second; at <= 10*time.Minute; at += 30 * time.Second {
		wantCreated = append(wantCreated, at)
	}

	for name, tc := range sustainedOutageErrors(t) {
		t.Run(name, func(t *testing.T) {
			clock := newRecreateClock()
			start := clock.Now()
			f := &outageFactory{clock: clock, appendErr: tc.err}
			w := newOutageWriter(clock, f, exporterDefaultRetryHorizon)
			core, logs := observer.New(zap.WarnLevel)
			w.opts.Logger = zap.New(core)
			defer closeWriterBounded(t, w)

			var refused, windows int
			inWindow := false
			for sec := 0; sec <= 600; sec++ {
				before := len(f.creations())
				out := w.Append(context.Background(), [][]byte{{1}})
				created := len(f.creations()) - before
				switch {
				case out.Err == nil:
					t.Fatalf("t=%ds: append succeeded against a missing table", sec)
				case out.Verdict.StreamRecreate:
					if created != 1 {
						t.Fatalf("t=%ds: stream recreation verdict after %d creations, want 1", sec, created)
					}
					if out.Verdict.Label != tc.label {
						t.Fatalf("t=%ds: label = %s, want %s", sec, out.Verdict.Label, tc.label)
					}
					inWindow = false
				case isRecreateRefusal(out.Verdict):
					if created != 0 {
						t.Fatalf("t=%ds: a refused batch reached stream creation", sec)
					}
					refused++
					if !inWindow {
						windows++
					}
					inWindow = true
				default:
					t.Fatalf("t=%ds: verdict %+v inside the retry horizon; the batch would be dropped", sec, out.Verdict)
				}
				clock.Advance(time.Second)
			}

			var got []time.Duration
			for _, c := range f.creations() {
				got = append(got, c.Sub(start))
			}
			if !reflect.DeepEqual(got, wantCreated) {
				t.Fatalf("stream creations at %v, want %v", got, wantCreated)
			}
			if want := 601 - len(wantCreated); refused != want {
				t.Fatalf("refused %d batches, want %d", refused, want)
			}
			if n := logs.FilterMessageSnippet("cooling down").Len(); n != windows {
				t.Fatalf("logged %d cooldown warnings over %d cooldown windows, want one per window", n, windows)
			}
		})
	}
}

// Once an outage has outlived the retry horizon, the next failure is
// terminal, so the exporter quarantines the rows on an attempt that still
// lies inside exporterhelper's retry budget, instead of retrying until the
// budget runs out and the batch is dropped unrecorded.
func TestWriterRetryHorizonTurnsSustainedOutageTerminal(t *testing.T) {
	for name, tc := range sustainedOutageErrors(t) {
		t.Run(name, func(t *testing.T) {
			clock := newRecreateClock()
			f := &outageFactory{clock: clock, appendErr: tc.err}
			w := newOutageWriter(clock, f, exporterDefaultRetryHorizon)
			core, logs := observer.New(zap.WarnLevel)
			w.opts.Logger = zap.New(core)
			defer closeWriterBounded(t, w)
			ctx := context.Background()

			if out := w.Append(ctx, [][]byte{{1}}); !out.Verdict.StreamRecreate || out.Verdict.Label != tc.label {
				t.Fatalf("outage start: verdict %+v, want a %s stream recreation", out.Verdict, tc.label)
			}
			clock.Advance(exporterDefaultRetryHorizon - time.Second)
			if out := w.Append(ctx, [][]byte{{1}}); !out.Verdict.StreamRecreate || out.Verdict.Label != tc.label {
				t.Fatalf("one second inside the horizon: verdict %+v, want a %s stream recreation", out.Verdict, tc.label)
			}
			clock.Advance(time.Second)
			out := w.Append(ctx, [][]byte{{1}})
			if !isTerminal(out.Verdict) || out.Verdict.Label != tc.label {
				t.Fatalf("at the horizon: verdict %+v, want permanent %s without a stream recreation", out.Verdict, tc.label)
			}
			if n := len(f.creations()); n != 3 {
				t.Fatalf("created %d streams, want 3", n)
			}

			// The terminal failure starts a cooldown like any other, and a batch
			// refused inside it is terminal too rather than retried.
			out = w.Append(ctx, [][]byte{{1}})
			if !isTerminal(out.Verdict) || out.Verdict.Label != tc.label {
				t.Fatalf("refused past the horizon: verdict %+v, want permanent %s", out.Verdict, tc.label)
			}
			if n := len(f.creations()); n != 3 {
				t.Fatalf("a batch refused past the horizon reached stream creation: %d creations, want 3", n)
			}
			if n := logs.FilterMessageSnippet("retry horizon").Len(); n != 1 {
				t.Fatalf("logged %d retry horizon warnings, want exactly one per outage", n)
			}
		})
	}
}

// With no finite retry budget there is no horizon: however long the outage,
// a failure keeps earning a stream recreation and is never made terminal.
func TestWriterZeroRetryHorizonNeverExpiresOutage(t *testing.T) {
	clock := newRecreateClock()
	f := &outageFactory{clock: clock, appendErr: tableNotFoundErr(t)}
	w := newOutageWriter(clock, f, 0)
	defer closeWriterBounded(t, w)

	for i := range 200 {
		if out := w.Append(context.Background(), [][]byte{{1}}); !out.Verdict.StreamRecreate {
			t.Fatalf("append %d, %v into the outage: verdict %+v, want a stream recreation",
				i+1, time.Duration(i)*time.Minute, out.Verdict)
		}
		clock.Advance(time.Minute)
	}
	if n := len(f.creations()); n != 200 {
		t.Fatalf("created %d streams, want one per append spaced past the cooldown cap", n)
	}
}

// One clean acknowledgement ends the failure streak: a later outage starts
// again with immediate recreations and a fresh retry horizon.
func TestWriterStreamRecreateStreakResetsOnCleanAck(t *testing.T) {
	clock := newRecreateClock()
	f := &outageFactory{clock: clock, appendErr: tableNotFoundErr(t)}
	w := newOutageWriter(clock, f, 10*time.Second)
	defer closeWriterBounded(t, w)
	ctx := context.Background()

	for i := range 3 {
		if out := w.Append(ctx, [][]byte{{1}}); !out.Verdict.StreamRecreate {
			t.Fatalf("failure %d: verdict %+v, want a stream recreation", i+1, out.Verdict)
		}
	}
	if out := w.Append(ctx, [][]byte{{1}}); !isRecreateRefusal(out.Verdict) {
		t.Fatalf("after three failures: verdict %+v, want a retryable cooldown refusal", out.Verdict)
	}

	clock.Advance(time.Second)
	f.setAppendErr(nil)
	if out := w.Append(ctx, [][]byte{{1}}); out.Err != nil {
		t.Fatalf("append after the cooldown on a healed table failed: %v", out.Err)
	}
	created := len(f.creations())

	// An hour later, far past the old outage's horizon, the table goes again.
	clock.Advance(time.Hour)
	f.setAppendErr(tableNotFoundErr(t))
	for i := range 3 {
		if out := w.Append(ctx, [][]byte{{1}}); !out.Verdict.StreamRecreate {
			t.Fatalf("new outage failure %d: verdict %+v, want an immediate stream recreation", i+1, out.Verdict)
		}
	}
	// The first failure ran on the stream that acknowledged; each of the other
	// two needed, and at once got, a fresh one.
	if got := len(f.creations()) - created; got != 2 {
		t.Fatalf("created %d streams in the new outage, want 2", got)
	}
}

// A bare FailedPrecondition earns one fresh stream per failure streak. When
// the fresh stream fails the same way, the precondition is not the stream's:
// the writer keeps that stream and stops rebuilding streams for it until an
// acknowledgement, which can then arrive on the kept stream, ends the
// streak. The batch fails permanently when the caller quarantines it, and
// otherwise goes back for retry.
func TestWriterGenericFailedPreconditionGetsOneFreshStream(t *testing.T) {
	forEachExhaustedPrecondition(t, testGenericFailedPreconditionGetsOneFreshStream)
}

func testGenericFailedPreconditionGetsOneFreshStream(t *testing.T, tc exhaustedPrecondition) {
	clock := newRecreateClock()
	precondition := status.Error(codes.FailedPrecondition, "precondition failed")
	f := &outageFactory{clock: clock, appendErr: precondition}
	w := newOutageWriter(clock, f, 0)
	w.opts.QuarantineEnabled = tc.quarantine
	core, logs := observer.New(zap.WarnLevel)
	w.opts.Logger = zap.New(core)
	defer closeWriterBounded(t, w)
	ctx := context.Background()

	if out := w.Append(ctx, [][]byte{{1}}); !out.Verdict.StreamRecreate || !out.Verdict.SingleRecreate {
		t.Fatalf("first failure: verdict %+v, want a single stream recreation", out.Verdict)
	}
	for i := range 2 {
		out := w.Append(ctx, [][]byte{{1}})
		if out.Verdict != tc.verdict {
			t.Fatalf("failure %d on the fresh stream: verdict %+v, want %+v", i+1, out.Verdict, tc.verdict)
		}
	}
	if n := len(f.creations()); n != 2 {
		t.Fatalf("created %d streams, want the original and exactly one fresh one", n)
	}
	if n := logs.FilterMessageSnippet("precondition").Len(); n != 1 {
		t.Fatalf("logged %d precondition warnings, want exactly one per streak", n)
	}

	f.setAppendErr(nil)
	if out := w.Append(ctx, [][]byte{{1}}); out.Err != nil {
		t.Fatalf("append after the precondition cleared failed: %v", out.Err)
	}
	if n := len(f.creations()); n != 2 {
		t.Fatalf("created %d streams, want the recovery on the kept fresh stream", n)
	}
	f.setAppendErr(precondition)
	if out := w.Append(ctx, [][]byte{{1}}); !out.Verdict.StreamRecreate || !out.Verdict.SingleRecreate {
		t.Fatalf("first failure after an acknowledgement: verdict %+v, want a fresh single stream recreation", out.Verdict)
	}

	// A stream-scoped FailedPrecondition names the stream itself and is not
	// capped.
	f.setAppendErr(streamFinalizedErr)
	for i := range 3 {
		clock.Advance(time.Minute)
		if out := w.Append(ctx, [][]byte{{1}}); !out.Verdict.StreamRecreate {
			t.Fatalf("finalized stream failure %d: verdict %+v, want a stream recreation", i+1, out.Verdict)
		}
	}
}

// Requests in flight on one stream generation that all fail are one failed
// attempt, not several: the streak counts recreation rounds, so a burst of
// sibling failures cannot skip the immediate recreations and jump straight
// into a long cooldown.
func TestWriterInflightFailuresOnOneGenerationCountOnce(t *testing.T) {
	clock := newRecreateClock()
	f := &outageFactory{clock: clock, appendErr: tableNotFoundErr(t)}
	w := newOutageWriter(clock, f, 0)
	// One row per request, and room for all of them in flight at once.
	w.opts.MaxRequestBytes = 1
	w.opts.MaxInflightRequests = 8
	defer closeWriterBounded(t, w)
	ctx := context.Background()

	if out := w.Append(ctx, [][]byte{{1}, {2}, {3}, {4}}); !out.Verdict.StreamRecreate {
		t.Fatalf("four failed requests: verdict %+v, want a stream recreation", out.Verdict)
	}
	for i := range 2 {
		if out := w.Append(ctx, [][]byte{{1}}); !out.Verdict.StreamRecreate {
			t.Fatalf("immediate recreation %d after the burst: verdict %+v, want a stream recreation", i+1, out.Verdict)
		}
	}
	if out := w.Append(ctx, [][]byte{{1}}); !isRecreateRefusal(out.Verdict) {
		t.Fatalf("after three failed rounds: verdict %+v, want a cooldown refusal", out.Verdict)
	}
	if n := len(f.creations()); n != 3 {
		t.Fatalf("created %d streams, want 3", n)
	}
}

// A stream that cannot even be created is governed like one that fails its
// appends: the same immediate recreations, the same cooldown in front of the
// factory, and the same retry horizon.
func TestWriterStreamCreationFailuresAreGoverned(t *testing.T) {
	clock := newRecreateClock()
	f := &outageFactory{clock: clock, createErr: status.Error(codes.NotFound, "table missing")}
	w := newOutageWriter(clock, f, exporterDefaultRetryHorizon)
	defer closeWriterBounded(t, w)
	ctx := context.Background()

	for i := range 3 {
		if out := w.Append(ctx, [][]byte{{1}}); !out.Verdict.StreamRecreate {
			t.Fatalf("creation failure %d: verdict %+v, want a stream recreation", i+1, out.Verdict)
		}
	}
	if n := len(f.creations()); n != 3 {
		t.Fatalf("created %d streams, want 3", n)
	}
	if out := w.Append(ctx, [][]byte{{1}}); !isRecreateRefusal(out.Verdict) {
		t.Fatalf("after three creation failures: verdict %+v, want a cooldown refusal", out.Verdict)
	}
	if n := len(f.creations()); n != 3 {
		t.Fatalf("a creation inside the cooldown reached the factory: %d creations, want 3", n)
	}

	clock.Advance(exporterDefaultRetryHorizon)
	if out := w.Append(ctx, [][]byte{{1}}); !isTerminal(out.Verdict) {
		t.Fatalf("creation failure past the horizon: verdict %+v, want permanent without a stream recreation", out.Verdict)
	}
	if n := len(f.creations()); n != 4 {
		t.Fatalf("created %d streams, want 4", n)
	}
}

// The streak is shared by every slot of a stream pool. Concurrent failures,
// refusals and creations across slots must keep the governor consistent: no
// batch succeeds against a missing table and none is dropped inside the
// horizon.
func TestWriterRecreateGovernorConcurrentPoolIsRaceFree(t *testing.T) {
	clock := newRecreateClock()
	f := &outageFactory{clock: clock, appendErr: tableNotFoundErr(t)}
	w := &Writer{
		opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "t",
			MaxRequestBytes:     1000,
			MaxInflightRequests: 2,
			StreamPoolSize:      4,
			Now:                 clock.Now,
			RetryHorizon:        time.Hour,
		},
		factory: f.create,
	}
	defer closeWriterBounded(t, w)

	callerCtx, cancelCallers := context.WithCancel(context.Background())
	var (
		wg        sync.WaitGroup
		wgDone    bool
		workerErr atomic.Pointer[string]
	)
	defer func() {
		cancelCallers()
		if !wgDone {
			drainWriterWaitGroup(t, &wg, "recreate governor concurrent pool workers")
		}
	}()
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 25 {
				if callerCtx.Err() != nil {
					return
				}
				ctx, cancel := context.WithTimeout(callerCtx, 30*time.Second)
				out := w.Append(ctx, [][]byte{{byte(g)}})
				cancel()
				if errors.Is(out.Err, context.Canceled) && callerCtx.Err() != nil {
					return
				}
				switch {
				case out.Err == nil:
					msg := fmt.Sprintf("goroutine %d append %d succeeded against a missing table", g, i)
					workerErr.CompareAndSwap(nil, &msg)
				case out.Verdict.Class == Permanent && !out.Verdict.StreamRecreate:
					msg := fmt.Sprintf("goroutine %d append %d: verdict %+v inside the retry horizon", g, i, out.Verdict)
					workerErr.CompareAndSwap(nil, &msg)
				}
				if callerCtx.Err() != nil {
					return
				}
				clock.Advance(100 * time.Millisecond)
			}
		}()
	}
	timedOut := !drainWriterWaitGroupTimeout(t, &wg, 10*time.Second, "recreate governor concurrent pool workers")
	if timedOut {
		cancelCallers()
		drainWriterWaitGroupTimeout(t, &wg, writerTestWaitTimeout, "recreate governor concurrent pool workers after cancellation")
	}
	wgDone = true
	if msg := workerErr.Load(); msg != nil {
		t.Fatal(*msg)
	}
	if timedOut {
		t.FailNow()
	}
	if len(f.creations()) == 0 {
		t.Fatal("no stream was ever created")
	}
}

// waitClosed fails the test unless ch closes within a real-time bound that
// only a hang can exceed.
func waitClosed(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	awaitWriterSignalTimeout(t, ch, 10*time.Second, what)
}

// awaitOutcome returns the outcome an asynchronous append sends on ch, and
// fails the test if none arrives within a real-time bound that only a hang
// can exceed.
func awaitOutcome(t *testing.T, ch <-chan AppendOutcome, what string) AppendOutcome {
	t.Helper()
	return awaitWriterValueTimeout(t, ch, 10*time.Second, what)
}

// closeWriterBounded calls w.CloseContext with a 2-second timeout context and
// reports any returned error via t.Errorf. Intentionally omits t.Helper so a
// failure reported from defer closeWriterBounded(t, w) during a t.Fatal unwind
// attributes to this helper instead of runtime/panic.go frames.
func closeWriterBounded(t *testing.T, w *Writer) {
	closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := w.CloseContext(closeCtx); err != nil {
		t.Errorf("CloseContext() = %v, want nil", err)
	}
}

// A bare FailedPrecondition from stream creation itself earns the same single
// fresh stream as one from an append. Once the fresh creation fails too,
// every batch gets the same verdict, permanent with quarantine and a retry
// without, including the ones refused during the cooldown that follows, and
// no further stream is attempted until it has passed.
func TestWriterPreconditionCreationFailuresWaitOutCooldown(t *testing.T) {
	forEachExhaustedPrecondition(t, testPreconditionCreationFailuresWaitOutCooldown)
}

func testPreconditionCreationFailuresWaitOutCooldown(t *testing.T, tc exhaustedPrecondition) {
	clock := newRecreateClock()
	f := &outageFactory{clock: clock, createErr: status.Error(codes.FailedPrecondition, "precondition failed")}
	w := newOutageWriter(clock, f, 0)
	w.opts.QuarantineEnabled = tc.quarantine
	core, logs := observer.New(zap.WarnLevel)
	w.opts.Logger = zap.New(core)
	defer closeWriterBounded(t, w)
	ctx := context.Background()

	if out := w.Append(ctx, [][]byte{{1}}); !out.Verdict.StreamRecreate || !out.Verdict.SingleRecreate {
		t.Fatalf("first creation failure: verdict %+v, want a single stream recreation", out.Verdict)
	}
	if out := w.Append(ctx, [][]byte{{1}}); out.Verdict != tc.verdict {
		t.Fatalf("fresh creation failure: verdict %+v, want %+v", out.Verdict, tc.verdict)
	}
	for _, step := range []time.Duration{0, 500 * time.Millisecond} {
		clock.Advance(step)
		if out := w.Append(ctx, [][]byte{{1}}); out.Verdict != tc.verdict {
			t.Fatalf("refused during the cooldown: verdict %+v, want %+v", out.Verdict, tc.verdict)
		}
		if n := len(f.creations()); n != 2 {
			t.Fatalf("refused during the cooldown: %d stream creations, want 2", n)
		}
	}

	// Once the cooldown has passed, one creation probes the table again.
	clock.Advance(500 * time.Millisecond)
	if out := w.Append(ctx, [][]byte{{1}}); out.Verdict != tc.verdict {
		t.Fatalf("probe after the cooldown: verdict %+v, want %+v", out.Verdict, tc.verdict)
	}
	if n := len(f.creations()); n != 3 {
		t.Fatalf("probe after the cooldown: %d stream creations, want 3", n)
	}
	if n := logs.FilterMessageSnippet("precondition").Len(); n != 1 {
		t.Fatalf("logged %d precondition warnings, want exactly one per streak", n)
	}

	f.setCreateErr(nil)
	clock.Advance(time.Second)
	for i := range 2 {
		if out := w.Append(ctx, [][]byte{{1}}); out.Err != nil {
			t.Fatalf("append %d after the precondition cleared failed: %v", i+1, out.Err)
		}
	}
}

// When the single fresh stream fails its precondition too, the pool's other
// slots, which have no stream yet, must not each open one: their batches get
// the failing slot's verdict, permanent with quarantine and a retry without,
// until a cooldown has passed.
func TestWriterExhaustedPreconditionRefusesColdPoolSlots(t *testing.T) {
	forEachExhaustedPrecondition(t, testExhaustedPreconditionRefusesColdPoolSlots)
}

func testExhaustedPreconditionRefusesColdPoolSlots(t *testing.T, tc exhaustedPrecondition) {
	clock := newRecreateClock()
	f := &outageFactory{clock: clock, appendErr: status.Error(codes.FailedPrecondition, "precondition failed")}
	w := newOutageWriter(clock, f, 0)
	w.opts.StreamPoolSize = 4
	w.opts.QuarantineEnabled = tc.quarantine
	core, logs := observer.New(zap.WarnLevel)
	w.opts.Logger = zap.New(core)
	defer closeWriterBounded(t, w)
	ctx := context.Background()

	if out := w.Append(ctx, [][]byte{{1}}); !out.Verdict.StreamRecreate || !out.Verdict.SingleRecreate {
		t.Fatalf("first failure: verdict %+v, want a single stream recreation", out.Verdict)
	}
	if out := w.Append(ctx, [][]byte{{1}}); out.Verdict != tc.verdict {
		t.Fatalf("failure on the fresh stream: verdict %+v, want %+v", out.Verdict, tc.verdict)
	}
	for i := range 4 {
		if out := w.Append(ctx, [][]byte{{1}}); out.Verdict != tc.verdict {
			t.Fatalf("append %d after the fresh stream failed: verdict %+v, want %+v", i+1, out.Verdict, tc.verdict)
		}
	}
	if n := len(f.creations()); n != 2 {
		t.Fatalf("created %d streams, want the original and exactly one fresh one", n)
	}

	clock.Advance(time.Second)
	if out := w.Append(ctx, [][]byte{{1}}); out.Verdict != tc.verdict {
		t.Fatalf("probe after the cooldown: verdict %+v, want %+v", out.Verdict, tc.verdict)
	}
	if n := len(f.creations()); n != 3 {
		t.Fatalf("probe after the cooldown: %d stream creations, want 3", n)
	}
	if n := logs.FilterMessageSnippet("precondition").Len(); n != 1 {
		t.Fatalf("logged %d precondition warnings, want exactly one per streak", n)
	}

	f.setAppendErr(nil)
	clock.Advance(time.Second)
	if out := w.Append(ctx, [][]byte{{1}}); out.Err != nil {
		t.Fatalf("append after the precondition cleared failed: %v", out.Err)
	}
}

// A bare FailedPrecondition on a stream opened before the streak's latest
// counted failure still earns its fresh stream. A sibling slot's stream that
// was opened in between predates the precondition too, so its failing the
// same way is no evidence that a fresh stream would.
func TestWriterPreconditionOnStaleStreamStillGetsFreshStream(t *testing.T) {
	clock := newRecreateClock()
	precondition := status.Error(codes.FailedPrecondition, "precondition failed")
	results := []*controlledResult{newControlledResult(), newControlledResult(), newControlledResult()}
	var created atomic.Int32
	w := &Writer{
		opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "t",
			MaxRequestBytes:     1000,
			MaxInflightRequests: 1,
			StreamPoolSize:      2,
			Now:                 clock.Now,
			QuarantineEnabled:   true,
		},
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			k := int(created.Add(1)) - 1
			var r appendResult = fakeResult{err: precondition}
			if k < len(results) {
				r = results[k]
			}
			return &funcStream{appendFn: func(context.Context, [][]byte) (appendResult, error) {
				return r, nil
			}}, nil
		},
	}
	defer closeWriterBounded(t, w)
	var pending []pendingAppendOutcome
	defer func() {
		drainPendingAppendOutcomes(t, pending)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	defer func() {
		for _, r := range results {
			r.complete(context.Canceled)
		}
	}()
	appendAsync := func(name string) chan AppendOutcome {
		ch := make(chan AppendOutcome, 1)
		pending = append(pending, pendingAppendOutcome{name: name, ch: ch})
		go func() { ch <- w.Append(ctx, [][]byte{{1}}) }()
		return ch
	}

	// Each slot opens a stream and has a batch in flight on it.
	first := appendAsync("the first stream's append")
	waitClosed(t, results[0].started, "the first stream's result wait")
	second := appendAsync("the second stream's append")
	waitClosed(t, results[1].started, "the second stream's result wait")

	// The first slot's table goes missing, the streak's first failure, and
	// that slot opens a third stream for the next batch.
	results[0].complete(tableNotFoundErr(t))
	outFirst := awaitOutcome(t, first, "the first stream's append")
	markPendingOutcomeDrained(t, pending, first)
	if !outFirst.Verdict.StreamRecreate {
		t.Fatalf("table not found: verdict %+v, want a stream recreation", outFirst.Verdict)
	}
	third := appendAsync("the third stream's append")
	waitClosed(t, results[2].started, "the third stream's result wait")

	// A bare precondition then fails the second stream, which predates the
	// streak, and the third, which predates the precondition. Neither is the
	// fresh stream the precondition is owed.
	results[1].complete(precondition)
	outSecond := awaitOutcome(t, second, "the second stream's append")
	markPendingOutcomeDrained(t, pending, second)
	if !outSecond.Verdict.StreamRecreate || !outSecond.Verdict.SingleRecreate {
		t.Fatalf("precondition on a stream from before the streak: verdict %+v, want a single stream recreation", outSecond.Verdict)
	}
	results[2].complete(precondition)
	outThird := awaitOutcome(t, third, "the third stream's append")
	markPendingOutcomeDrained(t, pending, third)
	if !outThird.Verdict.StreamRecreate || !outThird.Verdict.SingleRecreate {
		t.Fatalf("precondition on a stream opened before it: verdict %+v, want a single stream recreation", outThird.Verdict)
	}

	// Only when the fresh stream fails the same way is the batch permanent.
	if out := w.Append(ctx, [][]byte{{1}}); !isTerminal(out.Verdict) {
		t.Fatalf("precondition on the fresh stream: verdict %+v, want permanent", out.Verdict)
	}
	if n := created.Load(); n != 4 {
		t.Fatalf("created %d streams, want 4", n)
	}
}

// Without quarantine a bare FailedPrecondition that has used up its fresh
// stream goes back for retry only while the streak is inside the retry
// horizon. From then on it fails permanently, like every other failure of a
// stream outage that old. Each phase logs its warning once.
func TestWriterRetryHorizonEndsExhaustedPreconditionRetries(t *testing.T) {
	clock := newRecreateClock()
	f := &outageFactory{clock: clock, appendErr: status.Error(codes.FailedPrecondition, "precondition failed")}
	w := newOutageWriter(clock, f, time.Minute)
	core, logs := observer.New(zap.WarnLevel)
	w.opts.Logger = zap.New(core)
	defer closeWriterBounded(t, w)
	ctx := context.Background()

	if out := w.Append(ctx, [][]byte{{1}}); !out.Verdict.StreamRecreate || !out.Verdict.SingleRecreate {
		t.Fatalf("first failure: verdict %+v, want a single stream recreation", out.Verdict)
	}
	retry := Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelInvalidStream}
	for i := range 2 {
		if out := w.Append(ctx, [][]byte{{1}}); out.Verdict != retry {
			t.Fatalf("failure %d on the fresh stream inside the horizon: verdict %+v, want %+v", i+1, out.Verdict, retry)
		}
	}

	clock.Advance(time.Minute)
	for i := range 2 {
		if out := w.Append(ctx, [][]byte{{1}}); !isTerminal(out.Verdict) {
			t.Fatalf("failure %d on the fresh stream at the horizon: verdict %+v, want permanent", i+1, out.Verdict)
		}
	}
	if n := len(f.creations()); n != 2 {
		t.Fatalf("created %d streams, want the original and exactly one fresh one", n)
	}
	if n := logs.FilterMessageSnippet("returning batches for retry").Len(); n != 1 {
		t.Fatalf("logged %d warnings that the precondition goes back for retry, want 1", n)
	}
	if n := logs.FilterMessageSnippet("outlived the retry horizon").Len(); n != 1 {
		t.Fatalf("logged %d retry horizon warnings, want 1", n)
	}
}

// Once a cooldown has expired, the first slot to need a stream probes the
// table, and the pool's other slots wait for that probe instead of each
// opening a stream of their own at the same moment.
func TestWriterRecreateProbeSerializesPoolCreations(t *testing.T) {
	clock := newRecreateClock()
	f := &outageFactory{clock: clock, createErr: status.Error(codes.NotFound, "table missing")}
	w := newOutageWriter(clock, f, 0)
	w.opts.StreamPoolSize = 4
	var (
		calls    atomic.Int32
		blocking atomic.Bool
	)
	entered := make(chan struct{})
	gate := make(chan struct{})
	w.factory = func(ctx context.Context, opts ...managedwriter.WriterOption) (stream, error) {
		calls.Add(1)
		if blocking.CompareAndSwap(true, false) {
			close(entered)
			select {
			case <-gate:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return f.create(ctx, opts...)
	}
	defer closeWriterBounded(t, w)
	var probePending chan AppendOutcome
	defer func() {
		if probePending != nil {
			_, _ = drainWriterValue(t, probePending, "the probe's append")
		}
	}()
	releaseGate := sync.OnceFunc(func() { close(gate) })
	defer releaseGate()
	ctx := context.Background()

	for i := range 3 {
		if out := w.Append(ctx, [][]byte{{1}}); !out.Verdict.StreamRecreate {
			t.Fatalf("creation failure %d: verdict %+v, want a stream recreation", i+1, out.Verdict)
		}
	}
	clock.Advance(time.Second)
	f.setCreateErr(nil)
	blocking.Store(true)

	probe := make(chan AppendOutcome, 1)
	probePending = probe
	go func() { probe <- w.Append(ctx, [][]byte{{1}}) }()
	waitClosed(t, entered, "the probe's stream creation")

	for i := range 3 {
		if out := w.Append(ctx, [][]byte{{1}}); !isRecreateRefusal(out.Verdict) {
			t.Fatalf("append %d while the probe creates its stream: verdict %+v (error %v), want a retryable refusal",
				i+1, out.Verdict, out.Err)
		}
	}
	if n := calls.Load(); n != 4 {
		t.Fatalf("factory called %d times, want the 3 failed creations and the probe", n)
	}

	releaseGate()
	out := awaitOutcome(t, probe, "the probe's append")
	probePending = nil
	if out.Err != nil {
		t.Fatalf("probe on the recovered table failed: %v", out.Err)
	}
}

// With retries disabled nothing replays a retryable batch. When the caller
// quarantines, a failure that needs a fresh stream is therefore permanent
// from the start, so the exporter can quarantine its rows. Without
// quarantine a permanent failure would only tell the caller's upstream not
// to retry a batch nothing keeps, so the outage stays retryable. Either way
// the stream is still replaced, under the usual cooldown, so the outage ends
// as soon as the table is back.
func TestWriterRetryDisabledStreamOutageFollowsQuarantine(t *testing.T) {
	t.Run("quarantine", func(t *testing.T) { testRetryDisabledStreamOutage(t, true) })
	t.Run("no quarantine", func(t *testing.T) { testRetryDisabledStreamOutage(t, false) })
}

func testRetryDisabledStreamOutage(t *testing.T, quarantine bool) {
	clock := newRecreateClock()
	f := &outageFactory{clock: clock, appendErr: tableNotFoundErr(t)}
	w := newOutageWriter(clock, f, 0)
	w.opts.RetryDisabled = true
	w.opts.QuarantineEnabled = quarantine
	core, logs := observer.New(zap.WarnLevel)
	w.opts.Logger = zap.New(core)
	defer closeWriterBounded(t, w)
	ctx := context.Background()

	// With quarantine every failure of the outage and every refused creation
	// is permanent, and one warning per streak says so. Without it failures
	// replace their stream and refusals send the batch back, unannounced.
	failed, refused := isTerminal, isTerminal
	wantFailed, wantRefused, warnings := "permanent without a stream recreation", "permanent", 1
	if !quarantine {
		failed = func(v Verdict) bool { return v.StreamRecreate }
		refused = isRecreateRefusal
		wantFailed, wantRefused, warnings = "a stream recreation", "a retryable refusal", 0
	}
	appendOutage := func(what string, check func(Verdict) bool, want string, creations int) {
		t.Helper()
		out := w.Append(ctx, [][]byte{{1}})
		if !check(out.Verdict) || out.Verdict.Label != LabelInvalidStream {
			t.Fatalf("%s: verdict %+v, want %s", what, out.Verdict, want)
		}
		if n := len(f.creations()); n != creations {
			t.Fatalf("%s: %d stream creations, want %d", what, n, creations)
		}
	}
	for i := range 3 {
		appendOutage(fmt.Sprintf("failure %d", i+1), failed, wantFailed, i+1)
	}
	appendOutage("refused during the cooldown", refused, wantRefused, 3)
	if n := logs.FilterMessageSnippet("retries are disabled").Len(); n != warnings {
		t.Fatalf("logged %d retries-disabled warnings, want %d per streak", n, warnings)
	}

	clock.Advance(time.Second)
	f.setAppendErr(nil)
	if out := w.Append(ctx, [][]byte{{1}}); out.Err != nil {
		t.Fatalf("append after the cooldown on a healed table failed: %v", out.Err)
	}
	f.setAppendErr(tableNotFoundErr(t))
	appendOutage("first failure of a new outage", failed, wantFailed, 4)
	if n := logs.FilterMessageSnippet("retries are disabled").Len(); n != 2*warnings {
		t.Fatalf("logged %d retries-disabled warnings over two outages, want %d", n, 2*warnings)
	}
}

// With retries disabled nothing replays a retryable batch, so when the
// caller quarantines, a bare FailedPrecondition is permanent from its first
// failure. Without quarantine it gets its single fresh stream and then goes
// back for retry, as with retries enabled, because a permanent failure would
// only tell the caller's upstream not to retry a batch nothing keeps. The
// writer keeps the failing fresh stream either way.
func TestWriterRetryDisabledExhaustedPreconditionFollowsQuarantine(t *testing.T) {
	forEachExhaustedPrecondition(t, testRetryDisabledExhaustedPrecondition)
}

func testRetryDisabledExhaustedPrecondition(t *testing.T, tc exhaustedPrecondition) {
	clock := newRecreateClock()
	f := &outageFactory{clock: clock, appendErr: status.Error(codes.FailedPrecondition, "precondition failed")}
	w := newOutageWriter(clock, f, 0)
	w.opts.RetryDisabled = true
	w.opts.QuarantineEnabled = tc.quarantine
	defer closeWriterBounded(t, w)
	ctx := context.Background()

	out := w.Append(ctx, [][]byte{{1}})
	switch {
	case tc.quarantine && !isTerminal(out.Verdict):
		t.Fatalf("first precondition failure: verdict %+v, want permanent", out.Verdict)
	case !tc.quarantine && (!out.Verdict.StreamRecreate || !out.Verdict.SingleRecreate):
		t.Fatalf("first precondition failure: verdict %+v, want a single stream recreation", out.Verdict)
	}
	for i := range 2 {
		if out := w.Append(ctx, [][]byte{{1}}); out.Verdict != tc.verdict {
			t.Fatalf("precondition failure %d on the fresh stream: verdict %+v, want %+v", i+1, out.Verdict, tc.verdict)
		}
	}
	if n := len(f.creations()); n != 2 {
		t.Fatalf("created %d streams, want the original and exactly one fresh one", n)
	}
}

// Past the retry horizon batches fail permanently, but each cooldown still
// lets one creation probe the table, and once it is back an acknowledgement
// ends the streak: the next outage gets immediate recreations and a fresh
// horizon.
func TestWriterRetryHorizonProbeRecoversAndResetsStreak(t *testing.T) {
	clock := newRecreateClock()
	f := &outageFactory{clock: clock, appendErr: tableNotFoundErr(t)}
	w := newOutageWriter(clock, f, 10*time.Second)
	defer closeWriterBounded(t, w)
	ctx := context.Background()

	for i := range 3 {
		if out := w.Append(ctx, [][]byte{{1}}); !out.Verdict.StreamRecreate {
			t.Fatalf("failure %d: verdict %+v, want a stream recreation", i+1, out.Verdict)
		}
	}
	clock.Advance(10 * time.Second)
	if out := w.Append(ctx, [][]byte{{1}}); !isTerminal(out.Verdict) {
		t.Fatalf("probe at the horizon: verdict %+v, want permanent", out.Verdict)
	}
	if n := len(f.creations()); n != 4 {
		t.Fatalf("probe at the horizon: %d stream creations, want 4", n)
	}
	if out := w.Append(ctx, [][]byte{{1}}); !isTerminal(out.Verdict) {
		t.Fatalf("refused past the horizon: verdict %+v, want permanent", out.Verdict)
	}
	if n := len(f.creations()); n != 4 {
		t.Fatalf("refused past the horizon: %d stream creations, want 4", n)
	}

	clock.Advance(2 * time.Second)
	f.setAppendErr(nil)
	if out := w.Append(ctx, [][]byte{{1}}); out.Err != nil {
		t.Fatalf("probe on the recovered table failed: %v", out.Err)
	}
	f.setAppendErr(tableNotFoundErr(t))
	for i := range 2 {
		if out := w.Append(ctx, [][]byte{{1}}); !out.Verdict.StreamRecreate {
			t.Fatalf("new outage failure %d: verdict %+v, want an immediate stream recreation", i+1, out.Verdict)
		}
	}
}

// An acknowledgement that arrives after its attempt gave up on it still
// proves the stream works, so it ends the failure streak like any other: the
// next failures recreate their streams at once.
func TestWriterLateCleanAckEndsRecreateStreak(t *testing.T) {
	clock := newRecreateClock()
	f := &outageFactory{clock: clock, appendErr: tableNotFoundErr(t)}
	w := newOutageWriter(clock, f, 0)
	defer closeWriterBounded(t, w)
	var donePending chan AppendOutcome
	defer func() {
		if donePending != nil {
			_, _ = drainWriterValue(t, donePending, "the abandoned append")
		}
	}()
	ctx := context.Background()

	for i := range 3 {
		if out := w.Append(ctx, [][]byte{{1}}); !out.Verdict.StreamRecreate {
			t.Fatalf("failure %d: verdict %+v, want a stream recreation", i+1, out.Verdict)
		}
	}
	clock.Advance(time.Second)
	pending := newControlledResult()
	f.setNext(pending)
	attemptCtx, cancelAttempt := context.WithCancel(ctx)
	defer cancelAttempt()
	completePending := sync.OnceFunc(func() { pending.complete(nil) })
	defer completePending()
	done := make(chan AppendOutcome, 1)
	donePending = done
	go func() { done <- w.Append(attemptCtx, [][]byte{{1}}) }()
	waitClosed(t, pending.started, "the probe's result wait")
	cancelAttempt()
	out := awaitOutcome(t, done, "the abandoned append")
	donePending = nil
	if out.Verdict.Class != Uncertain {
		t.Fatalf("attempt ended before its result: verdict %+v, want uncertain", out.Verdict)
	}

	completePending()
	awaitWriterWaitGroupTimeout(t, &w.drainWG, 10*time.Second, "late clean ack drain goroutine")
	for i := range 2 {
		if out := w.Append(ctx, [][]byte{{1}}); !out.Verdict.StreamRecreate {
			t.Fatalf("failure %d after the late acknowledgement: verdict %+v, want an immediate stream recreation", i+1, out.Verdict)
		}
	}
}

// The outage a governor log reports is how long the streak has lasted, so it
// is never negative, even when the clock steps back during the streak.
func TestWriterRecreateOutageIsNeverNegative(t *testing.T) {
	clock := newRecreateClock()
	f := &outageFactory{clock: clock, appendErr: tableNotFoundErr(t)}
	w := newOutageWriter(clock, f, 0)
	core, logs := observer.New(zap.InfoLevel)
	w.opts.Logger = zap.New(core)
	defer closeWriterBounded(t, w)
	var donePending chan AppendOutcome
	defer func() {
		if donePending != nil {
			_, _ = drainWriterValue(t, donePending, "the abandoned append")
		}
	}()
	ctx := context.Background()

	for i := range 3 {
		if out := w.Append(ctx, [][]byte{{1}}); !out.Verdict.StreamRecreate {
			t.Fatalf("failure %d: verdict %+v, want a stream recreation", i+1, out.Verdict)
		}
	}
	clock.Advance(-time.Minute)
	if out := w.Append(ctx, [][]byte{{1}}); !isRecreateRefusal(out.Verdict) {
		t.Fatalf("after the clock stepped back: verdict %+v, want a cooldown refusal", out.Verdict)
	}
	cooling := logs.FilterMessageSnippet("cooling down").All()
	if len(cooling) != 1 {
		t.Fatalf("logged %d cooldown warnings, want 1", len(cooling))
	}
	if got := cooling[0].ContextMap()["outage"]; got != time.Duration(0) {
		t.Fatalf("cooldown warning outage = %v, want 0", got)
	}

	// A late acknowledgement, after the clock stepped back further, ends the
	// streak with a zero outage too.
	clock.Advance(61 * time.Second)
	pending := newControlledResult()
	f.setNext(pending)
	attemptCtx, cancelAttempt := context.WithCancel(ctx)
	defer cancelAttempt()
	completePending := sync.OnceFunc(func() { pending.complete(nil) })
	defer completePending()
	done := make(chan AppendOutcome, 1)
	donePending = done
	go func() { done <- w.Append(attemptCtx, [][]byte{{1}}) }()
	waitClosed(t, pending.started, "the probe's result wait")
	cancelAttempt()
	awaitOutcome(t, done, "the abandoned append")
	donePending = nil
	clock.Advance(-2 * time.Minute)
	completePending()
	awaitWriterWaitGroupTimeout(t, &w.drainWG, 10*time.Second, "late clean ack drain goroutine")
	recovered := logs.FilterMessageSnippet("recovered").All()
	if len(recovered) != 1 {
		t.Fatalf("logged %d recovery entries, want 1", len(recovered))
	}
	if got := recovered[0].ContextMap()["outage"]; got != time.Duration(0) {
		t.Fatalf("recovery outage = %v, want 0", got)
	}
}

// gatedProbeFactory wraps f so that the first factory call after arm blocks
// until release, ignoring its context, and closes entered when it starts.
// calls counts every factory call.
type gatedProbeFactory struct {
	f        *outageFactory
	calls    atomic.Int32
	blocking atomic.Bool
	entered  chan struct{}
	gate     chan struct{}
	released sync.Once
}

func newGatedProbeFactory(f *outageFactory) *gatedProbeFactory {
	return &gatedProbeFactory{f: f, entered: make(chan struct{}), gate: make(chan struct{})}
}

func (g *gatedProbeFactory) arm() { g.blocking.Store(true) }

// release lets the blocked factory call return. Later calls do nothing, so a
// test can defer one for an early failure as well as release the call itself:
// deferred after the writer's Close, it runs first, and Close then never
// waits on a factory call that nothing will release.
func (g *gatedProbeFactory) release() { g.released.Do(func() { close(g.gate) }) }

func (g *gatedProbeFactory) create(ctx context.Context, opts ...managedwriter.WriterOption) (stream, error) {
	g.calls.Add(1)
	if g.blocking.CompareAndSwap(true, false) {
		close(g.entered)
		<-g.gate
	}
	return g.f.create(ctx, opts...)
}

// failStreamCreations runs n appends whose stream creations fail, so the
// writer's failure streak reaches n.
func failStreamCreations(t *testing.T, w *Writer, n int) {
	t.Helper()
	for i := range n {
		if out := w.Append(context.Background(), [][]byte{{1}}); !out.Verdict.StreamRecreate {
			t.Fatalf("creation failure %d: verdict %+v, want a stream recreation", i+1, out.Verdict)
		}
	}
}

// A probe whose caller stops waiting for it still settles with the governor
// when its factory call returns: its failure counts against the streak, and
// once the longer cooldown that failure starts has passed, the next creation
// probes the table.
func TestWriterAbandonedProbeStillCountsAndMakesWay(t *testing.T) {
	clock := newRecreateClock()
	f := &outageFactory{clock: clock, createErr: status.Error(codes.NotFound, "table missing")}
	w := newOutageWriter(clock, f, 0)
	g := newGatedProbeFactory(f)
	w.factory = g.create
	defer closeWriterBounded(t, w)
	var donePending chan AppendOutcome
	defer func() {
		if donePending != nil {
			_, _ = drainWriterValue(t, donePending, "the abandoned append")
		}
	}()
	defer g.release()
	ctx := context.Background()

	failStreamCreations(t, w, 3)
	clock.Advance(time.Second)
	g.arm()
	attemptCtx, cancelAttempt := context.WithCancel(ctx)
	defer cancelAttempt()
	done := make(chan AppendOutcome, 1)
	donePending = done
	go func() { done <- w.Append(attemptCtx, [][]byte{{1}}) }()
	waitClosed(t, g.entered, "the probe's stream creation")
	cancelAttempt()
	out := awaitOutcome(t, done, "the abandoned append")
	donePending = nil
	if out.Verdict.Label != LabelCanceled {
		t.Fatalf("append that stopped waiting for the probe: verdict %+v, want canceled", out.Verdict)
	}

	g.release()
	awaitWriterWaitGroupTimeout(t, &w.constructorWG, 10*time.Second, "abandoned probe constructor goroutine")
	if out := w.Append(ctx, [][]byte{{1}}); !isRecreateRefusal(out.Verdict) {
		t.Fatalf("after the abandoned probe failed: verdict %+v (error %v), want a cooldown refusal", out.Verdict, out.Err)
	}
	if n := g.calls.Load(); n != 4 {
		t.Fatalf("factory called %d times, want the 3 failed creations and the probe", n)
	}

	// The abandoned probe's failure is the streak's fourth, so the cooldown it
	// starts lasts two seconds, not the one second the probe waited out.
	clock.Advance(time.Second)
	if out := w.Append(ctx, [][]byte{{1}}); !isRecreateRefusal(out.Verdict) {
		t.Fatalf("one second after the abandoned probe failed: verdict %+v (error %v), want a cooldown refusal",
			out.Verdict, out.Err)
	}
	if n := g.calls.Load(); n != 4 {
		t.Fatalf("a creation inside the cooldown reached the factory: %d calls, want 4", n)
	}

	clock.Advance(time.Second)
	f.setCreateErr(nil)
	if out := w.Append(ctx, [][]byte{{1}}); out.Err != nil {
		t.Fatalf("probe on the recovered table failed: %v", out.Err)
	}
	if n := g.calls.Load(); n != 5 {
		t.Fatalf("factory called %d times, want 5", n)
	}
}

// A probe its slot aborts, as a shared stream pool's retirement does, keeps
// its claim until its factory call returns and then makes way for the next
// creation.
func TestWriterAbortedProbeMakesWayForTheNext(t *testing.T) {
	clock := newRecreateClock()
	f := &outageFactory{clock: clock, createErr: status.Error(codes.NotFound, "table missing")}
	w := newOutageWriter(clock, f, 0)
	g := newGatedProbeFactory(f)
	w.factory = g.create
	defer closeWriterBounded(t, w)
	var donePending chan AppendOutcome
	defer func() {
		if donePending != nil {
			_, _ = drainWriterValue(t, donePending, "the append waiting for the aborted probe")
		}
	}()
	defer g.release()
	ctx := context.Background()

	failStreamCreations(t, w, 3)
	clock.Advance(time.Second)
	f.setCreateErr(nil)
	g.arm()
	done := make(chan AppendOutcome, 1)
	donePending = done
	go func() { done <- w.Append(ctx, [][]byte{{1}}) }()
	waitClosed(t, g.entered, "the probe's stream creation")

	w.mu.Lock()
	slot := w.slots[0]
	w.mu.Unlock()
	slot.mu.Lock()
	slot.abortStreamCreationLocked(errStreamRetired)
	slot.mu.Unlock()
	out := awaitOutcome(t, done, "the append waiting for the aborted probe")
	donePending = nil
	if !isRecreateRefusal(out.Verdict) {
		t.Fatalf("append whose probe was aborted: verdict %+v (error %v), want a refusal to wait for the probe",
			out.Verdict, out.Err)
	}

	g.release()
	awaitWriterWaitGroupTimeout(t, &w.constructorWG, 10*time.Second, "aborted probe constructor goroutine")
	if out := w.Append(ctx, [][]byte{{1}}); out.Err != nil {
		t.Fatalf("creation after the aborted probe returned: %v", out.Err)
	}
	if n := g.calls.Load(); n != 5 {
		t.Fatalf("factory called %d times, want the 3 failed creations, the aborted probe, and the next", n)
	}
}

// A probe whose stream creation fails with an error that needs no fresh
// stream does not count against the streak, but it restarts the cooldown, so
// such errors cannot reach the factory on every call while the streak lasts.
func TestWriterProbeCreationErrorRestartsCooldown(t *testing.T) {
	clock := newRecreateClock()
	f := &outageFactory{clock: clock, createErr: status.Error(codes.NotFound, "table missing")}
	w := newOutageWriter(clock, f, 0)
	defer closeWriterBounded(t, w)
	ctx := context.Background()

	failStreamCreations(t, w, 3)
	clock.Advance(time.Second)
	f.setCreateErr(status.Error(codes.Unavailable, "backend unavailable"))
	if out := w.Append(ctx, [][]byte{{1}}); out.Err == nil || out.Verdict.StreamRecreate {
		t.Fatalf("probe creation failure: verdict %+v (error %v), want a failure that needs no fresh stream",
			out.Verdict, out.Err)
	}
	var refusal *recreateRefusal
	if out := w.Append(ctx, [][]byte{{1}}); !errors.As(out.Err, &refusal) || !isRecreateRefusal(out.Verdict) {
		t.Fatalf("right after the probe failed: verdict %+v (error %v), want a cooldown refusal", out.Verdict, out.Err)
	}
	if n := len(f.creations()); n != 4 {
		t.Fatalf("created %d streams, want the 3 failed creations and the probe", n)
	}

	// The probe's failure did not count, so the restarted cooldown is still
	// the streak's current step of one second.
	clock.Advance(time.Second)
	f.setCreateErr(nil)
	if out := w.Append(ctx, [][]byte{{1}}); out.Err != nil {
		t.Fatalf("probe on the recovered table failed: %v", out.Err)
	}
	if n := len(f.creations()); n != 5 {
		t.Fatalf("created %d streams, want 5", n)
	}
}

// A bare FailedPrecondition streak that has used up its fresh stream gates
// creation from its second failure, whose own cooldown step is still zero. A
// probe that fails there with an error needing no fresh stream restarts the
// cooldown at streamRecreateCooldownBase instead, so the next creation still
// waits.
func TestWriterExhaustedPreconditionProbeErrorStillWaitsACooldown(t *testing.T) {
	clock := newRecreateClock()
	f := &outageFactory{clock: clock, createErr: status.Error(codes.FailedPrecondition, "precondition failed")}
	w := newOutageWriter(clock, f, 0)
	defer closeWriterBounded(t, w)
	ctx := context.Background()

	for i := range 2 {
		if out := w.Append(ctx, [][]byte{{1}}); out.Err == nil {
			t.Fatalf("precondition creation failure %d: verdict %+v, want an error", i+1, out.Verdict)
		}
	}
	clock.Advance(time.Second)
	f.setCreateErr(status.Error(codes.Unavailable, "backend unavailable"))
	if out := w.Append(ctx, [][]byte{{1}}); out.Err == nil || out.Verdict.StreamRecreate {
		t.Fatalf("probe creation failure: verdict %+v (error %v), want a failure that needs no fresh stream",
			out.Verdict, out.Err)
	}
	var refusal *recreateRefusal
	if out := w.Append(ctx, [][]byte{{1}}); !errors.As(out.Err, &refusal) {
		t.Fatalf("right after the probe failed: verdict %+v (error %v), want a cooldown refusal", out.Verdict, out.Err)
	}
	if n := len(f.creations()); n != 3 {
		t.Fatalf("created %d streams, want the 2 precondition failures and the probe", n)
	}

	clock.Advance(time.Second)
	f.setCreateErr(nil)
	if out := w.Append(ctx, [][]byte{{1}}); out.Err != nil {
		t.Fatalf("probe on the recovered table failed: %v", out.Err)
	}
	if n := len(f.creations()); n != 4 {
		t.Fatalf("created %d streams, want 4", n)
	}
}

// A clean acknowledgement while a probe is still being created ends the
// streak, so a probe that then fails with an error needing no fresh stream
// restarts no cooldown, and the next creation goes ahead at once. That holds
// when a new streak has begun meanwhile too: the probe belongs to the streak
// that ended, so it must not extend the cooldown of the new one.
func TestWriterProbeCreationErrorAfterRecoveryStartsNoCooldown(t *testing.T) {
	t.Run("writer healthy", func(t *testing.T) { testProbeCreationErrorAfterRecovery(t, false) })
	t.Run("new streak", func(t *testing.T) { testProbeCreationErrorAfterRecovery(t, true) })
}

func testProbeCreationErrorAfterRecovery(t *testing.T, newStreak bool) {
	clock := newRecreateClock()
	f := &outageFactory{clock: clock, appendErr: status.Error(codes.FailedPrecondition, "precondition failed")}
	w := newOutageWriter(clock, f, 0)
	w.opts.StreamPoolSize = 2
	g := newGatedProbeFactory(f)
	w.factory = g.create
	defer closeWriterBounded(t, w)
	var donePending chan AppendOutcome
	defer func() {
		if donePending != nil {
			_, _ = drainWriterValue(t, donePending, "the append waiting for the probe")
		}
	}()
	defer g.release()
	ctx := context.Background()

	// The precondition fails the first slot's stream and then the second
	// slot's fresh one, which the writer keeps. The first slot is left
	// without a stream.
	for i := range 2 {
		if out := w.Append(ctx, [][]byte{{1}}); out.Err == nil {
			t.Fatalf("precondition failure %d: verdict %+v, want an error", i+1, out.Verdict)
		}
	}

	// Once the cooldown has passed, the first slot probes. Its creation is
	// held while the kept stream's next append succeeds.
	clock.Advance(time.Second)
	g.arm()
	done := make(chan AppendOutcome, 1)
	donePending = done
	go func() { done <- w.Append(ctx, [][]byte{{1}}) }()
	waitClosed(t, g.entered, "the probe's stream creation")
	f.setAppendErr(nil)
	if out := w.Append(ctx, [][]byte{{1}}); out.Err != nil {
		t.Fatalf("append on the kept stream after the precondition cleared failed: %v", out.Err)
	}
	if newStreak {
		// The kept stream then fails for a missing table: the first failure
		// of a new streak, which retires the stream and allows an immediate
		// recreation.
		f.setAppendErr(tableNotFoundErr(t))
		if out := w.Append(ctx, [][]byte{{1}}); !out.Verdict.StreamRecreate {
			t.Fatalf("first failure of a new streak: verdict %+v, want a stream recreation", out.Verdict)
		}
		f.setAppendErr(nil)
	}

	f.setCreateErr(status.Error(codes.Unavailable, "backend unavailable"))
	g.release()
	out := awaitOutcome(t, done, "the append waiting for the probe")
	donePending = nil
	if out.Err == nil || out.Verdict.StreamRecreate {
		t.Fatalf("probe creation failure: verdict %+v (error %v), want a failure that needs no fresh stream",
			out.Verdict, out.Err)
	}
	awaitWriterWaitGroupTimeout(t, &w.constructorWG, 10*time.Second, "probe constructor goroutine")

	f.setCreateErr(nil)
	if out := w.Append(ctx, [][]byte{{1}}); out.Err != nil {
		t.Fatalf("creation after the probe failed: %v", out.Err)
	}
	if n := g.calls.Load(); n != 4 {
		t.Fatalf("factory called %d times, want the 2 failed streams, the probe, and the next", n)
	}
}

// --- pipelined batches in a stream outage ---

// pipelinedOutageFactory opens streams whose requests are answered, in the
// order they were sent, with the next scripted error, or with fallback once
// the script runs out. A request still unanswered when its stream closes
// gets the cancellation managedwriter reports for one cut off by the close
// instead. dispatchErrs fails the AppendRows call itself for the request
// sent at the same index.
type pipelinedOutageFactory struct {
	mu           sync.Mutex
	script       []error
	fallback     error
	dispatchErrs map[int]error
	created      int
	appended     int
}

func (f *pipelinedOutageFactory) create(context.Context, ...managedwriter.WriterOption) (stream, error) {
	f.mu.Lock()
	f.created++
	f.mu.Unlock()
	var closed atomic.Bool
	return &funcStream{
		appendFn: func(context.Context, [][]byte) (appendResult, error) {
			f.mu.Lock()
			i := f.appended
			f.appended++
			err, dispatchErr := f.fallback, f.dispatchErrs[i]
			if i < len(f.script) {
				err = f.script[i]
			}
			f.mu.Unlock()
			if dispatchErr != nil {
				return nil, dispatchErr
			}
			return &callbackAppendResult{getFn: func(context.Context) (int64, error) {
				if closed.Load() {
					return 0, status.Error(codes.Canceled, "stream closed")
				}
				return 0, err
			}}, nil
		},
		closeFn: func() error {
			closed.Store(true)
			return nil
		},
	}, nil
}

// counts returns how many streams the factory opened and how many requests
// were sent on them.
func (f *pipelinedOutageFactory) counts() (created, appended int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.created, f.appended
}

// newPipelinedOutageWriter returns a writer with one stream slot that sends
// every row as a request of its own, with up to inflight requests awaiting
// their answers at once.
func newPipelinedOutageWriter(clock *recreateClock, f *pipelinedOutageFactory, inflight int) *Writer {
	return &Writer{
		opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "t",
			MaxRequestBytes:     1,
			MaxInflightRequests: inflight,
			Now:                 clock.Now,
		},
		factory: f.create,
	}
}

// With retries disabled and quarantine on, a stream outage fails a batch
// permanently, so the exporter quarantines its rows. When the batch went
// out as several requests, the answer that dooms the stream must not cut
// the others off: a request torn down by the stream's retirement is
// uncertain, which outranks the permanent verdict and sends the batch back
// for a retry that never comes. The stream is retired once the batch's
// requests on it are answered, and the rest of the batch is not sent.
func TestWriterRetryDisabledPipelinedOutageStaysPermanent(t *testing.T) {
	for name, tc := range sustainedOutageErrors(t) {
		t.Run(name, func(t *testing.T) {
			f := &pipelinedOutageFactory{fallback: tc.err}
			w := newPipelinedOutageWriter(newRecreateClock(), f, 4)
			w.opts.RetryDisabled = true
			w.opts.QuarantineEnabled = true
			defer closeWriterBounded(t, w)

			out := w.Append(context.Background(), [][]byte{{1}, {2}, {3}})
			if !isTerminal(out.Verdict) || out.Verdict.Label != tc.label {
				t.Fatalf("verdict %+v, want permanent with label %s", out.Verdict, tc.label)
			}
			if out.AcknowledgedRows != 0 {
				t.Fatalf("%d rows acknowledged, want none", out.AcknowledgedRows)
			}
			if created, appended := f.counts(); created != 1 || appended != 3 {
				t.Fatalf("%d streams opened and %d requests sent, want one stream carrying all 3", created, appended)
			}
			if w.hasCurrentStream() {
				t.Fatal("the failed stream was never retired")
			}
		})
	}

	// A request whose AppendRows call fails at once dooms the stream too.
	// The requests sent before it are still answered on the stream, and none
	// is sent after it.
	t.Run("failure at dispatch", func(t *testing.T) {
		notFound := tableNotFoundErr(t)
		f := &pipelinedOutageFactory{fallback: notFound, dispatchErrs: map[int]error{2: notFound}}
		w := newPipelinedOutageWriter(newRecreateClock(), f, 4)
		w.opts.RetryDisabled = true
		w.opts.QuarantineEnabled = true
		defer closeWriterBounded(t, w)

		out := w.Append(context.Background(), [][]byte{{1}, {2}, {3}, {4}, {5}})
		if !isTerminal(out.Verdict) || out.Verdict.Label != LabelInvalidStream {
			t.Fatalf("verdict %+v, want permanent with label %s", out.Verdict, LabelInvalidStream)
		}
		if created, appended := f.counts(); created != 1 || appended != 3 {
			t.Fatalf("%d streams opened and %d requests sent, want one stream and no request after the failed one",
				created, appended)
		}
		if w.hasCurrentStream() {
			t.Fatal("the failed stream was never retired")
		}
	})

	// A request answered after the one that doomed the stream can still be
	// acknowledged. Its rows are delivered, and the stream is retired all
	// the same once the batch's last answer is in.
	t.Run("later request acknowledged", func(t *testing.T) {
		f := &pipelinedOutageFactory{script: []error{tableNotFoundErr(t), nil}}
		w := newPipelinedOutageWriter(newRecreateClock(), f, 4)
		w.opts.RetryDisabled = true
		w.opts.QuarantineEnabled = true
		defer closeWriterBounded(t, w)

		out := w.Append(context.Background(), [][]byte{{1}, {2}})
		if !isTerminal(out.Verdict) || out.Verdict.Label != LabelInvalidStream {
			t.Fatalf("verdict %+v, want permanent with label %s", out.Verdict, LabelInvalidStream)
		}
		if out.AcknowledgedRows != 1 {
			t.Fatalf("%d rows acknowledged, want the later request's one", out.AcknowledgedRows)
		}
		if w.hasCurrentStream() {
			t.Fatal("the failed stream was never retired")
		}
	})
}

// Retiring a stream cuts off the requests in flight on it, and in a shared
// multiplexed pool of several slots, those in flight on any slot.
func TestWriterRetirementTearsDownFollowsPoolSharing(t *testing.T) {
	gen, other := &streamGeneration{}, &streamGeneration{}
	onOther := []pendingAppend{{gen: other}}
	for _, tc := range []struct {
		name        string
		multiplexed bool
		slots       int
		inflight    []pendingAppend
		want        bool
	}{
		{name: "nothing in flight", slots: 1},
		{name: "request on the stream", slots: 2, inflight: []pendingAppend{{gen: other}, {gen: gen}}, want: true},
		{name: "dedicated streams, request on another", slots: 2, inflight: onOther},
		{name: "one multiplexed slot, request on another", multiplexed: true, slots: 1, inflight: onOther},
		{name: "shared multiplexed pool, request on another", multiplexed: true, slots: 2, inflight: onOther, want: true},
		{name: "shared multiplexed pool, nothing in flight", multiplexed: true, slots: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &Writer{multiplexed: tc.multiplexed}
			if got := w.retirementTearsDown(gen, tc.inflight, tc.slots); got != tc.want {
				t.Fatalf("retirementTearsDown = %v, want %v", got, tc.want)
			}
		})
	}
}

// One request at a time, a permanent verdict used to let the rest of the
// batch go out, each request on a fresh stream, so a single batch spent the
// streak's immediate recreations. Retiring the stream now ends the batch's
// dispatch, so the outage counts once and the next batch still recreates
// its stream at once.
func TestWriterRetryDisabledSerialOutageStopsDispatch(t *testing.T) {
	f := &pipelinedOutageFactory{fallback: tableNotFoundErr(t)}
	w := newPipelinedOutageWriter(newRecreateClock(), f, 1)
	w.opts.RetryDisabled = true
	w.opts.QuarantineEnabled = true
	defer closeWriterBounded(t, w)
	ctx := context.Background()

	out := w.Append(ctx, [][]byte{{1}, {2}, {3}})
	if !isTerminal(out.Verdict) || out.Verdict.Label != LabelInvalidStream {
		t.Fatalf("verdict %+v, want permanent with label %s", out.Verdict, LabelInvalidStream)
	}
	if created, appended := f.counts(); created != 1 || appended != 1 {
		t.Fatalf("%d streams opened and %d requests sent, want one of each", created, appended)
	}
	if out := w.Append(ctx, [][]byte{{4}}); !isTerminal(out.Verdict) {
		t.Fatalf("next batch: verdict %+v, want permanent", out.Verdict)
	}
	if created, appended := f.counts(); created != 2 || appended != 2 {
		t.Fatalf("next batch: %d streams opened and %d requests sent, want an immediate recreation carrying it",
			created, appended)
	}
}

// Past the retry horizon a stream outage fails batches permanently. A probe
// that finds the table still gone fails the whole pipelined batch it
// carries the same way, instead of leaving uncertain the requests that
// retiring the probe's stream would cut off.
func TestWriterRetryHorizonPipelinedProbeStaysPermanent(t *testing.T) {
	clock := newRecreateClock()
	f := &pipelinedOutageFactory{fallback: tableNotFoundErr(t)}
	w := newPipelinedOutageWriter(clock, f, 4)
	w.opts.RetryHorizon = 10 * time.Second
	w.opts.QuarantineEnabled = true
	defer closeWriterBounded(t, w)
	ctx := context.Background()

	for i := range 3 {
		if out := w.Append(ctx, [][]byte{{1}}); !out.Verdict.StreamRecreate {
			t.Fatalf("failure %d: verdict %+v, want a stream recreation", i+1, out.Verdict)
		}
	}
	clock.Advance(10 * time.Second)
	out := w.Append(ctx, [][]byte{{1}, {2}, {3}})
	if !isTerminal(out.Verdict) || out.Verdict.Label != LabelInvalidStream {
		t.Fatalf("probe at the horizon: verdict %+v, want permanent with label %s", out.Verdict, LabelInvalidStream)
	}
	if created, appended := f.counts(); created != 4 || appended != 6 {
		t.Fatalf("%d streams opened and %d requests sent, want the probe's stream to carry the whole batch",
			created, appended)
	}
}

// While a retry remains, a stream recreation sends the batch back for a
// replay whatever its other requests would have drawn. The stream is retired
// at once instead of being kept open for their answers, and the requests it
// cuts off count as possibly applied, as before: only a terminal verdict
// waits for the batch's answers and stands in for the requests cut off.
func TestWriterRetryablePipelinedOutageRetiresStreamAtOnce(t *testing.T) {
	f := &pipelinedOutageFactory{fallback: tableNotFoundErr(t)}
	w := newPipelinedOutageWriter(newRecreateClock(), f, 4)
	w.opts.QuarantineEnabled = true
	defer closeWriterBounded(t, w)

	out := w.Append(context.Background(), [][]byte{{1}, {2}, {3}})
	if out.Verdict.Class != Uncertain || out.Verdict.Label != LabelUncertainAck {
		t.Fatalf("verdict %+v, want the uncertain verdict of the requests the retirement cut off", out.Verdict)
	}
	if created, appended := f.counts(); created != 1 || appended != 3 {
		t.Fatalf("%d streams opened and %d requests sent, want one stream carrying all 3", created, appended)
	}
}

// A request that is genuinely uncertain keeps its batch uncertain, even when
// another request of the batch found the stream doomed: a deadline the
// service reports, or a connection that drops by itself, says nothing about
// whether the service applied the request's rows.
func TestWriterPipelinedOutageKeepsGenuineUncertainty(t *testing.T) {
	for name, uncertain := range map[string]error{
		"deadline exceeded":  status.Error(codes.DeadlineExceeded, "deadline exceeded"),
		"connection dropped": io.EOF,
	} {
		t.Run(name, func(t *testing.T) {
			notFound := tableNotFoundErr(t)
			f := &pipelinedOutageFactory{script: []error{notFound, uncertain, notFound}}
			w := newPipelinedOutageWriter(newRecreateClock(), f, 4)
			w.opts.RetryDisabled = true
			w.opts.QuarantineEnabled = true
			defer closeWriterBounded(t, w)

			if out := w.Append(context.Background(), [][]byte{{1}, {2}, {3}}); out.Verdict.Class != Uncertain {
				t.Fatalf("verdict %+v, want uncertain", out.Verdict)
			}
		})
	}
}

// Another caller whose own request fails on the stream can retire it while
// a batch still has requests in flight there. Those requests went out on
// the same connection after the one whose answer doomed the stream, so they
// would have drawn the same answer: the batch stays permanent rather than
// uncertain.
func TestWriterConcurrentRetirementKeepsPipelinedOutagePermanent(t *testing.T) {
	notFound := tableNotFoundErr(t)
	var (
		creations           atomic.Int32
		doomedRead, closed  = make(chan struct{}), make(chan struct{})
		readOnce, closeOnce sync.Once
	)
	// awaitOr returns err once ch closes, or an uncertain failure if it
	// never does.
	awaitOr := func(ctx context.Context, ch <-chan struct{}, err error) error {
		timer := time.NewTimer(10 * time.Second)
		defer timer.Stop()
		select {
		case <-ch:
			return err
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return status.Error(codes.DeadlineExceeded, "the test's stream never progressed")
		}
	}
	s := &funcStream{
		appendFn: func(_ context.Context, rows [][]byte) (appendResult, error) {
			var get func(context.Context) error
			switch rows[0][0] {
			case 'a':
				// The batch's first request dooms the stream.
				get = func(context.Context) error {
					readOnce.Do(func() { close(doomedRead) })
					return notFound
				}
			case 'b':
				// The other caller's request is answered after it.
				get = func(ctx context.Context) error { return awaitOr(ctx, doomedRead, notFound) }
			default:
				// The batch's later requests end only when the stream closes.
				get = func(ctx context.Context) error {
					return awaitOr(ctx, closed, status.Error(codes.Canceled, "stream closed"))
				}
			}
			return &callbackAppendResult{getFn: func(ctx context.Context) (int64, error) { return 0, get(ctx) }}, nil
		},
		closeFn: func() error {
			closeOnce.Do(func() { close(closed) })
			return nil
		},
	}
	w := &Writer{
		opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "t",
			MaxRequestBytes:     1,
			MaxInflightRequests: 8,
			RetryDisabled:       true,
			QuarantineEnabled:   true,
		},
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			creations.Add(1)
			return s, nil
		},
	}
	defer closeWriterBounded(t, w)
	var pending []pendingAppendOutcome
	defer func() {
		drainPendingAppendOutcomes(t, pending)
	}()
	defer func() {
		readOnce.Do(func() { close(doomedRead) })
		closeOnce.Do(func() { close(closed) })
	}()
	ctx := context.Background()

	batch, other := make(chan AppendOutcome, 1), make(chan AppendOutcome, 1)
	pending = append(pending,
		pendingAppendOutcome{name: "the pipelined batch", ch: batch},
		pendingAppendOutcome{name: "the other caller's batch", ch: other},
	)
	go func() { batch <- w.Append(ctx, [][]byte{{'a'}, {'x'}, {'x'}}) }()
	go func() { other <- w.Append(ctx, [][]byte{{'b'}}) }()
	for _, c := range []struct {
		what string
		ch   chan AppendOutcome
	}{{"the pipelined batch", batch}, {"the other caller's batch", other}} {
		out := awaitOutcome(t, c.ch, c.what)
		markPendingOutcomeDrained(t, pending, c.ch)
		if !isTerminal(out.Verdict) || out.Verdict.Label != LabelInvalidStream {
			t.Errorf("%s: verdict %+v, want permanent with label %s", c.what, out.Verdict, LabelInvalidStream)
		}
	}
	if n := creations.Load(); n != 1 {
		t.Fatalf("%d streams opened, want the one both callers shared", n)
	}
}

// --- slot selection while stream creation is refused ---

// exhaustPreconditionPool fails a pool's first stream with a bare
// FailedPrecondition, and then the fresh stream that failure earns, so the
// writer keeps the fresh stream and refuses new ones for a cooldown. It
// clears the failure and returns the slot of the kept stream, the only slot
// holding one.
func exhaustPreconditionPool(t *testing.T, w *Writer, f *outageFactory) *streamSlot {
	t.Helper()
	ctx := context.Background()
	f.setAppendErr(status.Error(codes.FailedPrecondition, "precondition failed"))
	if out := w.Append(ctx, [][]byte{{1}}); !out.Verdict.SingleRecreate {
		t.Fatalf("first failure: verdict %+v, want a single stream recreation", out.Verdict)
	}
	if out := w.Append(ctx, [][]byte{{1}}); out.Err == nil || out.Verdict.StreamRecreate {
		t.Fatalf("failure on the fresh stream: verdict %+v (error %v), want a failure that keeps the stream",
			out.Verdict, out.Err)
	}
	f.setAppendErr(nil)
	var kept []*streamSlot
	for _, s := range w.slots {
		s.mu.Lock()
		live := s.ms != nil
		s.mu.Unlock()
		if live {
			kept = append(kept, s)
		}
	}
	if len(kept) != 1 {
		t.Fatalf("%d slots hold a stream, want only the kept one", len(kept))
	}
	return kept[0]
}

// awaitCondition fails the test unless cond holds within a real-time bound
// that only a hang can exceed.
func awaitCondition(t *testing.T, what string, cond func() bool) {
	t.Helper()
	awaitWriterCondition(t, 10*time.Second, cond, func() string { return what })
}

// While the governor refuses new streams, a batch whose slot scan starts at
// a slot without a stream must go to the slot that holds one. Starting a
// stream there could only return the refusal, so the batch would be
// quarantined or retried although the kept stream could take it. A single
// slot has no other slot to try.
func TestWriterRoutesBatchToKeptStreamWhileCreationIsRefused(t *testing.T) {
	forEachExhaustedPrecondition(t, func(t *testing.T, tc exhaustedPrecondition) {
		for _, pool := range []struct {
			name        string
			size        int
			multiplexed bool
		}{
			{"single slot", 1, false},
			{"dedicated streams", 4, false},
			{"shared multiplexed pool", 4, true},
		} {
			t.Run(pool.name, func(t *testing.T) {
				clock := newRecreateClock()
				f := &outageFactory{clock: clock}
				w := newOutageWriter(clock, f, 0)
				w.opts.StreamPoolSize = pool.size
				w.opts.QuarantineEnabled = tc.quarantine
				w.multiplexed = pool.multiplexed
				defer closeWriterBounded(t, w)
				kept := exhaustPreconditionPool(t, w, f)

				// The next scan starts at the slot after the kept one.
				w.nextSlot.Store(uint64(kept.index + 1))
				if out := w.Append(context.Background(), [][]byte{{2}}); out.Err != nil {
					t.Fatalf("append during the cooldown: %v (verdict %+v), want it acknowledged on the kept stream",
						out.Err, out.Verdict)
				}
				if n := len(f.creations()); n != 2 {
					t.Fatalf("%d stream creations, want only the original and the fresh one", n)
				}
			})
		}
	})
}

// A batch split into several requests must not spill its later requests
// onto slots without a stream while the governor refuses new streams: the
// first request has gone out on the kept stream, and a refusal for another
// would fail the whole batch. They follow it on the kept stream, and wait
// for a window there when it has none free.
func TestWriterSplitBatchDoesNotSpillOntoRefusedSlots(t *testing.T) {
	for _, window := range []int{1, 3} {
		t.Run(fmt.Sprintf("window %d", window), func(t *testing.T) {
			clock := newRecreateClock()
			f := &outageFactory{clock: clock}
			w := newOutageWriter(clock, f, 0)
			w.opts.StreamPoolSize = 4
			w.opts.QuarantineEnabled = true
			w.opts.MaxRequestBytes = 1
			w.opts.MaxInflightRequests = window
			defer closeWriterBounded(t, w)
			kept := exhaustPreconditionPool(t, w, f)

			w.nextSlot.Store(uint64(kept.index))
			out := w.Append(context.Background(), [][]byte{{1}, {2}, {3}})
			if out.Err != nil || out.AcknowledgedRows != 3 {
				t.Fatalf("split batch during the cooldown: %d rows acknowledged, error %v (verdict %+v), want all 3",
					out.AcknowledgedRows, out.Err, out.Verdict)
			}
		})
	}
}

// Once the cooldown has passed, one slot probes the table with a new stream.
// While that probe is being created the governor refuses every other
// creation, so batches go to the kept stream instead of to another slot
// without a stream.
func TestWriterRoutesBatchToKeptStreamWhileProbeIsCreated(t *testing.T) {
	clock := newRecreateClock()
	f := &outageFactory{clock: clock}
	w := newOutageWriter(clock, f, 0)
	w.opts.StreamPoolSize = 4
	w.opts.QuarantineEnabled = true
	g := newGatedProbeFactory(f)
	w.factory = g.create
	t.Cleanup(func() { closeWriterBounded(t, w) })
	t.Cleanup(g.release)
	ctx := context.Background()
	kept := exhaustPreconditionPool(t, w, f)

	clock.Advance(streamRecreateCooldownBase)
	g.arm()
	w.nextSlot.Store(uint64(kept.index + 1))
	probe := make(chan AppendOutcome, 1)
	probeJoined := false
	go func() { probe <- w.Append(ctx, [][]byte{{1}}) }()
	t.Cleanup(func() {
		g.release()
		if !probeJoined {
			_, _ = drainWriterValueUntil(t, probe, time.Now().Add(10*time.Second), "probe goroutine")
		}
	})
	waitClosed(t, g.entered, "the probe's stream creation")

	if out := w.Append(ctx, [][]byte{{2}}); out.Err != nil {
		t.Fatalf("append while the probe is created: %v (verdict %+v), want it acknowledged on the kept stream",
			out.Err, out.Verdict)
	}
	if n := g.calls.Load(); n != 3 {
		t.Fatalf("%d stream creations started, want the original, the fresh one and the probe", n)
	}
	g.release()
	probeJoined = true
	if out := awaitOutcome(t, probe, "the probe"); out.Err != nil {
		t.Fatalf("probe: %v, want its append acknowledged once its stream exists", out.Err)
	}
}

// With no slot holding a live stream, a slot without one is still chosen
// while the governor refuses creations. The batch gets the refusal at once,
// during a cooldown and while another slot creates the probe, and the probe
// is admitted once the cooldown has passed.
func TestWriterChoosesSlotWithoutStreamWhenNoneIsLive(t *testing.T) {
	clock := newRecreateClock()
	f := &outageFactory{clock: clock, createErr: status.Error(codes.NotFound, "table missing")}
	w := newOutageWriter(clock, f, 0)
	w.opts.StreamPoolSize = 4
	g := newGatedProbeFactory(f)
	w.factory = g.create
	t.Cleanup(func() { closeWriterBounded(t, w) })
	t.Cleanup(g.release)

	failStreamCreations(t, w, 3)
	// A refusal comes back at once. The deadline only keeps a batch that
	// waits on the probe instead from hanging the test.
	refused := func(what string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var refusal *recreateRefusal
		if out := w.Append(ctx, [][]byte{{1}}); !errors.As(out.Err, &refusal) || !isRecreateRefusal(out.Verdict) {
			t.Fatalf("%s: verdict %+v (error %v), want a retryable refusal", what, out.Verdict, out.Err)
		}
	}
	for i := range 4 {
		refused(fmt.Sprintf("append %d during the cooldown", i+1))
	}

	clock.Advance(streamRecreateCooldownBase)
	f.setCreateErr(nil)
	g.arm()
	probe := make(chan AppendOutcome, 1)
	probeJoined := false
	go func() { probe <- w.Append(context.Background(), [][]byte{{1}}) }()
	t.Cleanup(func() {
		g.release()
		if !probeJoined {
			_, _ = drainWriterValueUntil(t, probe, time.Now().Add(10*time.Second), "probe goroutine")
		}
	})
	waitClosed(t, g.entered, "the probe's stream creation")
	for i := range 4 {
		refused(fmt.Sprintf("append %d while the probe is created", i+1))
	}
	if n := g.calls.Load(); n != 4 {
		t.Fatalf("%d stream creations started, want the 3 that failed and the probe", n)
	}
	g.release()
	probeJoined = true
	if out := awaitOutcome(t, probe, "the probe"); out.Err != nil {
		t.Fatalf("probe: %v, want its append acknowledged once its stream exists", out.Err)
	}
}

// A caller with nothing in flight that finds the kept stream's window full
// waits for that window while the governor refuses new streams, instead of
// being refused at a slot without a stream.
func TestWriterWaitsForKeptStreamWhileCreationIsRefused(t *testing.T) {
	clock := newRecreateClock()
	f := &outageFactory{clock: clock}
	w := newOutageWriter(clock, f, 0)
	w.opts.StreamPoolSize = 4
	w.opts.QuarantineEnabled = true
	defer closeWriterBounded(t, w)
	var pending []pendingAppendOutcome
	defer func() {
		drainPendingAppendOutcomes(t, pending)
	}()
	ctx := context.Background()
	kept := exhaustPreconditionPool(t, w, f)

	busy := newControlledResult()
	release := sync.OnceFunc(func() { busy.complete(nil) })
	defer release()
	f.setNext(busy)
	w.nextSlot.Store(uint64(kept.index))
	first := make(chan AppendOutcome, 1)
	pending = append(pending, pendingAppendOutcome{name: "the first batch", ch: first})
	go func() { first <- w.Append(ctx, [][]byte{{1}}) }()
	awaitCondition(t, "the first batch's request on the kept stream", func() bool {
		kept.mu.Lock()
		defer kept.mu.Unlock()
		return kept.ms != nil && kept.ms.dispatched == 1
	})

	// The second batch's scan starts at a slot without a stream.
	waiting := make(chan struct{})
	waitOnce := sync.OnceFunc(func() { close(waiting) })
	w.onSlotWait = waitOnce
	second := make(chan AppendOutcome, 1)
	pending = append(pending, pendingAppendOutcome{name: "the second batch", ch: second})
	go func() { second <- w.Append(ctx, [][]byte{{2}}) }()
	waitTimer := time.NewTimer(10 * time.Second)
	defer waitTimer.Stop()
	select {
	case <-waiting:
	case out := <-second:
		markPendingOutcomeDrained(t, pending, second)
		t.Fatalf("second batch finished while the kept stream was busy: verdict %+v (error %v)", out.Verdict, out.Err)
	case <-waitTimer.C:
		t.Fatal("timed out waiting for the second batch to wait for the kept stream's window")
	}
	release()
	for _, c := range []struct {
		what string
		ch   chan AppendOutcome
	}{{"the first batch", first}, {"the second batch", second}} {
		out := awaitOutcome(t, c.ch, c.what)
		markPendingOutcomeDrained(t, pending, c.ch)
		if out.Err != nil {
			t.Fatalf("%s: %v (verdict %+v), want it acknowledged", c.what, out.Err, out.Verdict)
		}
	}
}

// governorState is a stream recreation governor state that the slot
// selection tests set directly, with whether the governor refuses a stream
// creation in it.
type governorState struct {
	consecutive int
	// cooldown is how long from now stream creation is held off.
	cooldown  time.Duration
	probe     bool
	exhausted bool
	refused   bool
}

func (g governorState) apply(w *Writer, now time.Time) {
	w.recreateMu.Lock()
	defer w.recreateMu.Unlock()
	w.consecutiveRecreateFailures = g.consecutive
	if g.consecutive > 0 {
		w.recreateOutageSince = now
		w.recreateNotBefore = now.Add(g.cooldown)
		w.recreateStreak.Store(true)
	}
	w.recreateProbeInFlight = g.probe
	w.singleRecreateSpent = g.exhausted
	w.singleRecreateExhausted = g.exhausted
	w.recreateLastSingle = g.exhausted
}

// Governor states for the slot selection tests. A probe flag can outlive
// the streak that set it, or predate the point at which a streak gates its
// creations, and refuses nothing then.
var (
	governorCooling        = governorState{consecutive: 3, cooldown: time.Second, refused: true}
	governorProbing        = governorState{consecutive: 3, probe: true, refused: true}
	governorCooled         = governorState{consecutive: 3}
	governorIdle           = governorState{}
	governorStaleProbe     = governorState{probe: true}
	governorEarlyProbe     = governorState{consecutive: 1, probe: true}
	governorExhaustedProbe = governorState{consecutive: 2, exhausted: true, probe: true, refused: true}
)

// newSelectionWriter returns a writer with a dispatch window of one whose
// governor is in state.
func newSelectionWriter(state governorState) *Writer {
	clock := newRecreateClock()
	w := &Writer{opts: WriterOptions{Project: "p", Dataset: "d", Table: "t", MaxInflightRequests: 1, Now: clock.Now}}
	state.apply(w, clock.Now())
	return w
}

// Slots for the slot selection tests, for a dispatch window of one.
func liveTestSlot() *streamSlot {
	return &streamSlot{ms: &streamGeneration{retiredDone: make(chan struct{})}}
}

func busyTestSlot() *streamSlot {
	s := &streamSlot{ms: &streamGeneration{dispatched: 1, retiredDone: make(chan struct{})}}
	s.pending.Store(1)
	return s
}

func coldTestSlot() *streamSlot { return &streamSlot{} }

func creatingTestSlot() *streamSlot {
	return &streamSlot{creation: &streamCreation{done: make(chan struct{})}, activeGenerations: 1}
}

func drainingTestSlot() *streamSlot {
	return &streamSlot{activeGenerations: maxActiveStreamGenerations}
}

func retiringTestSlot() *streamSlot {
	return &streamSlot{retiring: true, ms: &streamGeneration{retiredDone: make(chan struct{})}}
}

func retiredTestSlot() *streamSlot {
	return &streamSlot{ms: &streamGeneration{retired: true, retiredDone: make(chan struct{})}}
}

// While the governor refuses stream creation and some slot holds a live
// stream, selectSlot ranks every slot without one below every slot with
// one, even one whose window is full: a slot without a stream could only
// return the refusal, and a stream another caller is creating may never be
// ready. The slot whose creation the caller started still comes first.
// Without a live stream, or while creation is allowed, selection is as
// before. Each case also checks that admitStreamCreation agrees on whether
// the governor refuses.
func TestSelectSlotWhileCreationIsRefused(t *testing.T) {
	const none = -1
	tests := []struct {
		name   string
		state  governorState
		slots  []func() *streamSlot
		start  int
		waitOn int
		want   int
	}{
		{"cooldown prefers the live stream", governorCooling,
			[]func() *streamSlot{coldTestSlot, coldTestSlot, liveTestSlot}, 0, none, 2},
		{"cooldown prefers a busy live stream", governorCooling,
			[]func() *streamSlot{coldTestSlot, busyTestSlot, coldTestSlot}, 2, none, 1},
		{"a draining slot ranks below a busy live stream", governorCooling,
			[]func() *streamSlot{drainingTestSlot, coldTestSlot, busyTestSlot}, 0, none, 2},
		{"probe in flight prefers the live stream", governorProbing,
			[]func() *streamSlot{creatingTestSlot, coldTestSlot, liveTestSlot}, 1, none, 2},
		{"a busy live stream beats the probe being created", governorProbing,
			[]func() *streamSlot{creatingTestSlot, busyTestSlot, coldTestSlot}, 0, none, 1},
		{"the caller's own creation comes first", governorProbing,
			[]func() *streamSlot{busyTestSlot, creatingTestSlot}, 0, 1, 1},
		{"without a live stream a slot without one is chosen", governorCooling,
			[]func() *streamSlot{drainingTestSlot, coldTestSlot, coldTestSlot}, 0, none, 1},
		{"a retiring stream is not live", governorCooling,
			[]func() *streamSlot{retiringTestSlot, coldTestSlot}, 0, none, 1},
		{"a retired stream is not live", governorCooling,
			[]func() *streamSlot{retiredTestSlot, coldTestSlot}, 0, none, 1},
		{"cooldown passed", governorCooled,
			[]func() *streamSlot{busyTestSlot, coldTestSlot}, 0, none, 1},
		{"no streak", governorIdle,
			[]func() *streamSlot{busyTestSlot, coldTestSlot}, 0, none, 1},
		{"probe flag outside a streak", governorStaleProbe,
			[]func() *streamSlot{busyTestSlot, coldTestSlot}, 0, none, 1},
		{"probe flag before the streak gates creations", governorEarlyProbe,
			[]func() *streamSlot{coldTestSlot, liveTestSlot}, 0, none, 0},
		{"probe after an exhausted precondition", governorExhaustedProbe,
			[]func() *streamSlot{coldTestSlot, liveTestSlot}, 0, none, 1},
		{"probe in flight without a live stream skips the probing slot", governorProbing,
			[]func() *streamSlot{creatingTestSlot, coldTestSlot}, 0, none, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := newSelectionWriter(tc.state)
			slots := make([]*streamSlot, len(tc.slots))
			for i, slot := range tc.slots {
				slots[i] = slot()
				slots[i].index = i
			}
			var waitOn *streamCreation
			if tc.waitOn != none {
				waitOn = slots[tc.waitOn].creation
			}
			if got := w.selectSlot(slots, tc.start, waitOn); got != slots[tc.want] {
				t.Errorf("selectSlot chose slot %d, want slot %d", got.index, tc.want)
			}
			if _, refusal := w.admitStreamCreation(); (refusal != nil) != tc.state.refused {
				t.Errorf("admitStreamCreation refusal = %v, want refused = %t", refusal, tc.state.refused)
			}
		})
	}
	t.Run("stale waitOn creation on same slot does not outrank busy live stream", func(t *testing.T) {
		w := newSelectionWriter(governorProbing)
		slots := []*streamSlot{busyTestSlot(), creatingTestSlot()}
		slots[0].index, slots[1].index = 0, 1
		staleCreation := &streamCreation{done: make(chan struct{})}
		if got := w.selectSlot(slots, 1, staleCreation); got != slots[0] {
			t.Errorf("selectSlot with stale waitOn creation chose slot %d, want busy live slot 0", got.index)
		}
	})
}

// waitForAnySlotOrBytes returns at once for a slot without a stream only
// when that slot could start one. While the governor refuses creations and
// another slot holds a live stream, the caller waits for that stream's
// window instead of spinning back into a selection that picks it again.
func TestWriterWaitForAnySlotIgnoresRefusedColdSlots(t *testing.T) {
	t.Run("refused with a live stream", func(t *testing.T) {
		w := newSelectionWriter(governorCooling)
		waiting := make(chan struct{})
		w.onSlotWait = sync.OnceFunc(func() { close(waiting) })
		kept := busyTestSlot()
		slots := []*streamSlot{coldTestSlot(), kept}
		done := make(chan error, 1)
		doneJoined := false
		defer func() {
			if !doneJoined {
				_, _ = drainWriterValue(t, done, "waitForAnySlotOrBytes")
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		go func() { done <- w.waitForAnySlotOrBytes(ctx, slots, 0) }()
		parkTimer := time.NewTimer(10 * time.Second)
		defer parkTimer.Stop()
		select {
		case <-waiting:
		case err := <-done:
			doneJoined = true
			t.Fatalf("returned %v while the only live stream's window was full", err)
		case <-parkTimer.C:
			t.Fatal("timed out waiting for the caller to wait for the live stream's window")
		}
		kept.mu.Lock()
		kept.ms.dispatched = 0
		w.notifySlotChangeLocked(kept.ms)
		kept.mu.Unlock()
		wakeTimer := time.NewTimer(10 * time.Second)
		defer wakeTimer.Stop()
		select {
		case err := <-done:
			doneJoined = true
			if err != nil {
				t.Fatalf("returned %v once the live stream's window opened, want nil", err)
			}
		case <-wakeTimer.C:
			t.Fatal("still waiting after the live stream's window opened")
		}
	})
	t.Run("wall clock wakes when cooldown expires", func(t *testing.T) {
		w := &Writer{opts: WriterOptions{Project: "p", Dataset: "d", Table: "t", MaxInflightRequests: 1}}
		governorState{consecutive: 3, cooldown: 500 * time.Millisecond, refused: true}.apply(w, time.Now())
		waiting := make(chan struct{})
		w.onSlotWait = sync.OnceFunc(func() { close(waiting) })
		slots := []*streamSlot{coldTestSlot(), busyTestSlot()}
		done := make(chan error, 1)
		doneJoined := false
		defer func() {
			if !doneJoined {
				_, _ = drainWriterValue(t, done, "waitForAnySlotOrBytes")
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		go func() { done <- w.waitForAnySlotOrBytes(ctx, slots, 0) }()
		parkTimer := time.NewTimer(5 * time.Second)
		defer parkTimer.Stop()
		select {
		case <-waiting:
		case err := <-done:
			doneJoined = true
			t.Fatalf("returned %v before parking for wall-clock cooldown", err)
		case <-parkTimer.C:
			t.Fatal("timed out waiting for waitForAnySlotOrBytes to park")
		}
		wakeTimer := time.NewTimer(5 * time.Second)
		defer wakeTimer.Stop()
		select {
		case err := <-done:
			doneJoined = true
			if err != nil {
				t.Fatalf("returned %v after cooldown expired, want nil", err)
			}
		case <-wakeTimer.C:
			t.Fatal("did not wake when wall-clock cooldown expired")
		}
	})
	t.Run("wall clock wakes with default backpressure controller", func(t *testing.T) {
		w := &Writer{opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "t",
			MaxInflightRequests: 1,
			Backpressure:        NewBackpressureController(BackpressureOptions{MaxInflightRequests: 1}),
		}}
		governorState{consecutive: 3, cooldown: 500 * time.Millisecond, refused: true}.apply(w, time.Now())
		waiting := make(chan struct{})
		w.onSlotWait = sync.OnceFunc(func() { close(waiting) })
		slots := []*streamSlot{coldTestSlot(), busyTestSlot()}
		done := make(chan error, 1)
		doneJoined := false
		defer func() {
			if !doneJoined {
				_, _ = drainWriterValue(t, done, "waitForAnySlotOrBytes")
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		go func() { done <- w.waitForAnySlotOrBytes(ctx, slots, 0) }()
		parkTimer := time.NewTimer(5 * time.Second)
		defer parkTimer.Stop()
		select {
		case <-waiting:
		case err := <-done:
			doneJoined = true
			t.Fatalf("returned %v before parking for wall-clock cooldown", err)
		case <-parkTimer.C:
			t.Fatal("timed out waiting for waitForAnySlotOrBytes to park")
		}
		wakeTimer := time.NewTimer(5 * time.Second)
		defer wakeTimer.Stop()
		select {
		case err := <-done:
			doneJoined = true
			if err != nil {
				t.Fatalf("returned %v after cooldown expired with default backpressure controller, want nil", err)
			}
		case <-wakeTimer.C:
			t.Fatal("did not wake when wall-clock cooldown expired with default backpressure controller")
		}
	})
	t.Run("wall clock wakes when cooldown expires with >8 wait signals", func(t *testing.T) {
		w := &Writer{opts: WriterOptions{Project: "p", Dataset: "d", Table: "t", MaxInflightRequests: 1}}
		governorState{consecutive: 3, cooldown: 500 * time.Millisecond, refused: true}.apply(w, time.Now())
		waiting := make(chan struct{})
		w.onSlotWait = sync.OnceFunc(func() { close(waiting) })
		// 1 cold slot (1 signal) + 5 busy live slots (10 signals) = 11 wait
		// signals, exercising the reflect.Select wake branch in waitAnyChannel.
		slots := []*streamSlot{
			coldTestSlot(),
			busyTestSlot(),
			busyTestSlot(),
			busyTestSlot(),
			busyTestSlot(),
			busyTestSlot(),
		}
		done := make(chan error, 1)
		doneJoined := false
		defer func() {
			if !doneJoined {
				_, _ = drainWriterValue(t, done, "waitForAnySlotOrBytes")
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		go func() { done <- w.waitForAnySlotOrBytes(ctx, slots, 0) }()
		parkTimer := time.NewTimer(5 * time.Second)
		defer parkTimer.Stop()
		select {
		case <-waiting:
		case err := <-done:
			doneJoined = true
			t.Fatalf("returned %v before parking for wall-clock cooldown", err)
		case <-parkTimer.C:
			t.Fatal("timed out waiting for waitForAnySlotOrBytes to park")
		}
		wakeTimer := time.NewTimer(5 * time.Second)
		defer wakeTimer.Stop()
		select {
		case err := <-done:
			doneJoined = true
			if err != nil {
				t.Fatalf("returned %v after cooldown expired on >8-signal path, want nil", err)
			}
		case <-wakeTimer.C:
			t.Fatal("did not wake when wall-clock cooldown expired on >8-signal path")
		}
	})
	for _, tc := range []struct {
		name  string
		state governorState
		slots []func() *streamSlot
	}{
		{"refused without a live stream", governorCooling, []func() *streamSlot{coldTestSlot, coldTestSlot}},
		{"refused with only a retiring stream", governorCooling, []func() *streamSlot{coldTestSlot, retiringTestSlot}},
		{"cooldown passed", governorCooled, []func() *streamSlot{coldTestSlot, busyTestSlot}},
		{"no streak", governorIdle, []func() *streamSlot{coldTestSlot, busyTestSlot}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newSelectionWriter(tc.state)
			slots := make([]*streamSlot, len(tc.slots))
			for i, slot := range tc.slots {
				slots[i] = slot()
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := w.waitForAnySlotOrBytes(ctx, slots, 0); err != nil {
				t.Fatalf("returned %v, want nil at once for a slot that may start a stream", err)
			}
		})
	}
}

// The terminal verdict one request draws on a stream decides only for the
// batch's other requests on that stream. A request on another slot's stream
// that a concurrent retirement cuts off may already have reached the
// service, so it stays uncertain, and the batch goes back for a replay
// rather than to the quarantine table.
func TestWriterPipelinedOutageDoomsOnlyItsOwnStream(t *testing.T) {
	notFound := tableNotFoundErr(t)
	doomedRead := make(chan struct{})
	var readOnce sync.Once
	var (
		closeStreamsMu sync.Mutex
		closeStreams   []func()
	)
	closeAllStreams := func() {
		closeStreamsMu.Lock()
		fns := append([]func(){}, closeStreams...)
		closeStreamsMu.Unlock()
		for _, fn := range fns {
			fn()
		}
	}
	newStream := func() stream {
		closed := make(chan struct{})
		closeStream := sync.OnceFunc(func() { close(closed) })
		closeStreamsMu.Lock()
		closeStreams = append(closeStreams, closeStream)
		closeStreamsMu.Unlock()
		return &funcStream{
			appendFn: func(_ context.Context, rows [][]byte) (appendResult, error) {
				var get func() error
				switch rows[0][0] {
				case 'w':
					get = func() error { return nil }
				case 'a':
					// The batch's first request dooms its stream.
					get = func() error {
						readOnce.Do(func() { close(doomedRead) })
						return notFound
					}
				default:
					// The batch's request on the other stream ends only when
					// that stream closes.
					get = func() error {
						timer := time.NewTimer(10 * time.Second)
						defer timer.Stop()
						select {
						case <-closed:
							return status.Error(codes.Canceled, "stream closed")
						case <-timer.C:
							return status.Error(codes.DeadlineExceeded, "the test's stream never closed")
						}
					}
				}
				return &callbackAppendResult{getFn: func(context.Context) (int64, error) { return 0, get() }}, nil
			},
			closeFn: func() error {
				closeStream()
				return nil
			},
		}
	}
	w := &Writer{
		opts: WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "t",
			MaxRequestBytes:     1,
			MaxInflightRequests: 8,
			StreamPoolSize:      2,
			RetryDisabled:       true,
			QuarantineEnabled:   true,
		},
		factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			return newStream(), nil
		},
	}
	defer closeWriterBounded(t, w)
	var batchPending chan AppendOutcome
	defer func() {
		if batchPending != nil {
			_, _ = drainWriterValue(t, batchPending, "pipelined outage batch")
		}
	}()
	defer closeAllStreams()
	ctx := context.Background()

	// Warm both slots up, so the batch's two requests go out on different
	// streams.
	for i := range 2 {
		if out := w.Append(ctx, [][]byte{{'w'}}); out.Err != nil {
			t.Fatalf("warm-up append %d: %v", i+1, out.Err)
		}
	}
	batch := make(chan AppendOutcome, 1)
	batchPending = batch
	go func() { batch <- w.Append(ctx, [][]byte{{'a'}, {'x'}}) }()
	waitClosed(t, doomedRead, "the answer that dooms the first stream")
	other := w.slots[1]
	other.mu.Lock()
	gen := other.ms
	other.mu.Unlock()
	if gen == nil {
		t.Fatal("the second slot has no stream to retire")
	}
	w.retireStream(other, gen)
	out := awaitOutcome(t, batch, "the batch")
	batchPending = nil
	if out.Verdict.Class != Uncertain || out.Verdict.Label != LabelUncertainAck {
		t.Fatalf("verdict %+v, want uncertain with label %s", out.Verdict, LabelUncertainAck)
	}
}

// Two concurrent callers scanning distinct cold slots right as a recreation
// cooldown expires both see creationsRefused() == false in selectSlot. When
// one wins the streak's single probe and the other receives a recreateRefusal
// from acquireSlotStream, the loser must reselect and route onto the kept live
// stream without permanently failing or logging a spurious refusal warning.
func TestWriterConcurrentProbeRaceReroutesToKeptStream(t *testing.T) {
	runOnce := func(t *testing.T, busyKept bool) {
		t.Helper()
		clock := newRecreateClock()
		f := &outageFactory{clock: clock}
		core, logs := observer.New(zap.WarnLevel)
		w := newOutageWriter(clock, f, 0)
		w.opts.StreamPoolSize = 4
		w.opts.QuarantineEnabled = true
		w.opts.Logger = zap.New(core)
		g := newGatedProbeFactory(f)
		w.factory = g.create
		defer closeWriterBounded(t, w)
		defer g.release()

		ctx := context.Background()
		kept := exhaustPreconditionPool(t, w, f)
		preRaceWarns := logs.Len()

		var (
			busyResult  *controlledResult
			busyDone    chan AppendOutcome
			releaseBusy func()
		)
		if busyKept {
			busyResult = newControlledResult()
			// Complete the busy request with a transient non-retiring error so
			// kept's window frees up while the failure streak stays active and
			// the probe is still in flight.
			releaseBusy = sync.OnceFunc(func() { busyResult.complete(status.Error(codes.Unavailable, "transient")) })
			f.setNext(busyResult)
			w.nextSlot.Store(uint64(kept.index))
			busyDone = make(chan AppendOutcome, 1)
			go func() { busyDone <- w.Append(ctx, [][]byte{{9}}) }()
			defer func() {
				releaseBusy()
				if busyDone != nil {
					_, _ = drainWriterValue(t, busyDone, "busy kept stream request")
				}
			}()
			awaitCondition(t, "kept stream to hold an in-flight request", func() bool {
				kept.mu.Lock()
				defer kept.mu.Unlock()
				return kept.ms != nil && kept.ms.dispatched == 1
			})
		}

		// Cooldown expires so selectSlot observes creationsRefused() == false
		// for both concurrent callers scanning distinct cold slots.
		clock.Advance(streamRecreateCooldownBase)
		g.arm()
		w.nextSlot.Store(uint64(kept.index + 1))

		// Deterministic barrier: hold both callers after selectSlot picks cold
		// slots, let caller 1 acquire the probe and enter the factory, then
		// release caller 2 into acquireSlotStream to receive the refusal.
		var (
			hookMu           sync.Mutex
			pickedCold       int
			bothPickedCold   = make(chan struct{})
			releaseLoser     = make(chan struct{})
			releaseLoserOnce = sync.OnceFunc(func() { close(releaseLoser) })
			waitingOnKept    = make(chan struct{})
			waitOnce         = sync.OnceFunc(func() { close(waitingOnKept) })
		)
		w.onSlotWait = waitOnce
		w.beforeAcquireSlotStream = func(slot *streamSlot) {
			if slot == kept {
				return
			}
			hookMu.Lock()
			pickedCold++
			order := pickedCold
			if pickedCold == 2 {
				close(bothPickedCold)
			}
			hookMu.Unlock()
			switch order {
			case 1:
				<-bothPickedCold
			case 2:
				<-bothPickedCold
				<-releaseLoser
			}
		}

		outcomes := make(chan AppendOutcome, 2)
		go func() { outcomes <- w.Append(ctx, [][]byte{{1}}) }()
		go func() { outcomes <- w.Append(ctx, [][]byte{{2}}) }()
		joinedCount := 0
		defer func() {
			g.release()
			if releaseBusy != nil {
				releaseBusy()
			}
			select {
			case <-bothPickedCold:
			default:
				hookMu.Lock()
				if pickedCold < 2 {
					close(bothPickedCold)
					pickedCold = 2
				}
				hookMu.Unlock()
			}
			releaseLoserOnce()
			drainWriterRemaining(t, outcomes, 2-joinedCount, "concurrent probe race callers")
		}()

		waitClosed(t, bothPickedCold, "both callers to select distinct cold slots")
		waitClosed(t, g.entered, "first caller to acquire the single probe")
		releaseLoserOnce()

		if busyKept {
			waitTimer := time.NewTimer(10 * time.Second)
			defer waitTimer.Stop()
			select {
			case <-waitingOnKept:
			case out := <-outcomes:
				joinedCount++
				t.Fatalf("second caller exited while kept stream was busy: err=%v verdict=%+v", out.Err, out.Verdict)
			case <-waitTimer.C:
				t.Fatal("timed out waiting for rerouted second caller to park on busy kept stream")
			}
			releaseBusy()
			outBusy := awaitOutcome(t, busyDone, "busy kept stream request")
			busyDone = nil
			if outBusy.Verdict.Class != Retryable || outBusy.Verdict.StreamRecreate {
				t.Fatalf("busy kept stream request: verdict %+v (err %v), want transient non-retiring error", outBusy.Verdict, outBusy.Err)
			}
		}

		out2 := awaitOutcome(t, outcomes, "rerouted caller")
		joinedCount++
		if out2.Err != nil || out2.AcknowledgedRows != 1 {
			t.Fatalf("rerouted caller: ack=%d err=%v verdict=%+v, want clean ack on kept stream",
				out2.AcknowledgedRows, out2.Err, out2.Verdict)
		}
		if g.calls.Load() != 3 {
			t.Fatalf("factory calls = %d, want 3 (initial, fresh, single probe)", g.calls.Load())
		}
		if logs.Len() != preRaceWarns {
			t.Fatalf("spurious governor warnings logged on internally rerouted refusal: got %d new warnings (%v), want 0",
				logs.Len()-preRaceWarns, logs.All()[preRaceWarns:])
		}

		g.release()
		out1 := awaitOutcome(t, outcomes, "probe caller")
		joinedCount++
		if out1.Err != nil || out1.AcknowledgedRows != 1 {
			t.Fatalf("probe caller: ack=%d err=%v verdict=%+v, want clean ack once probe finishes",
				out1.AcknowledgedRows, out1.Err, out1.Verdict)
		}
	}

	t.Run("free kept stream", func(t *testing.T) {
		for range 200 {
			runOnce(t, false)
		}
	})
	t.Run("busy kept stream", func(t *testing.T) {
		runOnce(t, true)
	})
	t.Run("concurrent failure starts cooldown between select and acquire", func(t *testing.T) {
		clock := newRecreateClock()
		f := &outageFactory{clock: clock}
		core, logs := observer.New(zap.WarnLevel)
		w := newOutageWriter(clock, f, 0)
		w.opts.StreamPoolSize = 4
		w.opts.QuarantineEnabled = true
		w.opts.RetryDisabled = true
		w.opts.Logger = zap.New(core)
		t.Cleanup(func() { closeWriterBounded(t, w) })
		ctx := context.Background()

		// Warm slots 0 and 1 so two live streams exist while slots 2 and 3 stay cold.
		for i := range 2 {
			if out := w.Append(ctx, [][]byte{{byte(i)}}); out.Err != nil {
				t.Fatalf("warm-up %d failed: %v", i, out.Err)
			}
		}
		// Seed a 2-failure streak whose next failure enters cooldown.
		governorState{consecutive: immediateStreamRecreates}.apply(w, clock.Now())

		coldSelected := make(chan struct{})
		resumeCold := make(chan struct{})
		closeResumeCold := sync.OnceFunc(func() { close(resumeCold) })
		coldHookOnce := sync.Once{}
		w.beforeAcquireSlotStream = func(slot *streamSlot) {
			if slot.index >= 2 {
				coldHookOnce.Do(func() {
					close(coldSelected)
					<-resumeCold
				})
			}
		}
		// Caller A scans from cold slot 2 while creationsRefused() is still false.
		w.nextSlot.Store(2)
		callerA := make(chan AppendOutcome, 1)
		go func() { callerA <- w.Append(ctx, [][]byte{{42}}) }()
		callerAJoined := false
		t.Cleanup(func() {
			closeResumeCold()
			if !callerAJoined {
				_, _ = drainWriterValue(t, callerA, "caller A")
			}
		})
		waitClosed(t, coldSelected, "caller A to select cold slot before cooldown")

		// Concurrent failure on slot 1 triggers the 3rd failure, starting a 1s
		// cooldown while slot 0 remains live.
		f.setAppendErr(tableNotFoundErr(t))
		w.nextSlot.Store(1)
		if out := w.Append(ctx, [][]byte{{99}}); !isTerminal(out.Verdict) {
			t.Fatalf("slot 1 failure: verdict %+v (err %v), want terminal failure", out.Verdict, out.Err)
		}
		f.setAppendErr(nil)
		preResumeWarns := logs.Len()

		// Resume Caller A into acquireSlotStream on cold slot 2: it gets a
		// Permanent refusal, sees slot 0 is live, and reroutes cleanly.
		closeResumeCold()
		outA := awaitOutcome(t, callerA, "caller A")
		callerAJoined = true
		if outA.Err != nil || outA.AcknowledgedRows != 1 {
			t.Fatalf("caller A: ack=%d err=%v verdict=%+v, want clean ack on live slot 0",
				outA.AcknowledgedRows, outA.Err, outA.Verdict)
		}
		if logs.Len() != preResumeWarns {
			t.Fatalf("spurious warnings logged on reroute: got %d new warnings, want 0", logs.Len()-preResumeWarns)
		}
	})
}

// A refusal suppressed because another slot held a live stream must not consume
// the one-per-streak/cooldown warning dedup flag: if all live streams later
// disappear and a subsequent batch genuinely terminates on that refusal, the
// warning is still logged once.
func TestWriterReroutedRefusalPreservesWarningForLaterTerminalRefusal(t *testing.T) {
	clock := newRecreateClock()
	f := &outageFactory{clock: clock}
	core, logs := observer.New(zap.WarnLevel)
	w := newOutageWriter(clock, f, 10*time.Second)
	w.opts.StreamPoolSize = 4
	w.opts.QuarantineEnabled = true
	w.opts.Logger = zap.New(core)
	g := newGatedProbeFactory(f)
	w.factory = g.create
	t.Cleanup(func() { closeWriterBounded(t, w) })
	t.Cleanup(g.release)

	ctx := context.Background()
	kept := exhaustPreconditionPool(t, w, f)

	// Advance past RetryHorizon so the next refused creation sees horizonExpiredLocked.
	clock.Advance(15 * time.Second)
	g.arm()
	w.nextSlot.Store(uint64(kept.index + 1))

	var (
		hookMu           sync.Mutex
		pickedCold       int
		bothPickedCold   = make(chan struct{})
		releaseLoser     = make(chan struct{})
		releaseLoserOnce = sync.OnceFunc(func() { close(releaseLoser) })
	)
	w.beforeAcquireSlotStream = func(slot *streamSlot) {
		if slot == kept {
			return
		}
		hookMu.Lock()
		pickedCold++
		order := pickedCold
		if pickedCold == 2 {
			close(bothPickedCold)
		}
		hookMu.Unlock()
		switch order {
		case 1:
			<-bothPickedCold
		case 2:
			<-bothPickedCold
			<-releaseLoser
		}
	}

	// Hold the kept stream's append so it does NOT clear the streak via clean ack
	// before we verify the reroute suppressed the horizon warning.
	keptRes := newControlledResult()
	completeKept := sync.OnceFunc(func() { keptRes.complete(status.Error(codes.Canceled, "retired")) })
	f.setNext(keptRes)
	f.setCreateErr(tableNotFoundErr(t))

	outcomes := make(chan AppendOutcome, 2)
	go func() { outcomes <- w.Append(ctx, [][]byte{{1}}) }()
	go func() { outcomes <- w.Append(ctx, [][]byte{{2}}) }()
	t.Cleanup(func() {
		g.release()
		completeKept()
		select {
		case <-bothPickedCold:
		default:
			hookMu.Lock()
			if pickedCold < 2 {
				close(bothPickedCold)
				pickedCold = 2
			}
			hookMu.Unlock()
		}
		releaseLoserOnce()
		drainWriterRemaining(t, outcomes, 2, "rerouted refusal probe callers")
	})

	waitClosed(t, bothPickedCold, "both callers to pick cold slots")
	waitClosed(t, g.entered, "probe to start")
	releaseLoserOnce()

	// Second caller reroutes onto kept and dispatches keptRes.
	awaitCondition(t, "rerouted caller to dispatch on kept stream", func() bool {
		kept.mu.Lock()
		defer kept.mu.Unlock()
		return kept.ms != nil && kept.ms.dispatched == 1
	})
	if n := logs.FilterMessageSnippet("outlived the retry horizon").Len(); n != 0 {
		t.Fatalf("horizon warning logged on rerouted refusal (%d), want 0", n)
	}

	// Retire the kept stream so no live stream remains while probe is still held.
	kept.mu.Lock()
	keptGen := kept.ms
	kept.mu.Unlock()
	w.retireStream(kept, keptGen)
	completeKept()

	// Now no live stream exists while the probe is still in flight and the
	// horizon is expired: a third batch genuinely terminates with the horizon
	// refusal and MUST emit the retry horizon warning once.
	out3 := w.Append(ctx, [][]byte{{3}})
	if !isTerminal(out3.Verdict) {
		t.Fatalf("third caller without live stream: verdict %+v (err %v), want permanent horizon refusal", out3.Verdict, out3.Err)
	}
	if n := logs.FilterMessageSnippet("outlived the retry horizon").Len(); n != 1 {
		t.Fatalf("horizon warnings after terminal refusal = %d, want 1", n)
	}
	g.release()
}

// usesWallClock must stay true when a default BackpressureController is
// attached (NewBackpressureController fills in time.Now when opts.Now is nil),
// and false whenever either WriterOptions.Now or BackpressureOptions.Now
// injects a custom clock.
func TestWriterUsesWallClock(t *testing.T) {
	clock := newRecreateClock()
	for _, tc := range []struct {
		name string
		opts WriterOptions
		want bool
	}{
		{
			name: "default options",
			opts: WriterOptions{},
			want: true,
		},
		{
			name: "default backpressure controller",
			opts: WriterOptions{Backpressure: NewBackpressureController(BackpressureOptions{})},
			want: true,
		},
		{
			name: "injected writer clock",
			opts: WriterOptions{Now: clock.Now},
			want: false,
		},
		{
			name: "injected backpressure clock",
			opts: WriterOptions{Backpressure: NewBackpressureController(BackpressureOptions{Now: clock.Now})},
			want: false,
		},
		{
			name: "injected writer clock with default backpressure",
			opts: WriterOptions{Now: clock.Now, Backpressure: NewBackpressureController(BackpressureOptions{})},
			want: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := &Writer{opts: tc.opts}
			if got := w.usesWallClock(); got != tc.want {
				t.Fatalf("usesWallClock() = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestSharedBackpressureRecoveryWakesSiblingWriterPromptly verifies that when
// multiple writers share one BackpressureController (as in dynamic routing), a
// clean recovery ack on Writer A immediately wakes a caller parked on Writer B's
// reduced in-flight window without waiting for Writer B's in-flight request to
// complete.
func TestSharedBackpressureRecoveryWakesSiblingWriterPromptly(t *testing.T) {
	for _, poolSize := range []int{1, 2} {
		t.Run(fmt.Sprintf("pool_%d", poolSize), func(t *testing.T) {
			clock := newRecreateClock()
			bp := NewBackpressureController(BackpressureOptions{
				MinRequestBytes:     1024,
				MaxRequestBytes:     4096,
				MinInflightRequests: 1,
				MaxInflightRequests: 2,
				DecreaseFactor:      0.5,
				RecoveryInterval:    10 * time.Millisecond,
				LatencyThreshold:    time.Minute,
				Now:                 clock.Now,
			})
			if !bp.OnThrottle() {
				t.Fatal("OnThrottle() = false, want true")
			}
			if got := bp.EffectiveInflightRequests(); got != 1 {
				t.Fatalf("EffectiveInflightRequests() = %d, want 1", got)
			}

			// Writer A: completes appends immediately to drive recovery.
			sA := &funcStream{
				appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
					return fakeResult{}, nil
				},
			}
			wA := &Writer{
				opts: WriterOptions{
					Project:             "proj-a",
					Dataset:             "ds_a",
					Table:               "spans_a",
					Signal:              "spans",
					MaxRequestBytes:     4096,
					MaxInflightRequests: 2,
					StreamPoolSize:      poolSize,
					Backpressure:        bp,
					Now:                 clock.Now,
				},
				factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
					return sA, nil
				},
			}
			defer closeWriterBounded(t, wA)

			// Writer B: first poolSize requests block until released; the next
			// request completes immediately once woken by backpressure recovery.
			releaseBlocked := make(chan struct{})
			releaseOnce := sync.OnceFunc(func() { close(releaseBlocked) })

			var bStarted atomic.Int32
			allSlotsOccupied := make(chan struct{})
			var occupiedOnce sync.Once
			wokenDispatched := make(chan struct{})
			var wokenOnce sync.Once

			sB := &funcStream{
				appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
					n := bStarted.Add(1)
					if int(n) <= poolSize {
						if int(n) == poolSize {
							occupiedOnce.Do(func() { close(allSlotsOccupied) })
						}
						return &blockingAppendResult{release: releaseBlocked}, nil
					}
					wokenOnce.Do(func() { close(wokenDispatched) })
					return fakeResult{}, nil
				},
			}
			wB := &Writer{
				opts: WriterOptions{
					Project:             "proj-b",
					Dataset:             "ds_b",
					Table:               "spans_b",
					Signal:              "spans",
					MaxRequestBytes:     4096,
					MaxInflightRequests: 2,
					StreamPoolSize:      poolSize,
					Backpressure:        bp,
					Now:                 clock.Now,
				},
				factory: func(context.Context, ...managedwriter.WriterOption) (stream, error) {
					return sB, nil
				},
			}
			defer closeWriterBounded(t, wB)

			row := []byte("row")
			var (
				blockerWG     sync.WaitGroup
				blockerWGDone bool
			)
			defer func() {
				if !blockerWGDone {
					drainWriterWaitGroup(t, &blockerWG, "Writer B blocker appends")
				}
			}()
			defer releaseOnce()
			for range poolSize {
				blockerWG.Add(1)
				go func() {
					defer blockerWG.Done()
					_ = wB.Append(context.Background(), [][]byte{row})
				}()
			}
			awaitWriterSignalTimeout(t, allSlotsOccupied, 3*time.Second, "Writer B slots to fill")

			waiterParked := make(chan struct{})
			wB.onSlotWait = sync.OnceFunc(func() { close(waiterParked) })

			var waiterPending chan AppendOutcome
			defer func() {
				if waiterPending != nil {
					_, _ = drainWriterValue(t, waiterPending, "Writer B waiter append")
				}
			}()
			waiterCtx, waiterCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer waiterCancel()
			waiterDone := make(chan AppendOutcome, 1)
			waiterPending = waiterDone
			go func() {
				waiterDone <- wB.Append(waiterCtx, [][]byte{row})
			}()

			// Wait deterministically for Writer B's waiter append to park on the
			// reduced window after subscribing to bp.RecoverySignal().
			if poolSize > 1 {
				awaitWriterSignalTimeout(t, waiterParked, 2*time.Second, "Writer B waiter to park in waitForAnySlotOrBytes")
			} else {
				wB.mu.Lock()
				slot0 := wB.slots[0]
				wB.mu.Unlock()
				awaitWriterCondition(t, 2*time.Second, func() bool {
					slot0.mu.Lock()
					defer slot0.mu.Unlock()
					return slot0.ms != nil && slot0.ms.slotSignal != nil
				}, func() string {
					return "Writer B waiter to park in waitForDispatchSlot"
				})
			}

			// Advance past RecoveryInterval and record a clean ack on Writer A.
			clock.Advance(20 * time.Millisecond)
			outA := wA.Append(context.Background(), [][]byte{row})
			if outA.Err != nil || outA.AcknowledgedRows != 1 {
				t.Fatalf("Writer A recovery append failed: %+v", outA)
			}
			if got := bp.EffectiveInflightRequests(); got != 2 {
				t.Fatalf("EffectiveInflightRequests() after Writer A ack = %d, want 2", got)
			}

			// Writer B's parked waiter must wake up promptly while Writer B's
			// original in-flight requests are STILL blocked. Because the fake
			// stream acknowledges synchronously after closing wokenDispatched,
			// waiterDone can become ready alongside wokenDispatched; check
			// wokenDispatched first when waiterDone wins the select tie.
			var outB AppendOutcome
			var gotOutB bool
			wakeTimer := time.NewTimer(400 * time.Millisecond)
			defer wakeTimer.Stop()
			select {
			case <-wokenDispatched:
			case outB = <-waiterDone:
				waiterPending = nil
				gotOutB = true
				select {
				case <-wokenDispatched:
				default:
					t.Fatalf("Writer B waiter exited without dispatching (outcome=%+v)", outB)
				}
			case <-wakeTimer.C:
				t.Fatal("Writer B waiter did not wake promptly on sibling Writer A backpressure recovery")
			}

			if !gotOutB {
				outB = awaitWriterValueTimeout(t, waiterDone, 2*time.Second, "woken Writer B append to complete")
				waiterPending = nil
			}
			if outB.Err != nil || outB.AcknowledgedRows != 1 {
				t.Fatalf("Writer B woken append outcome = %+v, want acknowledged 1 row", outB)
			}

			releaseOnce()
			awaitWriterWaitGroupTimeout(t, &blockerWG, writerTestWaitTimeout, "Writer B blocker appends")
			blockerWGDone = true
		})
	}
}

// creationRefusalWait returns retryAfter == 0 whenever a probe is already in
// flight on a probe-gated streak, even while a cooldown deadline is still in
// the future, so waitForAnySlotOrBytes never arms a pointless or zero-duration
// hot-spin timer.
func TestWriterCreationRefusalWait(t *testing.T) {
	for _, tc := range []struct {
		name        string
		state       governorState
		wantRefused bool
		wantRetry   time.Duration
	}{
		{
			name:        "idle",
			state:       governorIdle,
			wantRefused: false,
			wantRetry:   0,
		},
		{
			name:        "cooling without probe",
			state:       governorState{consecutive: 3, cooldown: 500 * time.Millisecond},
			wantRefused: true,
			wantRetry:   500 * time.Millisecond,
		},
		{
			name:        "probe in flight with active cooldown",
			state:       governorState{consecutive: 3, cooldown: 500 * time.Millisecond, probe: true},
			wantRefused: true,
			wantRetry:   0,
		},
		{
			name:        "probe in flight after cooldown",
			state:       governorState{consecutive: 3, probe: true},
			wantRefused: true,
			wantRetry:   0,
		},
		{
			name:        "single recreate exhausted probe in flight with active cooldown",
			state:       governorState{consecutive: 2, cooldown: 500 * time.Millisecond, exhausted: true, probe: true},
			wantRefused: true,
			wantRetry:   0,
		},
		{
			name:        "early streak with stale probe flag and active cooldown",
			state:       governorState{consecutive: 1, cooldown: 500 * time.Millisecond, probe: true},
			wantRefused: true,
			wantRetry:   500 * time.Millisecond,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newSelectionWriter(tc.state)
			gotRefused, gotRetry := w.creationRefusalWait()
			if gotRefused != tc.wantRefused || gotRetry != tc.wantRetry {
				t.Fatalf("creationRefusalWait() = (%v, %v), want (%v, %v)",
					gotRefused, gotRetry, tc.wantRefused, tc.wantRetry)
			}
		})
	}
}

// logRecreateRefusal ignores refusals from an older streak or an older
// cooldown deadline without consuming the current streak's or cooldown's
// one-shot warning dedup state.
func TestWriterLogRecreateRefusalDedup(t *testing.T) {
	t.Run("stale streakID does not log or suppress current streak", func(t *testing.T) {
		clock := newRecreateClock()
		core, logs := observer.New(zap.WarnLevel)
		w := &Writer{opts: WriterOptions{Project: "p", Dataset: "d", Table: "t", Now: clock.Now, Logger: zap.New(core)}}
		now := clock.Now()
		w.recreateMu.Lock()
		w.consecutiveRecreateFailures = 3
		w.recreateStreakID = 2
		w.recreateNotBefore = now.Add(time.Second)
		w.recreateStreak.Store(true)
		w.recreateMu.Unlock()

		for _, kind := range []recreateRefusalWarnKind{
			recreateRefusalWarnRetryDisabled,
			recreateRefusalWarnHorizon,
			recreateRefusalWarnSingleRecreate,
			recreateRefusalWarnCoolingDown,
		} {
			stale := &recreateRefusal{
				warnKind:  kind,
				streakID:  1,
				notBefore: now.Add(time.Second),
				warn:      &recreateWarning{msg: "stale warning"},
			}
			w.logRecreateRefusal(stale)
		}
		if logs.Len() != 0 {
			t.Fatalf("stale streakID logged %d warnings, want 0", logs.Len())
		}

		// Every current-streak warning kind must still log once and then dedup.
		for _, tc := range []struct {
			kind recreateRefusalWarnKind
			msg  string
		}{
			{recreateRefusalWarnRetryDisabled, recreateRetryDisabledWarning},
			{recreateRefusalWarnHorizon, recreateHorizonWarning},
			{recreateRefusalWarnSingleRecreate, singleRecreateWarning},
			{recreateRefusalWarnCoolingDown, recreateCoolingDownWarning},
		} {
			before := logs.Len()
			current := &recreateRefusal{
				warnKind:  tc.kind,
				streakID:  2,
				notBefore: now.Add(time.Second),
				warn:      &recreateWarning{msg: tc.msg},
			}
			w.logRecreateRefusal(current)
			w.logRecreateRefusal(current)
			if got := logs.Len() - before; got != 1 {
				t.Fatalf("warnKind %d logged %d times across two calls, want 1", tc.kind, got)
			}
		}
	})

	t.Run("stale notBefore does not log or suppress current cooldown", func(t *testing.T) {
		clock := newRecreateClock()
		core, logs := observer.New(zap.WarnLevel)
		w := &Writer{opts: WriterOptions{Project: "p", Dataset: "d", Table: "t", Now: clock.Now, Logger: zap.New(core)}}
		now := clock.Now()
		oldDeadline := now.Add(time.Second)
		curDeadline := now.Add(2 * time.Second)
		w.recreateMu.Lock()
		w.consecutiveRecreateFailures = 4
		w.recreateStreakID = 1
		w.recreateNotBefore = curDeadline
		w.recreateStreak.Store(true)
		w.recreateMu.Unlock()

		w.logRecreateRefusal(&recreateRefusal{
			warnKind:  recreateRefusalWarnCoolingDown,
			streakID:  1,
			notBefore: oldDeadline,
			warn:      &recreateWarning{msg: recreateCoolingDownWarning},
		})
		if logs.Len() != 0 {
			t.Fatalf("stale notBefore logged %d warnings, want 0", logs.Len())
		}

		curRefusal := &recreateRefusal{
			warnKind:  recreateRefusalWarnCoolingDown,
			streakID:  1,
			notBefore: curDeadline,
			warn:      &recreateWarning{msg: recreateCoolingDownWarning},
		}
		w.logRecreateRefusal(curRefusal)
		w.logRecreateRefusal(curRefusal)
		if logs.Len() != 1 {
			t.Fatalf("current notBefore logged %d warnings across two calls, want 1", logs.Len())
		}
	})
}

// When a multi-request batch kicks a cold slot, drains its in-flight request,
// and later reroutes away from that slot after a governor refusal while a live
// stream exists, Append must clear its kicked-slot pin so a probe subsequently
// started on that slot cannot hijack slot selection away from the live stream.
func TestWriterRerouteClearsKickedSlotPin(t *testing.T) {
	clock := newRecreateClock()
	f := &outageFactory{clock: clock}
	w := newOutageWriter(clock, f, 0)
	w.opts.StreamPoolSize = 2
	w.opts.MaxInflightRequests = 1
	w.opts.MaxRequestBytes = 1
	g := newGatedProbeFactory(f)
	w.factory = g.create
	t.Cleanup(func() { closeWriterBounded(t, w) })
	t.Cleanup(g.release)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Warm slot 0; leave slot 1 cold.
	w.nextSlot.Store(0)
	if out := w.Append(ctx, [][]byte{{0}}); out.Err != nil {
		t.Fatalf("warm-up failed: %v", out.Err)
	}
	w.mu.Lock()
	slot0, slot1 := w.slots[0], w.slots[1]
	w.mu.Unlock()

	// Hold req0 on slot 0 while req1 kicks a transient failing creation on slot 1.
	req0Res := newControlledResult()
	completeReq0 := sync.OnceFunc(func() { req0Res.complete(nil) })
	f.setNext(req0Res)
	f.setCreateErr(status.Error(codes.Unavailable, "transient create error"))
	g.arm()

	atSecondAcquire := make(chan struct{})
	resumeSecondAcquire := make(chan struct{})
	closeResume := sync.OnceFunc(func() { close(resumeSecondAcquire) })
	var slot1Acquires atomic.Int32
	w.beforeAcquireSlotStream = func(slot *streamSlot) {
		if slot == slot1 && slot1Acquires.Add(1) == 2 {
			close(atSecondAcquire)
			<-resumeSecondAcquire
		}
	}

	wait1 := make(chan struct{})
	wait2 := make(chan struct{})
	var waitCalls atomic.Int32
	w.onSlotWait = func() {
		switch waitCalls.Add(1) {
		case 1:
			close(wait1)
		case 2:
			close(wait2)
		}
	}

	callerA := make(chan AppendOutcome, 1)
	w.nextSlot.Store(0)
	go func() { callerA <- w.Append(ctx, [][]byte{{1}, {2}}) }()

	blockerRes := newControlledResult()
	completeBlocker := sync.OnceFunc(func() { blockerRes.complete(nil) })
	blockerDone := make(chan AppendOutcome, 1)
	blockerStarted := false

	hungProbeDone := make(chan struct{})
	hungInstalled := false
	clearHungProbe := sync.OnceFunc(func() {
		if !hungInstalled {
			return
		}
		slot1.mu.Lock()
		if slot1.creation != nil && slot1.creation.done == hungProbeDone {
			slot1.creation.completed = true
			slot1.creation.aborted.Store(true)
			slot1.creation = nil
			slot1.activeGenerations--
			close(hungProbeDone)
			slot1.notifyGenerationChangeLocked()
		}
		slot1.mu.Unlock()
		w.recreateMu.Lock()
		w.recreateProbeInFlight = false
		w.recreateMu.Unlock()
	})
	callerAJoined := false
	blockerJoined := false
	t.Cleanup(func() {
		g.release()
		completeReq0()
		closeResume()
		clearHungProbe()
		completeBlocker()
		if blockerStarted && !blockerJoined {
			_, _ = drainWriterValue(t, blockerDone, "blocker on slot 0")
		}
		if !callerAJoined {
			_, _ = drainWriterValue(t, callerA, "callerA rerouted batch")
		}
	})

	// req0 is in flight on slot 0 and req1 has kicked slot 1's creation.
	waitClosed(t, g.entered, "slot 1 kicked creation to start")
	slot1.mu.Lock()
	kickedCreation := slot1.creation
	var origDone chan struct{}
	if kickedCreation != nil {
		origDone = kickedCreation.done
	}
	slot1.mu.Unlock()
	if kickedCreation == nil || origDone == nil {
		t.Fatal("expected slot 1 kicked creation to be active")
	}
	g.release()
	waitClosed(t, origDone, "slot 1 transient creation done channel to close")
	awaitCondition(t, "slot 1 transient creation to finish", func() bool {
		slot1.mu.Lock()
		defer slot1.mu.Unlock()
		return slot1.creation == nil && slot1.ms == nil
	})

	// Finish req0 so callerA loops around with len(inflight)==0, kicked==slot1,
	// and slotStart==1, selecting cold slot 1 again.
	completeReq0()
	waitClosed(t, atSecondAcquire, "callerA to reach second acquire on slot 1")

	// Occupy slot 0's single in-flight slot and start a governor cooldown so
	// callerA's second acquire on slot 1 returns a refusal and reroutes.
	f.setNext(blockerRes)
	w.nextSlot.Store(0)
	blockerStarted = true
	go func() { blockerDone <- w.Append(ctx, [][]byte{{99}}) }()
	awaitCondition(t, "blocker to occupy slot 0", func() bool {
		slot0.mu.Lock()
		defer slot0.mu.Unlock()
		return slot0.ms != nil && slot0.ms.dispatched == 1
	})
	governorState{consecutive: 3, cooldown: time.Hour, refused: true}.apply(w, clock.Now())
	closeResume()

	// callerA reroutes onto busy slot 0 and parks in waitForAnySlotOrBytes.
	waitClosed(t, wait1, "callerA to park behind busy slot 0")

	// Reinstall the previously kicked creation pointer as a hung probe on slot 1
	// and wake waitForAnySlotOrBytes via slot 1's generation signal. If kicked
	// was NOT cleared on reroute, selectSlot would rank slot 1 as open
	// (creation == waitOn) and block forever on hungProbeDone instead of staying
	// on slot 0.
	w.recreateMu.Lock()
	w.recreateProbeInFlight = true
	w.recreateMu.Unlock()
	slot1.mu.Lock()
	// Safe to mutate kickedCreation in place: waitClosed(origDone) above
	// guarantees the original creation goroutine will not touch kickedCreation
	// again (it still finishes cleanup calls before exiting), and all readers
	// hold slot1.mu.
	kickedCreation.done = hungProbeDone
	kickedCreation.probe = true
	kickedCreation.completed = false
	kickedCreation.aborted.Store(false)
	slot1.creation = kickedCreation
	slot1.activeGenerations++
	hungInstalled = true
	slot1.notifyGenerationChangeLocked()
	slot1.mu.Unlock()

	// callerA must pick busy slot 0 again and re-enter waitForAnySlotOrBytes.
	waitClosed(t, wait2, "callerA to stay on busy slot 0 despite slot 1 creating")
	completeBlocker()

	outBlocker := awaitOutcome(t, blockerDone, "blocker on slot 0")
	blockerJoined = true
	if outBlocker.Err != nil {
		t.Fatalf("blocker failed: %v", outBlocker.Err)
	}
	outA := awaitOutcome(t, callerA, "callerA rerouted batch")
	callerAJoined = true
	if outA.Err != nil || outA.AcknowledgedRows != 2 {
		t.Fatalf("callerA: ack=%d err=%v verdict=%+v, want 2 acked rows",
			outA.AcknowledgedRows, outA.Err, outA.Verdict)
	}
	clearHungProbe()
}

// When a multi-request batch kicks a creation on slot 1 while req0 is in flight
// on slot 0, and that creation ends and another caller starts a different probe
// creation on slot 1 before req0 finishes, Append's kicked pin must only match
// the creation it kicked — not the unrelated replacement creation on slot 1.
func TestWriterKickedPinIgnoresReplacedCreationOnSameSlot(t *testing.T) {
	clock := newRecreateClock()
	f := &outageFactory{clock: clock}
	w := newOutageWriter(clock, f, 0)
	w.opts.StreamPoolSize = 2
	w.opts.MaxInflightRequests = 1
	w.opts.MaxRequestBytes = 1
	g := newGatedProbeFactory(f)
	w.factory = g.create
	t.Cleanup(func() { closeWriterBounded(t, w) })
	t.Cleanup(g.release)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	// Warm slot 0; leave slot 1 cold.
	w.nextSlot.Store(0)
	if out := w.Append(ctx, [][]byte{{0}}); out.Err != nil {
		t.Fatalf("warm-up failed: %v", out.Err)
	}
	w.mu.Lock()
	slot1 := w.slots[1]
	w.mu.Unlock()

	req0Res := newControlledResult()
	completeReq0 := sync.OnceFunc(func() { req0Res.complete(nil) })
	f.setNext(req0Res)
	f.setCreateErr(status.Error(codes.Unavailable, "transient create error"))
	g.arm()

	var slot1Acquires atomic.Int32
	reselectedSlot1 := make(chan struct{})
	var reselectedOnce sync.Once
	w.beforeAcquireSlotStream = func(slot *streamSlot) {
		if slot == slot1 && slot1Acquires.Add(1) == 2 {
			reselectedOnce.Do(func() { close(reselectedSlot1) })
		}
	}

	callerA := make(chan AppendOutcome, 1)
	w.nextSlot.Store(0)
	go func() { callerA <- w.Append(ctx, [][]byte{{1}, {2}}) }()

	hungProbeDone := make(chan struct{})
	hungInstalled := false
	clearHungProbe := sync.OnceFunc(func() {
		if !hungInstalled {
			return
		}
		slot1.mu.Lock()
		if slot1.creation != nil && slot1.creation.done == hungProbeDone {
			slot1.creation.completed = true
			slot1.creation.aborted.Store(true)
			slot1.creation = nil
			slot1.activeGenerations--
			close(hungProbeDone)
			slot1.notifyGenerationChangeLocked()
		}
		slot1.mu.Unlock()
		w.recreateMu.Lock()
		w.recreateProbeInFlight = false
		w.recreateMu.Unlock()
	})
	callerAJoined := false
	t.Cleanup(func() {
		g.release()
		completeReq0()
		clearHungProbe()
		if !callerAJoined {
			_, _ = drainWriterValue(t, callerA, "callerA")
		}
	})

	// req0 is in flight on slot 0 and req1 has kicked slot 1's first creation.
	waitClosed(t, g.entered, "slot 1 kicked creation to start")
	g.release()
	awaitCondition(t, "slot 1 first creation to finish", func() bool {
		slot1.mu.Lock()
		defer slot1.mu.Unlock()
		return slot1.creation == nil && slot1.ms == nil
	})

	// Before req0 drains, start a governor cooldown and install an unrelated
	// hung probe creation on slot 1.
	governorState{consecutive: 3, cooldown: time.Hour, refused: true}.apply(w, clock.Now())
	w.recreateMu.Lock()
	w.recreateProbeInFlight = true
	w.recreateMu.Unlock()
	slot1.mu.Lock()
	slot1.creation = &streamCreation{done: hungProbeDone, probe: true}
	slot1.activeGenerations++
	hungInstalled = true
	slot1.notifyGenerationChangeLocked()
	slot1.mu.Unlock()

	// Complete req0: slot 0 is now live and open, while slot 1 holds a different
	// creation than the one callerA kicked. callerA must pick slot 0 instead of
	// parking on slot 1's unrelated probe creation.
	completeReq0()

	routeTimer := time.NewTimer(2 * time.Second)
	defer routeTimer.Stop()
	select {
	case <-reselectedSlot1:
		clearHungProbe()
		t.Fatal("callerA reselected slot 1 for an unrelated replacement creation instead of routing to live slot 0")
	case outA := <-callerA:
		callerAJoined = true
		if outA.Err != nil || outA.AcknowledgedRows != 2 {
			t.Fatalf("callerA: ack=%d err=%v verdict=%+v, want 2 acked rows",
				outA.AcknowledgedRows, outA.Err, outA.Verdict)
		}
	case <-routeTimer.C:
		clearHungProbe()
		t.Fatal("timed out waiting for callerA to route req1 to live slot 0")
	}
	clearHungProbe()
}

// When abortStreamCreationLocked cancels a probe's creation context and the
// context-aware factory returns context.Canceled or gRPC codes.Canceled,
// settleStreamCreation releases the probe without restarting a spurious
// cooldown step. An unaborted probe returning codes.Canceled from the server
// still restarts the cooldown.
func TestWriterAbortedProbeCanceledDoesNotRestartCooldown(t *testing.T) {
	for _, tc := range []struct {
		name      string
		cancelErr func(ctx context.Context) error
	}{
		{
			name:      "context.Canceled",
			cancelErr: func(ctx context.Context) error { return ctx.Err() },
		},
		{
			name:      "grpc codes.Canceled",
			cancelErr: func(ctx context.Context) error { return status.FromContextError(ctx.Err()).Err() },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clock := newRecreateClock()
			f := &outageFactory{clock: clock, createErr: status.Error(codes.NotFound, "table missing")}
			w := newOutageWriter(clock, f, 0)
			var blockNext atomic.Bool
			entered := make(chan struct{})
			ctxCanceled := make(chan struct{})
			releaseCancel := make(chan struct{})
			closeRelease := sync.OnceFunc(func() { close(releaseCancel) })
			w.factory = func(ctx context.Context, opts ...managedwriter.WriterOption) (stream, error) {
				if blockNext.CompareAndSwap(true, false) {
					close(entered)
					<-ctx.Done()
					close(ctxCanceled)
					<-releaseCancel
					return nil, tc.cancelErr(ctx)
				}
				return f.create(ctx, opts...)
			}
			t.Cleanup(func() { closeWriterBounded(t, w) })
			t.Cleanup(closeRelease)
			ctx := context.Background()

			failStreamCreations(t, w, 3)
			clock.Advance(time.Second)
			f.setCreateErr(nil)
			blockNext.Store(true)

			done := make(chan AppendOutcome, 1)
			doneJoined := false
			constructorJoined := false
			go func() { done <- w.Append(ctx, [][]byte{{1}}) }()
			t.Cleanup(func() {
				w.mu.Lock()
				var slot *streamSlot
				if len(w.slots) > 0 {
					slot = w.slots[0]
				}
				w.mu.Unlock()
				if slot != nil {
					slot.mu.Lock()
					if slot.creation != nil {
						slot.abortStreamCreationLocked(errStreamRetired)
					}
					slot.mu.Unlock()
				}
				closeRelease()
				if !doneJoined {
					_, _ = drainWriterValue(t, done, "aborted probe append")
				}
				if !constructorJoined {
					drainWriterWaitGroup(t, &w.constructorWG, "aborted probe constructor")
				}
			})
			waitClosed(t, entered, "context-aware probe factory to start")

			w.mu.Lock()
			slot := w.slots[0]
			w.mu.Unlock()
			slot.mu.Lock()
			slot.abortStreamCreationLocked(errStreamRetired)
			slot.mu.Unlock()
			waitClosed(t, ctxCanceled, "aborted probe context to cancel")
			out := awaitOutcome(t, done, "aborted probe append")
			doneJoined = true
			if !isRecreateRefusal(out.Verdict) {
				t.Fatalf("aborted probe append: verdict %+v (err %v), want refusal while waiting for probe", out.Verdict, out.Err)
			}

			closeRelease()
			awaitWriterWaitGroupTimeout(t, &w.constructorWG, writerTestWaitTimeout, "aborted probe constructor")
			constructorJoined = true
			if w.creationsRefused() {
				t.Fatalf("creationsRefused() = true right after aborted canceled probe settled, want false")
			}
			// Without advancing the clock, the next creation must be admitted
			// immediately instead of hitting a spurious cooldown restart.
			if out := w.Append(ctx, [][]byte{{1}}); out.Err != nil {
				t.Fatalf("creation right after aborted canceled probe failed: verdict %+v err=%v", out.Verdict, out.Err)
			}
		})
	}

	t.Run("unaborted server codes.Canceled still restarts cooldown", func(t *testing.T) {
		clock := newRecreateClock()
		f := &outageFactory{clock: clock, createErr: status.Error(codes.NotFound, "table missing")}
		w := newOutageWriter(clock, f, 0)
		t.Cleanup(func() { closeWriterBounded(t, w) })
		ctx := context.Background()

		failStreamCreations(t, w, 3)
		clock.Advance(time.Second)
		f.setCreateErr(status.Error(codes.Canceled, "server canceled"))
		if out := w.Append(ctx, [][]byte{{1}}); out.Err == nil || out.Verdict.StreamRecreate {
			t.Fatalf("unaborted server cancel: verdict %+v (err %v), want non-recreate failure", out.Verdict, out.Err)
		}
		var refusal *recreateRefusal
		if out := w.Append(ctx, [][]byte{{1}}); !errors.As(out.Err, &refusal) || !isRecreateRefusal(out.Verdict) {
			t.Fatalf("right after unaborted server cancel: verdict %+v (err %v), want cooldown refusal", out.Verdict, out.Err)
		}
	})
}

func TestWriterStalledCloseTriggersTransportInterrupt(t *testing.T) {
	t.Run("simplex_unstalled_close_cancels_stream_without_transport_interrupt", func(t *testing.T) {
		var (
			interrupts  atomic.Int32
			streamSeq   atomic.Int32
			slot1Closed atomic.Bool
			createCtxs  [2]context.Context
			ctxMu       sync.Mutex
			armStall    atomic.Bool
			stalledRes  = newControlledResult()
		)
		completeStalled := sync.OnceFunc(func() {
			stalledRes.complete(status.Error(codes.Canceled, "cleanup"))
		})

		w := NewWriter(context.Background(), nil, WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "t",
			MaxRequestBytes:     64 * 1024,
			MaxInflightRequests: 2,
			MaxInflightBytes:    64 * 1024,
			StreamPoolSize:      2,
			OnTransportInterrupt: func() {
				interrupts.Add(1)
			},
		})
		w.factory = func(ctx context.Context, _ ...managedwriter.WriterOption) (stream, error) {
			idx := int(streamSeq.Add(1) - 1)
			if idx < 2 {
				ctxMu.Lock()
				createCtxs[idx] = ctx
				ctxMu.Unlock()
			}
			return &funcStream{
				appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
					if idx == 0 && armStall.Load() {
						return stalledRes, nil
					}
					return fakeResult{}, nil
				},
				closeFn: func() error {
					if idx == 1 {
						slot1Closed.Store(true)
					}
					return nil
				},
			}, nil
		}
		defer closeWriterBounded(t, w)
		defer completeStalled()

		// Warm both slots.
		for i := range 2 {
			if out := w.Append(context.Background(), [][]byte{{byte(i)}}); out.Err != nil {
				t.Fatalf("warmup %d = %+v, want nil err", i, out)
			}
		}

		// Force an ack timeout on slot 0 while Close returns immediately.
		armStall.Store(true)
		w.nextSlot.Store(0)
		timeoutCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		out := w.Append(timeoutCtx, [][]byte{{9}})
		if out.Verdict.Class != Uncertain {
			t.Fatalf("slot 0 timeout verdict = %+v, want Uncertain", out.Verdict)
		}

		ctxMu.Lock()
		ctx0, ctx1 := createCtxs[0], createCtxs[1]
		ctxMu.Unlock()
		if !errors.Is(ctx0.Err(), context.Canceled) {
			t.Fatalf("slot 0 createCtx.Err() = %v, want context.Canceled", ctx0.Err())
		}
		if ctx1.Err() != nil {
			t.Fatalf("slot 1 createCtx.Err() = %v, want nil (healthy sibling untouched)", ctx1.Err())
		}
		if slot1Closed.Load() {
			t.Fatal("healthy sibling slot 1 was closed on slot 0 timeout")
		}
		if got := interrupts.Load(); got != 0 {
			t.Fatalf("OnTransportInterrupt called %d times on unstalled Close, want 0", got)
		}
	})

	for _, tc := range []struct {
		name        string
		multiplexed bool
	}{
		{name: "simplex_stalled_close_triggers_transport_interrupt", multiplexed: false},
		{name: "multiplexed_stalled_close_triggers_transport_interrupt", multiplexed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var (
				interrupts  atomic.Int32
				streamSeq   atomic.Int32
				createCtxs  [2]context.Context
				ctxMu       sync.Mutex
				armStall    atomic.Bool
				stalledRes  = newControlledResult()
				interrupted = make(chan struct{})
			)
			completeStalled := sync.OnceFunc(func() {
				stalledRes.complete(status.Error(codes.Canceled, "transport interrupted"))
			})
			releaseInterrupt := sync.OnceFunc(func() { close(interrupted) })

			multiplexed := tc.multiplexed
			w := NewWriter(context.Background(), nil, WriterOptions{
				Project:             "p",
				Dataset:             "d",
				Table:               "t",
				MaxRequestBytes:     64 * 1024,
				MaxInflightRequests: 2,
				MaxInflightBytes:    64 * 1024,
				StreamPoolSize:      2,
				Multiplexed:         &multiplexed,
				OnTransportInterrupt: func() {
					interrupts.Add(1)
					releaseInterrupt()
				},
			})
			w.factory = func(ctx context.Context, _ ...managedwriter.WriterOption) (stream, error) {
				idx := int(streamSeq.Add(1) - 1)
				if idx < 2 {
					ctxMu.Lock()
					createCtxs[idx] = ctx
					ctxMu.Unlock()
				}
				return &funcStream{
					appendFn: func(_ context.Context, _ [][]byte) (appendResult, error) {
						if idx == 0 && armStall.Load() {
							return stalledRes, nil
						}
						return fakeResult{}, nil
					},
					closeFn: func() error {
						if idx == 0 {
							<-interrupted
							// Unblock the in-flight result once transport cancel fires,
							// matching managedwriter's co.ctx cancellation.
							completeStalled()
						}
						return nil
					},
				}, nil
			}
			defer closeWriterBounded(t, w)
			var donePending chan AppendOutcome
			defer func() {
				if donePending != nil {
					_, _ = drainWriterValue(t, donePending, "stalled Close Append")
				}
			}()
			defer func() {
				releaseInterrupt()
				completeStalled()
			}()

			for i := range 2 {
				if out := w.Append(context.Background(), [][]byte{{byte(i)}}); out.Err != nil {
					t.Fatalf("warmup %d = %+v, want nil err", i, out)
				}
			}

			armStall.Store(true)
			w.nextSlot.Store(0)
			done := make(chan AppendOutcome, 1)
			donePending = done
			go func() {
				timeoutCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
				defer cancel()
				done <- w.Append(timeoutCtx, [][]byte{{9}})
			}()

			waitTimer := time.NewTimer(2 * time.Second)
			defer waitTimer.Stop()
			select {
			case out := <-done:
				donePending = nil
				if out.Verdict.Class != Uncertain {
					t.Fatalf("verdict = %+v, want Uncertain", out.Verdict)
				}
			case <-waitTimer.C:
				releaseInterrupt()
				_, _ = drainWriterValue(t, done, "stalled Close Append after interrupt")
				donePending = nil
				t.Fatal("Append hung on stalled Close instead of firing OnTransportInterrupt after grace")
			}

			if got := interrupts.Load(); got != 1 {
				t.Fatalf("OnTransportInterrupt count = %d, want 1", got)
			}
			ctxMu.Lock()
			ctx0, ctx1 := createCtxs[0], createCtxs[1]
			ctxMu.Unlock()
			if !errors.Is(ctx0.Err(), context.Canceled) {
				t.Fatalf("slot 0 createCtx.Err() = %v, want context.Canceled", ctx0.Err())
			}
			if tc.multiplexed && !errors.Is(ctx1.Err(), context.Canceled) {
				t.Fatalf("multiplexed slot 1 createCtx.Err() = %v, want context.Canceled", ctx1.Err())
			}
			if !tc.multiplexed && ctx1.Err() != nil {
				t.Fatalf("simplex slot 1 createCtx.Err() = %v, want nil", ctx1.Err())
			}
		})
	}
}

func TestWriterCloseContextStalledCloseTriggersTransportInterrupt(t *testing.T) {
	t.Run("unstalled_close_context_does_not_fire_transport_interrupt", func(t *testing.T) {
		var interrupts atomic.Int32
		w := NewWriter(context.Background(), nil, WriterOptions{
			Project:             "p",
			Dataset:             "d",
			Table:               "t",
			MaxRequestBytes:     64 * 1024,
			MaxInflightRequests: 2,
			MaxInflightBytes:    64 * 1024,
			StreamPoolSize:      2,
			OnTransportInterrupt: func() {
				interrupts.Add(1)
			},
		})
		w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			return &funcStream{
				appendFn: func(context.Context, [][]byte) (appendResult, error) {
					return fakeResult{}, nil
				},
			}, nil
		}
		defer closeWriterBounded(t, w)
		for i := range 2 {
			if out := w.Append(context.Background(), [][]byte{{byte(i)}}); out.Err != nil {
				t.Fatalf("warmup %d = %+v", i, out)
			}
		}
		if err := w.CloseContext(context.Background()); err != nil {
			t.Fatalf("CloseContext() = %v, want nil", err)
		}
		if got := interrupts.Load(); got != 0 {
			t.Fatalf("OnTransportInterrupt called %d times on unstalled CloseContext, want 0", got)
		}
	})

	for _, poolSize := range []int{1, 2} {
		t.Run(fmt.Sprintf("deadline_less_close_context_escapes_stalled_close_pool_%d", poolSize), func(t *testing.T) {
			var (
				interrupts   atomic.Int32
				streamSeq    atomic.Int32
				armStall     atomic.Bool
				closeEntered = make(chan struct{})
				closeOnce    sync.Once
				interrupted  = make(chan struct{})
				stalledRes   = newControlledResult()
			)
			completeStalled := sync.OnceFunc(func() {
				stalledRes.complete(status.Error(codes.Canceled, "transport interrupted"))
			})
			releaseInterrupt := sync.OnceFunc(func() { close(interrupted) })

			w := NewWriter(context.Background(), nil, WriterOptions{
				Project:             "p",
				Dataset:             "d",
				Table:               "t",
				MaxRequestBytes:     64 * 1024,
				MaxInflightRequests: 2,
				MaxInflightBytes:    64 * 1024,
				StreamPoolSize:      poolSize,
				OnTransportInterrupt: func() {
					interrupts.Add(1)
					releaseInterrupt()
				},
			})
			w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
				idx := int(streamSeq.Add(1) - 1)
				return &funcStream{
					appendFn: func(context.Context, [][]byte) (appendResult, error) {
						if idx == 0 && armStall.Load() {
							return stalledRes, nil
						}
						return fakeResult{}, nil
					},
					closeFn: func() error {
						if idx == 0 {
							closeOnce.Do(func() { close(closeEntered) })
							<-interrupted
							completeStalled()
						}
						return nil
					},
				}, nil
			}
			defer closeWriterBounded(t, w)
			var (
				appendPending chan AppendOutcome
				closePending  chan error
			)
			defer func() {
				if appendPending != nil {
					_, _ = drainWriterValue(t, appendPending, "concurrent append")
				}
				if closePending != nil {
					_, _ = drainWriterValue(t, closePending, "deadline-less CloseContext")
				}
			}()
			defer func() {
				releaseInterrupt()
				completeStalled()
			}()

			for i := range poolSize {
				if out := w.Append(context.Background(), [][]byte{{byte(i)}}); out.Err != nil {
					t.Fatalf("warmup %d = %+v", i, out)
				}
			}

			// Start an in-flight append on slot 0 and a concurrent deadline-less
			// CloseContext (matching quarantine shutdown with context.Background()).
			armStall.Store(true)
			w.nextSlot.Store(0)
			appendDone := make(chan AppendOutcome, 1)
			appendPending = appendDone
			go func() {
				aCtx, aCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
				defer aCancel()
				appendDone <- w.Append(aCtx, [][]byte{{9}})
			}()

			closeDone := make(chan error, 1)
			closePending = closeDone
			go func() {
				closeDone <- w.CloseContext(context.Background())
			}()

			enterTimer := time.NewTimer(2 * time.Second)
			defer enterTimer.Stop()
			select {
			case <-closeEntered:
			case <-enterTimer.C:
				releaseInterrupt()
				t.Fatal("CloseContext did not enter slot 0 Close")
			}

			closeTimer := time.NewTimer(2 * time.Second)
			defer closeTimer.Stop()
			select {
			case err := <-closeDone:
				closePending = nil
				if err != nil {
					t.Fatalf("CloseContext() = %v, want nil", err)
				}
			case <-closeTimer.C:
				releaseInterrupt()
				closeErr, _ := drainWriterValue(t, closeDone, "deadline-less CloseContext after interrupt")
				closePending = nil
				_, _ = drainWriterValue(t, appendDone, "concurrent append after interrupt")
				appendPending = nil
				t.Fatalf("deadline-less CloseContext hung on stalled Close instead of firing OnTransportInterrupt after grace (after interrupt: %v)", closeErr)
			}

			_ = awaitWriterValueTimeout(t, appendDone, 2*time.Second, "concurrent append to finish after CloseContext interrupted transport")
			appendPending = nil

			if got := interrupts.Load(); got != 1 {
				t.Fatalf("OnTransportInterrupt count = %d, want 1", got)
			}
		})
	}
}

// readyHookResult is an acknowledged result that runs onReady when the writer
// first looks at it, which is after the request was handed to the stream and
// before the next one is dispatched.
type readyHookResult struct {
	fakeResult
	onReady func()
}

func (r readyHookResult) Ready() <-chan struct{} {
	r.onReady()
	done := make(chan struct{})
	close(done)
	return done
}

// unansweredHookResult calls onReady when the writer first checks for the answer
// to a request it has sent, and leaves the request unanswered.
type unansweredHookResult struct {
	appendResult
	onReady func()
}

func (r unansweredHookResult) Ready() <-chan struct{} {
	r.onReady()
	return r.appendResult.Ready()
}

// ErrAttemptEndedBeforeSend tells routing that a batch never reached a stream,
// so it must appear exactly when the attempt ended with nothing sent.
func TestWriterMarksAttemptEndedBeforeSend(t *testing.T) {
	newTestWriter := func(poolSize int) *Writer {
		return NewWriter(context.Background(), nil, WriterOptions{
			Project: "p", Dataset: "d", Table: "t",
			MaxRequestBytes:     64 * 1024,
			MaxInflightRequests: 1,
			MaxInflightBytes:    64 * 1024,
			StreamPoolSize:      poolSize,
		})
	}

	for _, poolSize := range []int{1, 2} {
		t.Run(fmt.Sprintf("stream_still_opening_pool_%d", poolSize), func(t *testing.T) {
			w := newTestWriter(poolSize)
			ctx, expire, cancel := newTriggeredDeadlineContext(context.Background())
			defer cancel()
			w.factory = func(createCtx context.Context, _ ...managedwriter.WriterOption) (stream, error) {
				expire()
				<-createCtx.Done()
				return nil, createCtx.Err()
			}
			defer closeWriterBounded(t, w)

			out := w.Append(ctx, [][]byte{{1}})
			if !errors.Is(out.Err, ErrAttemptEndedBeforeSend) || !errors.Is(out.Err, context.DeadlineExceeded) {
				t.Fatalf("err = %v, want ErrAttemptEndedBeforeSend wrapping context.DeadlineExceeded", out.Err)
			}
			if want := (Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelCanceled}); out.Verdict != want {
				t.Fatalf("verdict = %+v, want %+v", out.Verdict, want)
			}
		})

		t.Run(fmt.Sprintf("dispatch_window_held_by_another_caller_pool_%d", poolSize), func(t *testing.T) {
			w := newTestWriter(poolSize)
			held := newControlledResult()
			w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
				return &funcStream{appendFn: func(context.Context, [][]byte) (appendResult, error) {
					return held, nil
				}}, nil
			}
			releaseHeld := sync.OnceFunc(func() { held.complete(nil) })
			defer closeWriterBounded(t, w)

			holders := make(chan AppendOutcome, poolSize)
			holdersDrained := 0
			defer func() {
				drainWriterRemaining(t, holders, poolSize-holdersDrained, "dispatch window holders")
			}()
			defer releaseHeld()
			for range poolSize {
				go func() { holders <- w.Append(context.Background(), [][]byte{{1}}) }()
			}
			awaitWriterCondition(t, 5*time.Second, func() bool {
				var n int64
				for _, s := range w.slots {
					n += s.pending.Load()
				}
				return n == int64(poolSize)
			}, func() string {
				return "holders to fill every dispatch window"
			})
			waiting := make(chan struct{})
			w.onSlotWait = sync.OnceFunc(func() { close(waiting) })

			ctx, expire, cancel := newTriggeredDeadlineContext(context.Background())
			defer cancel()
			// isWaiting reports whether the append below is blocked on a dispatch
			// window. With several slots it calls onSlotWait. With only one it
			// leaves its wake-up signal on the stream instead.
			isWaiting := func() bool {
				if poolSize > 1 {
					select {
					case <-waiting:
						return true
					default:
						return false
					}
				}
				slot := w.slots[0]
				slot.mu.Lock()
				defer slot.mu.Unlock()
				return slot.ms != nil && slot.ms.slotSignal != nil
			}
			sawWait := make(chan bool, 1)
			sawWaitPending := true
			sawWaitCtx, cancelSawWait := context.WithCancel(context.Background())
			defer func() {
				cancelSawWait()
				if sawWaitPending {
					_, _ = drainWriterValue(t, sawWait, "dispatch window waiter observer")
				}
			}()
			go func() {
				defer expire()
				deadlineTimer := time.NewTimer(5 * time.Second)
				defer deadlineTimer.Stop()
				ticker := time.NewTicker(time.Millisecond)
				defer ticker.Stop()
				for !isWaiting() {
					select {
					case <-sawWaitCtx.Done():
						sawWait <- false
						return
					case <-deadlineTimer.C:
						sawWait <- false
						return
					case <-ticker.C:
					}
				}
				sawWait <- true
			}()
			out := w.Append(ctx, [][]byte{{2}})
			cancelSawWait()
			saw := awaitWriterValueTimeout(t, sawWait, 6*time.Second, "dispatch window waiter observer")
			sawWaitPending = false
			if !saw {
				t.Fatalf("the append never waited for a dispatch window: %+v", out)
			}
			if !errors.Is(out.Err, ErrAttemptEndedBeforeSend) {
				t.Fatalf("err = %v, want ErrAttemptEndedBeforeSend", out.Err)
			}
			releaseHeld()
			for range poolSize {
				h := awaitWriterValueTimeout(t, holders, writerTestWaitTimeout, "dispatch window holder")
				holdersDrained++
				if h.Err != nil {
					t.Fatalf("holder = %+v, want acknowledged", h)
				}
			}
		})
	}

	t.Run("sent_but_unacknowledged", func(t *testing.T) {
		w := newTestWriter(1)
		res := newControlledResult()
		ctx, expire, cancel := newTriggeredDeadlineContext(context.Background())
		defer cancel()
		w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			return &funcStream{appendFn: func(context.Context, [][]byte) (appendResult, error) {
				return unansweredHookResult{appendResult: res, onReady: expire}, nil
			}}, nil
		}
		defer closeWriterBounded(t, w)
		defer res.complete(nil)

		out := w.Append(ctx, [][]byte{{1}})
		if !errors.Is(out.Err, context.DeadlineExceeded) || errors.Is(out.Err, ErrAttemptEndedBeforeSend) {
			t.Fatalf("err = %v, want a plain context.DeadlineExceeded for rows that were sent", out.Err)
		}
	})

	t.Run("later_request_unsent_after_one_was_sent", func(t *testing.T) {
		w := newTestWriter(1)
		ctx, expire, cancel := newTriggeredDeadlineContext(context.Background())
		defer cancel()
		w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			return &funcStream{appendFn: func(context.Context, [][]byte) (appendResult, error) {
				return readyHookResult{onReady: expire}, nil
			}}, nil
		}
		defer closeWriterBounded(t, w)

		row := make([]byte, 40*1024)
		out := w.Append(ctx, [][]byte{row, row})
		if out.AcknowledgedRows != 1 {
			t.Fatalf("outcome = %+v, want the first request acknowledged and the second unsent", out)
		}
		if !errors.Is(out.Err, context.DeadlineExceeded) || errors.Is(out.Err, ErrAttemptEndedBeforeSend) {
			t.Fatalf("err = %v, want a plain context.DeadlineExceeded once any request was sent", out.Err)
		}
	})

	t.Run("creation_failure_with_time_left", func(t *testing.T) {
		w := newTestWriter(1)
		w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
			return nil, status.Error(codes.Unavailable, "lookup unavailable")
		}
		defer closeWriterBounded(t, w)
		out := w.Append(context.Background(), [][]byte{{1}})
		if out.Err == nil || errors.Is(out.Err, ErrAttemptEndedBeforeSend) {
			t.Fatalf("err = %v, want the lookup failure without ErrAttemptEndedBeforeSend", out.Err)
		}
	})
}
