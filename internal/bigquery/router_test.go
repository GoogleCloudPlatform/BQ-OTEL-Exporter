// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigquery

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/bigquery/storage/managedwriter"
	"github.com/googleapis/gax-go/v2/apierror"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
	"golang.org/x/oauth2"
	"google.golang.org/api/googleapi"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"
)

type fakeRoutedWriter struct {
	key            DestinationKey
	streamPoolSize int

	mu            sync.Mutex
	appends       [][][]byte
	closed        bool
	closeCount    int
	inFlight      int32
	closedWhileIn atomic.Bool

	onAppend  func(ctx context.Context, rows [][]byte) AppendOutcome
	onClose   func()
	onCloseCt func(ctx context.Context) error
}

func (f *fakeRoutedWriter) Append(ctx context.Context, rows [][]byte) AppendOutcome {
	atomic.AddInt32(&f.inFlight, 1)
	defer atomic.AddInt32(&f.inFlight, -1)

	f.mu.Lock()
	if f.closed {
		f.closedWhileIn.Store(true)
	}
	cp := make([][]byte, len(rows))
	copy(cp, rows)
	f.appends = append(f.appends, cp)
	fn := f.onAppend
	f.mu.Unlock()

	if fn != nil {
		return fn(ctx, rows)
	}
	return AppendOutcome{AcknowledgedRows: len(rows)}
}

func (f *fakeRoutedWriter) Close() error {
	return f.CloseContext(context.Background())
}

func (f *fakeRoutedWriter) CloseContext(ctx context.Context) error {
	if atomic.LoadInt32(&f.inFlight) > 0 {
		f.closedWhileIn.Store(true)
	}
	f.mu.Lock()
	f.closed = true
	f.closeCount++
	cb := f.onClose
	cbCtx := f.onCloseCt
	f.mu.Unlock()
	if cbCtx != nil {
		return cbCtx(ctx)
	}
	if cb != nil {
		cb()
	}
	return nil
}

func (f *fakeRoutedWriter) isClosed() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

func (f *fakeRoutedWriter) closeCalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closeCount
}

const routerTestWaitTimeout = 5 * time.Second

type routerAcquireResult struct {
	lease *WriterLease
	err   error
}

// awaitRouterSignal waits for ch to deliver a signal or close within
// routerTestWaitTimeout, failing the test if the timer expires.
func awaitRouterSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	timer := time.NewTimer(routerTestWaitTimeout)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		t.Fatalf("timed out waiting for %s", what)
	}
}

// awaitRouterValue receives a single value from ch within
// routerTestWaitTimeout, failing the test if the timer expires.
func awaitRouterValue[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	timer := time.NewTimer(routerTestWaitTimeout)
	defer timer.Stop()
	select {
	case v := <-ch:
		return v
	case <-timer.C:
		t.Fatalf("timed out waiting for %s", what)
		var zero T
		return zero
	}
}

// drainRouterValue receives a single value from ch within
// routerTestWaitTimeout during cleanup or error paths without calling t.Fatal,
// so callers can surface their primary failure and let remaining defers run.
// Callers invoke it inline or inside deferred closures (never as a bare defer),
// so t.Helper attributes any timeout to the exact call site.
func drainRouterValue[T any](t *testing.T, ch <-chan T, what string) (T, bool) {
	t.Helper()
	timer := time.NewTimer(routerTestWaitTimeout)
	defer timer.Stop()
	select {
	case v := <-ch:
		return v, true
	case <-timer.C:
		t.Errorf("timed out draining %s", what)
		var zero T
		return zero, false
	}
}

// drainRouterSignal waits for ch to deliver a signal or close within
// routerTestWaitTimeout during cleanup without calling t.Fatal. Callers invoke
// it inline or inside deferred closures (never as a bare defer), so t.Helper
// attributes any timeout to the exact call site.
func drainRouterSignal(t *testing.T, ch <-chan struct{}, what string) bool {
	t.Helper()
	timer := time.NewTimer(routerTestWaitTimeout)
	defer timer.Stop()
	select {
	case <-ch:
		return true
	case <-timer.C:
		t.Errorf("timed out draining %s", what)
		return false
	}
}

// closeRouterBounded passes a 2-second timeout context to r.CloseContext and
// reports any returned error via t.Errorf. Intentionally omits t.Helper so a
// failure reported from defer closeRouterBounded(t, r) during a t.Fatal unwind
// attributes to this helper instead of runtime/panic.go frames.
func closeRouterBounded(t *testing.T, r *Router) {
	closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := r.CloseContext(closeCtx); err != nil {
		t.Errorf("Router.CloseContext() = %v, want nil", err)
	}
}

// requireRouterClosedBounded passes a 2-second timeout context to r.CloseContext
// and fails the test immediately via require.NoError on any error or timeout.
func requireRouterClosedBounded(t *testing.T, r *Router) {
	t.Helper()
	closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	require.NoError(t, r.CloseContext(closeCtx))
}

func TestRouterLRUEvictionAndStreamCap(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	var (
		mu      sync.Mutex
		created = map[DestinationKey][]*fakeRoutedWriter{}
	)
	now := time.Unix(1_700_000_000, 0)

	r := NewRouter(context.Background(), nil, RouterOptions{
		Base: WriterOptions{
			Signal:         "spans",
			StreamPoolSize: 3,
		},
		MaxDestinations: 2,
		IdleTTL:         10 * time.Minute,
		Now:             func() time.Time { return now },
		NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
			k := DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table}
			fw := &fakeRoutedWriter{key: k, streamPoolSize: opts.StreamPoolSize}
			mu.Lock()
			created[k] = append(created[k], fw)
			mu.Unlock()
			return fw
		},
	})
	defer closeRouterBounded(t, r)

	destA := DestinationKey{Project: "proj-a", Dataset: "ds", Table: "t1"}
	destB := DestinationKey{Project: "proj-b", Dataset: "ds", Table: "t2"}
	destC := DestinationKey{Project: "proj-c", Dataset: "ds", Table: "t3"}

	out := r.Append(context.Background(), destA, [][]byte{[]byte("a1")})
	require.NoError(t, out.Err)
	assert.Equal(t, 1, out.AcknowledgedRows)
	assert.Equal(t, 1, r.Len())
	assert.LessOrEqual(t, r.ActiveStreamCount(), 2*3)

	out = r.Append(context.Background(), destB, [][]byte{[]byte("b1")})
	require.NoError(t, out.Err)
	assert.Equal(t, 2, r.Len())
	assert.Equal(t, 6, r.ActiveStreamCount())

	// Touch destA so destB becomes LRU.
	out = r.Append(context.Background(), destA, [][]byte{[]byte("a2")})
	require.NoError(t, out.Err)

	// Adding destC must evict destB (LRU), NOT destA.
	out = r.Append(context.Background(), destC, [][]byte{[]byte("c1")})
	require.NoError(t, out.Err)
	assert.Equal(t, 2, r.Len())
	assert.LessOrEqual(t, r.ActiveStreamCount(), 2*3)

	mu.Lock()
	writerA := created[destA][0]
	writerB := created[destB][0]
	writerC := created[destC][0]
	mu.Unlock()

	assert.False(t, writerA.isClosed(), "MRU destination A must remain open")
	assert.True(t, writerB.isClosed(), "LRU destination B must be closed on eviction")
	assert.Equal(t, 1, writerB.closeCalls())
	assert.False(t, writerC.isClosed(), "newly added destination C must remain open")
}

func TestRouterEvictionWaitsForInFlightAppendAndNeverClosesActiveWriter(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	appendStarted := make(chan struct{})
	releaseAppend := make(chan struct{})
	releaseAppendOnce := sync.OnceFunc(func() { close(releaseAppend) })
	writerAClosed := make(chan struct{})

	var (
		mu      sync.Mutex
		created = map[DestinationKey]*fakeRoutedWriter{}
	)

	r := NewRouter(context.Background(), nil, RouterOptions{
		Base:            WriterOptions{Signal: "spans", StreamPoolSize: 2},
		MaxDestinations: 1,
		IdleTTL:         10 * time.Minute,
		NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
			k := DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table}
			fw := &fakeRoutedWriter{key: k, streamPoolSize: opts.StreamPoolSize}
			if k.Project == "proj-a" {
				fw.onAppend = func(ctx context.Context, rows [][]byte) AppendOutcome {
					close(appendStarted)
					select {
					case <-releaseAppend:
					case <-ctx.Done():
						return AppendOutcome{Err: ctx.Err()}
					}
					return AppendOutcome{AcknowledgedRows: len(rows)}
				}
				fw.onClose = func() {
					close(writerAClosed)
				}
			}
			mu.Lock()
			created[k] = fw
			mu.Unlock()
			return fw
		},
	})
	defer func() {
		releaseAppendOnce()
		closeRouterBounded(t, r)
	}()

	destA := DestinationKey{Project: "proj-a", Dataset: "ds", Table: "t1"}
	destB := DestinationKey{Project: "proj-b", Dataset: "ds", Table: "t2"}

	aDone := make(chan AppendOutcome, 1)
	go func() {
		aDone <- r.Append(context.Background(), destA, [][]byte{[]byte("a1")})
	}()
	var aDrained bool
	defer func() {
		releaseAppendOnce()
		if !aDrained {
			_, _ = drainRouterValue(t, aDone, "destA append")
		}
	}()

	awaitRouterSignal(t, appendStarted, "destA append start")

	// With MaxDestinations=1 and destA in flight, a bounded Acquire for destB
	// must honor ctx.Done() instead of exceeding MaxDestinations or evicting
	// an active writer.
	shortCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	outShort := r.Append(shortCtx, destB, [][]byte{[]byte("b-short")})
	require.ErrorIs(t, outShort.Err, context.DeadlineExceeded)
	assert.Equal(t, LabelUnavailable, outShort.Verdict.Label, "Acquire timeout must be labeled unavailable, not request_canceled")
	assert.Equal(t, 2, r.ActiveStreamCount(), "stream count must stay capped at max_destinations * stream_pool_size")

	// Start an unbounded Append for destB; it must wait until destA finishes,
	// then evict and close destA before opening destB.
	bDone := make(chan AppendOutcome, 1)
	go func() {
		bDone <- r.Append(context.Background(), destB, [][]byte{[]byte("b1")})
	}()
	var bDrained bool
	defer func() {
		releaseAppendOnce()
		if !bDrained {
			_, _ = drainRouterValue(t, bDone, "destB append")
		}
	}()

	mu.Lock()
	writerA := created[destA]
	mu.Unlock()
	require.NotNil(t, writerA)

	// destA must NOT be closed while its Append is still running.
	assert.False(t, writerA.isClosed(), "in-flight writer must not close while Append is in flight")
	assert.False(t, writerA.closedWhileIn.Load(), "writer reported close during in-flight Append")

	releaseAppendOnce()
	outA := awaitRouterValue(t, aDone, "destA append")
	aDrained = true
	assert.NoError(t, outA.Err)
	assert.Equal(t, 1, outA.AcknowledgedRows)

	outB := awaitRouterValue(t, bDone, "waiting Append for destB")
	bDrained = true
	require.NoError(t, outB.Err)
	assert.Equal(t, 1, outB.AcknowledgedRows)

	awaitRouterSignal(t, writerAClosed, "evicted writer A close")
	assert.False(t, writerA.closedWhileIn.Load())
	assert.Equal(t, 1, writerA.closeCalls())
	assert.Equal(t, 2, r.ActiveStreamCount())
}

func TestRouterCloseDefersWriterCloseUntilInFlightAppendCompletes(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	appendStarted := make(chan struct{})
	releaseAppend := make(chan struct{})
	releaseAppendOnce := sync.OnceFunc(func() { close(releaseAppend) })

	var (
		mu      sync.Mutex
		writerA *fakeRoutedWriter
	)
	r := NewRouter(context.Background(), nil, RouterOptions{
		Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
		MaxDestinations: 2,
		IdleTTL:         10 * time.Minute,
		NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
			fw := &fakeRoutedWriter{
				key:            DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table},
				streamPoolSize: 1,
				onAppend: func(ctx context.Context, rows [][]byte) AppendOutcome {
					close(appendStarted)
					select {
					case <-releaseAppend:
					case <-ctx.Done():
						return AppendOutcome{Err: ctx.Err()}
					}
					return AppendOutcome{AcknowledgedRows: len(rows)}
				},
			}
			mu.Lock()
			writerA = fw
			mu.Unlock()
			return fw
		},
	})
	defer func() {
		releaseAppendOnce()
		closeRouterBounded(t, r)
	}()

	destA := DestinationKey{Project: "proj-a", Dataset: "ds", Table: "t1"}
	appendDone := make(chan AppendOutcome, 1)
	go func() {
		appendDone <- r.Append(context.Background(), destA, [][]byte{[]byte("a1")})
	}()
	var appendDrained bool
	defer func() {
		releaseAppendOnce()
		if !appendDrained {
			_, _ = drainRouterValue(t, appendDone, "in-flight append")
		}
	}()
	awaitRouterSignal(t, appendStarted, "in-flight append start")

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- r.Close()
	}()
	var closeDrained bool
	defer func() {
		releaseAppendOnce()
		if !closeDrained {
			_, _ = drainRouterValue(t, closeDone, "Router.Close")
		}
	}()

	require.Eventually(t, func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.closed
	}, 2*time.Second, time.Millisecond, "Router.Close must mark router closed while Append is in flight")
	negTimer := time.NewTimer(20 * time.Millisecond)
	defer negTimer.Stop()
	select {
	case err := <-closeDone:
		closeDrained = true
		t.Fatalf("Router.Close returned while Append was still in flight: %v", err)
	case <-negTimer.C:
	}
	mu.Lock()
	wa := writerA
	mu.Unlock()
	require.NotNil(t, wa)
	assert.False(t, wa.isClosed(), "Router.Close must not close a writer while Append is in flight")

	releaseAppendOnce()
	out := awaitRouterValue(t, appendDone, "in-flight append")
	appendDrained = true
	require.NoError(t, out.Err)
	closeErr := awaitRouterValue(t, closeDone, "Router.Close")
	closeDrained = true
	require.NoError(t, closeErr)

	assert.True(t, wa.isClosed())
	assert.Equal(t, 1, wa.closeCalls())
	assert.False(t, wa.closedWhileIn.Load())
	assert.Equal(t, 0, r.ActiveStreamCount())
}

func TestRouterIdleTTLExpiration(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	var (
		mu      sync.Mutex
		now     = time.Unix(1_700_000_000, 0)
		created = map[DestinationKey]*fakeRoutedWriter{}
	)
	getNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	r := NewRouter(context.Background(), nil, RouterOptions{
		Base:            WriterOptions{Signal: "logs", StreamPoolSize: 1},
		MaxDestinations: 4,
		IdleTTL:         30 * time.Second,
		SweepInterval:   5 * time.Millisecond,
		Now:             getNow,
		NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
			k := DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table}
			fw := &fakeRoutedWriter{key: k, streamPoolSize: 1}
			mu.Lock()
			created[k] = fw
			mu.Unlock()
			return fw
		},
	})
	defer closeRouterBounded(t, r)

	destA := DestinationKey{Project: "proj-a", Dataset: "ds", Table: "t1"}
	out := r.Append(context.Background(), destA, [][]byte{[]byte("row")})
	require.NoError(t, out.Err)
	assert.Equal(t, 1, r.Len())

	advance(31 * time.Second)
	require.Eventually(t, func() bool {
		mu.Lock()
		fw := created[destA]
		mu.Unlock()
		return fw != nil && fw.isClosed() && r.Len() == 0
	}, 2*time.Second, 5*time.Millisecond, "idle writer should be expired and closed after IdleTTL")
}

func TestRouterConcurrentAppendsAndEvictionRaceFree(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	var (
		mu      sync.Mutex
		writers []*fakeRoutedWriter
	)

	r := NewRouter(context.Background(), nil, RouterOptions{
		Base:            WriterOptions{Signal: "metrics", StreamPoolSize: 2},
		MaxDestinations: 4,
		IdleTTL:         50 * time.Millisecond,
		SweepInterval:   10 * time.Millisecond,
		NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
			k := DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table}
			fw := &fakeRoutedWriter{key: k, streamPoolSize: opts.StreamPoolSize}
			mu.Lock()
			writers = append(writers, fw)
			mu.Unlock()
			return fw
		},
	})

	defer closeRouterBounded(t, r)

	const workers = 16
	const iters = 40
	workerCtx, cancelWorkers := context.WithCancel(context.Background())
	var (
		wg       sync.WaitGroup
		wgDone   bool
		firstErr atomic.Pointer[error]
	)
	defer func() {
		cancelWorkers()
		if !wgDone {
			drainWriterWaitGroup(t, &wg, "concurrent append workers")
		}
	}()
	for w := range workers {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i := range iters {
				if workerCtx.Err() != nil {
					return
				}
				dest := DestinationKey{
					Project: fmt.Sprintf("proj-%d", (workerID+i)%10),
					Dataset: "ds",
					Table:   "t",
				}
				out := r.Append(workerCtx, dest, [][]byte{[]byte("payload")})
				if errors.Is(out.Err, context.Canceled) && workerCtx.Err() != nil {
					return
				}
				if out.Err != nil || out.AcknowledgedRows != 1 {
					err := fmt.Errorf("worker %d iter %d Append(%s) = %+v, want 1 acked row and nil err",
						workerID, i, dest.TableID(), out)
					firstErr.CompareAndSwap(nil, &err)
					return
				}
			}
		}(w)
	}
	joined := drainWriterWaitGroupTimeout(t, &wg, 10*time.Second, "concurrent append workers")
	if !joined {
		cancelWorkers()
		drainWriterWaitGroup(t, &wg, "concurrent append workers after cancellation")
	}
	wgDone = true
	if errPtr := firstErr.Load(); errPtr != nil {
		require.NoError(t, *errPtr)
	}
	if !joined {
		t.FailNow()
	}

	requireRouterClosedBounded(t, r)

	// After Close, every created writer must be closed exactly once and never
	// closed while an Append was in flight.
	mu.Lock()
	defer mu.Unlock()
	for _, fw := range writers {
		assert.True(t, fw.isClosed())
		assert.Equal(t, 1, fw.closeCalls())
		assert.False(t, fw.closedWhileIn.Load())
	}

	// Post-close Append returns retryable shutdown outcome.
	closedOut := r.Append(context.Background(), DestinationKey{Project: "proj-0", Dataset: "ds", Table: "t"}, [][]byte{[]byte("x")})
	require.Error(t, closedOut.Err)
	assert.Equal(t, LabelShutdown, closedOut.Verdict.Label)
}

func TestRouterStrictConcurrencyCapNeverExceedsMaxDestinations(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	var (
		mu              sync.Mutex
		liveOpen        int
		maxLiveObserved int
		liveByKey       = map[DestinationKey]int{}
		maxByKey        int
		maxStreams      int
	)
	var r *Router
	r = NewRouter(context.Background(), nil, RouterOptions{
		Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
		MaxDestinations: 2,
		IdleTTL:         10 * time.Minute,
		NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
			k := DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table}
			mu.Lock()
			liveOpen++
			if liveOpen > maxLiveObserved {
				maxLiveObserved = liveOpen
			}
			liveByKey[k]++
			if liveByKey[k] > maxByKey {
				maxByKey = liveByKey[k]
			}
			mu.Unlock()

			fw := &fakeRoutedWriter{
				key:            k,
				streamPoolSize: opts.StreamPoolSize,
				onAppend: func(ctx context.Context, rows [][]byte) AppendOutcome {
					sc := r.ActiveStreamCount()
					mu.Lock()
					if sc > maxStreams {
						maxStreams = sc
					}
					mu.Unlock()
					delayTimer := time.NewTimer(15 * time.Millisecond)
					defer delayTimer.Stop()
					select {
					case <-delayTimer.C:
					case <-ctx.Done():
					}
					return AppendOutcome{AcknowledgedRows: len(rows)}
				},
				onClose: func() {
					mu.Lock()
					liveOpen--
					liveByKey[k]--
					mu.Unlock()
				},
			}
			return fw
		},
	})
	defer closeRouterBounded(t, r)

	workerCtx, cancelWorkers := context.WithCancel(context.Background())
	var (
		wg       sync.WaitGroup
		wgDone   bool
		firstErr atomic.Pointer[error]
	)
	defer func() {
		cancelWorkers()
		if !wgDone {
			drainWriterWaitGroup(t, &wg, "concurrency cap workers")
		}
	}()
	for i := range 6 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			dest := DestinationKey{Project: fmt.Sprintf("proj-%d", idx), Dataset: "ds", Table: "t"}
			out := r.Append(workerCtx, dest, [][]byte{[]byte("row")})
			if errors.Is(out.Err, context.Canceled) && workerCtx.Err() != nil {
				return
			}
			if out.Err != nil || out.AcknowledgedRows != 1 {
				err := fmt.Errorf("worker %d Append(%s) = %+v, want 1 acked row and nil err",
					idx, dest.TableID(), out)
				firstErr.CompareAndSwap(nil, &err)
			}
		}(i)
	}
	joined := drainWriterWaitGroupTimeout(t, &wg, 10*time.Second, "concurrency cap workers")
	if !joined {
		cancelWorkers()
		drainWriterWaitGroup(t, &wg, "concurrency cap workers after cancellation")
	}
	wgDone = true
	if errPtr := firstErr.Load(); errPtr != nil {
		require.NoError(t, *errPtr)
	}
	if !joined {
		t.FailNow()
	}

	mu.Lock()
	defer mu.Unlock()
	assert.LessOrEqual(t, maxLiveObserved, 2, "live open writers must never exceed max_destinations")
	assert.LessOrEqual(t, maxStreams, 2, "ActiveStreamCount must never exceed max_destinations * stream_pool_size")
	assert.LessOrEqual(t, maxByKey, 1, "at most one live writer per destination table at any time")
}

func TestRouterSweepIdleDoesNotEvictInFlightPastIdleTTL(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	var (
		mu                sync.Mutex
		now               = time.Unix(1_700_000_000, 0)
		writerA           *fakeRoutedWriter
		appendStarted     = make(chan struct{})
		releaseAppend     = make(chan struct{})
		releaseAppendOnce = sync.OnceFunc(func() { close(releaseAppend) })
	)
	getNow := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	r := NewRouter(context.Background(), nil, RouterOptions{
		Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
		MaxDestinations: 2,
		IdleTTL:         30 * time.Second,
		SweepInterval:   time.Hour,
		Now:             getNow,
		NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
			fw := &fakeRoutedWriter{
				key:            DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table},
				streamPoolSize: 1,
				onAppend: func(ctx context.Context, rows [][]byte) AppendOutcome {
					close(appendStarted)
					select {
					case <-releaseAppend:
					case <-ctx.Done():
						return AppendOutcome{Err: ctx.Err()}
					}
					return AppendOutcome{AcknowledgedRows: len(rows)}
				},
			}
			mu.Lock()
			writerA = fw
			mu.Unlock()
			return fw
		},
	})
	defer func() {
		releaseAppendOnce()
		closeRouterBounded(t, r)
	}()

	destA := DestinationKey{Project: "proj-a", Dataset: "ds", Table: "t1"}
	appendDone := make(chan AppendOutcome, 1)
	go func() {
		appendDone <- r.Append(context.Background(), destA, [][]byte{[]byte("a1")})
	}()
	var appendDrained bool
	defer func() {
		releaseAppendOnce()
		if !appendDrained {
			_, _ = drainRouterValue(t, appendDone, "in-flight destA append")
		}
	}()

	awaitRouterSignal(t, appendStarted, "in-flight append start")
	advance(60 * time.Second)
	r.SweepIdle(context.Background())

	mu.Lock()
	wa := writerA
	mu.Unlock()
	require.NotNil(t, wa)
	assert.Equal(t, 1, r.Len(), "SweepIdle must not evict an in-flight writer even past IdleTTL")
	assert.False(t, wa.isClosed())
	assert.False(t, wa.closedWhileIn.Load())

	releaseAppendOnce()
	outA := awaitRouterValue(t, appendDone, "in-flight destA append")
	appendDrained = true
	assert.NoError(t, outA.Err)

	advance(60 * time.Second)
	r.SweepIdle(context.Background())
	assert.Equal(t, 0, r.Len())
	assert.True(t, wa.isClosed())
}

func TestWriterLeaseRejectsAppendAfterRelease(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	var fw *fakeRoutedWriter
	r := NewRouter(context.Background(), nil, RouterOptions{
		Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
		MaxDestinations: 2,
		NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
			fw = &fakeRoutedWriter{key: DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table}}
			return fw
		},
	})
	defer closeRouterBounded(t, r)

	dest := DestinationKey{Project: "p", Dataset: "d", Table: "t"}
	lease, err := r.Acquire(context.Background(), dest)
	require.NoError(t, err)

	// Release is idempotent; subsequent Append must fail without touching writer.
	lease.Release()
	lease.Release()

	out := lease.Append(context.Background(), [][]byte{[]byte("row")})
	require.Error(t, out.Err)
	assert.ErrorContains(t, out.Err, "released")
	assert.Equal(t, 0, out.AcknowledgedRows)
	require.NotNil(t, fw)
	fw.mu.Lock()
	assert.Empty(t, fw.appends)
	fw.mu.Unlock()
}

func TestRouterAcquireAndCloseContextRespectCallerDeadlines(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	closeStarted := make(chan struct{}, 4)
	releaseClose := make(chan struct{})
	releaseCloseOnce := sync.OnceFunc(func() { close(releaseClose) })

	r := NewRouter(context.Background(), nil, RouterOptions{
		Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
		MaxDestinations: 1,
		NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
			return &fakeRoutedWriter{
				key: DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table},
				onCloseCt: func(ctx context.Context) error {
					select {
					case closeStarted <- struct{}{}:
					default:
					}
					select {
					case <-releaseClose:
						return nil
					case <-ctx.Done():
						return ctx.Err()
					}
				},
			}
		},
	})
	defer func() {
		releaseCloseOnce()
		closeRouterBounded(t, r)
	}()

	destA := DestinationKey{Project: "p", Dataset: "d", Table: "a"}
	destB := DestinationKey{Project: "p", Dataset: "d", Table: "b"}

	out := r.Append(context.Background(), destA, [][]byte{[]byte("a")})
	require.NoError(t, out.Err)

	// Acquire for destB must evict destA, whose CloseContext blocks; caller's
	// 100ms deadline must be honored promptly instead of hanging.
	shortCtx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := r.Acquire(shortCtx, destB)
	elapsed := time.Since(start)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, elapsed, 450*time.Millisecond, "Acquire must bound slow victim eviction by caller ctx")
	assert.Equal(t, 1, r.ActiveStreamCount(), "closing victim must still count against liveWriters")

	// CloseContext with a short deadline must also return promptly and cancel
	// slow background eviction closes so no goroutines leak.
	closeCtx, closeCancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer closeCancel()
	startClose := time.Now()
	err = r.CloseContext(closeCtx)
	closeElapsed := time.Since(startClose)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, closeElapsed, 450*time.Millisecond, "CloseContext must bound shutdown by caller ctx")

	releaseCloseOnce()
	requireRouterClosedBounded(t, r)
}

func TestRouterCancelledReadyWaiterReleasesInFlight(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	newStarted := make(chan struct{})
	releaseNew := make(chan struct{})
	releaseNewOnce := sync.OnceFunc(func() { close(releaseNew) })

	r := NewRouter(context.Background(), nil, RouterOptions{
		Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
		MaxDestinations: 2,
		NewWriter: func(wCtx context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
			close(newStarted)
			select {
			case <-releaseNew:
			case <-wCtx.Done():
			}
			return &fakeRoutedWriter{key: DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table}}
		},
	})
	defer func() {
		releaseNewOnce()
		closeRouterBounded(t, r)
	}()

	dest := DestinationKey{Project: "p", Dataset: "d", Table: "t"}
	leaderDone := make(chan routerAcquireResult, 1)
	go func() {
		l, err := r.Acquire(context.Background(), dest)
		leaderDone <- routerAcquireResult{lease: l, err: err}
	}()
	var leaderDrained bool
	defer func() {
		releaseNewOnce()
		if !leaderDrained {
			if res, ok := drainRouterValue(t, leaderDone, "leader Acquire"); ok && res.lease != nil {
				res.lease.Release()
			}
		}
	}()

	awaitRouterSignal(t, newStarted, "NewWriter start")

	followerCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := r.Acquire(followerCtx, dest)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	releaseNewOnce()
	leaderRes := awaitRouterValue(t, leaderDone, "leader Acquire")
	leaderDrained = true
	require.NoError(t, leaderRes.err)
	require.NotNil(t, leaderRes.lease)
	leaderRes.lease.Release()

	// Entry must now be idle (inFlight == 0) and cleanly evictable / closable.
	requireRouterClosedBounded(t, r)
	assert.Equal(t, 0, r.ActiveStreamCount())
}

func TestRouterClosingCountPreventsDuplicateWriterForSameDest(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	var (
		mu          sync.Mutex
		now         = time.Unix(1_700_000_000, 0)
		created     int
		openForDest int
		maxOpenDest int
	)
	closeStarted := make(chan struct{}, 1)
	releaseClose := make(chan struct{})
	releaseCloseOnce := sync.OnceFunc(func() { close(releaseClose) })

	r := NewRouter(context.Background(), nil, RouterOptions{
		Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
		MaxDestinations: 2,
		IdleTTL:         time.Second,
		SweepInterval:   time.Hour,
		Now: func() time.Time {
			mu.Lock()
			defer mu.Unlock()
			return now
		},
		NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
			mu.Lock()
			created++
			idx := created
			openForDest++
			if openForDest > maxOpenDest {
				maxOpenDest = openForDest
			}
			mu.Unlock()
			return &fakeRoutedWriter{
				key: DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table},
				onCloseCt: func(ctx context.Context) error {
					if idx == 1 {
						close(closeStarted)
						select {
						case <-releaseClose:
						case <-ctx.Done():
						}
					}
					mu.Lock()
					openForDest--
					mu.Unlock()
					return nil
				},
			}
		},
	})
	defer func() {
		releaseCloseOnce()
		closeRouterBounded(t, r)
	}()

	destA := DestinationKey{Project: "p", Dataset: "d", Table: "a"}
	require.NoError(t, r.Append(context.Background(), destA, [][]byte{[]byte("1")}).Err)

	// Trigger idle eviction of destA in background so closingCount[destA] > 0.
	mu.Lock()
	now = now.Add(10 * time.Second)
	mu.Unlock()
	sweepDone := make(chan struct{})
	go func() {
		defer close(sweepDone)
		r.SweepIdle(context.Background())
	}()
	var sweepDrained bool
	defer func() {
		releaseCloseOnce()
		if !sweepDrained {
			drainRouterSignal(t, sweepDone, "SweepIdle completion")
		}
	}()
	awaitRouterSignal(t, closeStarted, "idle eviction close start")

	// Re-acquiring destA while its prior writer is closing must wait (not open a
	// second concurrent writer for destA) and respect ctx cancellation.
	shortCtx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err := r.Acquire(shortCtx, destA)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	reacquireWaiting := make(chan struct{}, 1)
	r.mu.Lock()
	r.onClosingWait = func(d DestinationKey) {
		if d == destA {
			select {
			case reacquireWaiting <- struct{}{}:
			default:
			}
		}
	}
	r.mu.Unlock()

	reacquireDone := make(chan routerAcquireResult, 1)
	go func() {
		l, aErr := r.Acquire(context.Background(), destA)
		reacquireDone <- routerAcquireResult{lease: l, err: aErr}
	}()
	var reacquireDrained bool
	defer func() {
		releaseCloseOnce()
		if !reacquireDrained {
			if res, ok := drainRouterValue(t, reacquireDone, "reacquire Acquire"); ok && res.lease != nil {
				res.lease.Release()
			}
		}
	}()
	waitTimer := time.NewTimer(routerTestWaitTimeout)
	defer waitTimer.Stop()
	select {
	case <-reacquireWaiting:
	case res := <-reacquireDone:
		reacquireDrained = true
		if res.lease != nil {
			res.lease.Release()
		}
		t.Fatalf("reacquire Acquire returned before prior destA writer finished closing: err=%v", res.err)
	case <-waitTimer.C:
		t.Fatal("timed out waiting for reacquire Acquire to park on closingCount")
	}
	releaseCloseOnce()
	awaitRouterSignal(t, sweepDone, "SweepIdle completion")
	sweepDrained = true

	reacquireRes := awaitRouterValue(t, reacquireDone, "reacquire Acquire")
	reacquireDrained = true
	require.NoError(t, reacquireRes.err)
	require.NotNil(t, reacquireRes.lease)
	reacquireRes.lease.Release()

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, 2, created)
	assert.Equal(t, 1, maxOpenDest, "never open two concurrent writers for the same destination")
}

func TestRouterCloseContextWaitsForActiveLeaseRelease(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	r := NewRouter(context.Background(), nil, RouterOptions{
		Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
		MaxDestinations: 2,
		NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
			return &fakeRoutedWriter{key: DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table}}
		},
	})
	defer closeRouterBounded(t, r)

	dest := DestinationKey{Project: "p", Dataset: "d", Table: "t"}
	lease, err := r.Acquire(context.Background(), dest)
	require.NoError(t, err)
	defer lease.Release()

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- r.CloseContext(context.Background())
	}()
	var closeDrained bool
	defer func() {
		lease.Release()
		if !closeDrained {
			_, _ = drainRouterValue(t, closeDone, "Router.CloseContext")
		}
	}()

	negTimer := time.NewTimer(40 * time.Millisecond)
	defer negTimer.Stop()
	select {
	case err := <-closeDone:
		closeDrained = true
		t.Fatalf("CloseContext returned before active lease was released: %v", err)
	case <-negTimer.C:
	}

	lease.Release()
	closeErr := awaitRouterValue(t, closeDone, "Router.CloseContext")
	closeDrained = true
	require.NoError(t, closeErr)
	assert.Equal(t, 0, r.ActiveStreamCount())
}

func TestRouterAsyncEvictionDoesNotOverEvictHealthyIdleTenants(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	destA := DestinationKey{Project: "p", Dataset: "d", Table: "a"}
	destB := DestinationKey{Project: "p", Dataset: "d", Table: "b"}
	destC := DestinationKey{Project: "p", Dataset: "d", Table: "c"}
	destD := DestinationKey{Project: "p", Dataset: "d", Table: "d"}

	closeAStarted := make(chan struct{}, 1)
	releaseCloseA := make(chan struct{})
	releaseCloseAOnce := sync.OnceFunc(func() { close(releaseCloseA) })
	var (
		createdByKey sync.Map
		closeCountA  atomic.Int32
		closeCountB  atomic.Int32
		closeCountC  atomic.Int32
	)

	r := NewRouter(context.Background(), nil, RouterOptions{
		Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
		MaxDestinations: 3,
		NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
			k := DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table}
			if val, ok := createdByKey.Load(k); ok {
				val.(*atomic.Int32).Add(1)
			} else {
				c := &atomic.Int32{}
				c.Store(1)
				createdByKey.Store(k, c)
			}
			return &fakeRoutedWriter{
				key: k,
				onCloseCt: func(ctx context.Context) error {
					switch k {
					case destA:
						closeCountA.Add(1)
						select {
						case closeAStarted <- struct{}{}:
						default:
						}
						select {
						case <-releaseCloseA:
							return nil
						case <-ctx.Done():
							return ctx.Err()
						}
					case destB:
						closeCountB.Add(1)
					case destC:
						closeCountC.Add(1)
					}
					return nil
				},
			}
		},
	})
	defer func() {
		releaseCloseAOnce()
		closeRouterBounded(t, r)
	}()

	// Populate 3 slots: destA (oldest idle), destB (healthy idle), destC (active lease).
	require.NoError(t, r.Append(context.Background(), destA, [][]byte{[]byte("a")}).Err)
	require.NoError(t, r.Append(context.Background(), destB, [][]byte{[]byte("b")}).Err)
	leaseC, err := r.Acquire(context.Background(), destC)
	require.NoError(t, err)
	defer leaseC.Release()

	// Acquire destD: evicts LRU idle victim destA asynchronously and waits for its slot.
	acquireDone := make(chan routerAcquireResult, 1)
	go func() {
		l, aErr := r.Acquire(context.Background(), destD)
		acquireDone <- routerAcquireResult{lease: l, err: aErr}
	}()
	var acquireDrained bool
	defer func() {
		releaseCloseAOnce()
		if !acquireDrained {
			if res, ok := drainRouterValue(t, acquireDone, "destD Acquire"); ok && res.lease != nil {
				res.lease.Release()
			}
		}
	}()

	awaitRouterSignal(t, closeAStarted, "destA eviction close start")

	// Unrelated release of destC fires notifyLocked() before destA finishes closing.
	// Acquire must NOT wake up and evict healthy idle destB or destC.
	parkedAfterRelease := make(chan struct{}, 1)
	r.mu.Lock()
	r.onCapacityWait = func(d DestinationKey) {
		if d == destD {
			select {
			case parkedAfterRelease <- struct{}{}:
			default:
			}
		}
	}
	r.mu.Unlock()
	leaseC.Release()
	parkTimer := time.NewTimer(routerTestWaitTimeout)
	defer parkTimer.Stop()
	select {
	case <-parkedAfterRelease:
	case res := <-acquireDone:
		acquireDrained = true
		if res.lease != nil {
			res.lease.Release()
		}
		t.Fatalf("Acquire(destD) completed early while victim destA was still closing: err=%v closeCountB=%d closeCountC=%d",
			res.err, closeCountB.Load(), closeCountC.Load())
	case <-parkTimer.C:
		t.Fatal("timed out waiting for Acquire(destD) to re-park on capacity wait after unrelated lease release")
	}
	negTimer := time.NewTimer(50 * time.Millisecond)
	defer negTimer.Stop()
	select {
	case res := <-acquireDone:
		acquireDrained = true
		if res.lease != nil {
			res.lease.Release()
		}
		t.Fatalf("Acquire(destD) completed while victim destA was still closing: err=%v closeCountB=%d closeCountC=%d",
			res.err, closeCountB.Load(), closeCountC.Load())
	case <-negTimer.C:
	}

	assert.Equal(t, int32(1), closeCountA.Load(), "exactly one victim close should be started for one needed slot")
	assert.Equal(t, int32(0), closeCountB.Load(), "healthy idle tenant b must not be over-evicted while victim a is still closing")
	assert.Equal(t, int32(0), closeCountC.Load(), "healthy recently-released tenant c must not be over-evicted while victim a is still closing")

	// Healthy tenant b continues appending on its existing writer without churn.
	outB := r.Append(context.Background(), destB, [][]byte{[]byte("b2")})
	require.NoError(t, outB.Err)
	assert.Equal(t, 1, outB.AcknowledgedRows)
	bCount, _ := createdByKey.Load(destB)
	assert.Equal(t, int32(1), bCount.(*atomic.Int32).Load(), "healthy tenant b must not reopen a new writer")

	releaseCloseAOnce()
	acquireRes := awaitRouterValue(t, acquireDone, "destD Acquire")
	acquireDrained = true
	require.NoError(t, acquireRes.err)
	require.NotNil(t, acquireRes.lease)
	acquireRes.lease.Release()
}

func TestRouterGovernorBoundsAndPruning(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	destA := DestinationKey{Project: "p", Dataset: "d", Table: "a"}
	destB := DestinationKey{Project: "p", Dataset: "d", Table: "b"}
	destC := DestinationKey{Project: "p", Dataset: "d", Table: "c"}

	t.Run("allowed_destinations_bounds_governors_and_reuses_same_instance", func(t *testing.T) {
		var seenGovA []*recreateGovernor
		r := NewRouter(context.Background(), nil, RouterOptions{
			Base:                WriterOptions{Signal: "spans", StreamPoolSize: 1},
			MaxDestinations:     1,
			AllowedDestinations: []DestinationKey{destA, destB, destA},
			NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
				if opts.Table == "a" {
					seenGovA = append(seenGovA, opts.recreate)
				}
				return &fakeRoutedWriter{key: DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table}}
			},
		})
		defer func() {
			cCtx, cCancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cCancel()
			require.NoError(t, r.CloseContext(cCtx))
		}()

		require.NoError(t, r.Append(context.Background(), destA, [][]byte{[]byte("a1")}).Err)
		require.NoError(t, r.Append(context.Background(), destB, [][]byte{[]byte("b1")}).Err)
		require.NoError(t, r.Append(context.Background(), destA, [][]byte{[]byte("a2")}).Err)
		require.NoError(t, r.Append(context.Background(), destC, [][]byte{[]byte("c1")}).Err)

		require.Len(t, seenGovA, 2)
		assert.Same(t, seenGovA[0], seenGovA[1], "evicted and recreated allowlisted destination must share the exact same recreateGovernor")

		r.mu.Lock()
		govCount := len(r.governors)
		r.mu.Unlock()
		assert.Equal(t, 2, govCount, "governors map must remain strictly bounded to unique AllowedDestinations")
	})

	t.Run("unbounded_mode_prunes_clean_evicted_governors_and_keeps_active_streaks", func(t *testing.T) {
		var govByTable sync.Map
		r := NewRouter(context.Background(), nil, RouterOptions{
			Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
			MaxDestinations: 1,
			NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
				govByTable.Store(opts.Table, opts.recreate)
				return &fakeRoutedWriter{key: DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table}}
			},
		})
		defer func() {
			cCtx, cCancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cCancel()
			require.NoError(t, r.CloseContext(cCtx))
		}()

		// destA has an active outage streak; destB is clean.
		require.NoError(t, r.Append(context.Background(), destA, [][]byte{[]byte("a1")}).Err)
		rawGovA, ok := govByTable.Load("a")
		require.True(t, ok)
		govA := rawGovA.(*recreateGovernor)
		govA.recreateStreak.Store(true)

		// Evict destA via destB -> destA's active-streak governor must survive.
		require.NoError(t, r.Append(context.Background(), destB, [][]byte{[]byte("b1")}).Err)
		r.mu.Lock()
		_, hasA := r.governors[destA]
		r.mu.Unlock()
		assert.True(t, hasA, "active outage streak governor must survive eviction")

		// Evict clean destB via destC -> destB's clean governor must be pruned.
		require.NoError(t, r.Append(context.Background(), destC, [][]byte{[]byte("c1")}).Err)
		r.mu.Lock()
		_, hasB := r.governors[destB]
		r.mu.Unlock()
		assert.False(t, hasB, "clean evicted governor must be pruned when AllowedDestinations is empty")
	})
}

// Three simultaneous Acquire calls for the SAME uncached destination on a full
// idle pool must coalesce behind one in-flight opener and evict at most 1 idle
// writer (instead of evicting 3 idle writers).
func TestRouterCoalescesConcurrentPoolMissesForSameDestination(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	destA := DestinationKey{Project: "p", Dataset: "d", Table: "a"}
	destB := DestinationKey{Project: "p", Dataset: "d", Table: "b"}
	destC := DestinationKey{Project: "p", Dataset: "d", Table: "c"}
	destD := DestinationKey{Project: "p", Dataset: "d", Table: "d"}

	closeAStarted := make(chan struct{}, 1)
	releaseCloseA := make(chan struct{})
	releaseCloseAOnce := sync.OnceFunc(func() { close(releaseCloseA) })
	var (
		createdD    atomic.Int32
		closeCountA atomic.Int32
		closeCountB atomic.Int32
		closeCountC atomic.Int32
	)

	r := NewRouter(context.Background(), nil, RouterOptions{
		Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
		MaxDestinations: 3,
		NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
			k := DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table}
			if k == destD {
				createdD.Add(1)
			}
			return &fakeRoutedWriter{
				key: k,
				onCloseCt: func(ctx context.Context) error {
					switch k {
					case destA:
						closeCountA.Add(1)
						select {
						case closeAStarted <- struct{}{}:
						default:
						}
						select {
						case <-releaseCloseA:
							return nil
						case <-ctx.Done():
							return ctx.Err()
						}
					case destB:
						closeCountB.Add(1)
					case destC:
						closeCountC.Add(1)
					}
					return nil
				},
			}
		},
	})
	defer func() {
		releaseCloseAOnce()
		closeRouterBounded(t, r)
	}()

	// Fill all 3 slots with idle writers: destA (oldest), destB, destC.
	require.NoError(t, r.Append(context.Background(), destA, [][]byte{[]byte("a")}).Err)
	require.NoError(t, r.Append(context.Background(), destB, [][]byte{[]byte("b")}).Err)
	require.NoError(t, r.Append(context.Background(), destC, [][]byte{[]byte("c")}).Err)

	// Start 3 simultaneous Acquires for the SAME uncached destination destD.
	const callers = 3
	coalesced := make(chan struct{}, callers+2)
	r.mu.Lock()
	r.onCoalesceWait = func(d DestinationKey) {
		if d == destD {
			coalesced <- struct{}{}
		}
	}
	r.mu.Unlock()

	resCh := make(chan routerAcquireResult, callers)
	for range callers {
		go func() {
			l, err := r.Acquire(context.Background(), destD)
			resCh <- routerAcquireResult{lease: l, err: err}
		}()
	}
	received := 0
	defer func() {
		releaseCloseAOnce()
		for received < callers {
			received++
			if got, ok := drainRouterValue(t, resCh, "coalesced destD Acquire"); ok && got.lease != nil {
				got.lease.Release()
			}
		}
	}()

	// Deterministically wait until the single opener starts evicting destA AND
	// the other 2 callers have entered Acquire and coalesced on r.opening[destD].
	awaitRouterSignal(t, closeAStarted, "destA eviction to start")
	for range callers - 1 {
		awaitRouterSignal(t, coalesced, "coalesced caller")
	}

	// A 4th caller with a short timeout must respect ctx.Done() while coalesced.
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer shortCancel()
	l4, err := r.Acquire(shortCtx, destD)
	if l4 != nil {
		l4.Release()
	}
	assert.ErrorIs(t, err, context.DeadlineExceeded)

	assert.Equal(t, int32(1), closeCountA.Load(), "only oldest idle victim destA should be evicted")
	assert.Equal(t, int32(0), closeCountB.Load(), "concurrent misses for destD must not evict destB")
	assert.Equal(t, int32(0), closeCountC.Load(), "concurrent misses for destD must not evict destC")

	// Release destA's close -> all 3 coalesced callers receive leases on the single destD writer.
	releaseCloseAOnce()
	for range callers {
		got := awaitRouterValue(t, resCh, "coalesced destD Acquire")
		received++
		if got.lease != nil {
			got.lease.Release()
		}
		assert.NoError(t, got.err)
		assert.NotNil(t, got.lease)
	}

	assert.Equal(t, int32(1), createdD.Load(), "destD must be opened exactly once")
	assert.Equal(t, int32(0), closeCountB.Load(), "destB must never have been evicted")
	assert.Equal(t, int32(0), closeCountC.Load(), "destC must never have been evicted")
	assert.Equal(t, 3, r.Len())
}

// When the opener for an uncached destination exits on ctx.Done() while its
// LRU victim's CloseContext is still running, the promoted waiter must inherit
// the in-flight eviction rather than evicting a second idle writer.
func TestRouterAbandonedOpenerInheritsPendingEviction(t *testing.T) {
	t.Run("promoted_waiter_does_not_over_evict", func(t *testing.T) {
		destA := DestinationKey{Project: "p", Dataset: "a", Table: "spans"}
		destB := DestinationKey{Project: "p", Dataset: "b", Table: "spans"}
		destC := DestinationKey{Project: "p", Dataset: "c", Table: "spans"}
		destD := DestinationKey{Project: "p", Dataset: "d", Table: "spans"}

		closeAStarted := make(chan struct{}, 1)
		releaseCloseA := make(chan struct{})
		releaseCloseAOnce := sync.OnceFunc(func() { close(releaseCloseA) })
		var (
			createdD    atomic.Int32
			closeCountA atomic.Int32
			closeCountB atomic.Int32
			closeCountC atomic.Int32
		)

		r := NewRouter(context.Background(), nil, RouterOptions{
			Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
			MaxDestinations: 3,
			NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
				k := DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table}
				if k == destD {
					createdD.Add(1)
				}
				return &fakeRoutedWriter{
					key: k,
					onCloseCt: func(ctx context.Context) error {
						switch k {
						case destA:
							closeCountA.Add(1)
							select {
							case closeAStarted <- struct{}{}:
							default:
							}
							select {
							case <-releaseCloseA:
								return nil
							case <-ctx.Done():
								return ctx.Err()
							}
						case destB:
							closeCountB.Add(1)
						case destC:
							closeCountC.Add(1)
						}
						return nil
					},
				}
			},
		})
		defer func() {
			releaseCloseAOnce()
			closeRouterBounded(t, r)
		}()

		require.NoError(t, r.Append(context.Background(), destA, [][]byte{[]byte("a")}).Err)
		require.NoError(t, r.Append(context.Background(), destB, [][]byte{[]byte("b")}).Err)
		require.NoError(t, r.Append(context.Background(), destC, [][]byte{[]byte("c")}).Err)

		coalesced := make(chan struct{}, 2)
		capacityWaits := make(chan struct{}, 8)
		r.mu.Lock()
		r.onCoalesceWait = func(d DestinationKey) {
			if d == destD {
				coalesced <- struct{}{}
			}
		}
		r.onCapacityWait = func(d DestinationKey) {
			if d == destD {
				select {
				case capacityWaits <- struct{}{}:
				default:
				}
			}
		}
		r.mu.Unlock()

		// Opener 1 starts evicting destA and blocks on releaseCloseA.
		ctx1, cancel1 := context.WithCancel(context.Background())
		defer cancel1()
		errCh1 := make(chan error, 1)
		go func() {
			l, err := r.Acquire(ctx1, destD)
			if l != nil {
				l.Release()
			}
			errCh1 <- err
		}()
		var err1Drained bool
		defer func() {
			cancel1()
			releaseCloseAOnce()
			if !err1Drained {
				_, _ = drainRouterValue(t, errCh1, "opener 1 Acquire")
			}
		}()
		awaitRouterSignal(t, closeAStarted, "destA close to start")

		// Waiter 2 coalesces behind Opener 1.
		resCh2 := make(chan routerAcquireResult, 1)
		go func() {
			l, err := r.Acquire(context.Background(), destD)
			resCh2 <- routerAcquireResult{lease: l, err: err}
		}()
		var res2Drained bool
		defer func() {
			releaseCloseAOnce()
			if !res2Drained {
				if got, ok := drainRouterValue(t, resCh2, "promoted waiter 2"); ok && got.lease != nil {
					got.lease.Release()
				}
			}
		}()
		awaitRouterSignal(t, coalesced, "waiter 2 to coalesce behind opener 1")

		// Abandon Opener 1 while destA's close is still blocked.
		cancel1()
		err1 := awaitRouterValue(t, errCh1, "canceled opener 1")
		err1Drained = true
		assert.ErrorIs(t, err1, context.Canceled)

		// Wait deterministically until promoted Waiter 2 parks waiting on the
		// inherited in-flight eviction, then also fire an unrelated destC release.
		awaitRouterSignal(t, capacityWaits, "promoted waiter 2 to park on inherited eviction")
		require.NoError(t, r.Append(context.Background(), destC, [][]byte{[]byte("c2")}).Err)
		awaitRouterSignal(t, capacityWaits, "promoted waiter 2 to re-park after unrelated release")

		// Release destA's close and verify Waiter 2 succeeds without ever evicting destB.
		releaseCloseAOnce()
		got := awaitRouterValue(t, resCh2, "promoted waiter 2")
		res2Drained = true
		if got.lease != nil {
			got.lease.Release()
		}
		assert.NoError(t, got.err)
		assert.NotNil(t, got.lease)

		assert.Equal(t, int32(1), closeCountA.Load(), "only oldest idle victim destA should be evicted")
		assert.Equal(t, int32(0), closeCountB.Load(), "abandoned opener handoff must not evict destB")
		assert.Equal(t, int32(0), closeCountC.Load(), "abandoned opener handoff must not evict destC")
		assert.Equal(t, int32(1), createdD.Load(), "destD must be opened once")
		assert.Equal(t, 3, r.Len(), "pool must stay at capacity 3 after single eviction")
	})

	t.Run("all_callers_cancel_leaves_zero_leaks", func(t *testing.T) {
		destA := DestinationKey{Project: "p", Dataset: "a", Table: "spans"}
		destB := DestinationKey{Project: "p", Dataset: "b", Table: "spans"}
		destC := DestinationKey{Project: "p", Dataset: "c", Table: "spans"}
		destD := DestinationKey{Project: "p", Dataset: "d", Table: "spans"}

		closeAStarted := make(chan struct{}, 1)
		releaseCloseA := make(chan struct{})
		releaseCloseAOnce := sync.OnceFunc(func() { close(releaseCloseA) })

		r := NewRouter(context.Background(), nil, RouterOptions{
			Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
			MaxDestinations: 3,
			NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
				k := DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table}
				return &fakeRoutedWriter{
					key: k,
					onCloseCt: func(ctx context.Context) error {
						if k == destA {
							select {
							case closeAStarted <- struct{}{}:
							default:
							}
							select {
							case <-releaseCloseA:
								return nil
							case <-ctx.Done():
								return ctx.Err()
							}
						}
						return nil
					},
				}
			},
		})
		defer func() {
			releaseCloseAOnce()
			closeRouterBounded(t, r)
		}()

		require.NoError(t, r.Append(context.Background(), destA, [][]byte{[]byte("a")}).Err)
		require.NoError(t, r.Append(context.Background(), destB, [][]byte{[]byte("b")}).Err)
		require.NoError(t, r.Append(context.Background(), destC, [][]byte{[]byte("c")}).Err)

		ctx1, cancel1 := context.WithCancel(context.Background())
		ctx2, cancel2 := context.WithCancel(context.Background())
		defer cancel1()
		defer cancel2()
		errCh1 := make(chan error, 1)
		errCh2 := make(chan error, 1)
		go func() {
			l, err := r.Acquire(ctx1, destD)
			if l != nil {
				l.Release()
			}
			errCh1 <- err
		}()
		var err1Drained bool
		defer func() {
			cancel1()
			releaseCloseAOnce()
			if !err1Drained {
				_, _ = drainRouterValue(t, errCh1, "canceled opener 1")
			}
		}()
		awaitRouterSignal(t, closeAStarted, "destA close to start")
		go func() {
			l, err := r.Acquire(ctx2, destD)
			if l != nil {
				l.Release()
			}
			errCh2 <- err
		}()
		var err2Drained bool
		defer func() {
			cancel2()
			releaseCloseAOnce()
			if !err2Drained {
				_, _ = drainRouterValue(t, errCh2, "canceled waiter 2")
			}
		}()

		cancel1()
		cancel2()
		err1 := awaitRouterValue(t, errCh1, "canceled opener 1")
		err1Drained = true
		err2 := awaitRouterValue(t, errCh2, "canceled waiter 2")
		err2Drained = true
		assert.ErrorIs(t, err1, context.Canceled)
		assert.ErrorIs(t, err2, context.Canceled)

		releaseCloseAOnce()
		requireRouterClosedBounded(t, r)
		r.mu.Lock()
		assert.Empty(t, r.opening, "opening map must have zero leaked entries")
		assert.Equal(t, 0, r.liveWriters, "liveWriters must drain to 0 on Close")
		r.mu.Unlock()
	})
}

// Router.CloseContext must surface close errors from writers that were held by
// active leases when CloseContext started and closed asynchronously on Release.
func TestRouterCloseContextSurfacesActiveLeaseCloseError(t *testing.T) {
	destA := DestinationKey{Project: "p", Dataset: "a", Table: "spans"}
	sentinel := errors.New("deferred active-lease close boom")

	r := NewRouter(context.Background(), nil, RouterOptions{
		Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
		MaxDestinations: 2,
		NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
			k := DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table}
			return &fakeRoutedWriter{
				key: k,
				onCloseCt: func(context.Context) error {
					return sentinel
				},
			}
		},
	})

	lease, err := r.Acquire(context.Background(), destA)
	require.NoError(t, err)
	defer lease.Release()

	closeErrCh := make(chan error, 1)
	go func() {
		closeErrCh <- r.CloseContext(context.Background())
	}()
	var closeDrained bool
	defer func() {
		lease.Release()
		if !closeDrained {
			_, _ = drainRouterValue(t, closeErrCh, "Router.CloseContext")
		}
	}()

	// Wait until CloseContext marks the router closed, then release the active lease.
	require.Eventually(t, func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.closed
	}, 2*time.Second, time.Millisecond)
	lease.Release()

	closeErr := awaitRouterValue(t, closeErrCh, "Router.CloseContext")
	closeDrained = true
	require.ErrorIs(t, closeErr, sentinel)
}

// Acquire with an already-canceled context must return ctx.Err() immediately
// without mutating LRU recency on cache hit or evicting idle writers on miss.
func TestRouterAcquireWithCanceledContextDoesNotMutateLRUOrEvict(t *testing.T) {
	destA := DestinationKey{Project: "p", Dataset: "a", Table: "spans"}
	destB := DestinationKey{Project: "p", Dataset: "b", Table: "spans"}
	destC := DestinationKey{Project: "p", Dataset: "c", Table: "spans"}

	var closeCountA, closeCountB atomic.Int32
	r := NewRouter(context.Background(), nil, RouterOptions{
		Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
		MaxDestinations: 2,
		NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
			k := DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table}
			return &fakeRoutedWriter{
				key: k,
				onCloseCt: func(context.Context) error {
					switch k {
					case destA:
						closeCountA.Add(1)
					case destB:
						closeCountB.Add(1)
					}
					return nil
				},
			}
		},
	})
	defer closeRouterBounded(t, r)

	// Populate pool so destA is oldest (LRU back) and destB is newest (LRU front).
	require.NoError(t, r.Append(context.Background(), destA, [][]byte{[]byte("a")}).Err)
	require.NoError(t, r.Append(context.Background(), destB, [][]byte{[]byte("b")}).Err)

	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()

	// Cache hit with canceled ctx must fail without promoting destA ahead of destB.
	l, err := r.Acquire(canceledCtx, destA)
	assert.Nil(t, l)
	assert.ErrorIs(t, err, context.Canceled)

	r.mu.Lock()
	backKey := r.lru.Back().Value.(*routerEntry).key
	r.mu.Unlock()
	assert.Equal(t, destA, backKey, "canceled Acquire on cache hit must not mutate LRU order")

	// Cache miss on full pool with canceled ctx must fail without evicting any idle writer.
	l, err = r.Acquire(canceledCtx, destC)
	assert.Nil(t, l)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, int32(0), closeCountA.Load(), "canceled Acquire on full pool must not evict destA")
	assert.Equal(t, int32(0), closeCountB.Load(), "canceled Acquire on full pool must not evict destB")
	assert.Equal(t, 2, r.Len())
}

// When SweepIdle is already closing an expired destination writer in the
// background, an Acquire for a new uncached destination on a full pool must
// wait for that pending TTL close rather than over-evicting a healthy idle writer.
func TestRouterOpenerWaitsForPendingTTLSweepCloseWithoutOverEvicting(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	destA := DestinationKey{Project: "p", Dataset: "a", Table: "spans"}
	destB := DestinationKey{Project: "p", Dataset: "b", Table: "spans"}
	destC := DestinationKey{Project: "p", Dataset: "c", Table: "spans"}

	now := time.Unix(1_700_000_000, 0)
	var clockMu sync.Mutex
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

	closeAStarted := make(chan struct{}, 1)
	releaseCloseA := make(chan struct{})
	releaseCloseAOnce := sync.OnceFunc(func() { close(releaseCloseA) })
	var closeCountB atomic.Int32
	capWaitHit := make(chan struct{}, 1)

	r := NewRouter(context.Background(), nil, RouterOptions{
		Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
		MaxDestinations: 2,
		IdleTTL:         10 * time.Second,
		SweepInterval:   time.Hour,
		Now:             nowFn,
		NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
			k := DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table}
			return &fakeRoutedWriter{
				key: k,
				onCloseCt: func(ctx context.Context) error {
					switch k {
					case destA:
						select {
						case closeAStarted <- struct{}{}:
						default:
						}
						select {
						case <-releaseCloseA:
						case <-ctx.Done():
							return ctx.Err()
						}
					case destB:
						closeCountB.Add(1)
					}
					return nil
				},
			}
		},
	})
	r.onCapacityWait = func(dest DestinationKey) {
		if dest == destC {
			select {
			case capWaitHit <- struct{}{}:
			default:
			}
		}
	}
	defer func() {
		releaseCloseAOnce()
		closeRouterBounded(t, r)
	}()

	require.NoError(t, r.Append(context.Background(), destA, [][]byte{[]byte("a")}).Err)
	advance(6 * time.Second)
	require.NoError(t, r.Append(context.Background(), destB, [][]byte{[]byte("b")}).Err)
	advance(5 * time.Second) // destA is idle 11s (>= 10s IdleTTL), destB is idle 5s (< 10s).

	sweepDone := make(chan struct{})
	go func() {
		defer close(sweepDone)
		r.SweepIdle(context.Background())
	}()
	var sweepDrained bool
	defer func() {
		releaseCloseAOnce()
		if !sweepDrained {
			drainRouterSignal(t, sweepDone, "SweepIdle completion")
		}
	}()
	awaitRouterSignal(t, closeAStarted, "SweepIdle closing expired destA")

	cDone := make(chan error, 1)
	go func() {
		lease, err := r.Acquire(context.Background(), destC)
		if lease != nil {
			lease.Release()
		}
		cDone <- err
	}()
	var cDrained bool
	defer func() {
		releaseCloseAOnce()
		if !cDrained {
			_, _ = drainRouterValue(t, cDone, "destC Acquire")
		}
	}()
	awaitRouterSignal(t, capWaitHit, "destC Acquire waiting on pending TTL close")
	assert.Equal(t, int32(0), closeCountB.Load(), "healthy non-expired destB must not be over-evicted while destA TTL close is in flight")

	releaseCloseAOnce()
	awaitRouterSignal(t, sweepDone, "SweepIdle completion")
	sweepDrained = true
	cErr := awaitRouterValue(t, cDone, "destC Acquire")
	cDrained = true
	require.NoError(t, cErr)
	assert.Equal(t, int32(0), closeCountB.Load(), "healthy destB must remain resident after destC acquires the freed slot")
	assert.Equal(t, 2, r.Len())
}

// When RouterOptions.NewClient fails on a cache miss, Router must remove the
// placeholder entry, release its liveWriters slot, propagate the error to any
// concurrent waiter, and allow subsequent retries to succeed cleanly.
func TestRouterNewClientErrorCleansUpEntryAndWakesWaiters(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	destA := DestinationKey{Project: "p", Dataset: "a", Table: "spans"}
	boom := errors.New("client dial boom")
	var attempts atomic.Int32

	r := NewRouter(context.Background(), nil, RouterOptions{
		Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
		MaxDestinations: 1,
		NewClient: func(_ context.Context, _ DestinationKey) (*managedwriter.Client, error) {
			if attempts.Add(1) == 1 {
				return nil, boom
			}
			return nil, nil
		},
		NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
			return &fakeRoutedWriter{
				key: DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table},
			}
		},
	})
	defer closeRouterBounded(t, r)

	lease, err := r.Acquire(context.Background(), destA)
	require.Nil(t, lease)
	require.ErrorIs(t, err, boom)

	r.mu.Lock()
	assert.Empty(t, r.entries)
	assert.Empty(t, r.opening)
	assert.Equal(t, 0, r.liveWriters)
	r.mu.Unlock()

	// Subsequent Acquire for destA must succeed using the freed capacity slot.
	lease2, err := r.Acquire(context.Background(), destA)
	require.NoError(t, err)
	require.NotNil(t, lease2)
	lease2.Release()
	assert.Equal(t, 1, r.Len())
}

// When RouterOptions.NewClient hangs dialing a cold destination, expiring the
// caller's Acquire context must cancel the context passed to NewClient, roll
// back the placeholder entry and liveWriters slot, and allow a subsequent
// Acquire with a healthy context to succeed.
func TestRouterAcquireColdDialCancelsNewClientOnCallerTimeout(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	destA := DestinationKey{Project: "p", Dataset: "a", Table: "spans"}
	dialStarted := make(chan struct{}, 1)
	dialCtxCanceled := make(chan struct{}, 1)
	unblockFallback := make(chan struct{})
	unblockFallbackOnce := sync.OnceFunc(func() { close(unblockFallback) })
	var attempts atomic.Int32

	r := NewRouter(context.Background(), nil, RouterOptions{
		Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
		MaxDestinations: 1,
		NewClient: func(wCtx context.Context, _ DestinationKey) (*managedwriter.Client, error) {
			if attempts.Add(1) == 1 {
				select {
				case dialStarted <- struct{}{}:
				default:
				}
				select {
				case <-wCtx.Done():
					select {
					case dialCtxCanceled <- struct{}{}:
					default:
					}
					return nil, wCtx.Err()
				case <-unblockFallback:
					return nil, errors.New("fallback unblock")
				}
			}
			return nil, nil
		},
		NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
			return &fakeRoutedWriter{
				key: DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table},
			}
		},
	})
	defer func() {
		unblockFallbackOnce()
		closeRouterBounded(t, r)
	}()

	resCh := make(chan routerAcquireResult, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer cancel()
		l, err := r.Acquire(ctx, destA)
		resCh <- routerAcquireResult{lease: l, err: err}
	}()
	var resDrained bool
	defer func() {
		unblockFallbackOnce()
		if !resDrained {
			if late, ok := drainRouterValue(t, resCh, "Acquire result"); ok && late.lease != nil {
				late.lease.Release()
			}
		}
	}()

	awaitRouterSignal(t, dialStarted, "NewClient dial start")

	var res routerAcquireResult
	hangTimer := time.NewTimer(1 * time.Second)
	defer hangTimer.Stop()
	select {
	case res = <-resCh:
		resDrained = true
	case <-hangTimer.C:
		unblockFallbackOnce()
		if late, ok := drainRouterValue(t, resCh, "Acquire fallback result"); ok {
			resDrained = true
			if late.lease != nil {
				late.lease.Release()
			}
		}
		t.Fatal("Acquire hung past caller context timeout while NewClient was dialing")
	}

	require.Nil(t, res.lease)
	require.Error(t, res.err)
	select {
	case <-dialCtxCanceled:
	default:
		t.Fatal("NewClient context was not canceled when Acquire caller context expired")
	}

	r.mu.Lock()
	assert.Empty(t, r.entries)
	assert.Empty(t, r.opening)
	assert.Equal(t, 0, r.liveWriters)
	r.mu.Unlock()

	// Subsequent Acquire with a live context must succeed cleanly.
	lease2, err := r.Acquire(context.Background(), destA)
	require.NoError(t, err)
	require.NotNil(t, lease2)
	lease2.Release()
	assert.Equal(t, 1, r.Len())
}

// Interrupting a destination while its lease is still in flight must reserve
// both eviction capacity (inFlightEvictions) and the per-destination closing
// guard (closingCount[dest]) immediately under r.mu so neither a newcomer for
// a different destination nor a newcomer for the same destination evicts a
// healthy idle sibling or opens a concurrent duplicate writer before the
// interrupted writer finishes teardown, and concurrent shutdown must keep all
// counters balanced and surface close errors.
func TestRouterInterruptEntryBusyReservesCapacityAndClosingGuard(t *testing.T) {
	t.Run("different destination waits for interrupted writer without evicting healthy idle sibling", func(t *testing.T) {
		defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

		destA := DestinationKey{Project: "p", Dataset: "a", Table: "spans"}
		destB := DestinationKey{Project: "p", Dataset: "b", Table: "spans"}
		destC := DestinationKey{Project: "p", Dataset: "c", Table: "spans"}

		closeAStarted := make(chan struct{}, 1)
		allowCloseA := make(chan struct{})
		allowCloseAOnce := sync.OnceFunc(func() { close(allowCloseA) })
		var closeCountB atomic.Int32

		r := NewRouter(context.Background(), nil, RouterOptions{
			Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
			MaxDestinations: 2,
			NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
				k := DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table}
				fw := &fakeRoutedWriter{key: k}
				switch k {
				case destA:
					fw.onCloseCt = func(ctx context.Context) error {
						select {
						case closeAStarted <- struct{}{}:
						default:
						}
						select {
						case <-allowCloseA:
							return nil
						case <-ctx.Done():
							return ctx.Err()
						}
					}
				case destB:
					fw.onCloseCt = func(_ context.Context) error {
						closeCountB.Add(1)
						return nil
					}
				}
				return fw
			},
		})
		defer func() {
			allowCloseAOnce()
			closeRouterBounded(t, r)
		}()

		leaseA, err := r.Acquire(context.Background(), destA)
		require.NoError(t, err)
		defer leaseA.Release()
		leaseB, err := r.Acquire(context.Background(), destB)
		require.NoError(t, err)
		leaseB.Release()

		capWait := make(chan struct{}, 1)
		r.onCapacityWait = func(d DestinationKey) {
			if d == destC {
				select {
				case capWait <- struct{}{}:
				default:
				}
			}
		}

		// Interrupt A while leaseA is still active; a duplicate call must be a no-op.
		r.interruptEntry(leaseA.entry)
		r.interruptEntry(leaseA.entry)

		acqCtx, acqCancel := context.WithCancel(context.Background())
		defer acqCancel()
		acqC := make(chan routerAcquireResult, 1)
		go func() {
			l, acqErr := r.Acquire(acqCtx, destC)
			acqC <- routerAcquireResult{lease: l, err: acqErr}
		}()
		var acqCDrained bool
		defer func() {
			acqCancel()
			allowCloseAOnce()
			leaseA.Release()
			if !acqCDrained {
				if res, ok := drainRouterValue(t, acqC, "Acquire(C)"); ok && res.lease != nil {
					res.lease.Release()
				}
			}
		}()

		capTimer := time.NewTimer(2 * time.Second)
		defer capTimer.Stop()
		select {
		case <-capWait:
		case res := <-acqC:
			acqCDrained = true
			if res.lease != nil {
				res.lease.Release()
			}
			t.Fatalf("Acquire(C) completed prematurely while interrupted A was still leased (closeCountB=%d, err=%v)", closeCountB.Load(), res.err)
		case <-capTimer.C:
			t.Fatal("Acquire(C) did not reach capacity wait")
		}

		assert.Zero(t, closeCountB.Load(), "healthy idle sibling B must not be evicted while interrupted A is draining")

		leaseA.Release()
		awaitRouterSignal(t, closeAStarted, "interrupted A teardown after lease release")

		// C must still wait while A's CloseContext is in flight, and B must remain untouched.
		assert.Zero(t, closeCountB.Load(), "healthy idle sibling B must stay intact while interrupted A closes")
		select {
		case res := <-acqC:
			acqCDrained = true
			if res.lease != nil {
				res.lease.Release()
			}
			t.Fatalf("Acquire(C) opened before interrupted A finished CloseContext (err=%v)", res.err)
		default:
		}

		allowCloseAOnce()
		res := awaitRouterValue(t, acqC, "Acquire(C) after interrupted A finished closing")
		acqCDrained = true
		require.NoError(t, res.err)
		require.NotNil(t, res.lease)
		res.lease.Release()

		assert.Zero(t, closeCountB.Load(), "healthy idle sibling B must never have been evicted")
		assert.Equal(t, 2, r.Len(), "pool must hold B and C")
		r.mu.Lock()
		assert.Equal(t, 2, r.liveWriters)
		assert.Zero(t, r.inFlightEvictions)
		assert.Empty(t, r.closingCount)
		_, hasB := r.entries[destB]
		_, hasC := r.entries[destC]
		r.mu.Unlock()
		assert.True(t, hasB)
		assert.True(t, hasC)
	})

	t.Run("same destination waits until interrupted writer releases and finishes CloseContext", func(t *testing.T) {
		defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

		destA := DestinationKey{Project: "p", Dataset: "a", Table: "spans"}
		destB := DestinationKey{Project: "p", Dataset: "b", Table: "spans"}

		closeOldAStarted := make(chan struct{}, 1)
		allowCloseOldA := make(chan struct{})
		allowCloseOldAOnce := sync.OnceFunc(func() { close(allowCloseOldA) })
		var openCountA atomic.Int32
		var closeCountB atomic.Int32

		r := NewRouter(context.Background(), nil, RouterOptions{
			Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
			MaxDestinations: 2,
			NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
				k := DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table}
				fw := &fakeRoutedWriter{key: k}
				switch k {
				case destA:
					if openCountA.Add(1) == 1 {
						fw.onCloseCt = func(ctx context.Context) error {
							select {
							case closeOldAStarted <- struct{}{}:
							default:
							}
							select {
							case <-allowCloseOldA:
								return nil
							case <-ctx.Done():
								return ctx.Err()
							}
						}
					}
				case destB:
					fw.onCloseCt = func(_ context.Context) error {
						closeCountB.Add(1)
						return nil
					}
				}
				return fw
			},
		})
		defer func() {
			allowCloseOldAOnce()
			closeRouterBounded(t, r)
		}()

		leaseA, err := r.Acquire(context.Background(), destA)
		require.NoError(t, err)
		defer leaseA.Release()
		leaseB, err := r.Acquire(context.Background(), destB)
		require.NoError(t, err)
		leaseB.Release()

		closingWait := make(chan struct{}, 1)
		r.onClosingWait = func(d DestinationKey) {
			if d == destA {
				select {
				case closingWait <- struct{}{}:
				default:
				}
			}
		}

		r.interruptEntry(leaseA.entry)

		acqCtx, acqCancel := context.WithCancel(context.Background())
		defer acqCancel()
		acqA := make(chan routerAcquireResult, 1)
		go func() {
			l, acqErr := r.Acquire(acqCtx, destA)
			acqA <- routerAcquireResult{lease: l, err: acqErr}
		}()
		var acqADrained bool
		defer func() {
			acqCancel()
			allowCloseOldAOnce()
			leaseA.Release()
			if !acqADrained {
				if res, ok := drainRouterValue(t, acqA, "Acquire(A)"); ok && res.lease != nil {
					res.lease.Release()
				}
			}
		}()

		waitTimer := time.NewTimer(2 * time.Second)
		defer waitTimer.Stop()
		select {
		case <-closingWait:
		case res := <-acqA:
			acqADrained = true
			if res.lease != nil {
				res.lease.Release()
			}
			t.Fatalf("Acquire(A) reopened while old A was still leased (openCountA=%d, closeCountB=%d, err=%v)", openCountA.Load(), closeCountB.Load(), res.err)
		case <-waitTimer.C:
			t.Fatal("Acquire(A) did not enter closing wait")
		}

		assert.Equal(t, int32(1), openCountA.Load(), "replacement writer for A must not open while old A is leased")
		assert.Zero(t, closeCountB.Load(), "healthy idle sibling B must not be evicted")

		leaseA.Release()
		awaitRouterSignal(t, closeOldAStarted, "old A CloseContext after lease release")

		negTimer := time.NewTimer(40 * time.Millisecond)
		defer negTimer.Stop()
		select {
		case res := <-acqA:
			acqADrained = true
			if res.lease != nil {
				res.lease.Release()
			}
			t.Fatalf("Acquire(A) reopened while old A CloseContext was still running (openCountA=%d, err=%v)", openCountA.Load(), res.err)
		case <-negTimer.C:
		}
		assert.Equal(t, int32(1), openCountA.Load(), "replacement writer for A must wait until old A finishes CloseContext")
		assert.Zero(t, closeCountB.Load(), "healthy idle sibling B must remain intact")

		allowCloseOldAOnce()
		res := awaitRouterValue(t, acqA, "Acquire(A) after old A finished CloseContext")
		acqADrained = true
		require.NoError(t, res.err)
		require.NotNil(t, res.lease)
		res.lease.Release()

		assert.Equal(t, int32(2), openCountA.Load())
		assert.Zero(t, closeCountB.Load())
		assert.Equal(t, 2, r.Len())
		r.mu.Lock()
		assert.Equal(t, 2, r.liveWriters)
		assert.Zero(t, r.inFlightEvictions)
		assert.Empty(t, r.closingCount)
		r.mu.Unlock()
	})

	t.Run("interrupt while leased plus concurrent CloseContext stays balanced and surfaces close error", func(t *testing.T) {
		defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

		destA := DestinationKey{Project: "p", Dataset: "a", Table: "spans"}
		destB := DestinationKey{Project: "p", Dataset: "b", Table: "spans"}
		closeErrA := errors.New("interrupted writer shutdown error")

		r := NewRouter(context.Background(), nil, RouterOptions{
			Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
			MaxDestinations: 2,
			NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
				k := DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table}
				fw := &fakeRoutedWriter{key: k}
				if k == destA {
					fw.onCloseCt = func(_ context.Context) error {
						return closeErrA
					}
				}
				return fw
			},
		})

		leaseA, err := r.Acquire(context.Background(), destA)
		require.NoError(t, err)
		defer leaseA.Release()
		leaseB, err := r.Acquire(context.Background(), destB)
		require.NoError(t, err)
		leaseB.Release()

		// Interrupt A twice while leased, then start CloseContext before A releases.
		r.interruptEntry(leaseA.entry)
		r.interruptEntry(leaseA.entry)

		closeDone := make(chan error, 1)
		go func() {
			closeDone <- r.CloseContext(context.Background())
		}()
		var closeDrained bool
		defer func() {
			leaseA.Release()
			if !closeDrained {
				_, _ = drainRouterValue(t, closeDone, "Router.CloseContext")
			}
		}()

		// Wait until CloseContext marks the router closed before releasing leaseA.
		require.Eventually(t, func() bool {
			r.mu.Lock()
			defer r.mu.Unlock()
			return r.closed
		}, 2*time.Second, time.Millisecond)

		leaseA.Release()

		closeErr := awaitRouterValue(t, closeDone, "CloseContext waiting for interrupted leased writer")
		closeDrained = true
		require.ErrorIs(t, closeErr, closeErrA)

		r.mu.Lock()
		assert.Zero(t, r.liveWriters)
		assert.Zero(t, r.inFlightEvictions)
		assert.Empty(t, r.closingCount)
		assert.Empty(t, r.entries)
		r.mu.Unlock()
	})
}

func TestRouterAppendClassifiesNewClientErrors(t *testing.T) {
	dest := DestinationKey{Project: "p", Dataset: "d", Table: "spans"}
	tests := []struct {
		name      string
		clientErr error
		wantClass Class
		wantOwner Owner
		wantLabel string
	}{
		{
			name: "wrapped_dns_error_is_retryable",
			clientErr: fmt.Errorf("creating BigQuery Storage Write client: %w", &net.DNSError{
				Err:         "server misbehaving",
				Name:        "bigquerystorage.googleapis.com",
				IsTemporary: true,
			}),
			wantClass: Retryable,
			wantOwner: OwnerExporterHelper,
			wantLabel: LabelConnection,
		},
		{
			name: "wrapped_dial_op_error_is_retryable",
			clientErr: fmt.Errorf("creating BigQuery Storage Write client: %w", &net.OpError{
				Op:  "dial",
				Net: "tcp",
				Err: errors.New("connection refused"),
			}),
			wantClass: Retryable,
			wantOwner: OwnerExporterHelper,
			wantLabel: LabelConnection,
		},
		{
			name:      "wrapped_eof_is_retryable",
			clientErr: fmt.Errorf("creating BigQuery Storage Write client: %w", io.EOF),
			wantClass: Retryable,
			wantOwner: OwnerExporterHelper,
			wantLabel: LabelConnection,
		},
		{
			name:      "wrapped_deadline_exceeded_is_retryable",
			clientErr: fmt.Errorf("creating BigQuery Storage Write client: %w", context.DeadlineExceeded),
			wantClass: Retryable,
			wantOwner: OwnerExporterHelper,
			wantLabel: LabelUnavailable,
		},
		{
			name:      "wrapped_googleapi_503_is_retryable",
			clientErr: fmt.Errorf("creating BigQuery Storage Write client: %w", &googleapi.Error{Code: 503, Message: "unavailable"}),
			wantClass: Retryable,
			wantOwner: OwnerExporterHelper,
			wantLabel: LabelUnavailable,
		},
		{
			name:      "wrapped_grpc_unavailable_is_retryable",
			clientErr: fmt.Errorf("creating BigQuery Storage Write client: %w", status.Error(codes.Unavailable, "transient")),
			wantClass: Retryable,
			wantOwner: OwnerExporterHelper,
			wantLabel: LabelUnavailable,
		},
		{
			name:      "wrapped_grpc_invalid_argument_is_permanent",
			clientErr: fmt.Errorf("creating BigQuery Storage Write client: %w", status.Error(codes.InvalidArgument, "bad project")),
			wantClass: Permanent,
			wantOwner: OwnerExporter,
			wantLabel: LabelInvalidArgument,
		},
		{
			name:      "wrapped_grpc_permission_denied_is_permanent",
			clientErr: fmt.Errorf("creating BigQuery Storage Write client: %w", status.Error(codes.PermissionDenied, "denied")),
			wantClass: Permanent,
			wantOwner: OwnerExporter,
			wantLabel: LabelPermission,
		},
		{
			name:      "wrapped_grpc_unauthenticated_is_permanent",
			clientErr: fmt.Errorf("creating BigQuery Storage Write client: %w", status.Error(codes.Unauthenticated, "bad creds")),
			wantClass: Permanent,
			wantOwner: OwnerExporter,
			wantLabel: LabelAuth,
		},
		{
			name: "url_wrapped_tls_cert_error_is_permanent",
			clientErr: fmt.Errorf("creating BigQuery Storage Write client: %w", &url.Error{
				Op:  "Get",
				URL: "https://oauth2.googleapis.com/token",
				Err: x509.UnknownAuthorityError{},
			}),
			wantClass: Permanent,
			wantOwner: OwnerExporter,
			wantLabel: LabelAuth,
		},
		{
			name:      "malformed_credentials_config_error_is_permanent",
			clientErr: fmt.Errorf("creating BigQuery Storage Write client: %w", errors.New("parsing credentials JSON: unexpected end of JSON input")),
			wantClass: Permanent,
			wantOwner: OwnerExporter,
			wantLabel: LabelAuth,
		},
		{
			name: "missing_credentials_file_path_error_is_permanent",
			clientErr: fmt.Errorf("creating BigQuery Storage Write client: %w", &fs.PathError{
				Op:   "open",
				Path: "/nonexistent/creds.json",
				Err:  syscall.ENOENT,
			}),
			wantClass: Permanent,
			wantOwner: OwnerExporter,
			wantLabel: LabelAuth,
		},
		{
			name: "net_op_wrapped_tls_record_header_error_is_permanent",
			clientErr: fmt.Errorf("creating BigQuery Storage Write client: %w", &net.OpError{
				Op:  "remote error",
				Net: "tcp",
				Err: tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"},
			}),
			wantClass: Permanent,
			wantOwner: OwnerExporter,
			wantLabel: LabelAuth,
		},
		{
			name:      "pointer_x509_unknown_authority_error_is_permanent",
			clientErr: fmt.Errorf("creating BigQuery Storage Write client: %w", &x509.UnknownAuthorityError{}),
			wantClass: Permanent,
			wantOwner: OwnerExporter,
			wantLabel: LabelAuth,
		},
		{
			name:      "bare_non_network_syscall_einval_is_permanent",
			clientErr: fmt.Errorf("creating BigQuery Storage Write client: %w", syscall.EINVAL),
			wantClass: Permanent,
			wantOwner: OwnerExporter,
			wantLabel: LabelUnknown,
		},
		{
			name: "oauth2_retrieve_error_503_is_retryable",
			clientErr: fmt.Errorf("creating BigQuery Storage Write client: %w", &oauth2.RetrieveError{
				Response: &http.Response{StatusCode: http.StatusServiceUnavailable},
			}),
			wantClass: Retryable,
			wantOwner: OwnerExporterHelper,
			wantLabel: LabelUnavailable,
		},
		{
			name: "oauth2_retrieve_error_429_is_retryable_quota",
			clientErr: fmt.Errorf("creating BigQuery Storage Write client: %w", &oauth2.RetrieveError{
				Response: &http.Response{StatusCode: http.StatusTooManyRequests},
			}),
			wantClass: Retryable,
			wantOwner: OwnerExporterHelper,
			wantLabel: LabelQuota,
		},
		{
			name: "oauth2_retrieve_error_400_is_permanent",
			clientErr: fmt.Errorf("creating BigQuery Storage Write client: %w", &oauth2.RetrieveError{
				Response: &http.Response{StatusCode: http.StatusBadRequest},
			}),
			wantClass: Permanent,
			wantOwner: OwnerExporter,
			wantLabel: LabelInvalidArgument,
		},
		{
			name: "auth_error_503_is_retryable",
			clientErr: fmt.Errorf("creating BigQuery Storage Write client: %w", &auth.Error{
				Response: &http.Response{StatusCode: http.StatusServiceUnavailable},
			}),
			wantClass: Retryable,
			wantOwner: OwnerExporterHelper,
			wantLabel: LabelUnavailable,
		},
		{
			name: "auth_error_401_is_permanent",
			clientErr: fmt.Errorf("creating BigQuery Storage Write client: %w", &auth.Error{
				Response: &http.Response{StatusCode: http.StatusUnauthorized},
			}),
			wantClass: Permanent,
			wantOwner: OwnerExporter,
			wantLabel: LabelAuth,
		},
		{
			name:      "compute_metadata_error_503_is_retryable",
			clientErr: fmt.Errorf("creating BigQuery Storage Write client: %w", errors.New("compute: Received 503 `backend unavailable`")),
			wantClass: Retryable,
			wantOwner: OwnerExporterHelper,
			wantLabel: LabelUnavailable,
		},
		{
			name:      "compute_metadata_error_429_is_retryable_quota",
			clientErr: fmt.Errorf("creating BigQuery Storage Write client: %w", errors.New("compute: Received 429 `rate limit`")),
			wantClass: Retryable,
			wantOwner: OwnerExporterHelper,
			wantLabel: LabelQuota,
		},
		{
			name:      "compute_metadata_error_404_is_permanent",
			clientErr: fmt.Errorf("creating BigQuery Storage Write client: %w", errors.New("compute: Received 404 `not found`")),
			wantClass: Permanent,
			wantOwner: OwnerExporter,
			wantLabel: LabelInvalidArgument,
		},
		{
			name: "googleapi_403_rate_limit_exceeded_is_retryable_quota",
			clientErr: fmt.Errorf("creating BigQuery Storage Write client: %w", &googleapi.Error{
				Code: http.StatusForbidden,
				Errors: []googleapi.ErrorItem{
					{Reason: "rateLimitExceeded", Message: "rate limit exceeded"},
				},
			}),
			wantClass: Retryable,
			wantOwner: OwnerExporterHelper,
			wantLabel: LabelQuota,
		},
		{
			name: "googleapi_403_forbidden_is_permanent_permission",
			clientErr: fmt.Errorf("creating BigQuery Storage Write client: %w", &googleapi.Error{
				Code: http.StatusForbidden,
				Errors: []googleapi.ErrorItem{
					{Reason: "forbidden", Message: "access denied"},
				},
			}),
			wantClass: Permanent,
			wantOwner: OwnerExporter,
			wantLabel: LabelPermission,
		},
		{
			name: "grpc_permission_denied_quota_reason_is_retryable_quota",
			clientErr: func() error {
				st, err := status.New(codes.PermissionDenied, "quota exceeded").WithDetails(&errdetails.ErrorInfo{
					Reason: "quotaExceeded",
				})
				require.NoError(t, err)
				return fmt.Errorf("creating BigQuery Storage Write client: %w", st.Err())
			}(),
			wantClass: Retryable,
			wantOwner: OwnerExporterHelper,
			wantLabel: LabelQuota,
		},
		{
			name: "grpc_permission_denied_iam_reason_is_permanent_permission",
			clientErr: func() error {
				st, err := status.New(codes.PermissionDenied, "permission denied").WithDetails(&errdetails.ErrorInfo{
					Reason: "IAM_PERMISSION_DENIED",
				})
				require.NoError(t, err)
				return fmt.Errorf("creating BigQuery Storage Write client: %w", st.Err())
			}(),
			wantClass: Permanent,
			wantOwner: OwnerExporter,
			wantLabel: LabelPermission,
		},
		{
			name: "url_error_wrapping_missing_file_is_permanent",
			clientErr: fmt.Errorf("creating BigQuery Storage Write client: %w", &url.Error{
				Op:  "Get",
				URL: "https://oauth2.googleapis.com/token",
				Err: &fs.PathError{Op: "open", Path: "/nonexistent/ca.pem", Err: syscall.ENOENT},
			}),
			wantClass: Permanent,
			wantOwner: OwnerExporter,
			wantLabel: LabelAuth,
		},
		{
			name: "gensupport_wrapped_http_403_errorinfo_rate_limit_exceeded_is_retryable_quota",
			clientErr: func() error {
				ge := &googleapi.Error{
					Code:    http.StatusForbidden,
					Message: "rate limit",
					Body:    `{"error":{"code":403,"message":"rate limit","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"RATE_LIMIT_EXCEEDED","domain":"bigquery.googleapis.com"}]}}`,
				}
				parsed, ok := apierror.ParseError(ge, false)
				require.True(t, ok)
				ge.Wrap(parsed)
				return fmt.Errorf("creating BigQuery Storage Write client: %w", ge)
			}(),
			wantClass: Retryable,
			wantOwner: OwnerExporterHelper,
			wantLabel: LabelQuota,
		},
		{
			name: "gensupport_wrapped_http_403_errorinfo_quota_exceeded_is_retryable_quota",
			clientErr: func() error {
				ge := &googleapi.Error{
					Code:    http.StatusForbidden,
					Message: "quota exceeded",
					Body:    `{"error":{"code":403,"message":"quota exceeded","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"QUOTA_EXCEEDED","domain":"bigquery.googleapis.com"}]}}`,
				}
				parsed, ok := apierror.ParseError(ge, false)
				require.True(t, ok)
				ge.Wrap(parsed)
				return fmt.Errorf("creating BigQuery Storage Write client: %w", ge)
			}(),
			wantClass: Retryable,
			wantOwner: OwnerExporterHelper,
			wantLabel: LabelQuota,
		},
		{
			name: "gensupport_wrapped_http_403_errorinfo_resource_quota_exceeded_is_retryable_quota",
			clientErr: func() error {
				ge := &googleapi.Error{
					Code:    http.StatusForbidden,
					Message: "resource quota exceeded",
					Body:    `{"error":{"code":403,"message":"resource quota exceeded","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"RESOURCE_QUOTA_EXCEEDED","domain":"bigquery.googleapis.com"}]}}`,
				}
				parsed, ok := apierror.ParseError(ge, false)
				require.True(t, ok)
				ge.Wrap(parsed)
				return fmt.Errorf("creating BigQuery Storage Write client: %w", ge)
			}(),
			wantClass: Retryable,
			wantOwner: OwnerExporterHelper,
			wantLabel: LabelQuota,
		},
		{
			name: "gensupport_wrapped_http_403_quota_failure_with_retry_info_is_retryable_quota",
			clientErr: func() error {
				ge := &googleapi.Error{
					Code:    http.StatusForbidden,
					Message: "quota exhausted",
					Body:    `{"error":{"code":403,"message":"quota exhausted","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.QuotaFailure","violations":[{"subject":"project:123","description":"Too many table updates"}]},{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"5s"}]}}`,
				}
				parsed, ok := apierror.ParseError(ge, false)
				require.True(t, ok)
				ge.Wrap(parsed)
				return fmt.Errorf("creating BigQuery Storage Write client: %w", ge)
			}(),
			wantClass: Retryable,
			wantOwner: OwnerExporterHelper,
			wantLabel: LabelQuota,
		},
		{
			name: "gensupport_wrapped_http_403_quota_failure_without_retry_info_is_permanent_permission",
			clientErr: func() error {
				ge := &googleapi.Error{
					Code:    http.StatusForbidden,
					Message: "quota exhausted",
					Body:    `{"error":{"code":403,"message":"quota exhausted","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.QuotaFailure","violations":[{"subject":"project:123","description":"Hard quota cap"}]}]}}`,
				}
				parsed, ok := apierror.ParseError(ge, false)
				require.True(t, ok)
				ge.Wrap(parsed)
				return fmt.Errorf("creating BigQuery Storage Write client: %w", ge)
			}(),
			wantClass: Permanent,
			wantOwner: OwnerExporter,
			wantLabel: LabelPermission,
		},
		{
			name: "gensupport_wrapped_http_403_iam_permission_denied_is_permanent_permission",
			clientErr: func() error {
				ge := &googleapi.Error{
					Code:    http.StatusForbidden,
					Message: "permission denied",
					Body:    `{"error":{"code":403,"message":"permission denied","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"IAM_PERMISSION_DENIED","domain":"bigquery.googleapis.com"}]}}`,
				}
				parsed, ok := apierror.ParseError(ge, false)
				require.True(t, ok)
				ge.Wrap(parsed)
				return fmt.Errorf("creating BigQuery Storage Write client: %w", ge)
			}(),
			wantClass: Permanent,
			wantOwner: OwnerExporter,
			wantLabel: LabelPermission,
		},
		{
			name: "grpc_permission_denied_resource_quota_exceeded_is_retryable_quota",
			clientErr: func() error {
				st, err := status.New(codes.PermissionDenied, "resource quota exceeded").WithDetails(&errdetails.ErrorInfo{
					Reason: "RESOURCE_QUOTA_EXCEEDED",
					Domain: "bigquery.googleapis.com",
				})
				require.NoError(t, err)
				return fmt.Errorf("creating BigQuery Storage Write client: %w", st.Err())
			}(),
			wantClass: Retryable,
			wantOwner: OwnerExporterHelper,
			wantLabel: LabelQuota,
		},
		{
			name: "grpc_permission_denied_quota_failure_with_retry_info_is_retryable_quota",
			clientErr: func() error {
				st, err := status.New(codes.PermissionDenied, "quota exhausted").WithDetails(
					&errdetails.QuotaFailure{Violations: []*errdetails.QuotaFailure_Violation{{Subject: "project:123", Description: "quota"}}},
					&errdetails.RetryInfo{RetryDelay: durationpb.New(5 * time.Second)},
				)
				require.NoError(t, err)
				return fmt.Errorf("creating BigQuery Storage Write client: %w", st.Err())
			}(),
			wantClass: Retryable,
			wantOwner: OwnerExporterHelper,
			wantLabel: LabelQuota,
		},
		{
			name: "grpc_permission_denied_quota_failure_without_retry_info_is_permanent_permission",
			clientErr: func() error {
				st, err := status.New(codes.PermissionDenied, "quota exhausted").WithDetails(
					&errdetails.QuotaFailure{Violations: []*errdetails.QuotaFailure_Violation{{Subject: "project:123", Description: "hard limit"}}},
				)
				require.NoError(t, err)
				return fmt.Errorf("creating BigQuery Storage Write client: %w", st.Err())
			}(),
			wantClass: Permanent,
			wantOwner: OwnerExporter,
			wantLabel: LabelPermission,
		},
		{
			name:      "googleapi_501_not_implemented_is_permanent",
			clientErr: fmt.Errorf("creating BigQuery Storage Write client: %w", &googleapi.Error{Code: http.StatusNotImplemented, Message: "not implemented"}),
			wantClass: Permanent,
			wantOwner: OwnerExporter,
			wantLabel: LabelInvalidArgument,
		},
		{
			name:      "unrecognized_untyped_client_error_defaults_to_retryable",
			clientErr: fmt.Errorf("creating BigQuery Storage Write client: %w", errors.New("unexpected upstream handshake glitch")),
			wantClass: Retryable,
			wantOwner: OwnerExporterHelper,
			wantLabel: LabelUnknown,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := NewRouter(context.Background(), nil, RouterOptions{
				Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
				MaxDestinations: 2,
				NewClient: func(_ context.Context, _ DestinationKey) (*managedwriter.Client, error) {
					return nil, tc.clientErr
				},
			})
			defer func() {
				cCtx, cCancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cCancel()
				require.NoError(t, r.CloseContext(cCtx))
			}()

			out := r.Append(context.Background(), dest, [][]byte{[]byte("row")})
			require.Error(t, out.Err)
			assert.Equal(t, tc.wantClass, out.Verdict.Class)
			assert.Equal(t, tc.wantOwner, out.Verdict.Owner)
			assert.Equal(t, tc.wantLabel, out.Verdict.Label)
		})
	}
}

// When NewClient fails for destA, Router must reserve closingCount[destA] under
// r.mu before deleting destA from r.entries and releasing r.mu so no concurrent
// Acquire for destA can slip in and open a duplicate writer before the failing
// entry completes its release/teardown.
func TestRouterNewClientFailureReservesClosingCountBeforeRelease(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	destA := DestinationKey{Project: "p", Dataset: "a", Table: "spans"}
	beforeReleaseEntered := make(chan struct{})
	beforeReleaseOnce := sync.OnceFunc(func() { close(beforeReleaseEntered) })
	allowRelease := make(chan struct{})
	allowReleaseOnce := sync.OnceFunc(func() { close(allowRelease) })
	closingWaitEntered := make(chan struct{}, 1)
	var clientCalls atomic.Int32

	r := NewRouter(context.Background(), nil, RouterOptions{
		Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
		MaxDestinations: 2,
		NewClient: func(_ context.Context, _ DestinationKey) (*managedwriter.Client, error) {
			if clientCalls.Add(1) == 1 {
				return nil, &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
			}
			return nil, nil
		},
		NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
			return &fakeRoutedWriter{key: DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table}}
		},
	})
	defer func() {
		allowReleaseOnce()
		closeRouterBounded(t, r)
	}()

	r.onBeforeInitFailRelease = func(d DestinationKey) {
		if d == destA {
			beforeReleaseOnce()
			<-allowRelease
		}
	}
	r.onClosingWait = func(d DestinationKey) {
		if d == destA {
			select {
			case closingWaitEntered <- struct{}{}:
			default:
			}
		}
	}

	firstErrCh := make(chan error, 1)
	go func() {
		_, err := r.Acquire(context.Background(), destA)
		firstErrCh <- err
	}()
	var firstDrained bool
	defer func() {
		allowReleaseOnce()
		if !firstDrained {
			_, _ = drainRouterValue(t, firstErrCh, "first Acquire(destA)")
		}
	}()

	awaitRouterSignal(t, beforeReleaseEntered, "first Acquire onBeforeInitFailRelease")

	acq2Ctx, acq2Cancel := context.WithCancel(context.Background())
	defer acq2Cancel()
	secondCh := make(chan routerAcquireResult, 1)
	go func() {
		l, err := r.Acquire(acq2Ctx, destA)
		secondCh <- routerAcquireResult{lease: l, err: err}
	}()
	var secondDrained bool
	defer func() {
		acq2Cancel()
		allowReleaseOnce()
		if !secondDrained {
			if res, ok := drainRouterValue(t, secondCh, "second Acquire(destA)"); ok && res.lease != nil {
				res.lease.Release()
			}
		}
	}()

	waitTimer := time.NewTimer(2 * time.Second)
	defer waitTimer.Stop()
	select {
	case <-closingWaitEntered:
	case res := <-secondCh:
		secondDrained = true
		if res.lease != nil {
			res.lease.Release()
		}
		allowReleaseOnce()
		firstErr, ok := drainRouterValue(t, firstErrCh, "first Acquire(destA)")
		if ok {
			firstDrained = true
		}
		t.Fatalf("second Acquire(destA) raced into a duplicate open before failing opener released (clientCalls=%d, firstErr=%v, secondErr=%v)", clientCalls.Load(), firstErr, res.err)
	case <-waitTimer.C:
		acq2Cancel()
		allowReleaseOnce()
		firstErr, ok := drainRouterValue(t, firstErrCh, "first Acquire(destA)")
		if ok {
			firstDrained = true
		}
		if res, ok := drainRouterValue(t, secondCh, "second Acquire(destA)"); ok {
			secondDrained = true
			if res.lease != nil {
				res.lease.Release()
			}
		}
		t.Fatalf("second Acquire(destA) did not enter closing wait while failing opener held entry (firstErr=%v)", firstErr)
	}

	assert.Equal(t, int32(1), clientCalls.Load(), "second Acquire must not call NewClient while failing entry is unreleased")

	allowReleaseOnce()
	firstErr := awaitRouterValue(t, firstErrCh, "first Acquire(destA)")
	firstDrained = true
	require.Error(t, firstErr)

	res := awaitRouterValue(t, secondCh, "second Acquire(destA) after failing opener finished release")
	secondDrained = true
	require.NoError(t, res.err)
	require.NotNil(t, res.lease)
	res.lease.Release()

	assert.Equal(t, int32(2), clientCalls.Load())
	r.mu.Lock()
	assert.Equal(t, 1, r.liveWriters)
	assert.Zero(t, r.inFlightEvictions)
	assert.Empty(t, r.closingCount)
	r.mu.Unlock()
}

// If NewClient panics after Router.Acquire has published a placeholder entry,
// Router must clean up its counters, release the lease, and close entry.ready
// so subsequent Acquire calls and Router.CloseContext do not leak or deadlock.
func TestRouterAcquireNewClientPanicCleansUpWithoutLeakOrDeadlock(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	destA := DestinationKey{Project: "p", Dataset: "a", Table: "spans"}
	var clientCalls atomic.Int32
	r := NewRouter(context.Background(), nil, RouterOptions{
		Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
		MaxDestinations: 2,
		NewClient: func(_ context.Context, _ DestinationKey) (*managedwriter.Client, error) {
			if clientCalls.Add(1) == 1 {
				panic("simulated client init panic")
			}
			return nil, nil
		},
		NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
			return &fakeRoutedWriter{key: DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table}}
		},
	})
	defer func() {
		cCtx, cCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cCancel()
		require.NoError(t, r.CloseContext(cCtx))
	}()

	var recovered any
	func() {
		defer func() {
			recovered = recover()
		}()
		_, _ = r.Acquire(context.Background(), destA)
	}()
	require.Equal(t, "simulated client init panic", recovered)

	// Wait briefly for the async closeOne teardown spawned by release(entry).
	require.Eventually(t, func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.liveWriters == 0 && r.inFlightEvictions == 0 && len(r.closingCount) == 0 && len(r.entries) == 0
	}, 2*time.Second, 5*time.Millisecond)

	acqCtx, acqCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer acqCancel()
	lease, err := r.Acquire(acqCtx, destA)
	require.NoError(t, err)
	require.NotNil(t, lease)
	lease.Release()
	assert.Equal(t, int32(2), clientCalls.Load())
}

func TestRouterAcquireCapacityWaitWrapsSentinel(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	destA := DestinationKey{Project: "p", Dataset: "a", Table: "spans"}
	destB := DestinationKey{Project: "p", Dataset: "b", Table: "spans"}

	r := NewRouter(context.Background(), nil, RouterOptions{
		Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
		MaxDestinations: 1,
		NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
			return &fakeRoutedWriter{key: DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table}}
		},
	})
	defer func() {
		cCtx, cCancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cCancel()
		require.NoError(t, r.CloseContext(cCtx))
	}()

	// Pre-canceled Acquire before waiting for capacity must NOT wrap ErrRouterPoolCapacityWait.
	preCanceled, preCancel := context.WithCancel(context.Background())
	preCancel()
	_, err := r.Acquire(preCanceled, destA)
	require.ErrorIs(t, err, context.Canceled)
	assert.NotErrorIs(t, err, ErrRouterPoolCapacityWait)

	// Hold the single writer slot so destB blocks in capacity wait and is canceled
	// deterministically via onCapacityWait.
	leaseA, err := r.Acquire(context.Background(), destA)
	require.NoError(t, err)
	defer leaseA.Release()

	waitCtx, waitCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer waitCancel()
	r.SetOnCapacityWait(func(d DestinationKey) {
		if d == destB {
			waitCancel()
		}
	})
	_, err = r.Acquire(waitCtx, destB)
	require.ErrorIs(t, err, context.Canceled)
	assert.ErrorIs(t, err, ErrRouterPoolCapacityWait)

	appendCtx, appendCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer appendCancel()
	r.SetOnCapacityWait(func(d DestinationKey) {
		if d == destB {
			appendCancel()
		}
	})
	out := r.Append(appendCtx, destB, [][]byte{{1}})
	require.ErrorIs(t, out.Err, context.Canceled)
	assert.ErrorIs(t, out.Err, ErrRouterPoolCapacityWait)
	assert.Equal(t, Retryable, out.Verdict.Class)
	assert.Equal(t, LabelCanceled, out.Verdict.Label)
	r.SetOnCapacityWait(nil)
}

func TestRouterAcquireCoalescedAndEvictionCapacityWaitSentinel(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	destA := DestinationKey{Project: "p", Dataset: "a", Table: "spans"}
	destB := DestinationKey{Project: "p", Dataset: "b", Table: "spans"}

	t.Run("coalesced_behind_capacity_wait_opener_wraps_sentinel", func(t *testing.T) {
		r := NewRouter(context.Background(), nil, RouterOptions{
			Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
			MaxDestinations: 1,
			NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
				return &fakeRoutedWriter{key: DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table}}
			},
		})
		defer closeRouterBounded(t, r)

		// Pin the single slot with destA.
		leaseA, err := r.Acquire(context.Background(), destA)
		require.NoError(t, err)
		defer leaseA.Release()

		openerWaiting := make(chan struct{})
		var openerOnce sync.Once
		r.SetOnCapacityWait(func(d DestinationKey) {
			if d == destB {
				openerOnce.Do(func() { close(openerWaiting) })
			}
		})

		ctx1, cancel1 := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel1()
		err1Ch := make(chan error, 1)
		go func() {
			l, acqErr := r.Acquire(ctx1, destB)
			if l != nil {
				l.Release()
			}
			err1Ch <- acqErr
		}()
		var err1Drained bool
		defer func() {
			cancel1()
			if !err1Drained {
				_, _ = drainRouterValue(t, err1Ch, "opener Acquire(destB)")
			}
		}()
		awaitRouterSignal(t, openerWaiting, "opener entering capacity wait")

		// Second caller coalesces on r.opening[destB] while opener waits for pool capacity.
		ctx2, cancel2 := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel2()
		r.mu.Lock()
		r.onCoalesceWait = func(d DestinationKey) {
			if d == destB {
				cancel2()
			}
		}
		r.mu.Unlock()

		_, err2 := r.Acquire(ctx2, destB)
		require.ErrorIs(t, err2, context.Canceled)
		assert.ErrorIs(t, err2, ErrRouterPoolCapacityWait,
			"coalesced caller waiting behind a capacity-blocked opener must wrap ErrRouterPoolCapacityWait")

		cancel1()
		err1 := awaitRouterValue(t, err1Ch, "canceled opener Acquire(destB)")
		err1Drained = true
		require.ErrorIs(t, err1, context.Canceled)
		assert.ErrorIs(t, err1, ErrRouterPoolCapacityWait)
	})

	t.Run("coalesced_behind_non_full_slow_client_dial_does_not_wrap_sentinel", func(t *testing.T) {
		dialEntered := make(chan struct{})
		releaseDial := make(chan struct{})
		releaseDialOnce := sync.OnceFunc(func() { close(releaseDial) })
		var dialOnce sync.Once

		r := NewRouter(context.Background(), nil, RouterOptions{
			Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
			MaxDestinations: 4,
			NewClient: func(ctx context.Context, _ DestinationKey) (*managedwriter.Client, error) {
				dialOnce.Do(func() { close(dialEntered) })
				select {
				case <-releaseDial:
					return nil, nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			},
			NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
				return &fakeRoutedWriter{key: DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table}}
			},
		})
		defer func() {
			releaseDialOnce()
			closeRouterBounded(t, r)
		}()

		res1Ch := make(chan routerAcquireResult, 1)
		go func() {
			l, acqErr := r.Acquire(context.Background(), destA)
			res1Ch <- routerAcquireResult{lease: l, err: acqErr}
		}()
		var res1Drained bool
		defer func() {
			releaseDialOnce()
			if !res1Drained {
				if res, ok := drainRouterValue(t, res1Ch, "slow-dial Acquire(destA)"); ok && res.lease != nil {
					res.lease.Release()
				}
			}
		}()
		awaitRouterSignal(t, dialEntered, "NewClient dial start")

		// Pool has capacity (1/4); second caller waits on entry.ready (not capacity).
		ctx2, cancel2 := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel2()
		_, err2 := r.Acquire(ctx2, destA)
		require.ErrorIs(t, err2, context.DeadlineExceeded)
		assert.NotErrorIs(t, err2, ErrRouterPoolCapacityWait,
			"non-full slow NewClient dial coalesce must NOT wrap ErrRouterPoolCapacityWait")

		releaseDialOnce()
		res1 := awaitRouterValue(t, res1Ch, "slow-dial Acquire(destA)")
		res1Drained = true
		require.NoError(t, res1.err)
		require.NotNil(t, res1.lease)
		res1.lease.Release()
	})

	for _, tc := range []struct {
		name    string
		idleTTL time.Duration
		advance time.Duration
	}{
		{name: "idle_ttl_eviction_wait_wraps_sentinel", idleTTL: time.Minute, advance: 2 * time.Minute},
		{name: "lru_eviction_wait_wraps_sentinel", idleTTL: 0, advance: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var (
				clockMu sync.Mutex
				now     = time.Unix(1_700_000_000, 0)
			)
			closeEntered := make(chan struct{})
			releaseClose := make(chan struct{})
			releaseCloseOnce := sync.OnceFunc(func() { close(releaseClose) })
			var closeOnce sync.Once

			r := NewRouter(context.Background(), nil, RouterOptions{
				Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
				MaxDestinations: 1,
				IdleTTL:         tc.idleTTL,
				SweepInterval:   time.Hour,
				Now: func() time.Time {
					clockMu.Lock()
					defer clockMu.Unlock()
					return now
				},
				NewWriter: func(_ context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
					return &fakeRoutedWriter{
						key: DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table},
						onCloseCt: func(ctx context.Context) error {
							closeOnce.Do(func() { close(closeEntered) })
							select {
							case <-releaseClose:
								return nil
							case <-ctx.Done():
								return ctx.Err()
							}
						},
					}
				},
			})
			defer func() {
				releaseCloseOnce()
				closeRouterBounded(t, r)
			}()

			// Populate destA and make it idle so destB triggers eviction.
			leaseA, err := r.Acquire(context.Background(), destA)
			require.NoError(t, err)
			leaseA.Release()

			if tc.advance > 0 {
				clockMu.Lock()
				now = now.Add(tc.advance)
				clockMu.Unlock()
			}

			ctxB, cancelB := context.WithTimeout(context.Background(), 10*time.Second)
			cancelDone := make(chan struct{})
			defer func() {
				cancelB()
				drainRouterSignal(t, cancelDone, "eviction-cancel helper goroutine")
			}()
			go func() {
				defer close(cancelDone)
				select {
				case <-closeEntered:
					cancelB()
				case <-ctxB.Done():
				}
			}()

			_, errB := r.Acquire(ctxB, destB)
			releaseCloseOnce()
			require.ErrorIs(t, errB, context.Canceled)
			assert.ErrorIs(t, errB, ErrRouterPoolCapacityWait)
		})
	}
}

// awaitDialStopped holds a fake client constructor until its context ends and
// returns that context's error. If cancellation stops reaching the constructor
// it gives up with another error, so the test fails instead of hanging.
func awaitDialStopped(ctx context.Context) error {
	watchdog := time.NewTimer(5 * time.Second)
	defer watchdog.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-watchdog.C:
		return errors.New("constructor context still live long after the attempt ended")
	}
}

// An attempt that ends inside Router.Acquire never reached a stream, whether it
// was opening the destination's client or waiting for another caller to.
func TestRouterAppendMarksAttemptEndedBeforeSend(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())
	dest := DestinationKey{Project: "p", Dataset: "a", Table: "spans"}

	dialing := make(chan struct{}, 1)
	r := NewRouter(context.Background(), nil, RouterOptions{
		Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
		MaxDestinations: 1,
		NewClient: func(ctx context.Context, _ DestinationKey) (*managedwriter.Client, error) {
			select {
			case dialing <- struct{}{}:
			default:
			}
			return nil, fmt.Errorf("creating client: %w", awaitDialStopped(ctx))
		},
		NewWriter: func(context.Context, *managedwriter.Client, WriterOptions) routedWriter {
			return &fakeRoutedWriter{key: dest}
		},
	})
	defer closeRouterBounded(t, r)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	cancelDone := make(chan struct{})
	defer func() {
		cancel()
		drainRouterSignal(t, cancelDone, "dial-cancel helper goroutine")
	}()
	go func() {
		defer close(cancelDone)
		select {
		case <-dialing:
			cancel()
		case <-ctx.Done():
		}
	}()
	out := r.Append(ctx, dest, [][]byte{{1}})
	require.ErrorIs(t, out.Err, context.Canceled)
	assert.ErrorIs(t, out.Err, ErrAttemptEndedBeforeSend)
	assert.NotErrorIs(t, out.Err, ErrRouterPoolCapacityWait)
	assert.Equal(t, Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelCanceled}, out.Verdict)

	// The context was already over: nothing was sent either.
	out = r.Append(ctx, dest, [][]byte{{1}})
	assert.ErrorIs(t, out.Err, ErrAttemptEndedBeforeSend)
}

// The router dials a destination's first client under a context of its own, so a
// constructor stopped by the attempt's deadline reports context.Canceled. The
// attempt still ended before anything was sent, and must say so. A constructor
// that fails for its own reasons, even once the deadline has passed, must not.
func TestRouterAppendMarksDialStoppedByDeadline(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())
	dest := DestinationKey{Project: "p", Dataset: "a", Table: "spans"}
	unavailable := Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnavailable}

	for _, tc := range []struct {
		name        string
		dial        func(ctx context.Context) error
		wantUnsent  bool
		wantVerdict Verdict
	}{
		{
			name: "constructor_stopped",
			dial: func(ctx context.Context) error {
				return fmt.Errorf("creating client: %w", awaitDialStopped(ctx))
			},
			wantUnsent:  true,
			wantVerdict: unavailable,
		},
		{
			name: "constructor_stopped_grpc_canceled",
			dial: func(ctx context.Context) error {
				if err := awaitDialStopped(ctx); ctx.Err() == nil {
					return err
				}
				return status.Error(codes.Canceled, "dial canceled")
			},
			wantUnsent:  true,
			wantVerdict: unavailable,
		},
		{
			name: "constructor_stopped_grpc_deadline_exceeded",
			dial: func(ctx context.Context) error {
				if err := awaitDialStopped(ctx); ctx.Err() == nil {
					return err
				}
				return fmt.Errorf("creating client: %w", status.Error(codes.DeadlineExceeded, "dial deadline"))
			},
			wantUnsent:  true,
			wantVerdict: unavailable,
		},
		{
			name: "constructor_finishes_too_late",
			dial: func(ctx context.Context) error {
				if err := awaitDialStopped(ctx); ctx.Err() == nil {
					return err
				}
				return nil
			},
			wantUnsent:  true,
			wantVerdict: unavailable,
		},
		{
			name: "constructor_denied_after_deadline",
			dial: func(ctx context.Context) error {
				if err := awaitDialStopped(ctx); ctx.Err() == nil {
					return err
				}
				return status.Error(codes.PermissionDenied, "denied")
			},
			wantVerdict: Verdict{Class: Permanent, Owner: OwnerExporter, Label: LabelPermission},
		},
		{
			name:        "constructor_fails_with_time_left",
			dial:        func(context.Context) error { return status.Error(codes.Unavailable, "unavailable") },
			wantVerdict: unavailable,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := NewRouter(context.Background(), nil, RouterOptions{
				Base:            WriterOptions{Signal: "spans", StreamPoolSize: 1},
				MaxDestinations: 1,
				NewClient: func(ctx context.Context, _ DestinationKey) (*managedwriter.Client, error) {
					return nil, tc.dial(ctx)
				},
				NewWriter: func(context.Context, *managedwriter.Client, WriterOptions) routedWriter {
					return &fakeRoutedWriter{key: dest}
				},
			})
			defer func() {
				cCtx, cCancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cCancel()
				require.NoError(t, r.CloseContext(cCtx))
			}()

			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			out := r.Append(ctx, dest, [][]byte{{1}})
			require.Error(t, out.Err)
			assert.Equal(t, tc.wantUnsent, errors.Is(out.Err, ErrAttemptEndedBeforeSend), "err = %v", out.Err)
			assert.Equal(t, tc.wantUnsent, errors.Is(out.Err, context.DeadlineExceeded), "err = %v", out.Err)
			assert.Equal(t, tc.wantVerdict, out.Verdict)
		})
	}
}

// lateTimerContext is past its deadline, but its timer has not fired yet.
type lateTimerContext struct{ context.Context }

func (lateTimerContext) Deadline() (time.Time, bool) { return time.Now().Add(-time.Millisecond), true }

func TestMarkEndedBeforeSend(t *testing.T) {
	expired, cancelExpired := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelExpired()
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	other := errors.New("bucket unavailable")

	for _, tc := range []struct {
		name string
		ctx  context.Context
		err  error
		// want is the context error the marked error must also report, or nil
		// when err must come back unchanged.
		want error
	}{
		{"deadline", expired, context.DeadlineExceeded, context.DeadlineExceeded},
		{"deadline_reported_as_cancellation", expired, fmt.Errorf("dial: %w", context.Canceled), context.DeadlineExceeded},
		{"deadline_reported_as_grpc_canceled", expired, status.Error(codes.Canceled, "dial canceled"), context.DeadlineExceeded},
		{"deadline_reported_as_wrapped_grpc_canceled", expired, fmt.Errorf("dial: %w", status.Error(codes.Canceled, "dial canceled")), context.DeadlineExceeded},
		{"deadline_reported_as_grpc_deadline", expired, status.Error(codes.DeadlineExceeded, "dial deadline"), context.DeadlineExceeded},
		{"cancellation", canceled, context.Canceled, context.Canceled},
		{"cancellation_reported_as_deadline", canceled, context.DeadlineExceeded, context.Canceled},
		{"cancellation_reported_as_grpc_canceled", canceled, status.Error(codes.Canceled, "dial canceled"), context.Canceled},
		{"deadline_passed_before_its_timer_fired", lateTimerContext{context.Background()}, context.DeadlineExceeded, context.DeadlineExceeded},
		{"other_failure_after_the_deadline", expired, other, nil},
		{"own_timeout_with_time_left", context.Background(), context.DeadlineExceeded, nil},
		{"grpc_canceled_with_time_left", context.Background(), status.Error(codes.Canceled, "server canceled"), nil},
		{"no_context", nil, context.Canceled, nil},
		{"no_error", expired, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := MarkEndedBeforeSend(tc.ctx, tc.err)
			if tc.want == nil {
				assert.Equal(t, tc.err, got)
				return
			}
			assert.ErrorIs(t, got, ErrAttemptEndedBeforeSend)
			assert.ErrorIs(t, got, tc.want)
			assert.ErrorIs(t, got, tc.err, "the original error must stay reachable")
		})
	}
}
