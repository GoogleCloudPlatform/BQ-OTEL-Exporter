// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigquery

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/managedwriter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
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

	onAppend func(ctx context.Context, rows [][]byte) AppendOutcome
	onClose  func()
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

func (f *fakeRoutedWriter) CloseContext(_ context.Context) error {
	if atomic.LoadInt32(&f.inFlight) > 0 {
		f.closedWhileIn.Store(true)
	}
	f.mu.Lock()
	f.closed = true
	f.closeCount++
	cb := f.onClose
	f.mu.Unlock()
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

func TestRouterLRUEvictionAndStreamCap(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreTopFunction("go.opencensus.io/stats/view.(*worker).start"))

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
	defer func() { require.NoError(t, r.Close()) }()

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
	defer goleak.VerifyNone(t, goleak.IgnoreTopFunction("go.opencensus.io/stats/view.(*worker).start"))

	appendStarted := make(chan struct{})
	releaseAppend := make(chan struct{})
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
				fw.onAppend = func(_ context.Context, rows [][]byte) AppendOutcome {
					close(appendStarted)
					<-releaseAppend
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
	defer func() { require.NoError(t, r.Close()) }()

	destA := DestinationKey{Project: "proj-a", Dataset: "ds", Table: "t1"}
	destB := DestinationKey{Project: "proj-b", Dataset: "ds", Table: "t2"}

	var wgA sync.WaitGroup
	wgA.Add(1)
	go func() {
		defer wgA.Done()
		out := r.Append(context.Background(), destA, [][]byte{[]byte("a1")})
		assert.NoError(t, out.Err)
		assert.Equal(t, 1, out.AcknowledgedRows)
	}()

	<-appendStarted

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

	mu.Lock()
	writerA := created[destA]
	mu.Unlock()
	require.NotNil(t, writerA)

	// destA must NOT be closed while its Append is still running.
	assert.False(t, writerA.isClosed(), "in-flight writer must not close while Append is in flight")
	assert.False(t, writerA.closedWhileIn.Load(), "writer reported close during in-flight Append")

	close(releaseAppend)
	wgA.Wait()

	select {
	case outB := <-bDone:
		require.NoError(t, outB.Err)
		assert.Equal(t, 1, outB.AcknowledgedRows)
	case <-time.After(2 * time.Second):
		t.Fatal("waiting Append for destB did not unblock after destA released")
	}

	select {
	case <-writerAClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("evicted writer A was not closed after its in-flight Append finished")
	}
	assert.False(t, writerA.closedWhileIn.Load())
	assert.Equal(t, 1, writerA.closeCalls())
	assert.Equal(t, 2, r.ActiveStreamCount())
}

func TestRouterCloseDefersWriterCloseUntilInFlightAppendCompletes(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreTopFunction("go.opencensus.io/stats/view.(*worker).start"))

	appendStarted := make(chan struct{})
	releaseAppend := make(chan struct{})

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
				onAppend: func(_ context.Context, rows [][]byte) AppendOutcome {
					close(appendStarted)
					<-releaseAppend
					return AppendOutcome{AcknowledgedRows: len(rows)}
				},
			}
			mu.Lock()
			writerA = fw
			mu.Unlock()
			return fw
		},
	})

	destA := DestinationKey{Project: "proj-a", Dataset: "ds", Table: "t1"}
	appendDone := make(chan AppendOutcome, 1)
	go func() {
		appendDone <- r.Append(context.Background(), destA, [][]byte{[]byte("a1")})
	}()
	<-appendStarted

	closeDone := make(chan error, 1)
	go func() {
		closeDone <- r.Close()
	}()

	time.Sleep(20 * time.Millisecond)
	mu.Lock()
	wa := writerA
	mu.Unlock()
	require.NotNil(t, wa)
	assert.False(t, wa.isClosed(), "Router.Close must not close a writer while Append is in flight")

	close(releaseAppend)
	out := <-appendDone
	require.NoError(t, out.Err)
	require.NoError(t, <-closeDone)

	assert.True(t, wa.isClosed())
	assert.Equal(t, 1, wa.closeCalls())
	assert.False(t, wa.closedWhileIn.Load())
	assert.Equal(t, 0, r.ActiveStreamCount())
}

func TestRouterIdleTTLExpiration(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreTopFunction("go.opencensus.io/stats/view.(*worker).start"))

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
	defer func() { require.NoError(t, r.Close()) }()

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
	defer goleak.VerifyNone(t, goleak.IgnoreTopFunction("go.opencensus.io/stats/view.(*worker).start"))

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

	const workers = 16
	const iters = 40
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i := range iters {
				dest := DestinationKey{
					Project: fmt.Sprintf("proj-%d", (workerID+i)%10),
					Dataset: "ds",
					Table:   "t",
				}
				out := r.Append(context.Background(), dest, [][]byte{[]byte("payload")})
				assert.NoError(t, out.Err)
				assert.Equal(t, 1, out.AcknowledgedRows)
			}
		}(w)
	}
	wg.Wait()

	require.NoError(t, r.Close())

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
	defer goleak.VerifyNone(t, goleak.IgnoreTopFunction("go.opencensus.io/stats/view.(*worker).start"))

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
				onAppend: func(_ context.Context, rows [][]byte) AppendOutcome {
					sc := r.ActiveStreamCount()
					mu.Lock()
					if sc > maxStreams {
						maxStreams = sc
					}
					mu.Unlock()
					time.Sleep(15 * time.Millisecond)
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
	defer func() { require.NoError(t, r.Close()) }()

	var wg sync.WaitGroup
	for i := range 6 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			dest := DestinationKey{Project: fmt.Sprintf("proj-%d", idx), Dataset: "ds", Table: "t"}
			out := r.Append(context.Background(), dest, [][]byte{[]byte("row")})
			assert.NoError(t, out.Err)
			assert.Equal(t, 1, out.AcknowledgedRows)
		}(i)
	}
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	assert.LessOrEqual(t, maxLiveObserved, 2, "live open writers must never exceed max_destinations")
	assert.LessOrEqual(t, maxStreams, 2, "ActiveStreamCount must never exceed max_destinations * stream_pool_size")
	assert.LessOrEqual(t, maxByKey, 1, "at most one live writer per destination table at any time")
}

func TestRouterSweepIdleDoesNotEvictInFlightPastIdleTTL(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreTopFunction("go.opencensus.io/stats/view.(*worker).start"))

	var (
		mu            sync.Mutex
		now           = time.Unix(1_700_000_000, 0)
		writerA       *fakeRoutedWriter
		appendStarted = make(chan struct{})
		releaseAppend = make(chan struct{})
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
				onAppend: func(_ context.Context, rows [][]byte) AppendOutcome {
					close(appendStarted)
					<-releaseAppend
					return AppendOutcome{AcknowledgedRows: len(rows)}
				},
			}
			mu.Lock()
			writerA = fw
			mu.Unlock()
			return fw
		},
	})
	defer func() { require.NoError(t, r.Close()) }()

	destA := DestinationKey{Project: "proj-a", Dataset: "ds", Table: "t1"}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		out := r.Append(context.Background(), destA, [][]byte{[]byte("a1")})
		assert.NoError(t, out.Err)
	}()

	<-appendStarted
	advance(60 * time.Second)
	r.SweepIdle(context.Background())

	mu.Lock()
	wa := writerA
	mu.Unlock()
	require.NotNil(t, wa)
	assert.Equal(t, 1, r.Len(), "SweepIdle must not evict an in-flight writer even past IdleTTL")
	assert.False(t, wa.isClosed())
	assert.False(t, wa.closedWhileIn.Load())

	close(releaseAppend)
	wg.Wait()

	advance(60 * time.Second)
	r.SweepIdle(context.Background())
	assert.Equal(t, 0, r.Len())
	assert.True(t, wa.isClosed())
}
