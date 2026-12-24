// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigquery

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"cloud.google.com/go/bigquery/storage/managedwriter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/goleak"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
)

type churnTrackingStream struct {
	stream
	inFlight      atomic.Int32
	closed        atomic.Bool
	closedWhileIn *atomic.Bool
	liveStreams   *atomic.Int64
	closedStreams *atomic.Int64
}

func (s *churnTrackingStream) AppendRows(
	ctx context.Context, rows [][]byte, opts ...managedwriter.AppendOption,
) (appendResult, error) {
	s.inFlight.Add(1)
	defer s.inFlight.Add(-1)
	if s.closed.Load() {
		s.closedWhileIn.Store(true)
	}
	return s.stream.AppendRows(ctx, rows, opts...)
}

func (s *churnTrackingStream) Close() error {
	if s.inFlight.Load() > 0 {
		s.closedWhileIn.Store(true)
	}
	if s.closed.CompareAndSwap(false, true) {
		s.liveStreams.Add(-1)
		s.closedStreams.Add(1)
	}
	return s.stream.Close()
}

type churnTrackingWriter struct {
	inner         *Writer
	key           DestinationKey
	inFlight      atomic.Int32
	closed        atomic.Bool
	closedWhileIn *atomic.Bool
	closeDelay    time.Duration
	onClose       func(DestinationKey)
}

func (w *churnTrackingWriter) Append(ctx context.Context, rows [][]byte) AppendOutcome {
	w.inFlight.Add(1)
	defer w.inFlight.Add(-1)
	if w.closed.Load() {
		w.closedWhileIn.Store(true)
	}
	return w.inner.Append(ctx, rows)
}

func (w *churnTrackingWriter) Close() error {
	return w.CloseContext(context.Background())
}

func (w *churnTrackingWriter) CloseContext(ctx context.Context) error {
	if w.inFlight.Load() > 0 {
		w.closedWhileIn.Store(true)
	}
	if w.closeDelay > 0 {
		delayTimer := time.NewTimer(w.closeDelay)
		defer delayTimer.Stop()
		select {
		case <-delayTimer.C:
		case <-ctx.Done():
		}
	}
	err := w.inner.CloseContext(ctx)
	if w.closed.CompareAndSwap(false, true) && w.onClose != nil {
		w.onClose(w.key)
	}
	return err
}

func drainRouterWaitGroupTimeout(t *testing.T, wg *sync.WaitGroup, timeout time.Duration, what string) bool {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		wg.Wait()
	}()
	return drainWriterSignalUntil(t, done, time.Now().Add(timeout), what)
}

func recordAtomicMax(dst *atomic.Int64, val int64) {
	for {
		cur := dst.Load()
		if val <= cur {
			return
		}
		if dst.CompareAndSwap(cur, val) {
			return
		}
	}
}

// TestDynamicRoutingChurn1000TenantsNoLeak churns more than 1,000 distinct
// transient tenant DestinationKeys concurrently against a bounded Router
// (MaxDestinations=64, StreamPoolSize=2) backed by real Writers, asserting
// strict stream/writer caps throughout the churn, zero in-flight closes, clean
// drain on CloseContext, and zero leaked goroutines under -race + goleak.
// A companion subtest injects a controlled writer close delay under overlapping
// same-key churn so the closingCount and <=1 live writer per key invariants are
// actively exercised.
func TestDynamicRoutingChurn1000TenantsNoLeak(t *testing.T) {
	defer goleak.VerifyNone(
		t,
		goleak.IgnoreTopFunction("go.opencensus.io/stats/view.(*worker).start"),
		// managedwriter delays canceling a connection's previous context for a
		// fixed 20 s grace period even on initial open; matches package_test.go.
		goleak.IgnoreAnyFunction("cloud.google.com/go/bigquery/storage/managedwriter.(*connection).getStream.func1"),
	)

	t.Run("1200_transient_tenants", func(t *testing.T) {
		runDynamicRoutingChurnCase(t, churnCaseConfig{
			maxDestinations: 64,
			streamPoolSize:  2,
			totalTenants:    1200,
			passes:          2,
			workers:         16,
			idleTTL:         25 * time.Millisecond,
			sweepInterval:   10 * time.Millisecond,
			appendTimeout:   30 * time.Second,
		})
	})

	t.Run("slow_close_same_key_overlap", func(t *testing.T) {
		runDynamicRoutingChurnCase(t, churnCaseConfig{
			maxDestinations: 8,
			streamPoolSize:  2,
			totalTenants:    24,
			passes:          6,
			workers:         16,
			idleTTL:         15 * time.Millisecond,
			sweepInterval:   5 * time.Millisecond,
			closeDelay:      4 * time.Millisecond,
			appendTimeout:   30 * time.Second,
		})
	})

	t.Run("instrumented_client_teardown", func(t *testing.T) {
		runDynamicRoutingClientTeardownChurn(t)
	})
}

type churnTrackingNetConn struct {
	net.Conn
	closed      atomic.Bool
	liveConns   *atomic.Int64
	closedConns *atomic.Int64
}

func (c *churnTrackingNetConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		c.liveConns.Add(-1)
		c.closedConns.Add(1)
	}
	return c.Conn.Close()
}

// runDynamicRoutingClientTeardownChurn drives a bounded Router using real
// per-destination managedwriter.Clients (via RouterOptions.NewClient and
// default NewWriter) against an in-process Storage Write gRPC server over
// bufconn, verifying that LRU eviction, idle-TTL expiration, and Router
// shutdown each tear down their underlying client connections and cancel
// per-slot client contexts with zero leaks.
func runDynamicRoutingClientTeardownChurn(t *testing.T) {
	t.Helper()
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")

	const (
		maxDestinations = 4
		streamPoolSize  = 2
		totalTenants    = 24
		passes          = 2
		workers         = 4
	)

	lis := bufconn.Listen(1 << 20)
	backend := &storageWriteFake{}
	server := grpc.NewServer()
	storagepb.RegisterBigQueryWriteServer(server, backend)
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = server.Serve(lis)
	}()
	t.Cleanup(func() {
		server.Stop()
		_ = lis.Close()
		drainWriterSignal(t, served, "bufconn gRPC server shutdown")
	})

	var (
		clientsCreated     atomic.Int64
		clientCtxsCanceled atomic.Int64
		totalConnsDialed   atomic.Int64
		liveConns          atomic.Int64
		maxLiveConns       atomic.Int64
		totalConnsClosed   atomic.Int64

		maxObservedStreams atomic.Int64
		maxObservedLen     atomic.Int64
	)

	var (
		clockMu sync.Mutex
		now     = time.Unix(1_700_000_000, 0)
	)
	getNow := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	desc := benchmarkSpansDescriptor(t)
	rows := makeBenchSerializedRows(2, 128)

	r := NewRouter(context.Background(), nil, RouterOptions{
		Base: WriterOptions{
			Signal:              "spans",
			Descriptor:          desc,
			MaxRequestBytes:     64 * 1024,
			MaxInflightRequests: 8,
			MaxInflightBytes:    64 * 1024 * 1024,
			StreamPoolSize:      streamPoolSize,
			TraceID:             "bq-otel-churn-client",
		},
		MaxDestinations: maxDestinations,
		IdleTTL:         30 * time.Second,
		SweepInterval:   5 * time.Millisecond,
		Now:             getNow,
		NewClient: func(clientCtx context.Context, dest DestinationKey) (*managedwriter.Client, error) {
			c, err := managedwriter.NewClient(
				clientCtx,
				dest.Project,
				option.WithEndpoint("passthrough:///router-churn-client-teardown"),
				option.WithoutAuthentication(),
				option.WithGRPCConnectionPool(1),
				option.WithGRPCDialOption(grpc.WithTransportCredentials(insecure.NewCredentials())),
				option.WithGRPCDialOption(grpc.WithContextDialer(func(dialCtx context.Context, _ string) (net.Conn, error) {
					rawConn, dialErr := lis.DialContext(dialCtx)
					if dialErr != nil {
						return nil, dialErr
					}
					totalConnsDialed.Add(1)
					cur := liveConns.Add(1)
					recordAtomicMax(&maxLiveConns, cur)
					return &churnTrackingNetConn{
						Conn:        rawConn,
						liveConns:   &liveConns,
						closedConns: &totalConnsClosed,
					}, nil
				})),
			)
			if err != nil {
				return nil, err
			}
			clientsCreated.Add(1)
			context.AfterFunc(clientCtx, func() {
				clientCtxsCanceled.Add(1)
			})
			return c, nil
		},
	})
	// LIFO cleanup ensures the router and its janitor stop before server.Stop()
	// even if an assertion fails mid-test.
	t.Cleanup(func() {
		closeCtx, cancelClose := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancelClose()
		_ = r.CloseContext(closeCtx)
	})

	keys := make([]DestinationKey, totalTenants)
	for i := range totalTenants {
		keys[i] = DestinationKey{
			Project: fmt.Sprintf("client-tenant-%02d", i),
			Dataset: "otel",
			Table:   "otel_spans",
		}
	}

	totalJobs := totalTenants * passes
	jobs := make(chan DestinationKey, totalJobs)
	for pass := range passes {
		if pass%2 == 0 {
			for _, k := range keys {
				jobs <- k
			}
		} else {
			for i := totalTenants - 1; i >= 0; i-- {
				jobs <- keys[i]
			}
		}
	}
	close(jobs)

	var (
		appendedCount atomic.Int64
		firstErr      atomic.Pointer[error]
		wg            sync.WaitGroup
		wgDone        bool
	)
	appendCtx, cancelAppend := context.WithTimeout(context.Background(), 30*time.Second)
	defer func() {
		cancelAppend()
		if !wgDone {
			drainWriterWaitGroup(t, &wg, "client teardown churn workers")
		}
	}()
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for dest := range jobs {
				if appendCtx.Err() != nil {
					return
				}
				out := r.Append(appendCtx, dest, rows)
				if out.Err != nil || out.AcknowledgedRows != len(rows) {
					err := fmt.Errorf("Append(%s) = %+v, want %d acked rows and nil err",
						dest.TableID(), out, len(rows))
					firstErr.CompareAndSwap(nil, &err)
					continue
				}
				appendedCount.Add(1)
				recordAtomicMax(&maxObservedStreams, int64(r.ActiveStreamCount()))
				recordAtomicMax(&maxObservedLen, int64(r.Len()))
			}
		}()
	}
	joined := drainRouterWaitGroupTimeout(t, &wg, 35*time.Second, "client teardown churn workers")
	if joined {
		wgDone = true
	} else {
		cancelAppend()
	}

	if errPtr := firstErr.Load(); errPtr != nil {
		require.NoError(t, *errPtr)
	}
	if !joined {
		t.FailNow()
	}
	assert.Equal(t, int64(totalJobs), appendedCount.Load(), "every client-backed churn append must succeed")
	assert.LessOrEqual(t, maxObservedLen.Load(), int64(maxDestinations),
		"Router.Len must never exceed max_destinations")
	assert.LessOrEqual(t, maxObservedStreams.Load(), int64(maxDestinations*streamPoolSize),
		"ActiveStreamCount must never exceed max_destinations * stream_pool_size")
	assert.GreaterOrEqual(t, clientsCreated.Load(), int64(totalTenants),
		"each churned tenant must dial at least one destination client")
	assert.GreaterOrEqual(t, totalConnsDialed.Load(), int64(totalTenants),
		"each churned tenant must establish at least one gRPC connection")
	assert.Equal(t, maxDestinations, r.Len(),
		"resident destinations must remain cached while virtual clock is stationary")
	assert.Greater(t, totalConnsClosed.Load(), int64(0),
		"LRU eviction during churn must close evicted destination client connections before shutdown")
	assert.Greater(t, clientCtxsCanceled.Load(), int64(0),
		"LRU eviction during churn must cancel evicted slot client contexts before shutdown")

	// Phase 2: Advance virtual time past IdleTTL so the janitor deterministically
	// expires the remaining resident destinations and tears down every client.
	advance(31 * time.Second)
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.Equal(c, 0, r.Len(), "Router.Len")
		assert.Equal(c, 0, r.ActiveStreamCount(), "ActiveStreamCount")
		assert.Equal(c, int64(0), liveConns.Load(), "liveConns")
		assert.Equal(c, totalConnsDialed.Load(), totalConnsClosed.Load(), "totalConnsClosed vs totalConnsDialed")
		assert.Equal(c, clientsCreated.Load(), clientCtxsCanceled.Load(), "clientCtxsCanceled vs clientsCreated")
	}, 5*time.Second, 15*time.Millisecond, "idle-TTL expiration must tear down all resident destination clients")

	// Phase 3: With virtual time held stationary (so IdleTTL cannot race),
	// re-open one resident destination right before shutdown to verify
	// Router.CloseContext exclusively tears down active resident clients.
	clientsBeforeShutdown := clientsCreated.Load()
	shutdownDest := DestinationKey{Project: "client-tenant-shutdown", Dataset: "otel", Table: "otel_spans"}
	out := r.Append(appendCtx, shutdownDest, rows)
	require.NoError(t, out.Err)
	require.Equal(t, len(rows), out.AcknowledgedRows)
	assert.Equal(t, 1, r.Len())
	assert.Equal(t, int64(1), clientsCreated.Load()-clientsBeforeShutdown)
	assert.GreaterOrEqual(t, liveConns.Load(), int64(1))

	closeCtx, cancelClose := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelClose()
	require.NoError(t, r.CloseContext(closeCtx))

	assert.Equal(t, 0, r.Len(), "Router.Len must be 0 after CloseContext")
	assert.Equal(t, 0, r.ActiveStreamCount(), "ActiveStreamCount must be 0 after CloseContext")
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.Equal(c, int64(0), liveConns.Load(), "liveConns")
		assert.Equal(c, totalConnsDialed.Load(), totalConnsClosed.Load(), "totalConnsClosed vs totalConnsDialed")
		assert.Equal(c, clientsCreated.Load(), clientCtxsCanceled.Load(), "clientCtxsCanceled vs clientsCreated")
	}, 5*time.Second, 15*time.Millisecond, "Router.CloseContext must close all destination client connections and cancel slot client contexts")
	// Router.closeOneErr decrements liveWriters only after Writer.CloseContext
	// returns, and grpc.ClientConn.Close tears down established transports
	// synchronously; keep +workers slack for an in-flight mid-handshake
	// subchannel whose net.Conn.Close may finish asynchronously under load.
	assert.LessOrEqual(t, maxLiveConns.Load(), int64(maxDestinations*streamPoolSize+workers),
		"live gRPC connections must stay bounded during churn")
}

type churnCaseConfig struct {
	maxDestinations int
	streamPoolSize  int
	totalTenants    int
	passes          int
	workers         int
	idleTTL         time.Duration
	sweepInterval   time.Duration
	closeDelay      time.Duration
	appendTimeout   time.Duration
}

func runDynamicRoutingChurnCase(t *testing.T, cfg churnCaseConfig) {
	t.Helper()

	maxStreamCap := cfg.maxDestinations * cfg.streamPoolSize
	desc := benchmarkSpansDescriptor(t)
	rows := makeBenchSerializedRows(4, 256)

	var (
		liveWriters         atomic.Int64
		maxLiveWriters      atomic.Int64
		totalWritersCreated atomic.Int64
		totalWritersClosed  atomic.Int64

		liveStreams        atomic.Int64
		maxLiveStreams     atomic.Int64
		totalStreamsOpened atomic.Int64
		totalStreamsClosed atomic.Int64

		maxObservedStreams atomic.Int64
		maxObservedLen     atomic.Int64
		closedWhileIn      atomic.Bool

		keyMu         sync.Mutex
		livePerKey    = make(map[DestinationKey]int, cfg.maxDestinations)
		maxLivePerKey int
	)

	r := NewRouter(context.Background(), nil, RouterOptions{
		Base: WriterOptions{
			Signal:              "spans",
			Descriptor:          desc,
			MaxRequestBytes:     64 * 1024,
			MaxInflightRequests: 8,
			MaxInflightBytes:    64 * 1024 * 1024,
			StreamPoolSize:      cfg.streamPoolSize,
			TraceID:             "bq-otel-churn",
		},
		MaxDestinations: cfg.maxDestinations,
		IdleTTL:         cfg.idleTTL,
		SweepInterval:   cfg.sweepInterval,
		NewWriter: func(wCtx context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
			key := DestinationKey{Project: opts.Project, Dataset: opts.Dataset, Table: opts.Table}

			totalWritersCreated.Add(1)
			curWriters := liveWriters.Add(1)
			recordAtomicMax(&maxLiveWriters, curWriters)

			keyMu.Lock()
			livePerKey[key]++
			if livePerKey[key] > maxLivePerKey {
				maxLivePerKey = livePerKey[key]
			}
			keyMu.Unlock()

			w := NewWriter(wCtx, nil, opts)
			w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
				totalStreamsOpened.Add(1)
				curStreams := liveStreams.Add(1)
				recordAtomicMax(&maxLiveStreams, curStreams)
				return &churnTrackingStream{
					stream:        writerBenchSyncStream{},
					closedWhileIn: &closedWhileIn,
					liveStreams:   &liveStreams,
					closedStreams: &totalStreamsClosed,
				}, nil
			}
			return &churnTrackingWriter{
				inner:         w,
				key:           key,
				closedWhileIn: &closedWhileIn,
				closeDelay:    cfg.closeDelay,
				onClose: func(k DestinationKey) {
					liveWriters.Add(-1)
					totalWritersClosed.Add(1)
					keyMu.Lock()
					livePerKey[k]--
					if livePerKey[k] == 0 {
						delete(livePerKey, k)
					}
					keyMu.Unlock()
				},
			}
		},
	})
	t.Cleanup(func() {
		closeCtx, cancelClose := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancelClose()
		_ = r.CloseContext(closeCtx)
	})

	keys := make([]DestinationKey, cfg.totalTenants)
	for i := range cfg.totalTenants {
		keys[i] = DestinationKey{
			Project: fmt.Sprintf("tenant-%04d", i),
			Dataset: "otel",
			Table:   "otel_spans",
		}
	}

	totalJobs := cfg.totalTenants * cfg.passes
	jobs := make(chan DestinationKey, totalJobs)
	for pass := range cfg.passes {
		if pass%2 == 0 {
			for _, k := range keys {
				jobs <- k
			}
		} else {
			for i := cfg.totalTenants - 1; i >= 0; i-- {
				jobs <- keys[i]
			}
		}
	}
	close(jobs)

	var (
		appendedCount atomic.Int64
		firstErr      atomic.Pointer[error]
		wg            sync.WaitGroup
		wgDone        bool
	)
	ctx, cancelAppend := context.WithTimeout(context.Background(), cfg.appendTimeout)
	defer func() {
		cancelAppend()
		if !wgDone {
			drainWriterWaitGroup(t, &wg, "dynamic routing churn workers")
		}
	}()
	for range cfg.workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for dest := range jobs {
				if ctx.Err() != nil {
					return
				}
				out := r.Append(ctx, dest, rows)
				if out.Err != nil || out.AcknowledgedRows != len(rows) {
					err := fmt.Errorf("Append(%s) = %+v, want %d acked rows and nil err",
						dest.TableID(), out, len(rows))
					firstErr.CompareAndSwap(nil, &err)
					continue
				}
				appendedCount.Add(1)
				recordAtomicMax(&maxObservedStreams, int64(r.ActiveStreamCount()))
				recordAtomicMax(&maxObservedLen, int64(r.Len()))
			}
		}()
	}
	joined := drainRouterWaitGroupTimeout(t, &wg, cfg.appendTimeout+5*time.Second, "dynamic routing churn workers")
	if joined {
		wgDone = true
	} else {
		cancelAppend()
	}

	if errPtr := firstErr.Load(); errPtr != nil {
		require.NoError(t, *errPtr)
	}
	if !joined {
		t.FailNow()
	}
	assert.Equal(t, int64(totalJobs), appendedCount.Load(), "every churn append must succeed")
	assert.LessOrEqual(t, maxObservedStreams.Load(), int64(maxStreamCap),
		"ActiveStreamCount must never exceed max_destinations * stream_pool_size")
	assert.LessOrEqual(t, maxObservedLen.Load(), int64(cfg.maxDestinations),
		"Router.Len must never exceed max_destinations")
	assert.LessOrEqual(t, maxLiveWriters.Load(), int64(cfg.maxDestinations),
		"live destination writers must never exceed max_destinations")
	assert.LessOrEqual(t, maxLiveStreams.Load(), int64(maxStreamCap),
		"live underlying streams must never exceed max_destinations * stream_pool_size")
	assert.GreaterOrEqual(t, totalWritersCreated.Load(), int64(cfg.totalTenants),
		"every distinct transient tenant must have activated a writer")

	closeCtx, cancelClose := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelClose()
	require.NoError(t, r.CloseContext(closeCtx))

	assert.Equal(t, 0, r.ActiveStreamCount(), "ActiveStreamCount must be 0 after CloseContext")
	assert.Equal(t, 0, r.Len(), "Router.Len must be 0 after CloseContext")
	assert.Equal(t, int64(0), liveWriters.Load(), "liveWriters must be 0 after CloseContext")
	assert.Equal(t, int64(0), liveStreams.Load(), "liveStreams must be 0 after CloseContext")
	assert.Equal(t, totalWritersCreated.Load(), totalWritersClosed.Load(),
		"every created writer must be closed exactly once")
	assert.Equal(t, totalStreamsOpened.Load(), totalStreamsClosed.Load(),
		"every opened stream must be closed exactly once")
	assert.False(t, closedWhileIn.Load(), "no writer or stream may close while Append is in flight")

	keyMu.Lock()
	assert.LessOrEqual(t, maxLivePerKey, 1, "at most one live writer per destination key at any time")
	assert.Empty(t, livePerKey, "no destination keys may remain live after CloseContext")
	keyMu.Unlock()
}

func newBenchmarkRouter(maxDestinations, poolSize, maxRequestBytes, maxInflightReqs int, descDesc func() WriterOptions) *Router {
	base := descDesc()
	base.MaxRequestBytes = maxRequestBytes
	base.MaxInflightRequests = maxInflightReqs
	base.MaxInflightBytes = 64 * 1024 * 1024
	base.StreamPoolSize = poolSize
	return NewRouter(context.Background(), nil, RouterOptions{
		Base:            base,
		MaxDestinations: maxDestinations,
		IdleTTL:         15 * time.Minute,
		NewWriter: func(wCtx context.Context, _ *managedwriter.Client, opts WriterOptions) routedWriter {
			w := NewWriter(wCtx, nil, opts)
			w.factory = func(context.Context, ...managedwriter.WriterOption) (stream, error) {
				return writerBenchSyncStream{}, nil
			}
			return w
		},
	})
}

// BenchmarkDynamicRoutingAppend measures Router.Append throughput and
// allocations across resident tenant cardinalities (1, 16, 64 within
// MaxDestinations=64) and an oversubscribed churn workload (128 > 64) that
// continuously exercises LRU eviction and writer replacement.
func BenchmarkDynamicRoutingAppend(b *testing.B) {
	const (
		maxDestinations = 64
		poolSize        = 2
	)
	desc := benchmarkSpansDescriptor(b)
	rows := makeBenchSerializedRows(4, 512)
	ctx := context.Background()

	for _, tenantCount := range []int{1, 16, 64, 128} {
		b.Run(fmt.Sprintf("tenants=%d", tenantCount), func(b *testing.B) {
			keys := make([]DestinationKey, tenantCount)
			for i := range tenantCount {
				keys[i] = DestinationKey{
					Project: fmt.Sprintf("bench-tenant-%03d", i),
					Dataset: "otel",
					Table:   "otel_spans",
				}
			}

			r := newBenchmarkRouter(maxDestinations, poolSize, 64*1024, 8, func() WriterOptions {
				return WriterOptions{
					Signal:     "spans",
					Descriptor: desc,
					TraceID:    "bq-otel-bench",
				}
			})
			b.Cleanup(func() { _ = r.Close() })

			// Pre-warm resident pools so steady-state hit overhead is isolated;
			// oversubscribed pools (128 > 64) warm the initial 64 slots so the
			// timed loop immediately exercises steady-state LRU eviction.
			warmCount := min(tenantCount, maxDestinations)
			for i := range warmCount {
				out := r.Append(ctx, keys[i], rows)
				if out.Err != nil || out.AcknowledgedRows != len(rows) {
					b.Fatalf("warm-up Append(%s) = %+v", keys[i].TableID(), out)
				}
			}

			b.ReportAllocs()
			b.ResetTimer()
			for i := range b.N {
				out := r.Append(ctx, keys[i%tenantCount], rows)
				if out.Err != nil || out.AcknowledgedRows != len(rows) {
					b.StopTimer()
					b.Fatalf("Append outcome = %+v, want %d acked rows and nil err", out, len(rows))
				}
			}
			b.StopTimer()

			if got := r.ActiveStreamCount(); got > maxDestinations*poolSize {
				b.Fatalf("ActiveStreamCount() = %d, want <= %d", got, maxDestinations*poolSize)
			}
			if err := r.Close(); err != nil {
				b.Fatalf("Router.Close(): %v", err)
			}
		})
	}
}
