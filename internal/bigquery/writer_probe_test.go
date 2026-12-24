// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigquery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"cloud.google.com/go/bigquery/storage/managedwriter"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/descriptorpb"
)

func TestWriterStreamPoolRecoversAfterMultiplexedByteBudgetTimeout(t *testing.T) {
	lis := bufconn.Listen(1 << 20)
	backend := &storageWriteFake{mode: fakeAck}
	server := grpc.NewServer()
	storagepb.RegisterBigQueryWriteServer(server, backend)
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = server.Serve(lis)
	}()
	t.Cleanup(func() {
		stopServerBounded(t, server, served)
	})

	client := newMultiplexedClientUnderTest(t, lis, 100, 1500)
	w := NewWriter(context.Background(), client, WriterOptions{
		Project: "p", Dataset: "d", Table: "t",
		Descriptor:          testRowDescriptor(),
		MaxRequestBytes:     1200,
		MaxInflightRequests: 100,
		MaxInflightBytes:    1500,
		StreamPoolSize:      2,
		TraceID:             "writer-test",
	})
	t.Cleanup(func() { closeManagedWriterBounded(t, w) })

	// Warm both slots so both ManagedStreams attach to the same multiConn.
	for i := range 2 {
		out := appendWithin(w, time.Second, [][]byte{{0x0a, 0x01, byte('a' + i)}})
		if out.Err != nil || out.AcknowledgedRows != 1 {
			t.Fatalf("warmup append %d = %+v, want 1 acknowledged row", i, out)
		}
	}

	row1000 := make([]byte, 1000)
	row1000[0] = 0x0a
	row1000[1] = 0xe4
	row1000[2] = 0x07

	backend.setMode(fakeNoACK)
	timedOut := appendWithin(w, 120*time.Millisecond, [][]byte{row1000})
	if !errors.Is(timedOut.Err, context.DeadlineExceeded) {
		t.Fatalf("timed-out append = %+v, want context.DeadlineExceeded", timedOut)
	}

	backend.setMode(fakeAck)
	for i := range 4 {
		out := appendWithin(w, time.Second, [][]byte{row1000})
		if out.Err != nil || out.AcknowledgedRows != 1 {
			t.Fatalf("retry append %d after multiplexed timeout = %+v, want 1 acknowledged row and nil error", i, out)
		}
	}

	w.mu.Lock()
	inflight := w.inflightBytes
	w.mu.Unlock()
	if inflight != 0 {
		t.Fatalf("writer inflightBytes after recovery = %d, want 0", inflight)
	}
}

type wireByteTrackingServer struct {
	storagepb.UnimplementedBigQueryWriteServer

	hold      time.Duration
	curBytes  atomic.Int64
	peakBytes atomic.Int64
	curReqs   atomic.Int64
	peakReqs  atomic.Int64
}

func (s *wireByteTrackingServer) GetWriteStream(
	_ context.Context, req *storagepb.GetWriteStreamRequest,
) (*storagepb.WriteStream, error) {
	return &storagepb.WriteStream{Name: req.GetName(), Location: "us"}, nil
}

func (s *wireByteTrackingServer) AppendRows(srv storagepb.BigQueryWrite_AppendRowsServer) error {
	for {
		req, err := srv.Recv()
		if err != nil {
			return nil
		}
		wireSize := int64(proto.Size(req))
		cb := s.curBytes.Add(wireSize)
		for {
			old := s.peakBytes.Load()
			if cb <= old || s.peakBytes.CompareAndSwap(old, cb) {
				break
			}
		}
		cr := s.curReqs.Add(1)
		for {
			old := s.peakReqs.Load()
			if cr <= old || s.peakReqs.CompareAndSwap(old, cr) {
				break
			}
		}

		holdTimer := time.NewTimer(s.hold)
		select {
		case <-holdTimer.C:
		case <-srv.Context().Done():
			holdTimer.Stop()
			s.curBytes.Add(-wireSize)
			s.curReqs.Add(-1)
			return nil
		}

		s.curBytes.Add(-wireSize)
		s.curReqs.Add(-1)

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

func TestWriterStreamPoolActualServerWireBytesStayWithinCap(t *testing.T) {
	lis := bufconn.Listen(1 << 20)
	backend := &wireByteTrackingServer{hold: 50 * time.Millisecond}
	server := grpc.NewServer()
	storagepb.RegisterBigQueryWriteServer(server, backend)
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = server.Serve(lis)
	}()
	t.Cleanup(func() {
		stopServerBounded(t, server, served)
	})

	conn, err := grpc.NewClient("passthrough:///wire-byte-cap",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	lifetimeCtx, cancelLifetime := context.WithCancel(context.Background())
	t.Cleanup(cancelLifetime)
	client, err := managedwriter.NewClient(lifetimeCtx, "p",
		option.WithGRPCConn(conn),
		option.WithoutAuthentication(),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = client.Close()
	})

	longFieldDesc := &descriptorpb.DescriptorProto{
		Name: proto.String("Row"),
		Field: []*descriptorpb.FieldDescriptorProto{{
			Name:   proto.String(strings.Repeat("x", 300)),
			Number: proto.Int32(1),
			Type:   descriptorpb.FieldDescriptorProto_TYPE_BYTES.Enum(),
			Label:  descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
		}},
	}

	w := NewWriter(lifetimeCtx, client, WriterOptions{
		Project: "p", Dataset: "d", Table: "t",
		Descriptor:          longFieldDesc,
		MaxRequestBytes:     1500,
		MaxInflightRequests: 8,
		MaxInflightBytes:    2400,
		StreamPoolSize:      2,
		TraceID:             "writer-test",
	})
	var wg sync.WaitGroup
	wgStarted := false
	wgDone := false
	t.Cleanup(func() {
		if wgStarted && !wgDone {
			drainProbeWaitGroup(t, &wg, 5*time.Second, "wire-byte cap concurrent appends")
		}
	})
	t.Cleanup(func() { closeManagedWriterBounded(t, w) })

	row1000 := make([]byte, 1000)
	row1000[0] = 0x0a
	row1000[1] = 0xe4
	row1000[2] = 0x07

	errs := make(chan error, 2)
	wgStarted = true
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out := appendWithin(w, 2*time.Second, [][]byte{row1000})
			if out.Err != nil || out.AcknowledgedRows != 1 {
				errs <- fmt.Errorf("Append outcome = %+v, want 1 acknowledged row", out)
			}
		}()
	}
	awaitProbeWaitGroup(t, &wg, 5*time.Second, "wire-byte cap concurrent appends")
	wgDone = true
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	if got := backend.peakBytes.Load(); got > 2400 {
		t.Fatalf("peak unacknowledged server wire bytes = %d, exceeded MaxInflightBytes 2400", got)
	}
	if got := backend.peakReqs.Load(); got != 1 {
		t.Fatalf("peak concurrent unacknowledged requests = %d, want 1", got)
	}

	// Also verify unclipped exclusive flight when one sub-request's conservative
	// wire reservation exceeds MaxInflightBytes.
	wTight := NewWriter(lifetimeCtx, client, WriterOptions{
		Project: "p", Dataset: "d", Table: "t",
		Descriptor:          longFieldDesc,
		MaxRequestBytes:     1500,
		MaxInflightRequests: 8,
		MaxInflightBytes:    1200,
		StreamPoolSize:      2,
		TraceID:             "writer-test",
	})
	t.Cleanup(func() { closeManagedWriterBounded(t, wTight) })

	out := appendWithin(wTight, 2*time.Second, [][]byte{row1000})
	if out.Err != nil || out.AcknowledgedRows != 1 {
		t.Fatalf("exclusive-flight append = %+v, want 1 acknowledged row", out)
	}
	wTight.mu.Lock()
	inflight := wTight.inflightBytes
	wTight.mu.Unlock()
	if inflight != 0 {
		t.Fatalf("wTight inflightBytes after exclusive flight = %d, want 0", inflight)
	}
}

// triggeredDeadlineContext wraps a parent context so a test can fire
// context.DeadlineExceeded only after an RPC has provably reached the server,
// avoiding scheduler-dependent races where a short wall-clock timeout expires
// before stream setup or dispatch completes.
type triggeredDeadlineContext struct {
	context.Context
	done chan struct{}
	once sync.Once
	mu   sync.Mutex
	err  error
}

func newTriggeredDeadlineContext(parent context.Context) (ctx context.Context, expire, cancel func()) {
	c := &triggeredDeadlineContext{
		Context: parent,
		done:    make(chan struct{}),
	}
	if err := parent.Err(); err != nil {
		c.finish(err)
		return c, func() {}, func() {}
	}
	stop := context.AfterFunc(parent, func() {
		c.finish(parent.Err())
	})
	expire = func() {
		stop()
		c.finish(context.DeadlineExceeded)
	}
	cancel = func() {
		stop()
		c.finish(context.Canceled)
	}
	return c, expire, cancel
}

func (c *triggeredDeadlineContext) finish(err error) {
	c.once.Do(func() {
		c.mu.Lock()
		c.err = err
		// Close done before releasing mu so any concurrent Err() caller that
		// observes a non-nil error is guaranteed to observe Done() already closed.
		close(c.done)
		c.mu.Unlock()
	})
}

func (c *triggeredDeadlineContext) Done() <-chan struct{} {
	return c.done
}

func (c *triggeredDeadlineContext) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

func resetProbeTimer(timer *time.Timer, d time.Duration) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(d)
}

func waitForProbePolls(iter int, polls *atomic.Int64, wantPolls int64, failCh <-chan string, timer *time.Timer, timeout time.Duration) error {
	got := polls.Load()
	if got >= wantPolls {
		return nil
	}
	resetProbeTimer(timer, timeout)
	defer timer.Stop()
	for ; got < wantPolls; got = polls.Load() {
		select {
		case msg := <-failCh:
			return errors.New(msg)
		default:
		}
		select {
		case msg := <-failCh:
			return errors.New(msg)
		case <-timer.C:
			if got = polls.Load(); got >= wantPolls {
				return nil
			}
			return fmt.Errorf(
				"iter %d: timed out after %v waiting for readers to poll context: got %d, want >= %d",
				iter, timeout, got, wantPolls,
			)
		default:
		}
		runtime.Gosched()
	}
	return nil
}

func TestWaitForProbePolls(t *testing.T) {
	t.Run("timeout", func(t *testing.T) {
		timer := time.NewTimer(time.Second)
		timer.Stop()
		defer timer.Stop()

		var polls atomic.Int64
		polls.Store(1)
		failCh := make(chan string, 1)

		errCh := make(chan error, 1)
		go func() {
			errCh <- waitForProbePolls(7, &polls, 3, failCh, timer, 10*time.Millisecond)
		}()

		err := awaitWriterValueTimeout(t, errCh, 5*time.Second, "waitForProbePolls(iter=7, polls=1, wantPolls=3, timeout=10ms)")
		if err == nil {
			t.Fatal("waitForProbePolls(iter=7, polls=1, wantPolls=3, timeout=10ms) = nil, want timeout error")
		}
		got := err.Error()
		for _, wantSubstr := range []string{"iter 7:", "timed out", "got 1", "want >= 3"} {
			if !strings.Contains(got, wantSubstr) {
				t.Errorf("waitForProbePolls(iter=7, polls=1, wantPolls=3, timeout=10ms) error = %q, want substring %q", got, wantSubstr)
			}
		}
	})

	t.Run("reader_failure_precedes_timeout", func(t *testing.T) {
		timer := time.NewTimer(time.Second)
		timer.Stop()
		defer timer.Stop()

		var polls atomic.Int64
		failCh := make(chan string, 1)

		for i := range 200 {
			wantMsg := fmt.Sprintf("iter %d: synthetic reader failure", i)
			failCh <- wantMsg
			err := waitForProbePolls(i, &polls, 1, failCh, timer, 0)
			if err == nil || err.Error() != wantMsg {
				t.Fatalf("round %d: waitForProbePolls(iter=%d, polls=0, wantPolls=1, timeout=0) = %v, want %q", i, i, err, wantMsg)
			}
		}
	})

	t.Run("already_ready", func(t *testing.T) {
		timer := time.NewTimer(time.Second)
		timer.Stop()
		defer timer.Stop()

		var polls atomic.Int64
		polls.Store(3)
		failCh := make(chan string, 1)

		if err := waitForProbePolls(10, &polls, 3, failCh, timer, time.Second); err != nil {
			t.Fatalf("waitForProbePolls(iter=10, polls=3, wantPolls=3, timeout=1s) = %v, want nil", err)
		}
	})

	t.Run("stops_timer_on_early_return", func(t *testing.T) {
		timer := time.NewTimer(time.Second)
		timer.Stop()
		defer timer.Stop()

		var polls atomic.Int64
		polls.Store(1)
		failCh := make(chan string, 1)
		const wantMsg = "iter 11: early reader failure"
		failCh <- wantMsg

		err := waitForProbePolls(11, &polls, 3, failCh, timer, time.Second)
		if err == nil || err.Error() != wantMsg {
			t.Fatalf("waitForProbePolls(iter=11, polls=1, wantPolls=3, timeout=1s) = %v, want %q", err, wantMsg)
		}
		if timer.Stop() {
			t.Errorf("timer.Stop() after waitForProbePolls(iter=11, polls=1, wantPolls=3, timeout=1s) early return = true, want false")
		}
	})
}

func TestTriggeredDeadlineContextContract(t *testing.T) {
	t.Run("done closed before err visible", func(t *testing.T) {
		readers := min(4, runtime.GOMAXPROCS(0)-1)
		if readers < 1 {
			t.Skip("needs GOMAXPROCS >= 2 to race Err() against Done()")
		}

		type probeBox struct {
			iter  int
			ctx   context.Context
			polls atomic.Int64
		}

		const iterations = 4000

		var (
			current atomic.Pointer[probeBox]
			stopped atomic.Bool
			failCh  = make(chan string, 1)
			wg      sync.WaitGroup
		)
		reportFailure := func(msg string) {
			select {
			case failCh <- msg:
			default:
			}
		}

		for range readers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for !stopped.Load() {
					b := current.Load()
					if b == nil {
						runtime.Gosched()
						continue
					}
					b.polls.Add(1)
					if err := b.ctx.Err(); err != nil {
						select {
						case <-b.ctx.Done():
						default:
							reportFailure(fmt.Sprintf("iter %d: Err()=%v returned while Done() was still open", b.iter, err))
							return
						}
					}
					select {
					case <-b.ctx.Done():
						if err := b.ctx.Err(); err == nil {
							reportFailure(fmt.Sprintf("iter %d: Done() closed while Err() returned nil", b.iter))
							return
						}
					default:
					}
				}
			}()
		}

		readersStopped := false
		defer func() {
			stopped.Store(true)
			if !readersStopped {
				drainProbeWaitGroup(t, &wg, 5*time.Second, "triggeredDeadlineContext readers")
			}
		}()

		timer := time.NewTimer(2 * time.Second)
		timer.Stop()
		defer timer.Stop()

		for i := range iterations {
			select {
			case msg := <-failCh:
				t.Fatal(msg)
			default:
			}

			parent, cancelParent := context.WithCancel(t.Context())
			ctx, expire, cancel := newTriggeredDeadlineContext(parent)
			b := &probeBox{iter: i, ctx: ctx}
			current.Store(b)

			if err := waitForProbePolls(i, &b.polls, int64(readers), failCh, timer, 2*time.Second); err != nil {
				cancel()
				cancelParent()
				t.Fatal(err)
			}

			switch i % 3 {
			case 0:
				expire()
			case 1:
				cancel()
			case 2:
				cancelParent()
				resetProbeTimer(timer, 2*time.Second)
				select {
				case <-ctx.Done():
				case <-timer.C:
					cancel()
					t.Fatalf("iter %d: parent cancellation did not propagate to derived context", i)
				}
				if !errors.Is(ctx.Err(), context.Canceled) {
					cancel()
					t.Fatalf("iter %d: Err() after parent cancel = %v, want context.Canceled", i, ctx.Err())
				}
			}
			cancel()
			cancelParent()
		}

		stopped.Store(true)
		awaitProbeWaitGroup(t, &wg, 5*time.Second, "triggeredDeadlineContext readers")
		readersStopped = true

		select {
		case msg := <-failCh:
			t.Fatal(msg)
		default:
		}
	})

	t.Run("already canceled parent", func(t *testing.T) {
		for i := range 100 {
			parent, cancelParent := context.WithCancel(context.Background())
			cancelParent()

			ctx, expire, cancel := newTriggeredDeadlineContext(parent)
			select {
			case <-ctx.Done():
			default:
				cancel()
				t.Fatalf("iter %d: Done() is still open when parent was already canceled", i)
			}
			if !errors.Is(ctx.Err(), context.Canceled) {
				cancel()
				t.Fatalf("iter %d: Err() = %v, want context.Canceled", i, ctx.Err())
			}

			expire()
			if !errors.Is(ctx.Err(), context.Canceled) {
				cancel()
				t.Fatalf("iter %d: Err() after expire() = %v, want context.Canceled", i, ctx.Err())
			}
			cancel()
		}
	})

	t.Run("live parent cancellation propagates", func(t *testing.T) {
		parent, cancelParent := context.WithCancel(context.Background())
		ctx, _, cancel := newTriggeredDeadlineContext(parent)
		defer cancel()
		defer cancelParent()

		cancelParent()
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		select {
		case <-ctx.Done():
		case <-timer.C:
			t.Fatal("Done() did not close after parent was canceled")
		}
		if !errors.Is(ctx.Err(), context.Canceled) {
			t.Fatalf("Err() = %v, want context.Canceled", ctx.Err())
		}
	})
}

type perStreamStallServer struct {
	storagepb.UnimplementedBigQueryWriteServer

	streamOpens atomic.Int32
	stallFirst  atomic.Bool
	holdSecond  atomic.Bool
	firstSeen   chan struct{}
	firstOnce   sync.Once
	secondSeen  chan struct{}
	secondOnce  sync.Once
	allowSecond chan struct{}
}

func (s *perStreamStallServer) GetWriteStream(
	_ context.Context, req *storagepb.GetWriteStreamRequest,
) (*storagepb.WriteStream, error) {
	return &storagepb.WriteStream{Name: req.GetName(), Location: "us"}, nil
}

func (s *perStreamStallServer) AppendRows(srv storagepb.BigQueryWrite_AppendRowsServer) error {
	streamNum := s.streamOpens.Add(1)
	for {
		_, err := srv.Recv()
		if err != nil {
			return nil
		}
		if streamNum == 1 && s.stallFirst.Load() {
			s.firstOnce.Do(func() { close(s.firstSeen) })
			<-srv.Context().Done()
			return nil
		}
		if streamNum == 2 && s.holdSecond.Load() {
			s.secondOnce.Do(func() { close(s.secondSeen) })
			select {
			case <-s.allowSecond:
			case <-srv.Context().Done():
				return nil
			}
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

func TestWriterStreamPoolRealSimplexClientTimeoutDoesNotRetireHealthySibling(t *testing.T) {
	lis := bufconn.Listen(1 << 20)
	backend := &perStreamStallServer{
		firstSeen:   make(chan struct{}),
		secondSeen:  make(chan struct{}),
		allowSecond: make(chan struct{}),
	}
	releaseSecondOnce := sync.OnceFunc(func() { close(backend.allowSecond) })
	server := grpc.NewServer()
	storagepb.RegisterBigQueryWriteServer(server, backend)
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = server.Serve(lis)
	}()
	t.Cleanup(func() {
		releaseSecondOnce()
		stopServerBounded(t, server, served)
	})

	conn, err := grpc.NewClient("passthrough:///simplex-sibling-isolation",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	lifetimeCtx, cancelLifetime := context.WithCancel(context.Background())
	t.Cleanup(cancelLifetime)
	// Construct a non-multiplexed managedwriter.Client (matching the exporter's
	// stream_pool_size > 1 configuration).
	client, err := managedwriter.NewClient(lifetimeCtx, "p",
		option.WithGRPCConn(conn),
		option.WithoutAuthentication(),
	)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = client.Close()
	})

	var appendWG sync.WaitGroup
	t.Cleanup(func() {
		releaseSecondOnce()
		drainProbeWaitGroup(t, &appendWG, 5*time.Second, "simplex append goroutines")
	})

	obs := &fakeObserver{}
	w := NewWriter(lifetimeCtx, client, WriterOptions{
		Project: "p", Dataset: "d", Table: "t",
		Descriptor:          testRowDescriptor(),
		MaxRequestBytes:     1200,
		MaxInflightRequests: 8,
		MaxInflightBytes:    4096,
		StreamPoolSize:      2,
		TraceID:             "writer-test",
		Observer:            obs,
	})
	t.Cleanup(func() {
		releaseSecondOnce()
		closeManagedWriterBounded(t, w)
	})
	if w.multiplexed {
		t.Fatal("w.multiplexed = true on non-multiplexed managedwriter.Client, want false")
	}

	row := []byte{0x0a, 0x01, 'a'}

	// Warm both slots so cold dial, GetWriteStream, and initial AppendRows
	// stream setup are complete before timing out slot 0.
	for i := range 2 {
		w.nextSlot.Store(uint64(i))
		out := appendWithin(w, 5*time.Second, [][]byte{row})
		if out.Err != nil || out.AcknowledgedRows != 1 {
			t.Fatalf("warmup slot %d append = %+v, want 1 acknowledged row", i, out)
		}
	}
	if got := backend.streamOpens.Load(); got != 2 {
		t.Fatalf("warmup streamOpens = %d, want 2 (one simplex stream per slot)", got)
	}

	waitForSignal := func(name string, seen <-chan struct{}, done <-chan AppendOutcome, timeout time.Duration) {
		t.Helper()
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case <-seen:
		case out := <-done:
			t.Fatalf("%s append finished before reaching server: %+v", name, out)
		case <-timer.C:
			t.Fatalf("timed out after %v waiting for %s append to reach server", timeout, name)
		}
	}
	waitForInflight := func(name string, want int64, done <-chan AppendOutcome, timeout time.Duration) {
		t.Helper()
		deadline := time.NewTimer(timeout)
		defer deadline.Stop()
		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()
		for {
			if inflight, _, _, _, _ := obs.snapshot(); inflight == want {
				return
			}
			select {
			case out := <-done:
				t.Fatalf("%s append finished while waiting for inflight=%d: %+v", name, want, out)
			case <-deadline.C:
				inflight, _, _, _, _ := obs.snapshot()
				if inflight == want {
					return
				}
				t.Fatalf("timed out after %v waiting for %s inflight=%d (got %d)", timeout, name, want, inflight)
			case <-ticker.C:
			}
		}
	}

	backend.holdSecond.Store(true)
	backend.stallFirst.Store(true)

	// Put healthy sibling slot 1 in flight on the server first so it is
	// guaranteed to be open and actively waiting when slot 0 times out.
	// Keep the backstop comfortably above the worst-case sum of both slot
	// setups, slot 0 outcome drain, the hold window, and slot 1 drain (~20s).
	ctx1, cancel1 := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel1()
	w.nextSlot.Store(1)
	done1 := make(chan AppendOutcome, 1)
	appendWG.Add(1)
	go func() {
		defer appendWG.Done()
		done1 <- w.Append(ctx1, [][]byte{row})
	}()
	waitForSignal("slot 1", backend.secondSeen, done1, 3*time.Second)
	waitForInflight("slot 1", 1, done1, 2*time.Second)

	// Send slot 0 and wait until its AppendRows request reaches the stalled
	// server and is tracked in flight before firing its client deadline.
	// Keep parent0 well above the pre-expire waitForSignal (3s) +
	// waitForInflight (2s) budget so a slow runner surfaces the specific wait
	// timeout instead of a premature backstop cancellation.
	parent0, cancelParent0 := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancelParent0()
	ctx0, expire0, cancel0 := newTriggeredDeadlineContext(parent0)
	defer cancel0()
	w.nextSlot.Store(0)
	done0 := make(chan AppendOutcome, 1)
	appendWG.Add(1)
	go func() {
		defer appendWG.Done()
		done0 <- w.Append(ctx0, [][]byte{row})
	}()
	waitForSignal("slot 0", backend.firstSeen, done0, 3*time.Second)
	waitForInflight("slot 0", 2, done0, 2*time.Second)

	expire0()
	out0 := awaitWriterValueTimeout(t, done0, 5*time.Second, "slot 0 append outcome")
	if !errors.Is(out0.Err, context.DeadlineExceeded) {
		t.Fatalf("slot 0 timed-out append = %+v, want context.DeadlineExceeded", out0)
	}
	if out0.Verdict.Label != LabelUncertainAck {
		t.Fatalf("slot 0 timed-out verdict = %+v, want %s", out0.Verdict, LabelUncertainAck)
	}
	if _, _, _, timeouts, retirements := obs.snapshot(); timeouts != 1 || retirements != 1 {
		t.Fatalf("after slot 0 timeout: timeouts=%d retirements=%d, want 1 and 1", timeouts, retirements)
	}

	// Keep slot 1's request in flight for another 20ms after slot 0 retired,
	// then let the server acknowledge it. Slot 1 must not have been retired.
	holdTimer := time.NewTimer(20 * time.Millisecond)
	defer holdTimer.Stop()
	select {
	case out1 := <-done1:
		t.Fatalf("slot 1 completed while held on server after slot 0 retired: %+v", out1)
	case <-holdTimer.C:
	}
	releaseSecondOnce()

	out1 := awaitWriterValueTimeout(t, done1, 5*time.Second, "slot 1 append outcome")
	if out1.Err != nil || out1.AcknowledgedRows != 1 {
		t.Fatalf("slot 1 healthy sibling outcome = %+v, want 1 acknowledged row and nil error", out1)
	}
	if _, _, _, timeouts, retirements := obs.snapshot(); timeouts != 1 || retirements != 1 {
		t.Fatalf("stream timeouts=%d retirements=%d, want 1 and 1 (only slot 0)", timeouts, retirements)
	}
	if got := backend.streamOpens.Load(); got != 2 {
		t.Fatalf("streamOpens = %d, want 2 (healthy sibling must stay on its original stream)", got)
	}
}

// TestRouterStreamPoolRealSimplexClientTimeoutDoesNotRetireHealthySibling proves
// that on a routed destination with write.stream_pool_size=2 (simplex), an ack
// timeout on slot 0 retires only slot 0's stream without interrupting any
// transport: a healthy sibling append on slot 1 still acknowledges on its
// original stream, the destination stays resident in Router, and a follow-up
// append on slot 0 opens a clean replacement stream on the managedwriter.Client
// slot 0 already owns.
func TestRouterStreamPoolRealSimplexClientTimeoutDoesNotRetireHealthySibling(t *testing.T) {
	lis := bufconn.Listen(1 << 20)
	backend := &perStreamStallServer{
		firstSeen:   make(chan struct{}),
		secondSeen:  make(chan struct{}),
		allowSecond: make(chan struct{}),
	}
	releaseSecondOnce := sync.OnceFunc(func() { close(backend.allowSecond) })
	server := grpc.NewServer()
	storagepb.RegisterBigQueryWriteServer(server, backend)
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = server.Serve(lis)
	}()
	t.Cleanup(func() {
		releaseSecondOnce()
		stopServerBounded(t, server, served)
	})

	var (
		clientCalls atomic.Int32
		connsMu     sync.Mutex
		conns       []*grpc.ClientConn
	)
	t.Cleanup(func() {
		connsMu.Lock()
		defer connsMu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})

	obs := &fakeObserver{}
	dest := DestinationKey{Project: "p", Dataset: "d", Table: "t"}
	r := NewRouter(context.Background(), nil, RouterOptions{
		Base: WriterOptions{
			Signal:              "spans",
			Descriptor:          testRowDescriptor(),
			MaxRequestBytes:     1200,
			MaxInflightRequests: 8,
			MaxInflightBytes:    4096,
			StreamPoolSize:      2,
			TraceID:             "router-sibling-test",
			Observer:            obs,
		},
		MaxDestinations: 4,
		IdleTTL:         10 * time.Minute,
		NewClient: func(ctx context.Context, d DestinationKey) (*managedwriter.Client, error) {
			clientCalls.Add(1)
			conn, err := grpc.NewClient("passthrough:///router-simplex-sibling-isolation",
				grpc.WithContextDialer(func(dialCtx context.Context, _ string) (net.Conn, error) {
					return lis.DialContext(dialCtx)
				}),
				grpc.WithTransportCredentials(insecure.NewCredentials()),
			)
			if err != nil {
				return nil, err
			}
			connsMu.Lock()
			conns = append(conns, conn)
			connsMu.Unlock()
			return managedwriter.NewClient(ctx, d.Project,
				option.WithGRPCConn(conn),
				option.WithoutAuthentication(),
			)
		},
	})
	var appendWG sync.WaitGroup
	t.Cleanup(func() {
		releaseSecondOnce()
		drainProbeWaitGroup(t, &appendWG, 5*time.Second, "routed simplex append goroutines")
	})
	t.Cleanup(func() {
		releaseSecondOnce()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		if err := r.CloseContext(shutCtx); err != nil {
			t.Errorf("router CloseContext() = %v", err)
		}
	})

	row := []byte{0x0a, 0x01, 'a'}

	// Warm slot 0 via Router.Append so the destination entry and client are created.
	warmCtx0, warmCancel0 := context.WithTimeout(context.Background(), 5*time.Second)
	defer warmCancel0()
	outWarm0 := r.Append(warmCtx0, dest, [][]byte{row})
	if outWarm0.Err != nil || outWarm0.AcknowledgedRows != 1 {
		t.Fatalf("warmup slot 0 append = %+v, want 1 acknowledged row", outWarm0)
	}

	r.mu.Lock()
	entry := r.entries[dest]
	r.mu.Unlock()
	if entry == nil {
		t.Fatal("expected resident router entry after warmup")
	}
	w, ok := entry.writer.(*Writer)
	if !ok {
		t.Fatalf("entry.writer = %T, want *Writer", entry.writer)
	}
	if w.multiplexed {
		t.Fatal("w.multiplexed = true on non-multiplexed routed client, want false")
	}

	// Warm slot 1 so both simplex streams are open before testing timeout isolation.
	w.nextSlot.Store(1)
	warmCtx1, warmCancel1 := context.WithTimeout(context.Background(), 5*time.Second)
	defer warmCancel1()
	outWarm1 := r.Append(warmCtx1, dest, [][]byte{row})
	if outWarm1.Err != nil || outWarm1.AcknowledgedRows != 1 {
		t.Fatalf("warmup slot 1 append = %+v, want 1 acknowledged row", outWarm1)
	}
	if got := backend.streamOpens.Load(); got != 2 {
		t.Fatalf("warmup streamOpens = %d, want 2 (one simplex stream per slot)", got)
	}
	if got := clientCalls.Load(); got != 2 {
		t.Fatalf("warmup clientCalls = %d, want 2 (one client per slot)", got)
	}

	waitForSignal := func(name string, seen <-chan struct{}, done <-chan AppendOutcome, timeout time.Duration) {
		t.Helper()
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case <-seen:
		case out := <-done:
			t.Fatalf("%s append finished before reaching server: %+v", name, out)
		case <-timer.C:
			t.Fatalf("timed out after %v waiting for %s append to reach server", timeout, name)
		}
	}
	waitForInflight := func(name string, want int64, done <-chan AppendOutcome, timeout time.Duration) {
		t.Helper()
		deadline := time.NewTimer(timeout)
		defer deadline.Stop()
		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()
		for {
			if inflight, _, _, _, _ := obs.snapshot(); inflight == want {
				return
			}
			select {
			case out := <-done:
				t.Fatalf("%s append finished while waiting for inflight=%d: %+v", name, want, out)
			case <-deadline.C:
				inflight, _, _, _, _ := obs.snapshot()
				if inflight == want {
					return
				}
				t.Fatalf("timed out after %v waiting for %s inflight=%d (got %d)", timeout, name, want, inflight)
			case <-ticker.C:
			}
		}
	}

	backend.holdSecond.Store(true)
	backend.stallFirst.Store(true)

	// Start healthy sibling append on slot 1 first and wait until it is active on the server.
	ctx1, cancel1 := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel1()
	w.nextSlot.Store(1)
	done1 := make(chan AppendOutcome, 1)
	appendWG.Add(1)
	go func() {
		defer appendWG.Done()
		done1 <- r.Append(ctx1, dest, [][]byte{row})
	}()
	waitForSignal("slot 1", backend.secondSeen, done1, 3*time.Second)
	waitForInflight("slot 1", 1, done1, 2*time.Second)

	// Start slot 0 append, wait until it reaches the stalled server, then fire its deadline.
	parent0, cancelParent0 := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancelParent0()
	ctx0, expire0, cancel0 := newTriggeredDeadlineContext(parent0)
	defer cancel0()
	w.nextSlot.Store(0)
	done0 := make(chan AppendOutcome, 1)
	appendWG.Add(1)
	go func() {
		defer appendWG.Done()
		done0 <- r.Append(ctx0, dest, [][]byte{row})
	}()
	waitForSignal("slot 0", backend.firstSeen, done0, 3*time.Second)
	waitForInflight("slot 0", 2, done0, 2*time.Second)

	expire0()
	out0 := awaitWriterValueTimeout(t, done0, 5*time.Second, "slot 0 append outcome")
	if !errors.Is(out0.Err, context.DeadlineExceeded) {
		t.Fatalf("slot 0 timed-out append = %+v, want context.DeadlineExceeded", out0)
	}
	if out0.Verdict.Label != LabelUncertainAck {
		t.Fatalf("slot 0 timed-out verdict = %+v, want %s", out0.Verdict, LabelUncertainAck)
	}
	if _, _, _, timeouts, retirements := obs.snapshot(); timeouts != 1 || retirements != 1 {
		t.Fatalf("after slot 0 timeout: timeouts=%d retirements=%d, want 1 and 1", timeouts, retirements)
	}

	// Verify the destination remains resident in Router (NOT interrupted/evicted).
	r.mu.Lock()
	curEntry := r.entries[dest]
	r.mu.Unlock()
	if curEntry != entry {
		t.Fatalf("router entry was evicted/replaced on single-slot ack timeout: got %p, want %p", curEntry, entry)
	}
	if entry.clientCtx.Err() != nil {
		t.Fatalf("entry.clientCtx canceled unexpectedly on non-stalled single-slot timeout: %v", entry.clientCtx.Err())
	}

	// Keep slot 1 held past the interrupt grace window to confirm the retirement
	// timer was stopped and slot 1 was never torn down.
	holdTimer := time.NewTimer(stalledRetireInterruptGrace + 100*time.Millisecond)
	defer holdTimer.Stop()
	select {
	case out1 := <-done1:
		t.Fatalf("slot 1 completed while held on server after slot 0 retired: %+v", out1)
	case <-holdTimer.C:
	}
	releaseSecondOnce()

	out1 := awaitWriterValueTimeout(t, done1, 5*time.Second, "slot 1 append outcome")
	if out1.Err != nil || out1.AcknowledgedRows != 1 {
		t.Fatalf("slot 1 healthy sibling outcome = %+v, want 1 acknowledged row and nil error", out1)
	}
	if _, _, _, timeouts, retirements := obs.snapshot(); timeouts != 1 || retirements != 1 {
		t.Fatalf("stream timeouts=%d retirements=%d, want 1 and 1 (only slot 0)", timeouts, retirements)
	}
	if got := backend.streamOpens.Load(); got != 2 {
		t.Fatalf("streamOpens = %d, want 2 (healthy sibling must stay on its original stream)", got)
	}

	// Follow-up append on retired slot 0 must open a clean replacement stream on
	// the SAME resident Router entry and managedwriter.Client.
	backend.stallFirst.Store(false)
	w.nextSlot.Store(0)
	followCtx, followCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer followCancel()
	outFollow := r.Append(followCtx, dest, [][]byte{row})
	if outFollow.Err != nil || outFollow.AcknowledgedRows != 1 {
		t.Fatalf("follow-up slot 0 append = %+v, want 1 acknowledged row", outFollow)
	}
	if got := backend.streamOpens.Load(); got != 3 {
		t.Fatalf("after slot 0 recovery streamOpens = %d, want 3", got)
	}
	if got := clientCalls.Load(); got != 2 {
		t.Fatalf("after slot 0 recovery clientCalls = %d, want 2 (slot 0 keeps its client)", got)
	}
}

func TestWriterStreamPoolMultiplexRetirementWithConcurrentReplacement(t *testing.T) {
	lis := bufconn.Listen(1 << 20)
	backend := &storageWriteFake{mode: fakeAck}
	server := grpc.NewServer()
	storagepb.RegisterBigQueryWriteServer(server, backend)
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = server.Serve(lis)
	}()
	t.Cleanup(func() {
		stopServerBounded(t, server, served)
	})

	client := newMultiplexedClientUnderTest(t, lis, 100, 1500)
	w := NewWriter(context.Background(), client, WriterOptions{
		Project: "p", Dataset: "d", Table: "t",
		Descriptor:          testRowDescriptor(),
		MaxRequestBytes:     1200,
		MaxInflightRequests: 100,
		MaxInflightBytes:    1500,
		StreamPoolSize:      2,
		TraceID:             "writer-test",
	})
	t.Cleanup(func() { closeManagedWriterBounded(t, w) })
	if !w.multiplexed {
		t.Fatal("w.multiplexed = false on multiplexed managedwriter.Client, want true")
	}

	// Warm both slots on the shared multiConn.
	for i := range 2 {
		out := appendWithin(w, time.Second, [][]byte{{0x0a, 0x01, byte('a' + i)}})
		if out.Err != nil || out.AcknowledgedRows != 1 {
			t.Fatalf("warmup append %d = %+v, want 1 acknowledged row", i, out)
		}
	}

	row1000 := make([]byte, 1000)
	row1000[0] = 0x0a
	row1000[1] = 0xe4
	row1000[2] = 0x07

	backend.setMode(fakeNoACK)

	// Start the append that will time out on the shared multiConn while
	// concurrently scheduling overlapping appends that race retireStream to open
	// replacement streams across the detach window.
	racerCtx, cancelRacers := context.WithCancel(context.Background())
	var racerWG sync.WaitGroup
	racersStopped := false
	for range 4 {
		racerWG.Add(1)
		go func() {
			defer racerWG.Done()
			delay := time.NewTimer(30 * time.Millisecond)
			select {
			case <-racerCtx.Done():
				delay.Stop()
				return
			case <-delay.C:
			}
			tick := time.NewTicker(time.Millisecond)
			defer tick.Stop()
			for {
				if racerCtx.Err() != nil {
					return
				}
				attemptCtx, cancelAttempt := context.WithTimeout(racerCtx, 250*time.Millisecond)
				_ = w.Append(attemptCtx, [][]byte{{0x0a, 0x01, 'r'}})
				cancelAttempt()
				select {
				case <-racerCtx.Done():
					return
				case <-tick.C:
				}
			}
		}()
	}
	defer func() {
		cancelRacers()
		if !racersStopped {
			drainProbeWaitGroup(t, &racerWG, 5*time.Second, "concurrent replacement racers")
		}
	}()

	timedOut := appendWithin(w, 50*time.Millisecond, [][]byte{row1000})
	if !errors.Is(timedOut.Err, context.DeadlineExceeded) {
		t.Fatalf("timed-out append = %+v, want context.DeadlineExceeded", timedOut)
	}

	// Let the racers hammer replacement creation for a few milliseconds after
	// retirement completes, then cancel them and verify clean recovery.
	time.Sleep(10 * time.Millisecond)
	cancelRacers()
	awaitProbeWaitGroup(t, &racerWG, 5*time.Second, "concurrent replacement racers")
	racersStopped = true

	backend.setMode(fakeAck)
	for i := range 4 {
		out := appendWithin(w, time.Second, [][]byte{row1000})
		if out.Err != nil || out.AcknowledgedRows != 1 {
			t.Fatalf("recovery append %d = %+v, want 1 acknowledged row and nil error", i, out)
		}
	}

	w.mu.Lock()
	inflight := w.inflightBytes
	slots := w.ensureSlotsLocked()
	w.mu.Unlock()
	if inflight != 0 {
		t.Fatalf("inflightBytes after concurrent replacement retirement = %d, want 0", inflight)
	}
	for i, s := range slots {
		s.mu.Lock()
		var unresolved int
		if s.ms != nil {
			unresolved = s.ms.unresolved
		}
		s.mu.Unlock()
		if unresolved != 0 {
			t.Fatalf("slot %d unresolved = %d, want 0", i, unresolved)
		}
	}
}

type stalledSendCreditProbeServer struct {
	storagepb.UnimplementedBigQueryWriteServer

	stall        atomic.Bool
	stallOnce    sync.Once
	stallEntered chan struct{}
	releaseStall chan struct{}
}

func (s *stalledSendCreditProbeServer) GetWriteStream(_ context.Context, req *storagepb.GetWriteStreamRequest) (*storagepb.WriteStream, error) {
	return &storagepb.WriteStream{Name: req.GetName(), Location: "us"}, nil
}

func (s *stalledSendCreditProbeServer) AppendRows(stream storagepb.BigQueryWrite_AppendRowsServer) error {
	for {
		if s.stall.Load() {
			s.stallOnce.Do(func() { close(s.stallEntered) })
			select {
			case <-s.releaseStall:
				return nil
			case <-stream.Context().Done():
				return stream.Context().Err()
			}
		}
		if _, err := stream.Recv(); err != nil {
			return err
		}
		if s.stall.Load() {
			s.stallOnce.Do(func() { close(s.stallEntered) })
			select {
			case <-s.releaseStall:
				return nil
			case <-stream.Context().Done():
				return stream.Context().Err()
			}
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

// Regression test for static-mode writers (OnTransportInterrupt == nil): when
// one caller times out on a send-credit-stalled stream and enters
// ManagedStream.Close (holding ms.mu while waiting for co.mu), a concurrent
// caller already inside AppendRows on the same stream must still return at its
// own context deadline rather than waking on a pre-Close ms.ctx cancellation
// and hanging indefinitely on ms.mu.Lock().
func TestStaticWriterStalledCloseDoesNotHangConcurrentAppendCaller(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	backend := &stalledSendCreditProbeServer{
		stallEntered: make(chan struct{}),
		releaseStall: make(chan struct{}),
	}
	server := grpc.NewServer(
		grpc.InitialWindowSize(64*1024),
		grpc.InitialConnWindowSize(64*1024),
		grpc.ReadBufferSize(4*1024),
	)
	storagepb.RegisterBigQueryWriteServer(server, backend)
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = server.Serve(lis)
	}()

	clientCtx, clientCancel := context.WithCancel(context.Background())
	conn, err := grpc.NewClient("passthrough:///static-stalled-close",
		grpc.WithContextDialer(func(dialCtx context.Context, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(dialCtx, "tcp", lis.Addr().String())
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		clientCancel()
		stopServerBounded(t, server, served)
		_ = lis.Close()
		t.Fatalf("grpc.NewClient: %v", err)
	}
	client, err := managedwriter.NewClient(clientCtx, "p",
		option.WithGRPCConn(conn),
		option.WithoutAuthentication(),
	)
	if err != nil {
		clientCancel()
		_ = conn.Close()
		stopServerBounded(t, server, served)
		_ = lis.Close()
		t.Fatalf("managedwriter.NewClient: %v", err)
	}

	w := NewWriter(context.Background(), client, WriterOptions{
		Project:             "p",
		Dataset:             "d",
		Table:               "t",
		Signal:              "spans",
		Descriptor:          testRowDescriptor(),
		MaxRequestBytes:     64 * 1024,
		MaxInflightRequests: 16,
		MaxInflightBytes:    4 << 20,
		StreamPoolSize:      1,
		TraceID:             "static-stalled-close-test",
	})

	releaseOnce := sync.OnceFunc(func() { close(backend.releaseStall) })
	dDone := make(chan AppendOutcome, 1)
	eDone := make(chan AppendOutcome, 1)
	dStarted := false
	eStarted := false
	eDrained := false

	t.Cleanup(func() {
		// Cancel the client context first to unwind co.mu / openWithRetry so
		// D's blocked Close and Writer.CloseContext finish without leaking.
		clientCancel()
		releaseOnce()
		if dStarted {
			drainOutcomeBounded(t, dDone, "stalled caller D")
		}
		if eStarted && !eDrained {
			drainOutcomeBounded(t, eDone, "concurrent caller E")
		}
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		_ = w.CloseContext(shutCtx)
		_ = client.Close()
		_ = conn.Close()
		stopServerBounded(t, server, served)
		_ = lis.Close()
	})

	// Warm slot 0 so D and E share the same live ManagedStream.
	warmRow := []byte{0x0a, 0x01, 'a'}
	warmCtx, warmCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer warmCancel()
	if out := w.Append(warmCtx, [][]byte{warmRow}); out.Err != nil || out.AcknowledgedRows != 1 {
		t.Fatalf("warmup append = %+v, want 1 acked row", out)
	}

	// Arm server stall and send ~720 KiB from D across 12 sub-requests to
	// exhaust HTTP/2 flow-control credit and pin co.mu in lockingAppend.
	backend.stall.Store(true)
	heavyRow := make([]byte, 60*1024)
	heavyRow[0] = 0x0a
	heavyRow[1] = 0x01
	heavyRow[2] = 'b'
	heavyRows := make([][]byte, 12)
	for i := range heavyRows {
		heavyRows[i] = heavyRow
	}

	dStarted = true
	go func() {
		dCtx, dCancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer dCancel()
		dDone <- w.Append(dCtx, heavyRows)
	}()

	awaitProbeSignalTimeout(t, backend.stallEntered, 3*time.Second, "stalled server handler to be entered")

	// Start concurrent caller E on the same stream with a 500ms deadline while
	// D is exhausting send credit and about to enter stalled Close at 200ms.
	eStarted = true
	go func() {
		eCtx, eCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer eCancel()
		eDone <- w.Append(eCtx, [][]byte{warmRow})
	}()

	outE := awaitWriterValueTimeout(t, eDone, 2*time.Second, "concurrent caller E while retiring caller D was stalled in ManagedStream.Close")
	eDrained = true
	if !errors.Is(outE.Err, context.DeadlineExceeded) {
		t.Fatalf("concurrent caller E err = %v (verdict=%+v), want context.DeadlineExceeded", outE.Err, outE.Verdict)
	}
	if outE.Verdict.Class != Uncertain {
		t.Fatalf("concurrent caller E verdict = %+v, want Uncertain", outE.Verdict)
	}
}

// blockedSendServer scripts the two streams of a two-slot destination. It
// answers nothing until ackFirst or ackSecond is closed for that stream, and
// once stallFirst is set it stops reading the first stream after one more
// request, so the client runs out of send credit on it. Later streams are
// answered at once.
type blockedSendServer struct {
	storagepb.UnimplementedBigQueryWriteServer

	streamOpens atomic.Int32
	hold        atomic.Bool
	stallFirst  atomic.Bool
	ackFirst    chan struct{}
	ackSecond   chan struct{}
}

func (s *blockedSendServer) GetWriteStream(
	_ context.Context, req *storagepb.GetWriteStreamRequest,
) (*storagepb.WriteStream, error) {
	return &storagepb.WriteStream{Name: req.GetName(), Location: "us"}, nil
}

func (s *blockedSendServer) AppendRows(srv storagepb.BigQueryWrite_AppendRowsServer) error {
	streamNum := s.streamOpens.Add(1)
	gate := s.ackFirst
	if streamNum == 2 {
		gate = s.ackSecond
	}
	for {
		if _, err := srv.Recv(); err != nil {
			return nil
		}
		if streamNum == 1 && s.stallFirst.Load() {
			<-srv.Context().Done()
			return nil
		}
		if streamNum <= 2 && s.hold.Load() {
			select {
			case <-gate:
			case <-srv.Context().Done():
				return nil
			}
		}
		if err := srv.Send(&storagepb.AppendRowsResponse{
			Response: &storagepb.AppendRowsResponse_AppendResult_{
				AppendResult: &storagepb.AppendRowsResponse_AppendResult{},
			},
		}); err != nil {
			return nil
		}
	}
}

// sendCountingStream reports every send that starts on an AppendRows stream.
type sendCountingStream struct {
	grpc.ClientStream
	onSend func()
}

func (s sendCountingStream) SendMsg(m any) error {
	s.onSend()
	return s.ClientStream.SendMsg(m)
}

// A send that has run out of HTTP/2 credit holds the managedwriter connection
// lock its stream's Close needs, so retiring that slot has to break the
// transport under it. Only that slot's transport may break: the destination
// stays resident, and requests in flight on the other slot are acknowledged on
// their original stream.
func TestRouterBlockedSendOnOneSlotKeepsHealthySibling(t *testing.T) {
	const (
		slots  = 2
		window = 4
	)
	lis := bufconn.Listen(1 << 20)
	backend := &blockedSendServer{
		ackFirst:  make(chan struct{}),
		ackSecond: make(chan struct{}),
	}
	releaseFirst := sync.OnceFunc(func() { close(backend.ackFirst) })
	releaseSecond := sync.OnceFunc(func() { close(backend.ackSecond) })
	server := grpc.NewServer(
		grpc.InitialWindowSize(64*1024),
		grpc.InitialConnWindowSize(64*1024),
	)
	storagepb.RegisterBigQueryWriteServer(server, backend)
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = server.Serve(lis)
	}()
	t.Cleanup(func() {
		releaseFirst()
		releaseSecond()
		stopServerBounded(t, server, served)
	})

	var (
		clientStreams atomic.Int32
		heavySends    atomic.Int32
		sendBlocked   = make(chan struct{})

		connsMu  sync.Mutex
		conns    []*grpc.ClientConn
		maxConns int
	)
	// The server reads the first heavy request and then stops. The second
	// overruns the 64 KiB window and the transport's 64 KiB write quota, so
	// the third cannot be sent until the server reads again, which it never
	// does.
	countSends := func(
		ctx context.Context, desc *grpc.StreamDesc, cc *grpc.ClientConn, method string,
		streamer grpc.Streamer, opts ...grpc.CallOption,
	) (grpc.ClientStream, error) {
		cs, err := streamer(ctx, desc, cc, method, opts...)
		if err != nil || clientStreams.Add(1) != 1 {
			return cs, err
		}
		return sendCountingStream{ClientStream: cs, onSend: func() {
			if backend.stallFirst.Load() && heavySends.Add(1) == 3 {
				close(sendBlocked)
			}
		}}, nil
	}

	obs := &fakeObserver{}
	dest := DestinationKey{Project: "p", Dataset: "d", Table: "t"}
	r := NewRouter(context.Background(), nil, RouterOptions{
		Base: WriterOptions{
			Signal:              "spans",
			Descriptor:          testRowDescriptor(),
			MaxRequestBytes:     300 * 1024,
			MaxInflightRequests: window,
			MaxInflightBytes:    8 << 20,
			StreamPoolSize:      slots,
			TraceID:             "router-blocked-send-test",
			Observer:            obs,
		},
		MaxDestinations: 4,
		IdleTTL:         10 * time.Minute,
		NewClient: func(ctx context.Context, d DestinationKey) (*managedwriter.Client, error) {
			conn, err := grpc.NewClient("passthrough:///router-blocked-send",
				grpc.WithContextDialer(func(dialCtx context.Context, _ string) (net.Conn, error) {
					return lis.DialContext(dialCtx)
				}),
				grpc.WithTransportCredentials(insecure.NewCredentials()),
				grpc.WithStreamInterceptor(countSends),
			)
			if err != nil {
				return nil, err
			}
			connsMu.Lock()
			conns = append(conns, conn)
			live := 0
			for _, c := range conns {
				if c.GetState() != connectivity.Shutdown {
					live++
				}
			}
			maxConns = max(maxConns, live)
			connsMu.Unlock()
			return managedwriter.NewClient(ctx, d.Project,
				option.WithGRPCConn(conn),
				option.WithoutAuthentication(),
			)
		},
	})
	t.Cleanup(func() {
		releaseFirst()
		releaseSecond()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		if err := r.CloseContext(shutCtx); err != nil {
			t.Errorf("router CloseContext() = %v", err)
		}
		connsMu.Lock()
		defer connsMu.Unlock()
		for i, c := range conns {
			if state := c.GetState(); state != connectivity.Shutdown {
				t.Errorf("connection %d is %v after the router closed, want SHUTDOWN", i, state)
				_ = c.Close()
			}
		}
	})

	testCtx, testCancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(testCancel)
	waitInflight := func(want int64) {
		t.Helper()
		timer := time.NewTimer(10 * time.Second)
		defer timer.Stop()
		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()
		for {
			got, _, _, _, _ := obs.snapshot()
			if got == want {
				return
			}
			select {
			case <-timer.C:
				got, _, _, _, _ = obs.snapshot()
				if got == want {
					return
				}
				t.Fatalf("timed out waiting for %d requests in flight, have %d", want, got)
			case <-ticker.C:
			}
		}
	}
	row := []byte{0x0a, 0x01, 'a'}

	// Open slot 0's stream first, then slot 1's.
	if out := r.Append(testCtx, dest, [][]byte{row}); out.Err != nil {
		t.Fatalf("slot 0 warmup = %+v", out)
	}
	r.mu.Lock()
	entry := r.entries[dest]
	r.mu.Unlock()
	w := entry.writer.(*Writer)
	w.nextSlot.Store(1)
	if out := r.Append(testCtx, dest, [][]byte{row}); out.Err != nil {
		t.Fatalf("slot 1 warmup = %+v", out)
	}
	if got := backend.streamOpens.Load(); got != slots {
		t.Fatalf("streams opened during warmup = %d, want %d", got, slots)
	}

	// Fill both dispatch windows, then answer slot 0 only. Slot 1 is left with a
	// full window of unanswered requests, so the next batch goes to slot 0 alone.
	backend.hold.Store(true)
	var appendWG sync.WaitGroup
	t.Cleanup(func() {
		releaseFirst()
		releaseSecond()
		// If the interrupt under test never fires, an append stays stuck behind
		// the blocked send, and only breaking the transport frees it.
		returned := make(chan struct{})
		go func() {
			defer close(returned)
			appendWG.Wait()
		}()
		timer := time.NewTimer(5 * time.Second)
		defer timer.Stop()
		select {
		case <-returned:
			return
		case <-timer.C:
			t.Error("appends still running at cleanup; breaking their transport")
		}
		testCancel()
		server.Stop()
		resetProbeTimer(timer, 5*time.Second)
		select {
		case <-returned:
		case <-timer.C:
			t.Error("appends still running after their transport was broken")
		}
	})
	small := make(chan AppendOutcome, slots*window)
	defer releaseFirst()
	defer releaseSecond()
	for i := range slots * window {
		appendWG.Add(1)
		go func() {
			defer appendWG.Done()
			small <- r.Append(testCtx, dest, [][]byte{row})
		}()
		waitInflight(int64(i + 1))
	}
	for i, s := range w.slots {
		if got := s.pending.Load(); got != window {
			t.Fatalf("slot %d pending = %d, want a full window of %d", i, got, window)
		}
	}
	releaseFirst()
	for range window {
		if out := awaitWriterValueTimeout(t, small, 10*time.Second, "slot 0's acknowledgements"); out.Err != nil || out.AcknowledgedRows != 1 {
			t.Fatalf("slot 0 small append = %+v, want 1 acknowledged row", out)
		}
	}
	waitInflight(window)

	backend.stallFirst.Store(true)
	heavyRow := make([]byte, 256*1024)
	copy(heavyRow, []byte{0x0a, 0xfc, 0xff, 0x0f}) // field 1, 262140 bytes
	heavy := [][]byte{heavyRow, heavyRow, heavyRow, heavyRow}
	ctx0, expire0, cancel0 := newTriggeredDeadlineContext(testCtx)
	defer cancel0()
	done0 := make(chan AppendOutcome, 1)
	appendWG.Add(1)
	go func() {
		defer appendWG.Done()
		done0 <- r.Append(ctx0, dest, heavy)
	}()
	awaitProbeSignalTimeout(t, sendBlocked, 10*time.Second, "slot 0 to run out of send credit")
	expire0()

	out0 := awaitWriterValueTimeout(t, done0, 10*time.Second, "retiring slot 0 to escape its blocked send")
	if !errors.Is(out0.Err, context.DeadlineExceeded) || out0.Verdict.Label != LabelUncertainAck {
		t.Fatalf("slot 0 blocked append = %+v, want an uncertain context.DeadlineExceeded", out0)
	}

	r.mu.Lock()
	current := r.entries[dest]
	r.mu.Unlock()
	if current != entry {
		t.Error("retiring slot 0 detached the destination from the router")
	}
	if err := entry.clientCtx.Err(); err != nil {
		t.Errorf("retiring slot 0 canceled the destination's context: %v", err)
	}
	select {
	case out := <-small:
		t.Fatalf("slot 1 append ended before the server answered it: %+v", out)
	default:
	}
	releaseSecond()
	for range window {
		out := awaitWriterValueTimeout(t, small, 10*time.Second, "slot 1's acknowledgements")
		if out.Err != nil || out.AcknowledgedRows != 1 {
			t.Fatalf("slot 1 append = %+v, want 1 acknowledged row", out)
		}
	}
	if _, _, _, _, retirements := obs.snapshot(); retirements != 1 {
		t.Errorf("retirements = %d, want 1 (slot 0's stream only)", retirements)
	}

	// Wait for any background trackResult drainers from slot 0's expired batch
	// to release slot 0's pending count so selectSlot deterministically chooses
	// slot 0 on i == 0 rather than preferring idle slot 1.
	drainTimer := time.NewTimer(10 * time.Second)
	defer drainTimer.Stop()
	drainTicker := time.NewTicker(time.Millisecond)
	defer drainTicker.Stop()
drainLoop:
	for {
		inflight, unresolved, _, _, _ := obs.snapshot()
		if inflight == 0 && unresolved == 0 && w.slots[0].pending.Load() == 0 && w.slots[1].pending.Load() == 0 {
			break
		}
		select {
		case <-drainTimer.C:
			inflight, unresolved, _, _, _ = obs.snapshot()
			p0, p1 := w.slots[0].pending.Load(), w.slots[1].pending.Load()
			if inflight == 0 && unresolved == 0 && p0 == 0 && p1 == 0 {
				break drainLoop
			}
			t.Fatalf("timed out waiting for slot drain before recovery: inflight=%d unresolved=%d slot0.pending=%d slot1.pending=%d",
				inflight, unresolved, p0, p1)
		case <-drainTicker.C:
		}
	}

	// Slot 0 reopens on a fresh connection, slot 1 keeps its stream, and the
	// destination never holds more connections than it has slots.
	for i := range uint64(slots) {
		w.nextSlot.Store(i)
		if out := r.Append(testCtx, dest, [][]byte{row}); out.Err != nil || out.AcknowledgedRows != 1 {
			t.Fatalf("slot %d append after recovery = %+v, want 1 acknowledged row", i, out)
		}
	}
	if got := backend.streamOpens.Load(); got != slots+1 {
		t.Errorf("streams opened = %d, want %d (only slot 0 reopened)", got, slots+1)
	}
	connsMu.Lock()
	defer connsMu.Unlock()
	if len(conns) != slots+1 || maxConns > slots {
		t.Errorf("connections dialed=%d, at most %d at once; want %d dialed and at most %d at once",
			len(conns), maxConns, slots+1, slots)
	}
}

// newSlotClientRouter returns a Router over a two-slot destination whose clients
// come from dial, which is given the call number, starting at 1.
func newSlotClientRouter(
	t *testing.T, backend storagepb.BigQueryWriteServer, dial func(call int32) error,
) (*Router, *atomic.Int32) {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	server := grpc.NewServer()
	storagepb.RegisterBigQueryWriteServer(server, backend)
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = server.Serve(lis)
	}()
	t.Cleanup(func() {
		stopServerBounded(t, server, served)
	})
	calls := new(atomic.Int32)
	r := NewRouter(context.Background(), nil, RouterOptions{
		Base: WriterOptions{
			Signal:              "spans",
			Descriptor:          testRowDescriptor(),
			MaxRequestBytes:     1200,
			MaxInflightRequests: 8,
			MaxInflightBytes:    4096,
			StreamPoolSize:      2,
			TraceID:             "router-slot-client-test",
		},
		MaxDestinations: 1,
		NewClient: func(ctx context.Context, d DestinationKey) (*managedwriter.Client, error) {
			if err := dial(calls.Add(1)); err != nil {
				return nil, err
			}
			conn, err := grpc.NewClient("passthrough:///router-slot-client",
				grpc.WithContextDialer(func(dialCtx context.Context, _ string) (net.Conn, error) {
					return lis.DialContext(dialCtx)
				}),
				grpc.WithTransportCredentials(insecure.NewCredentials()),
			)
			if err != nil {
				return nil, err
			}
			return managedwriter.NewClient(ctx, d.Project,
				option.WithGRPCConn(conn),
				option.WithoutAuthentication(),
			)
		},
	})
	t.Cleanup(func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		if err := r.CloseContext(shutCtx); err != nil {
			t.Errorf("router CloseContext() = %v", err)
		}
	})
	return r, calls
}

// A slot whose client cannot be dialed fails like a destination whose first
// client cannot: an unrecognized error is retryable. Classified as an append
// error it would be permanent, and the batch dropped.
func TestRouterSlotClientDialFailureIsRetryable(t *testing.T) {
	r, calls := newSlotClientRouter(t, &storageWriteFake{mode: fakeAck}, func(call int32) error {
		if call == 2 {
			return errors.New("novel dial failure")
		}
		return nil
	})
	dest := DestinationKey{Project: "p", Dataset: "d", Table: "t"}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	row := [][]byte{{0x0a, 0x01, 'a'}}

	if out := r.Append(ctx, dest, row); out.Err != nil {
		t.Fatalf("slot 0 append = %+v, want acknowledged", out)
	}
	r.mu.Lock()
	w := r.entries[dest].writer.(*Writer)
	r.mu.Unlock()

	w.nextSlot.Store(1)
	out := r.Append(ctx, dest, row)
	if want := (Verdict{Class: Retryable, Owner: OwnerExporterHelper, Label: LabelUnknown}); out.Err == nil || out.Verdict != want {
		t.Fatalf("append on a slot whose dial failed = %+v, want verdict %+v", out, want)
	}
	w.nextSlot.Store(1)
	if out := r.Append(ctx, dest, row); out.Err != nil || out.AcknowledgedRows != 1 {
		t.Fatalf("append after the dial recovered = %+v, want 1 acknowledged row", out)
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("client dials = %d, want 3 (slot 0, slot 1's failure, slot 1)", got)
	}
}

// The grace timer can fire just as a slow Close returns. By then the slot's next
// stream may be running on the same client, so a late interrupt must do nothing.
func TestSlotTransportLateInterruptIsIgnored(t *testing.T) {
	r, calls := newSlotClientRouter(t, &storageWriteFake{mode: fakeAck}, func(int32) error { return nil })
	dest := DestinationKey{Project: "p", Dataset: "d", Table: "t"}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	row := [][]byte{{0x0a, 0x01, 'a'}}

	if out := r.Append(ctx, dest, row); out.Err != nil {
		t.Fatalf("append = %+v, want acknowledged", out)
	}
	r.mu.Lock()
	w := r.entries[dest].writer.(*Writer)
	r.mu.Unlock()
	slot := w.slots[0]
	slot.mu.Lock()
	gen, transport := slot.ms, slot.transport
	slot.mu.Unlock()

	// Retire the stream as an append would, keeping hold of its close.
	slot.mu.Lock()
	slot.ms = nil
	slot.beginTransportCloseLocked(gen)
	closing := slot.closing
	w.startGenerationTeardownLocked(gen)
	slot.releaseGenerationSlotLocked(gen)
	slot.mu.Unlock()
	if err := w.closeGeneration(gen); err != nil {
		t.Fatalf("closeGeneration() = %v", err)
	}
	w.completeGenerationTeardown(gen)

	w.nextSlot.Store(0)
	if out := r.Append(ctx, dest, row); out.Err != nil {
		t.Fatalf("append on the replacement stream = %+v, want acknowledged", out)
	}
	slot.interruptTransport(transport, closing)
	slot.mu.Lock()
	kept := slot.transport == transport
	slot.mu.Unlock()
	if !kept {
		t.Fatal("a late interrupt took the client away from the replacement stream")
	}
	w.nextSlot.Store(0)
	if out := r.Append(ctx, dest, row); out.Err != nil || out.AcknowledgedRows != 1 {
		t.Fatalf("append after a late interrupt = %+v, want 1 acknowledged row", out)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("client dials = %d, want 1", got)
	}
}

// awaitProbeSignalTimeout waits for ch to deliver a signal or close within
// timeout, failing the test if the timer expires.
func awaitProbeSignalTimeout(t *testing.T, ch <-chan struct{}, timeout time.Duration, what string) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		t.Fatalf("timed out after %v waiting for %s", timeout, what)
	}
}

// awaitProbeWaitGroup waits for wg to reach zero within timeout, failing the
// test if the timer expires.
func awaitProbeWaitGroup(t *testing.T, wg *sync.WaitGroup, timeout time.Duration, what string) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		wg.Wait()
	}()
	awaitProbeSignalTimeout(t, done, timeout, what)
}

// drainProbeWaitGroup waits up to timeout for wg to reach zero during cleanup
// and reports a timeout via t.Errorf so subsequent teardown steps still run.
// Intentionally omits t.Helper so a timeout reported from t.Cleanup or defer
// attributes to this helper instead of testing/runtime frames.
func drainProbeWaitGroup(t *testing.T, wg *sync.WaitGroup, timeout time.Duration, what string) {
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
		t.Errorf("timed out after %v waiting for %s during cleanup", timeout, what)
	}
}

// closeManagedWriterBounded closes w with a 5-second context bound during test
// cleanup, reporting a deadline expiry via t.Errorf without failing on normal
// teardown errors from intentionally wedged test backends. Intentionally omits
// t.Helper so a timeout reported from t.Cleanup attributes to this helper
// instead of testing/runtime frames.
func closeManagedWriterBounded(t *testing.T, w *Writer) {
	closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := w.CloseContext(closeCtx); errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("CloseContext() timed out after 5s during cleanup: %v", err)
	}
}

// stopServerBounded stops server and waits up to 5 seconds for its Serve loop
// to close served, reporting a timeout via t.Errorf so remaining cleanup still
// runs. Intentionally omits t.Helper so a timeout reported from t.Cleanup or
// defer attributes to this helper instead of testing/runtime frames.
func stopServerBounded(t *testing.T, server *grpc.Server, served <-chan struct{}) {
	server.Stop()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-served:
	case <-timer.C:
		t.Errorf("timed out waiting for gRPC server Serve loop to exit")
	}
}

// drainOutcomeBounded waits up to 5 seconds for an asynchronous append outcome
// during cleanup and reports a timeout via t.Errorf so subsequent teardown
// steps still run. Intentionally omits t.Helper so a timeout reported from
// t.Cleanup attributes to this helper instead of testing/runtime frames.
func drainOutcomeBounded(t *testing.T, ch <-chan AppendOutcome, what string) {
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		t.Errorf("timed out waiting for %s during cleanup", what)
	}
}
