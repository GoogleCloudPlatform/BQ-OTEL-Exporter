// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigquery

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"cloud.google.com/go/bigquery/storage/managedwriter"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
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
		server.Stop()
		<-served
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
	t.Cleanup(func() { _ = w.Close() })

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

		time.Sleep(s.hold)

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
		server.Stop()
		<-served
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
	t.Cleanup(func() { _ = w.Close() })

	row1000 := make([]byte, 1000)
	row1000[0] = 0x0a
	row1000[1] = 0xe4
	row1000[2] = 0x07

	var wg sync.WaitGroup
	errs := make(chan error, 2)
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
	wg.Wait()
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
	t.Cleanup(func() { _ = wTight.Close() })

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
		c.mu.Unlock()
		close(c.done)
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
		server.Stop()
		<-served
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
	lifetimeCtx, cancelLifetime := context.WithCancel(context.Background())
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
		cancelLifetime()
		_ = conn.Close()
	})

	var appendWG sync.WaitGroup
	t.Cleanup(appendWG.Wait)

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
		_ = w.Close()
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
				t.Fatalf("timed out after %v waiting for %s inflight=%d (got %d)", timeout, name, want, inflight)
			case <-ticker.C:
			}
		}
	}
	waitForOutcome := func(name string, done <-chan AppendOutcome, timeout time.Duration) AppendOutcome {
		t.Helper()
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case out := <-done:
			return out
		case <-timer.C:
			t.Fatalf("timed out after %v waiting for %s append outcome", timeout, name)
			return AppendOutcome{}
		}
	}

	backend.holdSecond.Store(true)
	backend.stallFirst.Store(true)

	// Put healthy sibling slot 1 in flight on the server first so it is
	// guaranteed to be open and actively waiting when slot 0 times out.
	ctx1, cancel1 := context.WithTimeout(context.Background(), 10*time.Second)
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
	parent0, cancelParent0 := context.WithTimeout(context.Background(), 5*time.Second)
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
	out0 := waitForOutcome("slot 0", done0, 5*time.Second)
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
	select {
	case out1 := <-done1:
		holdTimer.Stop()
		t.Fatalf("slot 1 completed while held on server after slot 0 retired: %+v", out1)
	case <-holdTimer.C:
	}
	releaseSecondOnce()

	out1 := waitForOutcome("slot 1", done1, 5*time.Second)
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
		server.Stop()
		<-served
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
	t.Cleanup(func() { _ = w.Close() })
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
	for range 4 {
		racerWG.Add(1)
		go func() {
			defer racerWG.Done()
			select {
			case <-racerCtx.Done():
				return
			case <-time.After(30 * time.Millisecond):
			}
			for {
				if racerCtx.Err() != nil {
					return
				}
				attemptCtx, cancelAttempt := context.WithTimeout(racerCtx, 250*time.Millisecond)
				_ = w.Append(attemptCtx, [][]byte{{0x0a, 0x01, 'r'}})
				cancelAttempt()
				time.Sleep(time.Millisecond)
			}
		}()
	}

	timedOut := appendWithin(w, 50*time.Millisecond, [][]byte{row1000})
	if !errors.Is(timedOut.Err, context.DeadlineExceeded) {
		cancelRacers()
		racerWG.Wait()
		t.Fatalf("timed-out append = %+v, want context.DeadlineExceeded", timedOut)
	}

	// Let the racers hammer replacement creation for a few milliseconds after
	// retirement completes, then cancel them and verify clean recovery.
	time.Sleep(10 * time.Millisecond)
	cancelRacers()
	racerWG.Wait()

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
