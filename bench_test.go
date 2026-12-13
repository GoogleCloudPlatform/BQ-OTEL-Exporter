// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/config/configoptional"
	"go.opentelemetry.io/collector/exporter"
	"go.opentelemetry.io/collector/exporter/exporterhelper"
	"go.opentelemetry.io/collector/exporter/exportertest"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.uber.org/goleak"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

const benchBatchSize = 100

// benchWriteServer is a minimal in-process BigQuery Storage Write API gRPC
// server that acknowledges AppendRows requests and counts rows in O(1) memory
// so high-iteration benchmarks never accumulate unbounded row slices.
type benchWriteServer struct {
	storagepb.UnimplementedBigQueryWriteServer
	lis         net.Listener
	srv         *grpc.Server
	rows        atomic.Int64
	openStreams atomic.Int64
	// done is closed when the Serve goroutine returns.
	done chan struct{}
}

// newBenchWriteServer starts a benchWriteServer on a loopback port and
// registers its close as a cleanup, so the server stops even when the caller
// fails partway through setup. Cleanups run last-in, first-out: register an
// exporter's Shutdown after this call, so the exporter ends its AppendRows
// stream before GracefulStop waits for open RPCs to finish.
func newBenchWriteServer(tb testing.TB) *benchWriteServer {
	tb.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatalf("net.Listen: %v", err)
	}
	s := &benchWriteServer{
		lis:  lis,
		srv:  grpc.NewServer(),
		done: make(chan struct{}),
	}
	storagepb.RegisterBigQueryWriteServer(s.srv, s)
	go func() {
		defer close(s.done)
		_ = s.srv.Serve(lis)
	}()
	tb.Cleanup(s.close)
	return s
}

func (s *benchWriteServer) addr() string {
	return s.lis.Addr().String()
}

// close stops the server and waits for the Serve goroutine to return.
func (s *benchWriteServer) close() {
	s.srv.GracefulStop()
	<-s.done
	_ = s.lis.Close()
}

func (s *benchWriteServer) GetWriteStream(
	_ context.Context, req *storagepb.GetWriteStreamRequest,
) (*storagepb.WriteStream, error) {
	return &storagepb.WriteStream{
		Name:     req.GetName(),
		Type:     storagepb.WriteStream_COMMITTED,
		Location: "US",
	}, nil
}

func (s *benchWriteServer) AppendRows(stream storagepb.BigQueryWrite_AppendRowsServer) error {
	s.openStreams.Add(1)
	defer s.openStreams.Add(-1)

	ack := &storagepb.AppendRowsResponse{
		Response: &storagepb.AppendRowsResponse_AppendResult_{
			AppendResult: &storagepb.AppendRowsResponse_AppendResult{},
		},
	}
	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		s.rows.Add(int64(len(req.GetProtoRows().GetRows().GetSerializedRows())))
		if err := stream.Send(ack); err != nil {
			return err
		}
	}
}

func newBenchConfig(tb testing.TB, addr string) *Config {
	tb.Helper()
	cfg := NewFactory().CreateDefaultConfig().(*Config)
	cfg.Project = "bench-project"
	cfg.Dataset = "otel_bench"
	cfg.Endpoint.URL = addr
	cfg.Endpoint.Insecure = true
	cfg.Endpoint.WithoutAuthentication = true
	cfg.QueueSettings = configoptional.None[exporterhelper.QueueBatchConfig]()
	cfg.BackOffConfig.Enabled = false
	cfg.TimeoutSettings.Timeout = 10 * time.Second
	if err := cfg.Validate(); err != nil {
		tb.Fatalf("cfg.Validate: %v", err)
	}
	return cfg
}

// startBenchExporter starts a benchWriteServer and an exporter built by create,
// registering cleanups so the exporter shuts down and closes its AppendRows
// stream before GracefulStop waits on the server.
func startBenchExporter[E component.Component](
	ctx context.Context,
	tb testing.TB,
	create func(exporter.Factory, context.Context, exporter.Settings, component.Config) (E, error),
) (*benchWriteServer, E) {
	tb.Helper()
	srv := newBenchWriteServer(tb)
	factory := NewFactory()
	cfg := newBenchConfig(tb, srv.addr())
	exp, err := create(factory, ctx, exportertest.NewNopSettings(factory.Type()), cfg)
	if err != nil {
		tb.Fatalf("create exporter: %v", err)
	}
	if err := exp.Start(ctx, componenttest.NewNopHost()); err != nil {
		tb.Fatalf("Start: %v", err)
	}
	// Runs before the server cleanup registered by newBenchWriteServer.
	tb.Cleanup(func() {
		if err := exp.Shutdown(ctx); err != nil {
			tb.Errorf("Shutdown: %v", err)
		}
	})
	return srv, exp
}

func buildBenchTraces(n int) ptrace.Traces {
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "bench-service")
	rs.Resource().Attributes().PutStr("service.version", "1.0.0")
	ss := rs.ScopeSpans().AppendEmpty()
	ss.Scope().SetName("opentelemetry.instrumentation.genai")

	base := pcommon.Timestamp(1_700_000_000_000_000_000)
	for i := range n {
		// The last two bytes of each ID hold i+1, big-endian.
		id := i + 1
		sp := ss.Spans().AppendEmpty()
		sp.SetName(fmt.Sprintf("gen_ai.chat.%d", i))
		sp.SetKind(ptrace.SpanKindClient)
		sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, byte(id >> 8), byte(id)})
		sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, byte(id >> 8), byte(id)})
		sp.SetStartTimestamp(base + pcommon.Timestamp(i)*1_000_000)
		sp.SetEndTimestamp(base + pcommon.Timestamp(i+1)*1_000_000)
		sp.Attributes().PutStr("gen_ai.operation.name", "chat")
		sp.Attributes().PutStr("gen_ai.request.model", "bench-model-v1")
		sp.Attributes().PutInt("gen_ai.usage.input_tokens", int64(256+i))
		sp.Attributes().PutInt("gen_ai.usage.output_tokens", int64(64+i))
	}
	return td
}

func buildBenchLogs(n int) plog.Logs {
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "bench-service")
	rl.Resource().Attributes().PutStr("service.version", "1.0.0")
	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().SetName("opentelemetry.instrumentation.genai")

	base := pcommon.Timestamp(1_700_000_000_000_000_000)
	for i := range n {
		// The last two bytes of each ID hold i+1, big-endian.
		id := i + 1
		lr := sl.LogRecords().AppendEmpty()
		lr.SetTimestamp(base + pcommon.Timestamp(i)*1_000_000)
		lr.SetObservedTimestamp(base + pcommon.Timestamp(i)*1_000_000)
		lr.SetSeverityNumber(plog.SeverityNumberInfo)
		lr.SetSeverityText("INFO")
		lr.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, byte(id >> 8), byte(id)})
		lr.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, byte(id >> 8), byte(id)})
		lr.Body().SetStr("completed inference request")
		lr.Attributes().PutStr("gen_ai.system", "gcp.vertex_ai")
		lr.Attributes().PutInt("http.response.status_code", 200)
	}
	return ld
}

func buildBenchMetrics(n int) pmetric.Metrics {
	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	rm.Resource().Attributes().PutStr("service.name", "bench-service")
	rm.Resource().Attributes().PutStr("service.version", "1.0.0")
	sm := rm.ScopeMetrics().AppendEmpty()
	sm.Scope().SetName("opentelemetry.instrumentation.genai")

	base := pcommon.Timestamp(1_700_000_000_000_000_000)

	gaugeCount := n / 3
	sumCount := n / 3
	histCount := n - gaugeCount - sumCount

	gm := sm.Metrics().AppendEmpty()
	gm.SetName("gen_ai.client.token.usage")
	gm.SetUnit("{token}")
	gauge := gm.SetEmptyGauge()
	for i := range gaugeCount {
		dp := gauge.DataPoints().AppendEmpty()
		dp.SetTimestamp(base + pcommon.Timestamp(i)*1_000_000)
		dp.SetDoubleValue(float64(100 + i))
		dp.Attributes().PutStr("gen_ai.token.type", "input")
	}

	smm := sm.Metrics().AppendEmpty()
	smm.SetName("http.server.request.count")
	smm.SetUnit("{request}")
	sum := smm.SetEmptySum()
	sum.SetIsMonotonic(true)
	sum.SetAggregationTemporality(pmetric.AggregationTemporalityCumulative)
	for i := range sumCount {
		dp := sum.DataPoints().AppendEmpty()
		dp.SetStartTimestamp(base)
		dp.SetTimestamp(base + pcommon.Timestamp(i+1)*1_000_000)
		dp.SetIntValue(int64(i + 1))
		dp.Attributes().PutInt("http.response.status_code", 200)
	}

	hm := sm.Metrics().AppendEmpty()
	hm.SetName("gen_ai.client.operation.duration")
	hm.SetUnit("s")
	hist := hm.SetEmptyHistogram()
	hist.SetAggregationTemporality(pmetric.AggregationTemporalityCumulative)
	for i := range histCount {
		dp := hist.DataPoints().AppendEmpty()
		dp.SetStartTimestamp(base)
		dp.SetTimestamp(base + pcommon.Timestamp(i+1)*1_000_000)
		dp.SetCount(5)
		dp.SetSum(1.25)
		dp.ExplicitBounds().FromRaw([]float64{0.1, 0.5, 1.0})
		dp.BucketCounts().FromRaw([]uint64{1, 2, 1, 1})
		ex := dp.Exemplars().AppendEmpty()
		ex.SetTimestamp(base + pcommon.Timestamp(i+1)*1_000_000)
		ex.SetDoubleValue(0.42)
	}
	return md
}

func BenchmarkConsumeTraces(b *testing.B) {
	ctx := context.Background()
	srv, exp := startBenchExporter(ctx, b, exporter.Factory.CreateTraces)

	td := buildBenchTraces(benchBatchSize)
	if err := exp.ConsumeTraces(ctx, td); err != nil {
		b.Fatalf("warm-up ConsumeTraces: %v", err)
	}
	srv.rows.Store(0)

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if err := exp.ConsumeTraces(ctx, td); err != nil {
			b.Fatalf("ConsumeTraces: %v", err)
		}
	}
	b.StopTimer()

	gotRows := srv.rows.Load()
	wantRows := int64(b.N) * benchBatchSize
	if gotRows != wantRows {
		b.Fatalf("acknowledged trace rows = %d, want %d", gotRows, wantRows)
	}
	if elapsed := b.Elapsed().Seconds(); elapsed > 0 {
		b.ReportMetric(float64(gotRows)/elapsed, "rows/sec")
	}
}

func BenchmarkConsumeLogs(b *testing.B) {
	ctx := context.Background()
	srv, exp := startBenchExporter(ctx, b, exporter.Factory.CreateLogs)

	ld := buildBenchLogs(benchBatchSize)
	if err := exp.ConsumeLogs(ctx, ld); err != nil {
		b.Fatalf("warm-up ConsumeLogs: %v", err)
	}
	srv.rows.Store(0)

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if err := exp.ConsumeLogs(ctx, ld); err != nil {
			b.Fatalf("ConsumeLogs: %v", err)
		}
	}
	b.StopTimer()

	gotRows := srv.rows.Load()
	wantRows := int64(b.N) * benchBatchSize
	if gotRows != wantRows {
		b.Fatalf("acknowledged log rows = %d, want %d", gotRows, wantRows)
	}
	if elapsed := b.Elapsed().Seconds(); elapsed > 0 {
		b.ReportMetric(float64(gotRows)/elapsed, "rows/sec")
	}
}

func BenchmarkConsumeMetrics(b *testing.B) {
	ctx := context.Background()
	srv, exp := startBenchExporter(ctx, b, exporter.Factory.CreateMetrics)

	md := buildBenchMetrics(benchBatchSize)
	if err := exp.ConsumeMetrics(ctx, md); err != nil {
		b.Fatalf("warm-up ConsumeMetrics: %v", err)
	}
	srv.rows.Store(0)

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if err := exp.ConsumeMetrics(ctx, md); err != nil {
			b.Fatalf("ConsumeMetrics: %v", err)
		}
	}
	b.StopTimer()

	gotRows := srv.rows.Load()
	wantRows := int64(b.N) * benchBatchSize
	if gotRows != wantRows {
		b.Fatalf("acknowledged metric rows = %d, want %d", gotRows, wantRows)
	}
	if elapsed := b.Elapsed().Seconds(); elapsed > 0 {
		b.ReportMetric(float64(gotRows)/elapsed, "rows/sec")
	}
}

// TestBenchWriteServerCleanupJoinsServe checks the cleanup that
// newBenchWriteServer registers. A benchmark that fails before it starts an
// exporter, for example in newBenchConfig, returns without closing the server
// itself, so that cleanup must stop the server, wait for the Serve goroutine
// to return, and release the listener.
func TestBenchWriteServerCleanupJoinsServe(t *testing.T) {
	for _, tc := range []struct {
		name string
		rpc  bool
	}{
		// The cleanup runs right after the server starts, as it would if
		// newBenchConfig failed, possibly before the Serve goroutine runs.
		{name: "no RPC"},
		// Serve is running and has accepted a connection.
		{name: "after RPC", rpc: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			baseline := goleak.IgnoreCurrent()
			var srv *benchWriteServer
			// Cleanups run last-in, first-out, so both checks run after the
			// server's own cleanup.
			t.Cleanup(func() { goleak.VerifyNone(t, baseline) })
			t.Cleanup(func() {
				if srv == nil {
					return
				}
				select {
				case <-srv.done:
				default:
					t.Error("Serve goroutine still running after cleanup")
				}
				if err := srv.lis.Close(); !errors.Is(err, net.ErrClosed) {
					t.Errorf("listener Close() after cleanup = %v, want %v", err, net.ErrClosed)
				}
			})
			srv = newBenchWriteServer(t)
			if !tc.rpc {
				return
			}
			conn, err := grpc.NewClient(srv.addr(), grpc.WithTransportCredentials(insecure.NewCredentials()))
			if err != nil {
				t.Fatalf("grpc.NewClient: %v", err)
			}
			t.Cleanup(func() { _ = conn.Close() })
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			req := &storagepb.GetWriteStreamRequest{Name: "bench-stream"}
			if _, err := storagepb.NewBigQueryWriteClient(conn).GetWriteStream(ctx, req); err != nil {
				t.Fatalf("GetWriteStream: %v", err)
			}
		})
	}
}

// TestBenchWriteServerOpenStreamCleanupOrder checks that startBenchExporter
// shuts the exporter down before stopping benchWriteServer while an AppendRows
// stream is held open. If GracefulStop ran before Shutdown, it would block
// waiting for the live stream to close.
func TestBenchWriteServerOpenStreamCleanupOrder(t *testing.T) {
	const cleanupTimeout = 3 * time.Second

	for _, tc := range []struct {
		name     string
		wantRows int64
		send     func(ctx context.Context, t *testing.T) *benchWriteServer
	}{
		{
			name:     "traces",
			wantRows: 1,
			send: func(ctx context.Context, t *testing.T) *benchWriteServer {
				t.Helper()
				srv, exp := startBenchExporter(ctx, t, exporter.Factory.CreateTraces)
				if err := exp.ConsumeTraces(ctx, buildBenchTraces(1)); err != nil {
					t.Fatalf("ConsumeTraces: %v", err)
				}
				return srv
			},
		},
		{
			name:     "logs",
			wantRows: 1,
			send: func(ctx context.Context, t *testing.T) *benchWriteServer {
				t.Helper()
				srv, exp := startBenchExporter(ctx, t, exporter.Factory.CreateLogs)
				if err := exp.ConsumeLogs(ctx, buildBenchLogs(1)); err != nil {
					t.Fatalf("ConsumeLogs: %v", err)
				}
				return srv
			},
		},
		{
			name:     "metrics",
			wantRows: 3,
			send: func(ctx context.Context, t *testing.T) *benchWriteServer {
				t.Helper()
				srv, exp := startBenchExporter(ctx, t, exporter.Factory.CreateMetrics)
				if err := exp.ConsumeMetrics(ctx, buildBenchMetrics(3)); err != nil {
					t.Fatalf("ConsumeMetrics: %v", err)
				}
				return srv
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runBenchOpenStreamCleanupCase(t, cleanupTimeout, tc.wantRows, tc.send)
		})
	}
}

func runBenchOpenStreamCleanupCase(t *testing.T, cleanupTimeout time.Duration, wantRows int64, send func(ctx context.Context, t *testing.T) *benchWriteServer) {
	t.Helper()
	opts := append([]goleak.Option{goleak.IgnoreCurrent()}, integrationGoleakOptions()...)
	var (
		srv          *benchWriteServer
		timer        *time.Timer
		watchdogDone chan struct{}
		timedOut     atomic.Bool
	)
	// Cleanups run last-in, first-out, so these checks run after both
	// exporter Shutdown and server close.
	t.Cleanup(func() { goleak.VerifyNone(t, opts...) })
	t.Cleanup(func() {
		if timer != nil && !timer.Stop() {
			<-watchdogDone
		}
		if timedOut.Load() {
			t.Errorf("cleanup exceeded %v with an open AppendRows stream", cleanupTimeout)
		}
		if srv == nil {
			return
		}
		if got := srv.openStreams.Load(); got != 0 {
			t.Errorf("open AppendRows streams after cleanup = %d, want 0", got)
		}
		select {
		case <-srv.done:
		default:
			t.Error("Serve goroutine still running after cleanup")
		}
		if err := srv.lis.Close(); !errors.Is(err, net.ErrClosed) {
			t.Errorf("listener Close() after cleanup = %v, want %v", err, net.ErrClosed)
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)

	srv = send(ctx, t)
	// Arm the watchdog before the pre-cleanup assertions so a t.Fatalf with an
	// unexpected open stream still bounds cleanup instead of stalling until the
	// 10s subtest context expires.
	s := srv
	watchdogDone = make(chan struct{})
	timer = time.AfterFunc(cleanupTimeout, func() {
		defer close(watchdogDone)
		timedOut.Store(true)
		s.srv.Stop()
	})

	if got := srv.rows.Load(); got != wantRows {
		t.Fatalf("acknowledged rows = %d, want %d", got, wantRows)
	}
	if got := srv.openStreams.Load(); got != 1 {
		t.Fatalf("open AppendRows streams before cleanup = %d, want 1", got)
	}
}

// TestBenchWriteServerOpenStreamCleanupWatchdogOnPreAssertionAbort checks that
// a pre-cleanup t.Fatalf while an unexpected open AppendRows stream remains
// still trips the cleanup watchdog and bounds teardown instead of stalling
// until the 10s subtest context expires.
func TestBenchWriteServerOpenStreamCleanupWatchdogOnPreAssertionAbort(t *testing.T) {
	if os.Getenv("BQ_TEST_BENCH_WATCHDOG_ABORT") == "1" {
		const helperTimeout = 150 * time.Millisecond
		wantRows, err := strconv.ParseInt(os.Getenv("BQ_TEST_BENCH_WATCHDOG_WANT_ROWS"), 10, 64)
		if err != nil {
			t.Fatalf("parse BQ_TEST_BENCH_WATCHDOG_WANT_ROWS: %v", err)
		}
		runBenchOpenStreamCleanupCase(t, helperTimeout, wantRows, func(ctx context.Context, t *testing.T) *benchWriteServer {
			t.Helper()
			var extraConn *grpc.ClientConn
			// Register before startBenchExporter so LIFO cleanup closes the extra
			// connection after GracefulStop/Stop, rather than unblocking it early.
			t.Cleanup(func() {
				if extraConn != nil {
					_ = extraConn.Close()
				}
			})
			srv, exp := startBenchExporter(ctx, t, exporter.Factory.CreateTraces)
			if err := exp.ConsumeTraces(ctx, buildBenchTraces(1)); err != nil {
				t.Fatalf("ConsumeTraces: %v", err)
			}
			extraConn, err = grpc.NewClient(srv.addr(), grpc.WithTransportCredentials(insecure.NewCredentials()))
			if err != nil {
				t.Fatalf("grpc.NewClient: %v", err)
			}
			extraStream, err := storagepb.NewBigQueryWriteClient(extraConn).AppendRows(ctx)
			if err != nil {
				t.Fatalf("AppendRows: %v", err)
			}
			if err := extraStream.Send(&storagepb.AppendRowsRequest{}); err != nil {
				t.Fatalf("extraStream.Send: %v", err)
			}
			if _, err := extraStream.Recv(); err != nil {
				t.Fatalf("extraStream.Recv: %v", err)
			}
			return srv
		})
		return
	}

	for _, tc := range []struct {
		name          string
		wantRows      int64
		wantAbortLine string
	}{
		{
			name:          "rows_mismatch",
			wantRows:      2,
			wantAbortLine: "acknowledged rows = 1, want 2",
		},
		{
			name:          "open_streams_mismatch",
			wantRows:      1,
			wantAbortLine: "open AppendRows streams before cleanup = 2, want 1",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
			defer cancel()

			cmd := exec.CommandContext(
				ctx,
				os.Args[0],
				"-test.run=^TestBenchWriteServerOpenStreamCleanupWatchdogOnPreAssertionAbort$",
				"-test.timeout=7s",
				"-test.v",
			)
			cmd.Env = append(
				os.Environ(),
				"BQ_TEST_BENCH_WATCHDOG_ABORT=1",
				"BQ_TEST_BENCH_WATCHDOG_WANT_ROWS="+strconv.FormatInt(tc.wantRows, 10),
			)
			out, err := cmd.CombinedOutput()
			if err == nil {
				t.Fatalf("helper subprocess CombinedOutput() = nil, want non-zero exit; output:\n%s", out)
			}
			if ctx.Err() != nil {
				t.Fatalf("subprocess did not unwind within watchdog bound (%v):\n%s", ctx.Err(), out)
			}
			output := string(out)
			for _, want := range []string{
				tc.wantAbortLine,
				"cleanup exceeded 150ms with an open AppendRows stream",
			} {
				if !strings.Contains(output, want) {
					t.Errorf("subprocess output missing %q:\n%s", want, output)
				}
			}
			for _, forbidden := range []string{
				"GracefulStop ran before exporter Shutdown",
				"found unexpected goroutines",
			} {
				if strings.Contains(output, forbidden) {
					t.Errorf("subprocess output unexpectedly contained %q:\n%s", forbidden, output)
				}
			}
		})
	}
}

// TestBenchIDsCarryIntoHighByte checks that the last two bytes of every trace
// and span ID the benchmark builders set hold i+1, big-endian, including
// where i+1 first needs the high byte.
func TestBenchIDsCarryIntoHighByte(t *testing.T) {
	// i = 255 and i = 256 give IDs 0x0100 and 0x0101.
	const n = 257
	spans := buildBenchTraces(n).ResourceSpans().At(0).ScopeSpans().At(0).Spans()
	logs := buildBenchLogs(n).ResourceLogs().At(0).ScopeLogs().At(0).LogRecords()
	for i := range n {
		want := uint16(i + 1)
		spanTraceID, spanSpanID := spans.At(i).TraceID(), spans.At(i).SpanID()
		logTraceID, logSpanID := logs.At(i).TraceID(), logs.At(i).SpanID()
		for _, id := range []struct {
			name string
			tail []byte
		}{
			{"span trace ID", spanTraceID[14:]},
			{"span span ID", spanSpanID[6:]},
			{"log trace ID", logTraceID[14:]},
			{"log span ID", logSpanID[6:]},
		} {
			if got := binary.BigEndian.Uint16(id.tail); got != want {
				t.Errorf("i=%d: %s ends in %#04x, want %#04x", i, id.name, got, want)
			}
		}
	}
}
