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
	"runtime"
	"slices"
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
	"go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/goleak"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	bqi "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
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

// benchRetryBatchSize is the batch size of the partial-retry benchmarks. One
// record in a hundred is still ten records at this size.
const benchRetryBatchSize = 1000

// BenchmarkPartialRetryUnderRedaction_1Pct measures one push that ends in a
// partial retryable failure while redaction is enabled. The service
// acknowledges the first three quarters of the rows and fails the rest, so the
// push redacts and encodes the batch, picks the acknowledged records that must
// travel with the failed ones, and builds the retry payload.
//
// One record in a hundred holds a secret. This is the sparse case: redaction
// has little to rewrite, and what the retry step adds to an acknowledged push
// is mostly the work of finding the records to send again.
func BenchmarkPartialRetryUnderRedaction_1Pct(b *testing.B) {
	benchmarkPartialRetryUnderRedaction(b, 100)
}

// BenchmarkPartialRetryUnderRedaction_100Pct is
// BenchmarkPartialRetryUnderRedaction_1Pct with a secret in every record, the
// dense case in which redaction rewrites the whole batch.
func BenchmarkPartialRetryUnderRedaction_100Pct(b *testing.B) {
	benchmarkPartialRetryUnderRedaction(b, 1)
}

func benchmarkPartialRetryUnderRedaction(b *testing.B, secretEvery int) {
	ctx := context.Background()
	const (
		acked   = benchRetryBatchSize * 3 / 4
		retried = benchRetryBatchSize - acked
	)
	outcome := retryPeersOutcome([2]int{0, acked})

	b.Run("logs", func(b *testing.B) {
		le, app := newRetryPeersLogsExporter(b, noop.NewMeterProvider(), true)
		app.outcome = outcome
		ld := retryPeersBulkLogs(benchRetryBatchSize, secretEvery)
		if got := pushRetryPeersLogs(b, le, ld).LogRecordCount(); got != retried {
			b.Fatalf("warm-up retry payload holds %d records, want %d", got, retried)
		}

		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			if err := le.pushLogData(ctx, ld); err == nil {
				b.Fatal("pushLogData = nil, want a retryable error")
			}
		}
	})

	b.Run("metrics", func(b *testing.B) {
		me, app := newRetryPeersMetricsExporter(b, noop.NewMeterProvider(), true)
		app.outcome = outcome
		md := retryPeersBulkMetrics(benchRetryBatchSize, secretEvery)
		if got := pushRetryPeersMetrics(b, me, md).DataPointCount(); got != retried {
			b.Fatalf("warm-up retry payload holds %d points, want %d", got, retried)
		}

		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			if err := me.pushMetricsData(ctx, md); err == nil {
				b.Fatal("pushMetricsData = nil, want a retryable error")
			}
		}
	})
}

// BenchmarkCommonSuccessPathUnderRedaction_NoMatch measures per-op latency and
// allocations for a fully acknowledged push while redaction is enabled and no
// record matches any rule (Remembering returns in == out with no redacted copy;
// see TestRedactionRememberingInFlightHeapReleasedAfterPush for live-heap
// retention across Append).
func BenchmarkCommonSuccessPathUnderRedaction_NoMatch(b *testing.B) {
	benchmarkCommonSuccessPathUnderRedaction(b, 0)
}

// BenchmarkCommonSuccessPathUnderRedaction_1Pct measures a fully acknowledged
// push while redaction is enabled and one record in a hundred holds a secret.
func BenchmarkCommonSuccessPathUnderRedaction_1Pct(b *testing.B) {
	benchmarkCommonSuccessPathUnderRedaction(b, 100)
}

// BenchmarkCommonSuccessPathUnderRedaction_100Pct measures a fully acknowledged
// push while redaction is enabled and every record holds a secret.
func BenchmarkCommonSuccessPathUnderRedaction_100Pct(b *testing.B) {
	benchmarkCommonSuccessPathUnderRedaction(b, 1)
}

func benchmarkCommonSuccessPathUnderRedaction(b *testing.B, secretEvery int) {
	ctx := context.Background()
	outcome := bqi.AppendOutcome{AcknowledgedRows: benchRetryBatchSize}

	b.Run("logs", func(b *testing.B) {
		le, app := newRetryPeersLogsExporter(b, noop.NewMeterProvider(), true)
		app.outcome = outcome
		ld := retryPeersBulkLogs(benchRetryBatchSize, secretEvery)
		if err := le.pushLogData(ctx, ld); err != nil {
			b.Fatalf("warm-up pushLogData = %v, want nil", err)
		}

		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			if err := le.pushLogData(ctx, ld); err != nil {
				b.Fatalf("pushLogData = %v, want nil", err)
			}
		}
	})

	b.Run("metrics", func(b *testing.B) {
		me, app := newRetryPeersMetricsExporter(b, noop.NewMeterProvider(), true)
		app.outcome = outcome
		md := retryPeersBulkMetrics(benchRetryBatchSize, secretEvery)
		if err := me.pushMetricsData(ctx, md); err != nil {
			b.Fatalf("warm-up pushMetricsData = %v, want nil", err)
		}

		b.ReportAllocs()
		b.ResetTimer()
		for range b.N {
			if err := me.pushMetricsData(ctx, md); err != nil {
				b.Fatalf("pushMetricsData = %v, want nil", err)
			}
		}
	})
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

const (
	benchWatchdogHelperTimeout = 150 * time.Millisecond
	benchPostCleanupOKMarker   = "bench_post_cleanup_ok=true"
)

func benchWatchdogTimeoutLine(d time.Duration) string {
	return fmt.Sprintf("cleanup exceeded %v with an open AppendRows stream", d)
}

func runBenchOpenStreamCleanupCase(t *testing.T, cleanupTimeout time.Duration, wantRows int64, send func(ctx context.Context, t *testing.T) *benchWriteServer) {
	t.Helper()
	opts := append([]goleak.Option{goleak.IgnoreCurrent()}, integrationGoleakOptions()...)
	var (
		srv           *benchWriteServer
		timer         *time.Timer
		watchdogDone  chan struct{}
		timedOut      atomic.Bool
		postCleanupOK bool
	)
	// Cleanups run last-in, first-out, so these checks run after both
	// exporter Shutdown and server close. Track post-cleanup status separately
	// from t.Failed() because the watchdog-abort child intentionally fails its
	// pre-cleanup assertion and timeout check while still requiring clean
	// teardown.
	t.Cleanup(func() {
		if err := goleak.Find(opts...); err != nil {
			t.Error(err)
			return
		}
		if postCleanupOK {
			t.Log(benchPostCleanupOKMarker)
		}
	})
	t.Cleanup(func() {
		if timer != nil && !timer.Stop() {
			<-watchdogDone
		}
		if timedOut.Load() {
			t.Error(benchWatchdogTimeoutLine(cleanupTimeout))
		}
		if srv == nil {
			return
		}
		ok := true
		if got := srv.openStreams.Load(); got != 0 {
			ok = false
			t.Errorf("open AppendRows streams after cleanup = %d, want 0", got)
		}
		select {
		case <-srv.done:
		default:
			ok = false
			t.Error("Serve goroutine still running after cleanup")
		}
		if err := srv.lis.Close(); !errors.Is(err, net.ErrClosed) {
			ok = false
			t.Errorf("listener Close() after cleanup = %v, want %v", err, net.ErrClosed)
		}
		postCleanupOK = ok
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

// watchdogAbortChildResult holds the output and exit status of a
// watchdog-abort helper subprocess.
type watchdogAbortChildResult struct {
	output string
	err    error
	ctxErr error
}

func shouldStripWatchdogEnv(upper string) bool {
	if strings.HasPrefix(upper, "BQ_TEST_BENCH_WATCHDOG_") {
		return true
	}
	return strings.HasPrefix(upper, "GORACE=") || strings.HasPrefix(upper, "GOTRACEBACK=")
}

// buildWatchdogAbortSubprocessEnv constructs the environment for the
// watchdog-abort helper subprocess, stripping ambient watchdog, race, and
// traceback controls before applying explicit values.
func buildWatchdogAbortSubprocessEnv(environ []string, wantRows int64, inject string) []string {
	env := make([]string, 0, len(environ)+5)
	for _, kv := range environ {
		if shouldStripWatchdogEnv(strings.ToUpper(kv)) {
			continue
		}
		env = append(env, kv)
	}
	env = append(
		env,
		"GORACE=halt_on_error=1",
		"GOTRACEBACK=single",
		"BQ_TEST_BENCH_WATCHDOG_ABORT=1",
		"BQ_TEST_BENCH_WATCHDOG_WANT_ROWS="+strconv.FormatInt(wantRows, 10),
	)
	if inject != "" {
		env = append(env, "BQ_TEST_BENCH_WATCHDOG_INJECT="+inject)
	}
	return env
}

// runWatchdogAbortSubprocess runs the watchdog-abort child test with an
// isolated environment and bounded timeout.
func runWatchdogAbortSubprocess(t *testing.T, wantRows int64, inject string) watchdogAbortChildResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()

	cmd := exec.CommandContext(
		ctx,
		os.Args[0],
		"-test.run=^TestBenchWriteServerOpenStreamCleanupWatchdogOnPreAssertionAbort$",
		"-test.timeout=7s",
		"-test.v",
	)
	cmd.Env = buildWatchdogAbortSubprocessEnv(os.Environ(), wantRows, inject)
	out, err := cmd.CombinedOutput()
	return watchdogAbortChildResult{
		output: string(out),
		err:    err,
		ctxErr: ctx.Err(),
	}
}

// validateWatchdogAbortChildResult verifies that a watchdog-abort child exited
// within its watchdog bound with test-failure code 1 and clean teardown output.
func validateWatchdogAbortChildResult(wantAbortLine string, res watchdogAbortChildResult) error {
	if res.ctxErr != nil {
		return fmt.Errorf("subprocess did not unwind within watchdog bound (%w):\n%s", res.ctxErr, res.output)
	}
	if res.err == nil {
		return fmt.Errorf("helper subprocess CombinedOutput() = nil, want exit code 1; output:\n%s", res.output)
	}
	var exitErr *exec.ExitError
	if !errors.As(res.err, &exitErr) {
		return fmt.Errorf("helper subprocess error = %w, want *exec.ExitError with exit code 1; output:\n%s", res.err, res.output)
	}
	return validateWatchdogAbortChildOutput(wantAbortLine, res.output, exitErr.ExitCode())
}

// validateWatchdogAbortChildOutput checks the exit code, required lines, and
// forbidden teardown or race-detector phrases of a watchdog-abort child.
func validateWatchdogAbortChildOutput(wantAbortLine, output string, exitCode int) error {
	var errs []error
	if exitCode != 1 {
		errs = append(errs, fmt.Errorf("helper subprocess exit code = %d, want 1", exitCode))
	}
	for _, want := range []string{
		wantAbortLine,
		benchWatchdogTimeoutLine(benchWatchdogHelperTimeout),
		benchPostCleanupOKMarker,
	} {
		if !strings.Contains(output, want) {
			errs = append(errs, fmt.Errorf("subprocess output missing %q", want))
		}
	}
	for _, forbidden := range []string{
		"GracefulStop ran before exporter Shutdown",
		"found unexpected goroutines",
		"open AppendRows streams after cleanup",
		"Serve goroutine still running after cleanup",
		"listener Close() after cleanup",
		"Shutdown:",
		"WARNING: DATA RACE",
		"race detected during execution of test",
	} {
		if strings.Contains(output, forbidden) {
			errs = append(errs, fmt.Errorf("subprocess output unexpectedly contained %q", forbidden))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%w\noutput:\n%s", errors.Join(errs...), output)
	}
	return nil
}

// TestBenchWriteServerOpenStreamCleanupWatchdogOnPreAssertionAbort checks that
// a pre-cleanup t.Fatalf while an unexpected open AppendRows stream remains
// still trips the cleanup watchdog and bounds teardown instead of stalling
// until the 10s subtest context expires.
func TestBenchWriteServerOpenStreamCleanupWatchdogOnPreAssertionAbort(t *testing.T) {
	if os.Getenv("BQ_TEST_BENCH_WATCHDOG_ABORT") == "1" {
		wantRows, err := strconv.ParseInt(os.Getenv("BQ_TEST_BENCH_WATCHDOG_WANT_ROWS"), 10, 64)
		if err != nil {
			t.Fatalf("parse BQ_TEST_BENCH_WATCHDOG_WANT_ROWS: %v", err)
		}
		inject := os.Getenv("BQ_TEST_BENCH_WATCHDOG_INJECT")
		switch inject {
		case "", "open_stream_leak", "serve_not_done", "listener_still_open", "goroutine_leak", "shutdown_error", "panic":
		default:
			t.Fatalf("unknown BQ_TEST_BENCH_WATCHDOG_INJECT: %q", inject)
		}
		runBenchOpenStreamCleanupCase(t, benchWatchdogHelperTimeout, wantRows, func(ctx context.Context, t *testing.T) *benchWriteServer {
			t.Helper()
			var (
				srv       *benchWriteServer
				extraConn *grpc.ClientConn
			)
			// Register before startBenchExporter so LIFO cleanup closes the extra
			// connection (and runs any injected post-stop fault) after
			// GracefulStop/Stop and before runBenchOpenStreamCleanupCase's
			// post-cleanup assertions.
			t.Cleanup(func() {
				if extraConn != nil {
					_ = extraConn.Close()
				}
				if srv == nil || inject == "" {
					return
				}
				switch inject {
				case "open_stream_leak":
					srv.openStreams.Add(1)
				case "serve_not_done":
					srv.done = make(chan struct{})
				case "listener_still_open":
					lis, listenErr := net.Listen("tcp", "127.0.0.1:0")
					if listenErr != nil {
						t.Fatalf("net.Listen: %v", listenErr)
					}
					srv.lis = lis
				case "goroutine_leak":
					started := make(chan struct{})
					block := make(chan struct{})
					go func() {
						close(started)
						<-block
					}()
					<-started
				case "shutdown_error":
					t.Errorf("Shutdown: injected shutdown failure")
				case "panic":
					panic("injected cleanup panic")
				}
			})
			var exp exporter.Traces
			srv, exp = startBenchExporter(ctx, t, exporter.Factory.CreateTraces)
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
			// Verify ambient watchdog env vars cannot leak into the child.
			t.Setenv("BQ_TEST_BENCH_WATCHDOG_INJECT", "open_stream_leak")
			res := runWatchdogAbortSubprocess(t, tc.wantRows, "")
			if err := validateWatchdogAbortChildResult(tc.wantAbortLine, res); err != nil {
				t.Fatalf("validateWatchdogAbortChildResult(%q, runWatchdogAbortSubprocess(wantRows=%d)) failed: %v", tc.wantAbortLine, tc.wantRows, err)
			}
		})
	}
}

// TestBenchWriteServerOpenStreamCleanupWatchdogRejectsExtraFailures verifies
// that extra teardown failures and non-test exits in the watchdog-abort child
// are rejected by the parent validator: post-cleanup assertion and goroutine
// leak failures suppress benchPostCleanupOKMarker, while exporter Shutdown
// errors and cleanup panics (exit code 2, even when the parent sets
// GOTRACEBACK=crash) are caught by the forbidden-phrase and exit-code checks
// even when the marker is present.
func TestBenchWriteServerOpenStreamCleanupWatchdogRejectsExtraFailures(t *testing.T) {
	const wantAbortLine = "acknowledged rows = 1, want 2"

	for _, tc := range []struct {
		name           string
		inject         string
		ambientEnv     map[string]string
		wantMarker     bool
		wantErrSubstrs []string
	}{
		{
			name:       "open_stream_leak",
			inject:     "open_stream_leak",
			wantMarker: false,
			wantErrSubstrs: []string{
				fmt.Sprintf("subprocess output missing %q", benchPostCleanupOKMarker),
				fmt.Sprintf("subprocess output unexpectedly contained %q", "open AppendRows streams after cleanup"),
			},
		},
		{
			name:       "serve_not_done",
			inject:     "serve_not_done",
			wantMarker: false,
			wantErrSubstrs: []string{
				fmt.Sprintf("subprocess output missing %q", benchPostCleanupOKMarker),
				fmt.Sprintf("subprocess output unexpectedly contained %q", "Serve goroutine still running after cleanup"),
			},
		},
		{
			name:       "listener_still_open",
			inject:     "listener_still_open",
			wantMarker: false,
			wantErrSubstrs: []string{
				fmt.Sprintf("subprocess output missing %q", benchPostCleanupOKMarker),
				fmt.Sprintf("subprocess output unexpectedly contained %q", "listener Close() after cleanup"),
			},
		},
		{
			name:       "goroutine_leak",
			inject:     "goroutine_leak",
			wantMarker: false,
			wantErrSubstrs: []string{
				fmt.Sprintf("subprocess output missing %q", benchPostCleanupOKMarker),
				fmt.Sprintf("subprocess output unexpectedly contained %q", "found unexpected goroutines"),
			},
		},
		{
			name:       "shutdown_error",
			inject:     "shutdown_error",
			wantMarker: true,
			wantErrSubstrs: []string{
				fmt.Sprintf("subprocess output unexpectedly contained %q", "Shutdown:"),
			},
		},
		{
			name:   "cleanup_panic_exit_2",
			inject: "panic",
			// Set GOTRACEBACK=crash in the parent. On Unix, if
			// the child inherited it, the panic would raise
			// SIGABRT and the parent would see ExitCode() == -1
			// instead of 2; on Windows, crash() takes the
			// dieFromException / RaiseFailFastException path
			// (defaulting ExceptionCode to 2 for a plain panic)
			// rather than producing ExitCode() == -1 / SIGABRT.
			// runWatchdogAbortSubprocess strips ambient
			// GOTRACEBACK and forces GOTRACEBACK=single before
			// exec; TestBuildWatchdogAbortSubprocessEnv pins
			// those env contents.
			ambientEnv: map[string]string{"GOTRACEBACK": "crash"},
			wantMarker: true,
			wantErrSubstrs: []string{
				"helper subprocess exit code = 2, want 1",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.ambientEnv {
				t.Setenv(k, v)
			}
			res := runWatchdogAbortSubprocess(t, 2, tc.inject)
			if gotMarker := strings.Contains(res.output, benchPostCleanupOKMarker); gotMarker != tc.wantMarker {
				t.Errorf("strings.Contains(runWatchdogAbortSubprocess(2, %q).output, %q) = %v, want %v; output:\n%s", tc.inject, benchPostCleanupOKMarker, gotMarker, tc.wantMarker, res.output)
			}
			err := validateWatchdogAbortChildResult(wantAbortLine, res)
			if err == nil {
				t.Fatalf("validateWatchdogAbortChildResult(%q, runWatchdogAbortSubprocess(2, %q)) = nil, want error; output:\n%s", wantAbortLine, tc.inject, res.output)
			}
			for _, sub := range tc.wantErrSubstrs {
				if !strings.Contains(err.Error(), sub) {
					t.Errorf("validateWatchdogAbortChildResult(%q, runWatchdogAbortSubprocess(2, %q)) error = %q, want substring %q", wantAbortLine, tc.inject, err.Error(), sub)
				}
			}
		})
	}
}

func TestBuildWatchdogAbortSubprocessEnv(t *testing.T) {
	for _, tc := range []struct {
		name     string
		environ  []string
		wantRows int64
		inject   string
		want     []string
	}{
		{
			name: "no_inject_strips_ambient_controls",
			environ: []string{
				"PATH=/usr/bin",
				"bq_test_bench_watchdog_inject=open_stream_leak",
				"BQ_TEST_BENCH_WATCHDOG_ABORT=0",
				"Bq_Test_Bench_Watchdog_Want_Rows=99",
				"gorace=halt_on_error=0",
				"GoTraceback=crash",
				"GOTRACEBACK_EXTRA=keep",
				"GORACE_EXTRA=keep",
			},
			wantRows: 2,
			want: []string{
				"PATH=/usr/bin",
				"GOTRACEBACK_EXTRA=keep",
				"GORACE_EXTRA=keep",
				"GORACE=halt_on_error=1",
				"GOTRACEBACK=single",
				"BQ_TEST_BENCH_WATCHDOG_ABORT=1",
				"BQ_TEST_BENCH_WATCHDOG_WANT_ROWS=2",
			},
		},
		{
			name: "with_inject_sets_inject_var",
			environ: []string{
				"PATH=/usr/bin",
				"GORACE=log_path=/tmp/race",
				"GOTRACEBACK=all",
				"BQ_TEST_BENCH_WATCHDOG_INJECT=panic",
			},
			wantRows: 1,
			inject:   "goroutine_leak",
			want: []string{
				"PATH=/usr/bin",
				"GORACE=halt_on_error=1",
				"GOTRACEBACK=single",
				"BQ_TEST_BENCH_WATCHDOG_ABORT=1",
				"BQ_TEST_BENCH_WATCHDOG_WANT_ROWS=1",
				"BQ_TEST_BENCH_WATCHDOG_INJECT=goroutine_leak",
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := buildWatchdogAbortSubprocessEnv(tc.environ, tc.wantRows, tc.inject)
			if !slices.Equal(got, tc.want) {
				t.Errorf("buildWatchdogAbortSubprocessEnv(%q, %d, %q) = %q, want %q", tc.environ, tc.wantRows, tc.inject, got, tc.want)
			}
		})
	}
}

func TestValidateWatchdogAbortChildResult(t *testing.T) {
	const wantAbortLine = "acknowledged rows = 1, want 2"
	validOutput := strings.Join([]string{
		wantAbortLine,
		benchWatchdogTimeoutLine(benchWatchdogHelperTimeout),
		benchPostCleanupOKMarker,
	}, "\n")

	for _, tc := range []struct {
		name    string
		res     watchdogAbortChildResult
		wantSub string
	}{
		{
			name: "context_deadline_exceeded",
			res: watchdogAbortChildResult{
				output: validOutput,
				err:    errors.New("signal: killed"),
				ctxErr: context.DeadlineExceeded,
			},
			wantSub: "watchdog bound",
		},
		{
			name: "nil_error_exit_0",
			res: watchdogAbortChildResult{
				output: validOutput,
			},
			wantSub: "want exit code 1",
		},
		{
			name: "non_exit_error",
			res: watchdogAbortChildResult{
				output: validOutput,
				err:    errors.New("exec failed"),
			},
			wantSub: "want *exec.ExitError",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateWatchdogAbortChildResult(wantAbortLine, tc.res)
			if err == nil {
				t.Fatalf("validateWatchdogAbortChildResult(%q, %+v) = nil, want error containing %q", wantAbortLine, tc.res, tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("validateWatchdogAbortChildResult(%q, %+v) error = %q, want substring %q", wantAbortLine, tc.res, err.Error(), tc.wantSub)
			}
		})
	}
}

func TestValidateWatchdogAbortChildOutput(t *testing.T) {
	const wantAbortLine = "acknowledged rows = 1, want 2"
	timeoutLine := benchWatchdogTimeoutLine(benchWatchdogHelperTimeout)
	validOutput := strings.Join([]string{
		wantAbortLine,
		timeoutLine,
		benchPostCleanupOKMarker,
	}, "\n")

	if err := validateWatchdogAbortChildOutput(wantAbortLine, validOutput, 1); err != nil {
		t.Fatalf("validateWatchdogAbortChildOutput(%q, %q, 1) = %v, want nil", wantAbortLine, validOutput, err)
	}

	for _, tc := range []struct {
		name     string
		output   string
		exitCode int
		wantSub  string
	}{
		{
			name:     "exit_code_0",
			output:   validOutput,
			exitCode: 0,
			wantSub:  "exit code = 0, want 1",
		},
		{
			name:     "exit_code_2",
			output:   validOutput,
			exitCode: 2,
			wantSub:  "exit code = 2, want 1",
		},
		{
			name:     "exit_code_signal",
			output:   validOutput,
			exitCode: -1,
			wantSub:  "exit code = -1, want 1",
		},
		{
			name:     "missing_abort_line",
			output:   timeoutLine + "\n" + benchPostCleanupOKMarker,
			exitCode: 1,
			wantSub:  fmt.Sprintf("subprocess output missing %q", wantAbortLine),
		},
		{
			name:     "missing_timeout_line",
			output:   wantAbortLine + "\n" + benchPostCleanupOKMarker,
			exitCode: 1,
			wantSub:  fmt.Sprintf("subprocess output missing %q", timeoutLine),
		},
		{
			name:     "missing_post_cleanup_marker",
			output:   wantAbortLine + "\n" + timeoutLine,
			exitCode: 1,
			wantSub:  fmt.Sprintf("subprocess output missing %q", benchPostCleanupOKMarker),
		},
		{
			name:     "forbidden_graceful_stop_order",
			output:   validOutput + "\nGracefulStop ran before exporter Shutdown",
			exitCode: 1,
			wantSub:  fmt.Sprintf("subprocess output unexpectedly contained %q", "GracefulStop ran before exporter Shutdown"),
		},
		{
			name:     "forbidden_goleak",
			output:   validOutput + "\nfound unexpected goroutines:",
			exitCode: 1,
			wantSub:  fmt.Sprintf("subprocess output unexpectedly contained %q", "found unexpected goroutines"),
		},
		{
			name:     "forbidden_open_streams_after_cleanup",
			output:   validOutput + "\nopen AppendRows streams after cleanup = 1, want 0",
			exitCode: 1,
			wantSub:  fmt.Sprintf("subprocess output unexpectedly contained %q", "open AppendRows streams after cleanup"),
		},
		{
			name:     "forbidden_serve_still_running",
			output:   validOutput + "\nServe goroutine still running after cleanup",
			exitCode: 1,
			wantSub:  fmt.Sprintf("subprocess output unexpectedly contained %q", "Serve goroutine still running after cleanup"),
		},
		{
			name:     "forbidden_listener_not_closed",
			output:   validOutput + "\nlistener Close() after cleanup = <nil>, want use of closed network connection",
			exitCode: 1,
			wantSub:  fmt.Sprintf("subprocess output unexpectedly contained %q", "listener Close() after cleanup"),
		},
		{
			name:     "forbidden_shutdown_error",
			output:   validOutput + "\nShutdown: context deadline exceeded",
			exitCode: 1,
			wantSub:  fmt.Sprintf("subprocess output unexpectedly contained %q", "Shutdown:"),
		},
		{
			name:     "forbidden_data_race_warning",
			output:   validOutput + "\nWARNING: DATA RACE",
			exitCode: 1,
			wantSub:  fmt.Sprintf("subprocess output unexpectedly contained %q", "WARNING: DATA RACE"),
		},
		{
			name:     "forbidden_testing_race_detected",
			output:   validOutput + "\n    testing.go:1867: race detected during execution of test",
			exitCode: 1,
			wantSub:  fmt.Sprintf("subprocess output unexpectedly contained %q", "race detected during execution of test"),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateWatchdogAbortChildOutput(wantAbortLine, tc.output, tc.exitCode)
			if err == nil {
				t.Fatalf("validateWatchdogAbortChildOutput(%q, %q, %d) = nil, want error containing %q", wantAbortLine, tc.output, tc.exitCode, tc.wantSub)
			}
			if !strings.Contains(err.Error(), tc.wantSub) {
				t.Errorf("validateWatchdogAbortChildOutput(%q, %q, %d) error = %q, want substring %q", wantAbortLine, tc.output, tc.exitCode, err.Error(), tc.wantSub)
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

type benchStaticAppender struct{}

func (benchStaticAppender) Append(_ context.Context, rows [][]byte) bqi.AppendOutcome {
	return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
}

func (benchStaticAppender) Close() error                       { return nil }
func (benchStaticAppender) CloseContext(context.Context) error { return nil }

func newStaticRoutingBenchConfig(tb testing.TB) *Config {
	tb.Helper()
	cfg := NewFactory().CreateDefaultConfig().(*Config)
	cfg.Project = "bench-project"
	cfg.Dataset = "otel_bench"
	cfg.QueueSettings = configoptional.None[exporterhelper.QueueBatchConfig]()
	cfg.BackOffConfig.Enabled = false
	cfg.TimeoutSettings.Timeout = 10 * time.Second
	if err := cfg.Validate(); err != nil {
		tb.Fatalf("cfg.Validate: %v", err)
	}
	return cfg
}

func mustNewBenchEncoder(tb testing.TB, s *storagepb.TableSchema) rowEncoder {
	tb.Helper()
	enc, err := protoenc.New(s)
	if err != nil {
		tb.Fatalf("protoenc.New: %v", err)
	}
	return enc
}

// routingDisabledBenchBatchSize keeps per-iteration transform/encode work
// small enough that fixed routing-dispatch overhead is clearly visible and
// each 100ms sample executes enough iterations for deterministic allocs/op.
const routingDisabledBenchBatchSize = 10

// BenchmarkSingleDestinationRoutingDisabled pairs the direct batch-push path
// (mode=direct) against the routing-disabled public push path
// (mode=routing_disabled) across traces, logs, and metrics using an in-memory
// zero-alloc appender so benchstat -col /mode computes the paired comparison
// and tools/internal/benchgate enforces 0 extra allocs/op (fail-closed) while
// reporting >= 2.0% sec/op overhead (warn-only on shared runners unless
// -timing-warn-only=false) on the real exporter fast path when dynamic routing
// is off.
func BenchmarkSingleDestinationRoutingDisabled(b *testing.B) {
	ctx := context.Background()
	set := exportertest.NewNopSettings(NewFactory().Type())
	set.MeterProvider = noop.NewMeterProvider()

	b.Run("signal=traces", func(b *testing.B) {
		cfg := newStaticRoutingBenchConfig(b)
		te, err := newTracesExporter(set.TelemetrySettings, cfg)
		if err != nil {
			b.Fatalf("newTracesExporter: %v", err)
		}
		te.writer = benchStaticAppender{}
		te.enc = mustNewBenchEncoder(b, te.schema)
		td := buildBenchTraces(routingDisabledBenchBatchSize)
		destID := te.tableID()
		if err := te.pushTraceData(ctx, td); err != nil {
			b.Fatalf("warm-up pushTraceData: %v", err)
		}

		b.Run("mode=direct", func(b *testing.B) {
			w := te.activeWriter()
			runtime.GC()
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if err := te.pushTraceBatch(ctx, td, w, destID, ""); err != nil {
					b.Fatalf("pushTraceBatch: %v", err)
				}
			}
		})

		b.Run("mode=routing_disabled", func(b *testing.B) {
			runtime.GC()
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if err := te.pushTraceData(ctx, td); err != nil {
					b.Fatalf("pushTraceData: %v", err)
				}
			}
		})
	})

	b.Run("signal=logs", func(b *testing.B) {
		cfg := newStaticRoutingBenchConfig(b)
		le, err := newLogsExporter(set.TelemetrySettings, cfg)
		if err != nil {
			b.Fatalf("newLogsExporter: %v", err)
		}
		le.writer = benchStaticAppender{}
		le.enc = mustNewBenchEncoder(b, le.schema)
		ld := buildBenchLogs(routingDisabledBenchBatchSize)
		destID := le.tableID()
		if err := le.pushLogData(ctx, ld); err != nil {
			b.Fatalf("warm-up pushLogData: %v", err)
		}

		b.Run("mode=direct", func(b *testing.B) {
			w := le.activeWriter()
			runtime.GC()
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if err := le.pushLogBatch(ctx, ld, w, destID, ""); err != nil {
					b.Fatalf("pushLogBatch: %v", err)
				}
			}
		})

		b.Run("mode=routing_disabled", func(b *testing.B) {
			runtime.GC()
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if err := le.pushLogData(ctx, ld); err != nil {
					b.Fatalf("pushLogData: %v", err)
				}
			}
		})
	})

	b.Run("signal=metrics", func(b *testing.B) {
		cfg := newStaticRoutingBenchConfig(b)
		me, err := newMetricsExporter(set.TelemetrySettings, cfg)
		if err != nil {
			b.Fatalf("newMetricsExporter: %v", err)
		}
		me.writer = benchStaticAppender{}
		me.enc = mustNewBenchEncoder(b, me.schema)
		md := buildBenchMetrics(routingDisabledBenchBatchSize)
		destID := me.tableID()
		if err := me.pushMetricsData(ctx, md); err != nil {
			b.Fatalf("warm-up pushMetricsData: %v", err)
		}

		b.Run("mode=direct", func(b *testing.B) {
			w := me.activeWriter()
			runtime.GC()
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if err := me.pushMetricBatch(ctx, md, w, destID, ""); err != nil {
					b.Fatalf("pushMetricBatch: %v", err)
				}
			}
		})

		b.Run("mode=routing_disabled", func(b *testing.B) {
			runtime.GC()
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				if err := me.pushMetricsData(ctx, md); err != nil {
					b.Fatalf("pushMetricsData: %v", err)
				}
			}
		})
	})
}
