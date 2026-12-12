// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/config/configoptional"
	"go.opentelemetry.io/collector/exporter/exporterhelper"
	"go.opentelemetry.io/collector/exporter/exportertest"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"google.golang.org/grpc"
)

const benchBatchSize = 100

// benchWriteServer is a minimal in-process BigQuery Storage Write API gRPC
// server that acknowledges AppendRows requests and counts rows in O(1) memory
// so high-iteration benchmarks never accumulate unbounded row slices.
type benchWriteServer struct {
	storagepb.UnimplementedBigQueryWriteServer
	lis  net.Listener
	srv  *grpc.Server
	rows atomic.Int64
}

func newBenchWriteServer(b *testing.B) *benchWriteServer {
	b.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatalf("net.Listen: %v", err)
	}
	s := &benchWriteServer{
		lis: lis,
		srv: grpc.NewServer(),
	}
	storagepb.RegisterBigQueryWriteServer(s.srv, s)
	go func() {
		_ = s.srv.Serve(lis)
	}()
	return s
}

func (s *benchWriteServer) addr() string {
	return s.lis.Addr().String()
}

func (s *benchWriteServer) close() {
	s.srv.GracefulStop()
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

func newBenchConfig(b *testing.B, addr string) *Config {
	b.Helper()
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
		b.Fatalf("cfg.Validate: %v", err)
	}
	return cfg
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
		sp := ss.Spans().AppendEmpty()
		sp.SetName(fmt.Sprintf("gen_ai.chat.%d", i))
		sp.SetKind(ptrace.SpanKindClient)
		sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, byte(i >> 8), byte(i + 1)})
		sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, byte(i >> 8), byte(i + 1)})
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
		lr := sl.LogRecords().AppendEmpty()
		lr.SetTimestamp(base + pcommon.Timestamp(i)*1_000_000)
		lr.SetObservedTimestamp(base + pcommon.Timestamp(i)*1_000_000)
		lr.SetSeverityNumber(plog.SeverityNumberInfo)
		lr.SetSeverityText("INFO")
		lr.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, byte(i >> 8), byte(i + 1)})
		lr.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, byte(i >> 8), byte(i + 1)})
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
	srv := newBenchWriteServer(b)
	factory := NewFactory()
	cfg := newBenchConfig(b, srv.addr())
	set := exportertest.NewNopSettings(factory.Type())

	exp, err := factory.CreateTraces(ctx, set, cfg)
	if err != nil {
		srv.close()
		b.Fatalf("CreateTraces: %v", err)
	}
	if err := exp.Start(ctx, componenttest.NewNopHost()); err != nil {
		srv.close()
		b.Fatalf("Start: %v", err)
	}
	defer func() {
		if err := exp.Shutdown(ctx); err != nil {
			b.Errorf("Shutdown: %v", err)
		}
		srv.close()
	}()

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
	srv := newBenchWriteServer(b)
	factory := NewFactory()
	cfg := newBenchConfig(b, srv.addr())
	set := exportertest.NewNopSettings(factory.Type())

	exp, err := factory.CreateLogs(ctx, set, cfg)
	if err != nil {
		srv.close()
		b.Fatalf("CreateLogs: %v", err)
	}
	if err := exp.Start(ctx, componenttest.NewNopHost()); err != nil {
		srv.close()
		b.Fatalf("Start: %v", err)
	}
	defer func() {
		if err := exp.Shutdown(ctx); err != nil {
			b.Errorf("Shutdown: %v", err)
		}
		srv.close()
	}()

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
	srv := newBenchWriteServer(b)
	factory := NewFactory()
	cfg := newBenchConfig(b, srv.addr())
	set := exportertest.NewNopSettings(factory.Type())

	exp, err := factory.CreateMetrics(ctx, set, cfg)
	if err != nil {
		srv.close()
		b.Fatalf("CreateMetrics: %v", err)
	}
	if err := exp.Start(ctx, componenttest.NewNopHost()); err != nil {
		srv.close()
		b.Fatalf("Start: %v", err)
	}
	defer func() {
		if err := exp.Shutdown(ctx); err != nil {
			b.Errorf("Shutdown: %v", err)
		}
		srv.close()
	}()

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
