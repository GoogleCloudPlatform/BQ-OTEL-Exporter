// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	stdhttp "net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/auth"
	"cloud.google.com/go/auth/credentials"
	bq "cloud.google.com/go/bigquery"
	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"cloud.google.com/go/bigquery/storage/managedwriter"
	"github.com/googleapis/gax-go/v2/apierror"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componentstatus"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/config/configopaque"
	"go.opentelemetry.io/collector/consumer/consumererror"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.uber.org/goleak"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
	"google.golang.org/protobuf/types/known/durationpb"

	bqi "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/googlehttp"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/metadata"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

const (
	routingTestDummyCredsJSON = `{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":"rtok"}`
	routingTestWaitTimeout    = 5 * time.Second
)

func waitRoutingClosed(t *testing.T, ch <-chan struct{}, timeout time.Duration, desc string) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		t.Fatalf("timed out after %v waiting for %s", timeout, desc)
	}
}

func waitRoutingClosedNonFatal(t *testing.T, ch <-chan struct{}, timeout time.Duration, desc string) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
		t.Errorf("timed out after %v waiting for %s", timeout, desc)
	}
}

func waitRoutingClosedBeforeDone(t *testing.T, sig <-chan struct{}, done <-chan error, timeout time.Duration, desc string) {
	t.Helper()
	select {
	case <-sig:
		return
	default:
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-sig:
	case err, ok := <-done:
		if !ok {
			t.Fatalf("push channel closed before %s", desc)
		}
		t.Fatalf("push exited early (%v) before %s", err, desc)
	case <-timer.C:
		t.Fatalf("timed out after %v waiting for %s", timeout, desc)
	}
}

func waitRoutingRecv[T any](t *testing.T, ch <-chan T, timeout time.Duration, desc string) T {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case v, ok := <-ch:
		if !ok {
			t.Fatalf("channel closed while waiting for %s", desc)
		}
		return v
	case <-timer.C:
		t.Fatalf("timed out after %v waiting for %s", timeout, desc)
		var zero T
		return zero
	}
}

func waitRoutingRecvOptional[T any](ch <-chan T, timeout time.Duration) (T, bool) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case v, ok := <-ch:
		return v, ok
	case <-timer.C:
		var zero T
		return zero, false
	}
}

func waitRoutingWaitGroup(t *testing.T, wg *sync.WaitGroup, timeout time.Duration, desc string) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	waitRoutingClosed(t, done, timeout, desc)
}

func waitRoutingWaitGroupNonFatal(t *testing.T, wg *sync.WaitGroup, timeout time.Duration, desc string) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	waitRoutingClosedNonFatal(t, done, timeout, desc)
}

func shutdownRoutingExporter(t *testing.T, exp interface{ shutdown(context.Context) error }, requireNoErr bool) {
	t.Helper()
	shutCtx, shutCancel := context.WithTimeout(context.Background(), routingTestWaitTimeout)
	defer shutCancel()
	err := exp.shutdown(shutCtx)
	if requireNoErr {
		require.NoError(t, err)
	} else if shutCtx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("exporter shutdown timed out after %v: %v", routingTestWaitTimeout, err)
	}
}

// cancelOnSignalWithTimeout returns a context that cancels when sig is closed,
// when timeout elapses, or when the returned stop func is invoked. Calling stop
// waits boundedly for the watcher goroutine to exit so neither timer nor
// goroutine leaks if the guarded operation returns early.
func cancelOnSignalWithTimeout(t *testing.T, sig <-chan struct{}, timeout time.Duration) (context.Context, func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		select {
		case <-sig:
			cancel()
		case <-timer.C:
			cancel()
		case <-ctx.Done():
		}
	}()
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			cancel()
			waitRoutingClosedNonFatal(t, done, routingTestWaitTimeout, "signal-cancel watcher goroutine")
		})
	}
	t.Cleanup(stop)
	return ctx, stop
}

type fakeSignalRouter struct {
	mu       sync.Mutex
	batches  map[bqi.DestinationKey][][][]byte
	onAppend func(ctx context.Context, dest bqi.DestinationKey, rows [][]byte) bqi.AppendOutcome
	closed   bool
}

func newFakeSignalRouter() *fakeSignalRouter {
	return &fakeSignalRouter{
		batches: make(map[bqi.DestinationKey][][][]byte),
	}
}

func (f *fakeSignalRouter) Append(ctx context.Context, dest bqi.DestinationKey, rows [][]byte) bqi.AppendOutcome {
	f.mu.Lock()
	cp := make([][]byte, len(rows))
	copy(cp, rows)
	f.batches[dest] = append(f.batches[dest], cp)
	fn := f.onAppend
	f.mu.Unlock()
	if fn != nil {
		return fn(ctx, dest, rows)
	}
	return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
}

func (f *fakeSignalRouter) Close() error {
	return f.CloseContext(context.Background())
}

func (f *fakeSignalRouter) CloseContext(_ context.Context) error {
	f.mu.Lock()
	f.closed = true
	f.mu.Unlock()
	return nil
}

func (f *fakeSignalRouter) batchCount(dest bqi.DestinationKey) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.batches[dest])
}

func (f *fakeSignalRouter) rowCount(dest bqi.DestinationKey) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, b := range f.batches[dest] {
		n += len(b)
	}
	return n
}

type capturingAppender struct {
	mu      sync.Mutex
	batches [][][]byte
}

func (c *capturingAppender) Append(_ context.Context, rows [][]byte) bqi.AppendOutcome {
	c.mu.Lock()
	cp := make([][]byte, len(rows))
	copy(cp, rows)
	c.batches = append(c.batches, cp)
	c.mu.Unlock()
	return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
}

func (c *capturingAppender) Close() error                       { return nil }
func (c *capturingAppender) CloseContext(context.Context) error { return nil }

func (c *capturingAppender) rowCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	total := 0
	for _, b := range c.batches {
		total += len(b)
	}
	return total
}

func (c *capturingAppender) allRows() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out [][]byte
	for _, b := range c.batches {
		out = append(out, b...)
	}
	return out
}

func decodeDynamicRow(t *testing.T, desc *descriptorpb.DescriptorProto, wire []byte) map[string]any {
	t.Helper()
	fdp := &descriptorpb.FileDescriptorProto{
		Name:        proto.String("row.proto"),
		Package:     proto.String("test"),
		Syntax:      proto.String("proto2"),
		MessageType: []*descriptorpb.DescriptorProto{desc},
	}
	fd, err := protodesc.NewFile(fdp, nil)
	require.NoError(t, err)
	md := fd.Messages().ByName(protoreflect.Name(desc.GetName()))
	require.NotNil(t, md)
	msg := dynamicpb.NewMessage(md)
	require.NoError(t, proto.Unmarshal(wire, msg))
	out := make(map[string]any)
	msg.Range(func(field protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		out[string(field.Name())] = v.Interface()
		return true
	})
	return out
}

func routingTestConfig(quarantine, autoCreateTables bool) *Config {
	cfg := validConfig()
	cfg.Quarantine.Enabled = quarantine
	cfg.AutoCreate.Tables = autoCreateTables
	cfg.Credentials.JSON = configopaque.String(routingTestDummyCredsJSON)
	cfg.Routing = RoutingConfig{
		FromResourceAttribute: "tenant.id",
		AllowedDestinations: []RoutingDestination{
			{
				Alias:        "tenant-a",
				Project:      "tenant-a-proj",
				Dataset:      "otel_a",
				TracesTable:  "spans_a",
				LogsTable:    "logs_a",
				MetricsTable: "metrics_a",
			},
			{
				Project: "tenant-b-proj",
				Dataset: "otel_b",
			},
		},
		MaxDestinations: 16,
		IdleTTL:         5 * time.Minute,
	}
	return cfg
}

func validTableMetadataForTable(t *testing.T, contract schema.Contract, table string) *bq.TableMetadata {
	t.Helper()
	var ts *storagepb.TableSchema
	switch {
	case strings.Contains(table, "log"):
		ts = schema.LogsTableSchemaForContract(contract)
	case strings.Contains(table, "metric"):
		ts = schema.MetricsTableSchemaForContract(contract)
	default:
		ts = schema.SpansTableSchemaForContract(contract)
	}
	bqSchema, err := schema.ToBigQuery(ts)
	require.NoError(t, err)
	return &bq.TableMetadata{
		Schema: bqSchema,
		Labels: schema.ContractLabels(contract),
	}
}

func stubValidRoutingAdmin(t *testing.T, contract schema.Contract) *atomic.Int32 {
	t.Helper()
	origAdmin := newDestinationAdmin
	t.Cleanup(func() { newDestinationAdmin = origAdmin })

	var metaCalls atomic.Int32
	newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
		return &routingFakeAdmin{
			key: project + "." + dataset,
			onTableMetadata: func(id string) (*bq.TableMetadata, error) {
				metaCalls.Add(1)
				return validTableMetadataForTable(t, contract, id), nil
			},
			onCreateTable: func(id string, _ *bq.TableMetadata) error {
				return fmt.Errorf("unexpected CreateTable(%s) in read-only test", id)
			},
		}, nil
	}
	return &metaCalls
}

func makeRoutedTraces(t *testing.T) ptrace.Traces {
	t.Helper()
	td := ptrace.NewTraces()
	now := pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0))

	addSpan := func(setTenant func(pcommon.Map), service, spanName string, traceByte byte) {
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", service)
		if setTenant != nil {
			setTenant(rs.Resource().Attributes())
		}
		sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		sp.SetTraceID([16]byte{traceByte, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15})
		sp.SetSpanID([8]byte{traceByte, 1, 2, 3, 4, 5, 6, 7})
		sp.SetName(spanName)
		sp.SetStartTimestamp(now)
		sp.SetEndTimestamp(now + 1000)
	}

	// Matched by alias ("tenant-a")
	addSpan(func(m pcommon.Map) { m.PutStr("tenant.id", "tenant-a") }, "svc-a", "op-a1", 1)
	// Matched by canonical "project.dataset"
	addSpan(func(m pcommon.Map) { m.PutStr("tenant.id", "tenant-b-proj.otel_b") }, "svc-b", "op-b1", 2)
	// Second resource for tenant-a (must coalesce into tenant-a's isolated batch, never mixed with tenant-b)
	addSpan(func(m pcommon.Map) { m.PutStr("tenant.id", "tenant-a") }, "svc-a-2", "op-a2", 3)
	// Unmatched: disallowed tenant with secret token and long suffix
	addSpan(func(m pcommon.Map) {
		m.PutStr("tenant.id", "evil-Bearer secret-tok-123-"+strings.Repeat("x", 400))
	}, "svc-evil", "op-evil", 4)
	// Unmatched: missing resource attribute
	addSpan(nil, "svc-missing", "op-missing", 5)
	// Unmatched: non-string resource attribute
	addSpan(func(m pcommon.Map) { m.PutInt("tenant.id", 42) }, "svc-int", "op-int", 6)

	return td
}

func TestDynamicRoutingTracesIsolationQuarantineAndClosedTelemetry(t *testing.T) {
	cfg := routingTestConfig(true, false)
	cfg.Redaction.Enabled = true
	cfg.Redaction.BlockedValuePatterns = []string{`Bearer [A-Za-z0-9_-]+`}
	require.NoError(t, cfg.Validate())
	stubValidRoutingAdmin(t, cfg.tableContract())

	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	set := componenttest.NewNopTelemetrySettings()
	set.MeterProvider = mp

	exp, err := newTracesExporter(set, cfg)
	require.NoError(t, err)

	enc, err := protoenc.New(exp.schema)
	require.NoError(t, err)
	qenc, err := protoenc.New(schema.QuarantineTableSchemaForContract(cfg.tableContract()))
	require.NoError(t, err)

	router := newFakeSignalRouter()
	quarantine := &capturingAppender{}
	exp.enc = enc
	exp.router = router
	exp.quarantineEnc = qenc
	exp.quarantine = quarantine

	td := makeRoutedTraces(t)
	require.NoError(t, exp.pushTraceData(context.Background(), td))

	destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}
	destB := bqi.DestinationKey{Project: "tenant-b-proj", Dataset: "otel_b", Table: cfg.Traces.Table}

	assert.Equal(t, 1, router.batchCount(destA))
	assert.Equal(t, 2, router.rowCount(destA))
	assert.Equal(t, 1, router.batchCount(destB))
	assert.Equal(t, 1, router.rowCount(destB))
	assert.Len(t, router.batches, 2, "only allowlisted destinations may receive writes")

	// Verify zero cross-tenant mixing inside each destination's encoded rows.
	for _, wire := range router.batches[destA][0] {
		row := decodeDynamicRow(t, enc.Descriptor(), wire)
		assert.True(t, strings.HasPrefix(row["service_name"].(string), "svc-a"), "tenant-a batch received non-tenant-a row: %v", row["service_name"])
	}
	for _, wire := range router.batches[destB][0] {
		row := decodeDynamicRow(t, enc.Descriptor(), wire)
		assert.Equal(t, "svc-b", row["service_name"])
	}

	// Verify all 3 unmatched spans went to the single quarantine table with
	// error_code=UNMATCHED_ROUTE and redacted, length-bounded intended destination.
	require.Len(t, quarantine.batches, 1)
	require.Len(t, quarantine.batches[0], 3)

	var seenEvil, seenMissing, seenNonString bool
	for _, wire := range quarantine.batches[0] {
		qrow := decodeDynamicRow(t, qenc.Descriptor(), wire)
		assert.Equal(t, "UNMATCHED_ROUTE", qrow["error_code"])
		assert.Equal(t, schema.SignalSpans, qrow["signal"])
		errMsg, _ := qrow["error_message"].(string)
		assert.NotContains(t, errMsg, "secret-tok-123", "redaction must scrub intended destination in error_message")

		rawAttrsStr, ok := qrow["raw_attributes"].(string)
		require.True(t, ok && rawAttrsStr != "", "unmatched route must record routing.intended_destination in raw_attributes")
		var attrs map[string]any
		require.NoError(t, json.Unmarshal([]byte(rawAttrsStr), &attrs))
		intended, ok := attrs["routing.intended_destination"].(string)
		require.True(t, ok && intended != "")
		assert.LessOrEqual(t, len(intended), 256, "intended destination must be length-bounded")
		assert.NotContains(t, intended, "secret-tok-123", "redaction must scrub intended destination in raw_attributes")

		switch qrow["service_name"] {
		case "svc-evil":
			seenEvil = true
			assert.Contains(t, intended, "[REDACTED]")
		case "svc-missing":
			seenMissing = true
			assert.Equal(t, "<missing>", intended)
		case "svc-int":
			seenNonString = true
			assert.Contains(t, intended, "<non-string:")
		}
	}
	assert.True(t, seenEvil && seenMissing && seenNonString)

	// Verify closed self-telemetry labels: route_mode="dynamic", reason="unmatched_route", zero tenant table IDs.
	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))

	var ackDynamic, rejUnmatched int64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			switch m.Name {
			case "otelcol_exporter_bigquery_acknowledged_rows":
				sum := m.Data.(metricdata.Sum[int64])
				for _, dp := range sum.DataPoints {
					mode, ok := dp.Attributes.Value(attribute.Key(metadata.AttrRouteMode))
					require.True(t, ok, "acknowledged_rows must emit route_mode")
					assert.Equal(t, metadata.RouteModeDynamic, mode.AsString())
					ackDynamic += dp.Value
				}
			case "otelcol_exporter_bigquery_rejected_rows":
				sum := m.Data.(metricdata.Sum[int64])
				for _, dp := range sum.DataPoints {
					mode, ok := dp.Attributes.Value(attribute.Key(metadata.AttrRouteMode))
					require.True(t, ok, "rejected_rows must emit route_mode")
					assert.Equal(t, metadata.RouteModeDynamic, mode.AsString())
					reason, _ := dp.Attributes.Value(attribute.Key(metadata.AttrReason))
					if reason.AsString() == "unmatched_route" {
						rejUnmatched += dp.Value
					}
				}
			}
			// No metric may leak tenant table IDs or tenant names.
			if sum, ok := m.Data.(metricdata.Sum[int64]); ok {
				for _, dp := range sum.DataPoints {
					for _, kv := range dp.Attributes.ToSlice() {
						assert.NotContains(t, kv.Value.AsString(), "tenant-a")
						assert.NotContains(t, kv.Value.AsString(), "spans_a")
						assert.NotContains(t, kv.Value.AsString(), "tenant-b")
					}
				}
			}
		}
	}
	assert.Equal(t, int64(3), ackDynamic)
	assert.Equal(t, int64(3), rejUnmatched)
}

func TestDynamicRoutingMultiSignalSharedConfigTables(t *testing.T) {
	cfg := routingTestConfig(false, false)
	require.NoError(t, cfg.Validate())
	stubValidRoutingAdmin(t, cfg.tableContract())

	tracesExp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
	require.NoError(t, err)
	logsExp, err := newLogsExporter(componenttest.NewNopTelemetrySettings(), cfg)
	require.NoError(t, err)
	metricsExp, err := newMetricsExporter(componenttest.NewNopTelemetrySettings(), cfg)
	require.NoError(t, err)

	tracesEnc, err := protoenc.New(tracesExp.schema)
	require.NoError(t, err)
	logsEnc, err := protoenc.New(logsExp.schema)
	require.NoError(t, err)
	metricsEnc, err := protoenc.New(metricsExp.schema)
	require.NoError(t, err)

	tracesRouter := newFakeSignalRouter()
	logsRouter := newFakeSignalRouter()
	metricsRouter := newFakeSignalRouter()
	tracesExp.enc, tracesExp.router = tracesEnc, tracesRouter
	logsExp.enc, logsExp.router = logsEnc, logsRouter
	metricsExp.enc, metricsExp.router = metricsEnc, metricsRouter

	now := pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0))

	td := ptrace.NewTraces()
	for i, tenant := range []string{"tenant-a", "tenant-b-proj.otel_b"} {
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("tenant.id", tenant)
		sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		sp.SetTraceID([16]byte{byte(i + 1), 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15})
		sp.SetSpanID([8]byte{byte(i + 1), 1, 2, 3, 4, 5, 6, 7})
		sp.SetName("op")
		sp.SetStartTimestamp(now)
		sp.SetEndTimestamp(now + 1000)
	}
	require.NoError(t, tracesExp.pushTraceData(context.Background(), td))

	ld := plog.NewLogs()
	for _, tenant := range []string{"tenant-a", "tenant-b-proj.otel_b"} {
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("tenant.id", tenant)
		lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(now)
		lr.Body().SetStr("hello")
	}
	require.NoError(t, logsExp.pushLogData(context.Background(), ld))

	md := pmetric.NewMetrics()
	for _, tenant := range []string{"tenant-a", "tenant-b-proj.otel_b"} {
		rm := md.ResourceMetrics().AppendEmpty()
		rm.Resource().Attributes().PutStr("tenant.id", tenant)
		m := rm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		m.SetName("m")
		dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
		dp.SetTimestamp(now)
		dp.SetDoubleValue(1.0)
	}
	require.NoError(t, metricsExp.pushMetricsData(context.Background(), md))

	// Explicit per-signal overrides for tenant-a, signal defaults for tenant-b.
	assert.Equal(t, 1, tracesRouter.rowCount(bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}))
	assert.Equal(t, 1, tracesRouter.rowCount(bqi.DestinationKey{Project: "tenant-b-proj", Dataset: "otel_b", Table: cfg.Traces.Table}))
	assert.Len(t, tracesRouter.batches, 2)

	assert.Equal(t, 1, logsRouter.rowCount(bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "logs_a"}))
	assert.Equal(t, 1, logsRouter.rowCount(bqi.DestinationKey{Project: "tenant-b-proj", Dataset: "otel_b", Table: cfg.Logs.Table}))
	assert.Len(t, logsRouter.batches, 2)

	assert.Equal(t, 1, metricsRouter.rowCount(bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "metrics_a"}))
	assert.Equal(t, 1, metricsRouter.rowCount(bqi.DestinationKey{Project: "tenant-b-proj", Dataset: "otel_b", Table: cfg.Metrics.Table}))
	assert.Len(t, metricsRouter.batches, 2)
}

func TestDynamicRoutingLogsAndMetricsIsolation(t *testing.T) {
	t.Run("logs_isolation_telemetry_quarantine_and_partial_retry", func(t *testing.T) {
		cfg := routingTestConfig(true, false)
		require.NoError(t, cfg.Validate())
		stubValidRoutingAdmin(t, cfg.tableContract())

		reader := sdkmetric.NewManualReader()
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		set := componenttest.NewNopTelemetrySettings()
		set.MeterProvider = mp

		exp, err := newLogsExporter(set, cfg)
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		qenc, err := protoenc.New(schema.QuarantineTableSchemaForContract(cfg.tableContract()))
		require.NoError(t, err)

		destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "logs_a"}
		destB := bqi.DestinationKey{Project: "tenant-b-proj", Dataset: "otel_b", Table: cfg.Logs.Table}

		router := newFakeSignalRouter()
		router.onAppend = func(_ context.Context, dest bqi.DestinationKey, rows [][]byte) bqi.AppendOutcome {
			if dest == destB {
				return bqi.AppendOutcome{
					Err:     errors.New("transient logs unavailable"),
					Verdict: bqi.Verdict{Class: bqi.Retryable, Label: bqi.LabelUnavailable},
				}
			}
			return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
		}
		quarantine := &capturingAppender{}
		exp.enc = enc
		exp.router = router
		exp.quarantineEnc = qenc
		exp.quarantine = quarantine

		ld := plog.NewLogs()
		now := pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0))
		addLog := func(tenant, svc, body string) {
			rl := ld.ResourceLogs().AppendEmpty()
			rl.Resource().Attributes().PutStr("service.name", svc)
			if tenant != "" {
				rl.Resource().Attributes().PutStr("tenant.id", tenant)
			}
			lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
			lr.SetTimestamp(now)
			lr.Body().SetStr(body)
		}
		addLog("tenant-a", "svc-a", "hello-a")
		addLog("tenant-b-proj.otel_b", "svc-b", "hello-b")
		addLog("unknown-tenant", "svc-u", "hello-u")

		err = exp.pushLogData(context.Background(), ld)
		require.Error(t, err)
		assert.False(t, consumererror.IsPermanent(err))
		var logErr consumererror.Logs
		require.ErrorAs(t, err, &logErr)
		assert.Equal(t, 1, logErr.Data().LogRecordCount(), "only tenant-b's failed log should be returned for retry")
		svc, _ := logErr.Data().ResourceLogs().At(0).Resource().Attributes().Get("service.name")
		assert.Equal(t, "svc-b", svc.AsString())

		assert.Equal(t, 1, router.rowCount(destA))
		assert.Equal(t, 1, router.rowCount(destB))
		require.Len(t, quarantine.batches, 1)
		require.Len(t, quarantine.batches[0], 1)

		qrow := decodeDynamicRow(t, qenc.Descriptor(), quarantine.batches[0][0])
		assert.Equal(t, "UNMATCHED_ROUTE", qrow["error_code"])
		assert.Equal(t, schema.SignalLogs, qrow["signal"])
		var attrs map[string]any
		require.NoError(t, json.Unmarshal([]byte(qrow["raw_attributes"].(string)), &attrs))
		assert.Equal(t, "unknown-tenant", attrs["routing.intended_destination"])

		assertRejectedMetricCount(t, reader, schema.SignalLogs, "unmatched_route", metadata.RouteModeDynamic, 1)
	})

	t.Run("metrics_isolation_telemetry_quarantine_and_partial_retry", func(t *testing.T) {
		cfg := routingTestConfig(true, false)
		require.NoError(t, cfg.Validate())
		stubValidRoutingAdmin(t, cfg.tableContract())

		reader := sdkmetric.NewManualReader()
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		set := componenttest.NewNopTelemetrySettings()
		set.MeterProvider = mp

		exp, err := newMetricsExporter(set, cfg)
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		qenc, err := protoenc.New(schema.QuarantineTableSchemaForContract(cfg.tableContract()))
		require.NoError(t, err)

		destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "metrics_a"}
		destB := bqi.DestinationKey{Project: "tenant-b-proj", Dataset: "otel_b", Table: cfg.Metrics.Table}

		router := newFakeSignalRouter()
		router.onAppend = func(_ context.Context, dest bqi.DestinationKey, rows [][]byte) bqi.AppendOutcome {
			if dest == destB {
				return bqi.AppendOutcome{
					Err:     errors.New("transient metrics unavailable"),
					Verdict: bqi.Verdict{Class: bqi.Retryable, Label: bqi.LabelUnavailable},
				}
			}
			return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
		}
		quarantine := &capturingAppender{}
		exp.enc = enc
		exp.router = router
		exp.quarantineEnc = qenc
		exp.quarantine = quarantine

		md := pmetric.NewMetrics()
		now := pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0))
		addMetric := func(tenant, svc, name string) {
			rm := md.ResourceMetrics().AppendEmpty()
			rm.Resource().Attributes().PutStr("service.name", svc)
			if tenant != "" {
				rm.Resource().Attributes().PutStr("tenant.id", tenant)
			}
			m := rm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
			m.SetName(name)
			dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
			dp.SetTimestamp(now)
			dp.SetDoubleValue(1.5)
		}
		addMetric("tenant-a", "svc-a", "m.a")
		addMetric("tenant-b-proj.otel_b", "svc-b", "m.b")
		addMetric("unknown-tenant", "svc-u", "m.u")

		err = exp.pushMetricsData(context.Background(), md)
		require.Error(t, err)
		assert.False(t, consumererror.IsPermanent(err))
		var metricErr consumererror.Metrics
		require.ErrorAs(t, err, &metricErr)
		assert.Equal(t, 1, metricErr.Data().DataPointCount(), "only tenant-b's failed metric should be returned for retry")
		svc, _ := metricErr.Data().ResourceMetrics().At(0).Resource().Attributes().Get("service.name")
		assert.Equal(t, "svc-b", svc.AsString())

		assert.Equal(t, 1, router.rowCount(destA))
		assert.Equal(t, 1, router.rowCount(destB))
		require.Len(t, quarantine.batches, 1)
		require.Len(t, quarantine.batches[0], 1)

		qrow := decodeDynamicRow(t, qenc.Descriptor(), quarantine.batches[0][0])
		assert.Equal(t, "UNMATCHED_ROUTE", qrow["error_code"])
		assert.Equal(t, schema.SignalMetrics, qrow["signal"])
		var attrs map[string]any
		require.NoError(t, json.Unmarshal([]byte(qrow["raw_attributes"].(string)), &attrs))
		assert.Equal(t, "unknown-tenant", attrs["routing.intended_destination"])

		assertRejectedMetricCount(t, reader, schema.SignalMetrics, "unmatched_route", metadata.RouteModeDynamic, 1)
	})
}

func assertRejectedMetricCount(t *testing.T, reader *sdkmetric.ManualReader, signal, reason, routeMode string, want int64) {
	t.Helper()
	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))
	var got int64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != "otelcol_exporter_bigquery_rejected_rows" {
				continue
			}
			for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
				sig, _ := dp.Attributes.Value(attribute.Key(metadata.AttrSignal))
				rsn, _ := dp.Attributes.Value(attribute.Key(metadata.AttrReason))
				mode, _ := dp.Attributes.Value(attribute.Key(metadata.AttrRouteMode))
				if sig.AsString() == signal && rsn.AsString() == reason && mode.AsString() == routeMode {
					got += dp.Value
				}
			}
		}
	}
	assert.Equal(t, want, got, "unexpected rejected_rows count for signal=%s reason=%s route_mode=%s", signal, reason, routeMode)
}

func makeSingleTenantSpan(tenant string, id byte) ptrace.Traces {
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "svc-"+tenant)
	rs.Resource().Attributes().PutStr("tenant.id", tenant)
	sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	sp.SetTraceID([16]byte{id, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15})
	sp.SetSpanID([8]byte{id, 1, 2, 3, 4, 5, 6, 7})
	sp.SetName(fmt.Sprintf("op-%d", id))
	now := pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0))
	sp.SetStartTimestamp(now)
	sp.SetEndTimestamp(now + 1000)
	return td
}

func TestDynamicRoutingLazyAutoCreateSingleflightAndWriteOnly(t *testing.T) {
	t.Run("auto_create_tables_true_singleflight_dedupes_aliases_and_respects_v1_1_contract", func(t *testing.T) {
		var (
			mu          sync.Mutex
			createCalls = map[string]int{}
			createdMD   = map[string]*bq.TableMetadata{}
		)
		stopCreate := make(chan struct{})
		closeStopCreate := sync.OnceFunc(func() { close(stopCreate) })
		origAdmin := newDestinationAdmin
		t.Cleanup(func() { newDestinationAdmin = origAdmin })

		newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
			key := project + "." + dataset
			return &routingFakeAdmin{
				key: key,
				onCreateTable: func(id string, md *bq.TableMetadata) error {
					timer := time.NewTimer(15 * time.Millisecond)
					defer timer.Stop()
					select {
					case <-timer.C:
					case <-stopCreate:
					}
					mu.Lock()
					createCalls[key+"."+id]++
					createdMD[key+"."+id] = md
					mu.Unlock()
					return nil
				},
			}, nil
		}

		cfg := routingTestConfig(false, true)
		cfg.Limits.OnOversize = "truncate" // selects ContractV1_1
		// Add a second alias pointing to the exact same physical table as tenant-a.
		cfg.Routing.AllowedDestinations = append(cfg.Routing.AllowedDestinations, RoutingDestination{
			Alias:        "tenant-a-alias2",
			Project:      "tenant-a-proj",
			Dataset:      "otel_a",
			TracesTable:  "spans_a",
			LogsTable:    "logs_a",
			MetricsTable: "metrics_a",
		})
		require.NoError(t, cfg.Validate())

		exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		exp.enc = enc
		exp.router = newFakeSignalRouter()
		exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

		// Launch 8 concurrent pushes alternating between both aliases; DDL must
		// execute exactly once for the shared physical table.
		pushCtx, cancelPush := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		errs := make([]error, 8)
		t.Cleanup(func() {
			cancelPush()
			closeStopCreate()
			waitRoutingWaitGroupNonFatal(t, &wg, routingTestWaitTimeout, "concurrent singleflight push goroutines")
		})
		for i := range 8 {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				alias := "tenant-a"
				if idx%2 == 1 {
					alias = "tenant-a-alias2"
				}
				errs[idx] = exp.pushTraceData(pushCtx, makeSingleTenantSpan(alias, byte(idx+1)))
			}(i)
		}
		waitRoutingWaitGroup(t, &wg, routingTestWaitTimeout, "concurrent singleflight push goroutines")
		for i, pushErr := range errs {
			assert.NoError(t, pushErr, "concurrent singleflight push %d", i)
		}

		mu.Lock()
		defer mu.Unlock()
		assert.Equal(t, 1, createCalls["tenant-a-proj.otel_a.spans_a"], "singleflight must reconcile shared physical table exactly once across aliases")
		assert.Equal(t, 0, createCalls["tenant-b-proj.otel_b."+cfg.Traces.Table], "unused destination must not be eagerly created")
		md := createdMD["tenant-a-proj.otel_a.spans_a"]
		require.NotNil(t, md)
		assert.Equal(t, "1", md.Labels[schema.LabelSchemaMajor], "lazy auto_create must respect ContractV1_1 major label")
		assert.Equal(t, "1", md.Labels[schema.LabelSchemaMinor], "lazy auto_create must respect ContractV1_1 minor label")
		assert.Equal(t, "0", md.Labels[schema.LabelSchemaPatch], "lazy auto_create must respect ContractV1_1 patch label")
	})

	t.Run("leader_and_follower_honor_ctx_done_and_shutdown_drains_goleak", func(t *testing.T) {
		defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

		prepareEntered := make(chan struct{})
		prepareExited := make(chan struct{})
		origAdmin := newDestinationAdmin
		t.Cleanup(func() { newDestinationAdmin = origAdmin })

		newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
			return &routingFakeAdmin{
				key: project + "." + dataset,
				onTableMetadataCtx: func(ctx context.Context, _ string) (*bq.TableMetadata, error) {
					close(prepareEntered)
					<-ctx.Done()
					close(prepareExited)
					return nil, ctx.Err()
				},
			}, nil
		}

		cfg := routingTestConfig(false, true)
		require.NoError(t, cfg.Validate())

		exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		exp.enc = enc
		exp.router = newFakeSignalRouter()
		exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
		shutDown := false

		destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}

		start := time.Now()
		leaderCtx, cancelLeader := context.WithTimeout(context.Background(), 30*time.Millisecond)
		leaderErrCh := make(chan error, 1)
		leaderDone := make(chan struct{})
		go func() {
			defer close(leaderDone)
			leaderErrCh <- exp.ensureRoutedDestination(leaderCtx, destA)
		}()
		defer func() {
			cancelLeader()
			if !shutDown {
				shutdownRoutingExporter(t, exp, false)
				shutDown = true
			}
			waitRoutingClosedNonFatal(t, leaderDone, routingTestWaitTimeout, "leader ensureRoutedDestination goroutine")
		}()

		waitRoutingClosed(t, prepareEntered, routingTestWaitTimeout, "destination preparation entry")

		followerCtx, cancelFollower := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancelFollower()
		followerErr := exp.ensureRoutedDestination(followerCtx, destA)
		require.ErrorIs(t, followerErr, context.DeadlineExceeded)
		leaderErr := waitRoutingRecv(t, leaderErrCh, routingTestWaitTimeout, "leader destination preparation result")
		require.ErrorIs(t, leaderErr, context.DeadlineExceeded)
		assert.Less(t, time.Since(start), 500*time.Millisecond, "caller cancellation must return promptly without waiting for default client timeout")

		// Shutdown cancels lifetimeCtx and drains destPrepareWG so no goroutine leaks.
		shutDown = true
		shutdownRoutingExporter(t, exp, true)
		select {
		case <-prepareExited:
		default:
			t.Fatal("shutdown returned before in-flight destination preparation goroutine exited")
		}
	})

	t.Run("auto_create_tables_false_caches_read_only_validation_and_rejects_schema_drift", func(t *testing.T) {
		cfg := routingTestConfig(false, false)
		cfg.Limits.OnOversize = "truncate" // requires ContractV1_1 (is_truncated)
		require.NoError(t, cfg.Validate())

		metaCalls := stubValidRoutingAdmin(t, cfg.tableContract())
		exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		exp.enc = enc
		exp.router = newFakeSignalRouter()
		exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

		require.NoError(t, exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1)))
		require.NoError(t, exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 2)))
		assert.Equal(t, int32(1), metaCalls.Load(), "read-only TableMetadata validation must run once and cache per physical table")

		// Now prove read-only validation rejects 0.3.x labels and missing v1.1.0 is_truncated.
		v11Schema, err := schema.ToBigQuery(schema.SpansTableSchemaForContract(schema.ContractV1_1))
		require.NoError(t, err)
		v10Schema, err := schema.ToBigQuery(schema.SpansTableSchemaForContract(schema.ContractV1))
		require.NoError(t, err)
		for name, badMD := range map[string]*bq.TableMetadata{
			"legacy_0_3_x_labels": {
				Schema: v11Schema,
				Labels: map[string]string{
					schema.LabelSchemaMajor: "0",
					schema.LabelSchemaMinor: "3",
					schema.LabelSchemaPatch: "0",
				},
			},
			"missing_is_truncated_under_truncate_mode": {
				Schema: v10Schema,
				Labels: schema.ContractLabels(schema.ContractV1),
			},
		} {
			t.Run(name, func(t *testing.T) {
				orig := newDestinationAdmin
				t.Cleanup(func() { newDestinationAdmin = orig })
				newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
					return &routingFakeAdmin{
						key: project + "." + dataset,
						onTableMetadata: func(string) (*bq.TableMetadata, error) {
							return badMD, nil
						},
						onCreateTable: func(id string, _ *bq.TableMetadata) error {
							return fmt.Errorf("must never call CreateTable(%s) when auto_create.tables=false", id)
						},
					}, nil
				}

				badExp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
				require.NoError(t, err)
				badExp.enc = enc
				badExp.router = newFakeSignalRouter()
				badExp.lifetimeCtx, badExp.lifetimeCancel = context.WithCancel(context.Background())
				t.Cleanup(func() { shutdownRoutingExporter(t, badExp, false) })

				pushErr := badExp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 9))
				require.Error(t, pushErr)
				assert.True(t, consumererror.IsPermanent(pushErr), "schema mismatch in read-only mode must be permanent")
			})
		}
	})

	t.Run("transient_503_prepare_error_retries_and_recovers", func(t *testing.T) {
		origAdmin := newDestinationAdmin
		t.Cleanup(func() { newDestinationAdmin = origAdmin })

		var attempts atomic.Int32
		newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
			return &routingFakeAdmin{
				key: project + "." + dataset,
				onCreateTable: func(id string, _ *bq.TableMetadata) error {
					if id == "spans_a" && attempts.Add(1) == 1 {
						return &googleapi.Error{Code: 503, Message: "backend unavailable"}
					}
					return nil
				},
			}, nil
		}

		reader := sdkmetric.NewManualReader()
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		set := componenttest.NewNopTelemetrySettings()
		set.MeterProvider = mp

		cfg := routingTestConfig(false, true)
		require.NoError(t, cfg.Validate())

		exp, err := newTracesExporter(set, cfg)
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		exp.enc = enc
		exp.router = newFakeSignalRouter()
		exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

		err = exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1))
		require.Error(t, err)
		assert.False(t, consumererror.IsPermanent(err), "503 prepare failure must be retryable, not permanent")
		var traceErr consumererror.Traces
		require.ErrorAs(t, err, &traceErr)
		assert.Equal(t, 1, traceErr.Data().SpanCount())

		// Verify retries metric recorded with route_mode="dynamic" and error_code="unavailable".
		var rm metricdata.ResourceMetrics
		require.NoError(t, reader.Collect(context.Background(), &rm))
		var retryCount int64
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				if m.Name != "otelcol_exporter_bigquery_retries" {
					continue
				}
				for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
					code, _ := dp.Attributes.Value(attribute.Key(metadata.AttrClass))
					mode, _ := dp.Attributes.Value(attribute.Key(metadata.AttrRouteMode))
					if code.AsString() == bqi.LabelUnavailable && mode.AsString() == metadata.RouteModeDynamic {
						retryCount += dp.Value
					}
				}
			}
		}
		assert.Equal(t, int64(1), retryCount)

		// Transient 503 must NOT be negative-cached; retry succeeds immediately.
		require.NoError(t, exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 2)))
		assert.Equal(t, int32(2), attempts.Load())
	})
}

func TestDynamicRoutingPartialRetryIsolatesFailedDestination(t *testing.T) {
	cfg := routingTestConfig(false, false)
	require.NoError(t, cfg.Validate())
	stubValidRoutingAdmin(t, cfg.tableContract())

	exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
	require.NoError(t, err)
	enc, err := protoenc.New(exp.schema)
	require.NoError(t, err)

	destB := bqi.DestinationKey{Project: "tenant-b-proj", Dataset: "otel_b", Table: cfg.Traces.Table}
	router := newFakeSignalRouter()
	router.onAppend = func(_ context.Context, dest bqi.DestinationKey, rows [][]byte) bqi.AppendOutcome {
		if dest == destB {
			return bqi.AppendOutcome{
				Err:     errors.New("transient unavailable"),
				Verdict: bqi.Verdict{Class: bqi.Retryable, Label: bqi.LabelUnavailable},
			}
		}
		return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
	}
	exp.enc = enc
	exp.router = router

	td := makeRoutedTraces(t)
	err = exp.pushTraceData(context.Background(), td)
	require.Error(t, err)
	assert.False(t, consumererror.IsPermanent(err))

	var traceErr consumererror.Traces
	require.ErrorAs(t, err, &traceErr)
	retryData := traceErr.Data()
	assert.Equal(t, 1, retryData.SpanCount(), "only tenant-b's failed span should be returned for retry")
	svc, _ := retryData.ResourceSpans().At(0).Resource().Attributes().Get("service.name")
	assert.Equal(t, "svc-b", svc.AsString())
}

func TestDynamicRoutingStartWiresBackpressureRoutedSentinel(t *testing.T) {
	srv := bqfake.NewServer(t)
	srv.EnqueueFault(bqfake.Fault{
		Mode: bqfake.FaultResourceExhausted,
	})

	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	set := componenttest.NewNopTelemetrySettings()
	set.MeterProvider = mp

	cfg := routingTestConfig(false, false)
	cfg.Credentials.JSON = ""
	cfg.Endpoint.URL = srv.Addr()
	cfg.Endpoint.Insecure = true
	cfg.Endpoint.WithoutAuthentication = true
	cfg.Write.Backpressure.Enabled = true
	cfg.Write.Backpressure.RecoveryInterval = time.Millisecond
	require.NoError(t, cfg.Validate())

	exp, err := newTracesExporter(set, cfg)
	require.NoError(t, err)
	require.NoError(t, exp.start(context.Background(), componenttest.NewNopHost()))
	t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

	// Push one span for tenant-a; the ResourceExhausted fault triggers a real
	// backpressure event through the Router -> Writer -> routedWriterObserver path.
	_ = exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1))

	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))

	seen := map[string]bool{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			switch m.Name {
			case "otelcol_exporter_bigquery_backpressure_events":
				for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
					tbl, _ := dp.Attributes.Value(attribute.Key(metadata.AttrTable))
					mode, _ := dp.Attributes.Value(attribute.Key(metadata.AttrRouteMode))
					assert.Equal(t, metadata.RoutedTableSentinel, tbl.AsString())
					assert.Equal(t, metadata.RouteModeDynamic, mode.AsString())
					seen[m.Name] = true
				}
			case "otelcol_exporter_bigquery_backpressure_level":
				for _, dp := range m.Data.(metricdata.Gauge[float64]).DataPoints {
					tbl, _ := dp.Attributes.Value(attribute.Key(metadata.AttrTable))
					mode, _ := dp.Attributes.Value(attribute.Key(metadata.AttrRouteMode))
					assert.Equal(t, metadata.RoutedTableSentinel, tbl.AsString())
					assert.Equal(t, metadata.RouteModeDynamic, mode.AsString())
					seen[m.Name] = true
				}
			case "otelcol_exporter_bigquery_effective_request_bytes":
				for _, dp := range m.Data.(metricdata.Gauge[int64]).DataPoints {
					tbl, _ := dp.Attributes.Value(attribute.Key(metadata.AttrTable))
					mode, _ := dp.Attributes.Value(attribute.Key(metadata.AttrRouteMode))
					assert.Equal(t, metadata.RoutedTableSentinel, tbl.AsString())
					assert.Equal(t, metadata.RouteModeDynamic, mode.AsString())
					seen[m.Name] = true
				}
			}
		}
	}
	assert.True(t, seen["otelcol_exporter_bigquery_backpressure_events"], "expected real backpressure_events metric with <routed> sentinel")
	assert.True(t, seen["otelcol_exporter_bigquery_backpressure_level"], "expected real backpressure_level metric with <routed> sentinel")
	assert.True(t, seen["otelcol_exporter_bigquery_effective_request_bytes"], "expected real effective_request_bytes metric with <routed> sentinel")
}

type routingFakeAdmin struct {
	key                string
	onDatasetMetadata  func(ctx context.Context) (*bq.DatasetMetadata, error)
	onCreateDataset    func(ctx context.Context, md *bq.DatasetMetadata) error
	onTableMetadata    func(id string) (*bq.TableMetadata, error)
	onTableMetadataCtx func(ctx context.Context, id string) (*bq.TableMetadata, error)
	onCreateTable      func(id string, md *bq.TableMetadata) error
	onRunDDL           func(ctx context.Context, ddl string) error
	onClose            func() error
}

func (a *routingFakeAdmin) DatasetMetadata(ctx context.Context) (*bq.DatasetMetadata, error) {
	if a.onDatasetMetadata != nil {
		return a.onDatasetMetadata(ctx)
	}
	return &bq.DatasetMetadata{Location: "US"}, nil
}
func (a *routingFakeAdmin) CreateDataset(ctx context.Context, md *bq.DatasetMetadata) error {
	if a.onCreateDataset != nil {
		return a.onCreateDataset(ctx, md)
	}
	return nil
}
func (a *routingFakeAdmin) TableMetadata(ctx context.Context, id string) (*bq.TableMetadata, error) {
	if a.onTableMetadataCtx != nil {
		return a.onTableMetadataCtx(ctx, id)
	}
	if a.onTableMetadata != nil {
		return a.onTableMetadata(id)
	}
	return nil, &googleapi.Error{Code: 404, Message: "not found"}
}
func (a *routingFakeAdmin) CreateTable(_ context.Context, id string, md *bq.TableMetadata) error {
	if a.onCreateTable != nil {
		return a.onCreateTable(id, md)
	}
	return nil
}
func (a *routingFakeAdmin) UpdateTable(context.Context, string, bq.TableMetadataToUpdate, string) error {
	return nil
}
func (a *routingFakeAdmin) RoutineMetadata(context.Context, string) (*bq.RoutineMetadata, error) {
	return nil, &googleapi.Error{Code: 404, Message: "not found"}
}
func (a *routingFakeAdmin) RunDDL(ctx context.Context, ddl string) error {
	if a.onRunDDL != nil {
		return a.onRunDDL(ctx, ddl)
	}
	return nil
}
func (a *routingFakeAdmin) Close() error {
	if a.onClose != nil {
		return a.onClose()
	}
	return nil
}

func TestDynamicRoutingPrepareSecurityGuardsAndAuthCleanup(t *testing.T) {
	t.Run("runs_policy_universe_check_and_closes_admin_before_auth_cleanup", func(t *testing.T) {
		origAdmin := newDestinationAdmin
		origCreds := newRunningCredentials
		t.Cleanup(func() {
			newDestinationAdmin = origAdmin
			newRunningCredentials = origCreds
		})

		var (
			mu             sync.Mutex
			events         []string
			gotPolicy      bool
			gotUniverse    string
			runningCredCnt int
		)
		newRunningCredentials = func(
			_ credentials.DetectOptions, _ []byte, policy googlehttp.CredentialsPolicy, clientUniverse string,
		) (*auth.Credentials, func(), error) {
			mu.Lock()
			runningCredCnt++
			gotPolicy = policy != nil
			gotUniverse = clientUniverse
			mu.Unlock()
			creds := auth.NewCredentials(&auth.CredentialsOptions{})
			return creds, func() {
				mu.Lock()
				events = append(events, "authCleanup")
				mu.Unlock()
			}, nil
		}
		newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
			return &routingFakeAdmin{
				key: project + "." + dataset,
				onClose: func() error {
					mu.Lock()
					events = append(events, "admin.Close")
					mu.Unlock()
					return nil
				},
			}, nil
		}

		cfg := routingTestConfig(false, true)
		cfg.Credentials.UniverseDomain = "sovereign.example"
		cfg.Credentials.JSON = configopaque.String(`{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":"rtok","universe_domain":"sovereign.example"}`)
		require.NoError(t, cfg.Validate())

		exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		exp.lifetimeCtx = context.Background()

		dest := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}
		validated, deferred, prepErr := exp.prepareRoutedDestination(context.Background(), dest)
		require.NoError(t, prepErr)
		assert.True(t, validated)
		assert.False(t, deferred)

		mu.Lock()
		defer mu.Unlock()
		assert.Equal(t, 1, runningCredCnt, "prepareRoutedDestination must invoke running credentials path so GDCH/universe/mTLS guards execute")
		assert.True(t, gotPolicy, "GDCH credentials policy must be wired")
		assert.Equal(t, "sovereign.example", gotUniverse, "universe domain check must be wired")
		assert.Equal(t, []string{"admin.Close", "authCleanup"}, events, "admin.Close must run before authCleanup")
	})

	t.Run("gdch_adc_without_sts_audience_fails_closed", func(t *testing.T) {
		gdchFile := filepath.Join(t.TempDir(), "gdch.json")
		require.NoError(t, os.WriteFile(gdchFile, []byte(`{"type":"gdch_service_account","format_version":"1","project":"p","private_key_id":"k","private_key":"x","name":"n","token_uri":"https://sts.example/token","ca_cert_path":"/tmp/ca.pem"}`), 0o600))
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", gdchFile)

		cfg := routingTestConfig(false, true)
		cfg.Credentials.JSON = "" // use ADC -> gdchFile
		require.NoError(t, cfg.Validate())

		exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		exp.lifetimeCtx = context.Background()

		dest := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}
		_, _, prepErr := exp.prepareRoutedDestination(context.Background(), dest)
		require.Error(t, prepErr)
		assert.ErrorContains(t, prepErr, "gdch_service_account")
	})
}

func TestDynamicRoutingPermanent403NegativeCacheAndQuarantine(t *testing.T) {
	origAdmin := newDestinationAdmin
	t.Cleanup(func() { newDestinationAdmin = origAdmin })

	var adminCalls atomic.Int32
	newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
		adminCalls.Add(1)
		return &routingFakeAdmin{
			key: project + "." + dataset,
			onCreateTable: func(string, *bq.TableMetadata) error {
				return &googleapi.Error{Code: 403, Message: "forbidden"}
			},
		}, nil
	}

	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	set := componenttest.NewNopTelemetrySettings()
	set.MeterProvider = mp

	cfg := routingTestConfig(true, true)
	require.NoError(t, cfg.Validate())

	exp, err := newTracesExporter(set, cfg)
	require.NoError(t, err)
	enc, err := protoenc.New(exp.schema)
	require.NoError(t, err)
	qenc, err := protoenc.New(schema.QuarantineTableSchemaForContract(cfg.tableContract()))
	require.NoError(t, err)
	quarantine := &capturingAppender{}
	exp.enc = enc
	exp.router = newFakeSignalRouter()
	exp.quarantineEnc = qenc
	exp.quarantine = quarantine
	exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
	t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

	err = exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1))
	require.Error(t, err)
	assert.True(t, consumererror.IsPermanent(err), "403 destination preparation error must be classified permanent")
	require.Len(t, quarantine.batches, 1, "permanently rejected destination preparation must quarantine rows")

	qrow := decodeDynamicRow(t, qenc.Descriptor(), quarantine.batches[0][0])
	assert.Equal(t, "REQUEST_PERMANENT", qrow["error_code"])
	var attrs map[string]any
	require.NoError(t, json.Unmarshal([]byte(qrow["raw_attributes"].(string)), &attrs))
	assert.Equal(t, "tenant-a-proj.otel_a.spans_a", attrs["routing.intended_destination"])

	// Second push within TTL must hit negative cache and not hammer admin client.
	err = exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 2))
	require.Error(t, err)
	assert.True(t, consumererror.IsPermanent(err))
	assert.Equal(t, int32(1), adminCalls.Load(), "bounded negative cache must prevent hammering admin on repeated 403s")

	assertRejectedMetricCount(t, reader, schema.SignalSpans, string(transformReasonRequestPermanent), metadata.RouteModeDynamic, 2)
}

const transformReasonRequestPermanent = "request_permanent"

func TestDynamicRoutingPermanentRejectionCarriesIntendedDestinationAndDiagDestination(t *testing.T) {
	cfg := routingTestConfig(true, false)
	cfg.Limits.MaxValueBytes = 8
	require.NoError(t, cfg.Validate())
	stubValidRoutingAdmin(t, cfg.tableContract())

	core, logs := observer.New(zap.DebugLevel)
	set := componenttest.NewNopTelemetrySettings()
	set.Logger = zap.New(core)

	exp, err := newTracesExporter(set, cfg)
	require.NoError(t, err)
	enc, err := protoenc.New(exp.schema)
	require.NoError(t, err)
	qenc, err := protoenc.New(schema.QuarantineTableSchemaForContract(cfg.tableContract()))
	require.NoError(t, err)
	quarantine := &capturingAppender{}
	exp.enc = enc
	exp.router = newFakeSignalRouter()
	exp.quarantineEnc = qenc
	exp.quarantine = quarantine

	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("service.name", "svc-a")
	rs.Resource().Attributes().PutStr("tenant.id", "tenant-a")
	sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	sp.SetTraceID([16]byte{1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15})
	sp.SetSpanID([8]byte{1, 1, 2, 3, 4, 5, 6, 7})
	sp.SetName("this-name-exceeds-eight-bytes")
	now := pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0))
	sp.SetStartTimestamp(now)
	sp.SetEndTimestamp(now + 1000)

	require.NoError(t, exp.pushTraceData(context.Background(), td))
	require.Len(t, quarantine.batches, 1)
	require.Len(t, quarantine.batches[0], 1)

	qrow := decodeDynamicRow(t, qenc.Descriptor(), quarantine.batches[0][0])
	assert.Equal(t, "VALUE_SIZE", qrow["error_code"])
	rawAttrsStr, ok := qrow["raw_attributes"].(string)
	require.True(t, ok && rawAttrsStr != "")
	var attrs map[string]any
	require.NoError(t, json.Unmarshal([]byte(rawAttrsStr), &attrs))
	assert.Equal(t, "tenant-a-proj.otel_a.spans_a", attrs["routing.intended_destination"])

	// Diagnostic log for rejected routed rows must carry the routed destination table ID.
	var sawRoutedDestLog bool
	for _, entry := range logs.All() {
		if entry.ContextMap()["destination"] == "tenant-a-proj.otel_a.spans_a" {
			sawRoutedDestLog = true
			break
		}
	}
	assert.True(t, sawRoutedDestLog, "expected diagnostic log to carry routed destination tenant-a-proj.otel_a.spans_a")
}

func TestClassifyDestinationPrepareError(t *testing.T) {
	tests := []struct {
		name      string
		err       error
		wantPerm  bool
		wantLabel string
	}{
		{
			name:      "bq_error_rate_limit_exceeded_transient",
			err:       fmt.Errorf("ddl: %w", &bq.Error{Reason: "rateLimitExceeded", Message: "too many requests"}),
			wantPerm:  false,
			wantLabel: bqi.LabelQuota,
		},
		{
			name:      "bq_error_value_job_rate_limit_transient",
			err:       fmt.Errorf("ddl: %w", bq.Error{Reason: "jobRateLimitExceeded", Message: "too many jobs"}),
			wantPerm:  false,
			wantLabel: bqi.LabelQuota,
		},
		{
			name:      "bq_error_quota_exceeded_transient",
			err:       &bq.Error{Reason: "quotaExceeded", Message: "quota"},
			wantPerm:  false,
			wantLabel: bqi.LabelQuota,
		},
		{
			name:      "bq_error_backend_error_transient",
			err:       &bq.Error{Reason: "backendError", Message: "backend"},
			wantPerm:  false,
			wantLabel: bqi.LabelInternal,
		},
		{
			name:      "bq_error_internal_error_transient",
			err:       &bq.Error{Reason: "internalError", Message: "internal"},
			wantPerm:  false,
			wantLabel: bqi.LabelInternal,
		},
		{
			name:      "bq_error_stopped_transient",
			err:       &bq.Error{Reason: "stopped", Message: "stopped"},
			wantPerm:  false,
			wantLabel: bqi.LabelCanceled,
		},
		{
			name:      "bq_error_access_denied_permanent",
			err:       &bq.Error{Reason: "accessDenied", Message: "denied"},
			wantPerm:  true,
			wantLabel: bqi.LabelPermission,
		},
		{
			name:      "bq_error_not_found_permanent",
			err:       &bq.Error{Reason: "notFound", Message: "missing"},
			wantPerm:  true,
			wantLabel: bqi.LabelInvalidStream,
		},
		{
			name:      "bq_error_invalid_permanent",
			err:       &bq.Error{Reason: "invalid", Message: "bad arg"},
			wantPerm:  true,
			wantLabel: bqi.LabelInvalidArgument,
		},
		{
			name:      "bq_error_invalid_query_permanent",
			err:       &bq.Error{Reason: "invalidQuery", Message: "bad query"},
			wantPerm:  true,
			wantLabel: bqi.LabelInvalidArgument,
		},
		{
			name:      "bq_error_duplicate_transient_conflict",
			err:       &bq.Error{Reason: "duplicate", Message: "duplicate"},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name:      "bq_error_conflict_transient",
			err:       &bq.Error{Reason: "conflict", Message: "conflict"},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name:      "bq_error_upper_snake_rate_limit_exceeded_transient",
			err:       &bq.Error{Reason: "RATE_LIMIT_EXCEEDED", Message: "slow down"},
			wantPerm:  false,
			wantLabel: bqi.LabelQuota,
		},
		{
			name:      "bq_error_upper_snake_backend_error_transient",
			err:       &bq.Error{Reason: "BACKEND_ERROR", Message: "backend"},
			wantPerm:  false,
			wantLabel: bqi.LabelInternal,
		},
		{
			name:      "bq_error_upper_snake_access_denied_permanent",
			err:       &bq.Error{Reason: "ACCESS_DENIED", Message: "denied"},
			wantPerm:  true,
			wantLabel: bqi.LabelPermission,
		},
		{
			name:      "bq_error_upper_snake_not_found_permanent",
			err:       &bq.Error{Reason: "NOT_FOUND", Message: "missing"},
			wantPerm:  true,
			wantLabel: bqi.LabelInvalidStream,
		},
		{
			name:      "bq_error_upper_snake_invalid_query_permanent",
			err:       &bq.Error{Reason: "INVALID_QUERY", Message: "bad sql"},
			wantPerm:  true,
			wantLabel: bqi.LabelInvalidArgument,
		},
		{
			name:      "http_408_request_timeout_transient",
			err:       &googleapi.Error{Code: 408, Message: "request timeout"},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name:      "http_409_conflict_transient",
			err:       &googleapi.Error{Code: 409, Message: "already exists"},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name:      "http_412_precondition_failed_etag_transient",
			err:       &googleapi.Error{Code: 412, Message: "etag mismatch"},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name:      "http_403_rate_limit_exceeded_transient_quota",
			err:       &googleapi.Error{Code: 403, Errors: []googleapi.ErrorItem{{Reason: "rateLimitExceeded"}}},
			wantPerm:  false,
			wantLabel: bqi.LabelQuota,
		},
		{
			name:      "http_403_upper_snake_rate_limit_exceeded_transient_quota",
			err:       &googleapi.Error{Code: 403, Errors: []googleapi.ErrorItem{{Reason: "RATE_LIMIT_EXCEEDED"}}},
			wantPerm:  false,
			wantLabel: bqi.LabelQuota,
		},
		{
			name:      "http_403_upper_snake_user_rate_limit_exceeded_transient_quota",
			err:       &googleapi.Error{Code: 403, Errors: []googleapi.ErrorItem{{Reason: "USER_RATE_LIMIT_EXCEEDED"}}},
			wantPerm:  false,
			wantLabel: bqi.LabelQuota,
		},
		{
			name:      "http_403_upper_snake_quota_exceeded_transient_quota",
			err:       &googleapi.Error{Code: 403, Errors: []googleapi.ErrorItem{{Reason: "QUOTA_EXCEEDED"}}},
			wantPerm:  false,
			wantLabel: bqi.LabelQuota,
		},
		{
			name: "grpc_permission_denied_aip193_errorinfo_rate_limit_exceeded_transient_quota",
			err: func() error {
				st, err := status.New(codes.PermissionDenied, "rate limit").WithDetails(&errdetails.ErrorInfo{
					Reason: "RATE_LIMIT_EXCEEDED",
					Domain: "bigquery.googleapis.com",
				})
				require.NoError(t, err)
				return fmt.Errorf("wrap: %w", st.Err())
			}(),
			wantPerm:  false,
			wantLabel: bqi.LabelQuota,
		},
		{
			name:      "http_403_aip193_json_errorinfo_rate_limit_exceeded_transient_quota",
			err:       &googleapi.Error{Code: 403, Message: "rate limit", Body: `{"error":{"code":403,"message":"rate limit","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"RATE_LIMIT_EXCEEDED","domain":"bigquery.googleapis.com"}]}}`},
			wantPerm:  false,
			wantLabel: bqi.LabelQuota,
		},
		{
			name:      "http_403_aip193_json_errorinfo_quota_exceeded_transient_quota",
			err:       &googleapi.Error{Code: 403, Message: "quota exceeded", Body: `{"error":{"code":403,"message":"quota exceeded","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"QUOTA_EXCEEDED","domain":"bigquery.googleapis.com"}]}}`},
			wantPerm:  false,
			wantLabel: bqi.LabelQuota,
		},
		{
			name: "gensupport_wrapped_http_403_aip193_errorinfo_rate_limit_exceeded_transient_quota",
			err: wrapGensupportError(t, &googleapi.Error{
				Code:    403,
				Message: "rate limit",
				Body:    `{"error":{"code":403,"message":"rate limit","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"RATE_LIMIT_EXCEEDED","domain":"bigquery.googleapis.com"}]}}`,
			}),
			wantPerm:  false,
			wantLabel: bqi.LabelQuota,
		},
		{
			name: "gensupport_wrapped_http_403_aip193_errorinfo_quota_exceeded_transient_quota",
			err: wrapGensupportError(t, &googleapi.Error{
				Code:    403,
				Message: "quota exceeded",
				Body:    `{"error":{"code":403,"message":"quota exceeded","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"QUOTA_EXCEEDED","domain":"bigquery.googleapis.com"}]}}`,
			}),
			wantPerm:  false,
			wantLabel: bqi.LabelQuota,
		},
		{
			name: "gensupport_wrapped_http_400_aip193_errorinfo_table_unavailable_transient",
			err: wrapGensupportError(t, &googleapi.Error{
				Code:    400,
				Message: "table unavailable",
				Body:    `{"error":{"code":400,"message":"table unavailable","status":"INVALID_ARGUMENT","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"TABLE_UNAVAILABLE","domain":"bigquery.googleapis.com"}]}}`,
			}),
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "gensupport_wrapped_http_403_aip193_errorinfo_resource_quota_exceeded_transient_quota",
			err: wrapGensupportError(t, &googleapi.Error{
				Code:    403,
				Message: "resource quota exceeded",
				Body:    `{"error":{"code":403,"message":"resource quota exceeded","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"RESOURCE_QUOTA_EXCEEDED","domain":"bigquery.googleapis.com"}]}}`,
			}),
			wantPerm:  false,
			wantLabel: bqi.LabelQuota,
		},
		{
			name: "gensupport_wrapped_http_403_aip193_quota_failure_with_retry_info_transient_quota",
			err: wrapGensupportError(t, &googleapi.Error{
				Code:    403,
				Message: "quota exceeded",
				Body:    `{"error":{"code":403,"message":"quota exceeded","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.QuotaFailure","violations":[{"subject":"project:123","description":"Too many table updates"}]},{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"5s"}]}}`,
			}),
			wantPerm:  false,
			wantLabel: bqi.LabelQuota,
		},
		{
			name: "gensupport_wrapped_http_403_aip193_quota_failure_without_retry_info_permanent_permission",
			err: wrapGensupportError(t, &googleapi.Error{
				Code:    403,
				Message: "quota exceeded",
				Body:    `{"error":{"code":403,"message":"quota exceeded","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.QuotaFailure","violations":[{"subject":"project:123","description":"Hard quota limit"}]}]}}`,
			}),
			wantPerm:  true,
			wantLabel: bqi.LabelPermission,
		},
		{
			name: "gensupport_wrapped_http_403_aip193_iam_permission_denied_permanent_permission",
			err: wrapGensupportError(t, &googleapi.Error{
				Code:    403,
				Message: "permission denied",
				Body:    `{"error":{"code":403,"message":"permission denied","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"IAM_PERMISSION_DENIED","domain":"bigquery.googleapis.com"}]}}`,
			}),
			wantPerm:  true,
			wantLabel: bqi.LabelPermission,
		},
		{
			name:      "http_403_aip193_json_errorinfo_user_rate_limit_exceeded_transient_quota",
			err:       &googleapi.Error{Code: 403, Message: "user rate limit", Body: `{"error":{"code":403,"message":"user rate limit","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"USER_RATE_LIMIT_EXCEEDED","domain":"bigquery.googleapis.com"}]}}`},
			wantPerm:  false,
			wantLabel: bqi.LabelQuota,
		},
		{
			name:      "context_deadline_exceeded_transient",
			err:       fmt.Errorf("prepare timed out: %w", context.DeadlineExceeded),
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name:      "http_403_user_rate_limit_exceeded_transient_quota",
			err:       &googleapi.Error{Code: 403, Errors: []googleapi.ErrorItem{{Reason: "userRateLimitExceeded"}}},
			wantPerm:  false,
			wantLabel: bqi.LabelQuota,
		},
		{
			name:      "http_403_quota_exceeded_transient_quota",
			err:       &googleapi.Error{Code: 403, Errors: []googleapi.ErrorItem{{Reason: "quotaExceeded"}}},
			wantPerm:  false,
			wantLabel: bqi.LabelQuota,
		},
		{
			name:      "http_403_access_denied_permanent",
			err:       &googleapi.Error{Code: 403, Errors: []googleapi.ErrorItem{{Reason: "accessDenied"}}},
			wantPerm:  true,
			wantLabel: bqi.LabelPermission,
		},
		{
			name:      "http_507_other_5xx_transient",
			err:       &googleapi.Error{Code: 507, Message: "insufficient storage"},
			wantPerm:  false,
			wantLabel: bqi.LabelInternal,
		},
		{
			name:      "http_501_not_implemented_permanent",
			err:       &googleapi.Error{Code: 501, Message: "not implemented"},
			wantPerm:  true,
			wantLabel: bqi.LabelInvalidArgument,
		},
		{
			name: "url_error_wrapped_universe_domain_mismatch_permanent",
			err: &url.Error{
				Op:  "Get",
				URL: "https://bigquery.googleapis.com/bigquery/v2/projects/p/datasets/d",
				Err: errors.New(`the configured universe domain ("sovereign.example") does not match the universe domain found in the credentials ("googleapis.com")`),
			},
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name: "url_error_wrapped_tls_certificate_verification_permanent",
			err: &url.Error{
				Op:  "Get",
				URL: "https://bigquery.googleapis.com/bigquery/v2/projects/p/datasets/d",
				Err: &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}},
			},
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name: "url_error_wrapped_x509_hostname_permanent",
			err: &url.Error{
				Op:  "Get",
				URL: "https://bigquery.googleapis.com/bigquery/v2/projects/p/datasets/d",
				Err: x509.HostnameError{Host: "bigquery.googleapis.com"},
			},
			wantPerm:  true,
			wantLabel: bqi.LabelAuth,
		},
		{
			name: "url_error_wrapped_net_op_error_transient",
			err: &url.Error{
				Op:  "Get",
				URL: "https://bigquery.googleapis.com/bigquery/v2/projects/p/datasets/d",
				Err: &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")},
			},
			wantPerm:  false,
			wantLabel: bqi.LabelConnection,
		},
		{
			name: "url_error_wrapped_metadata_universe_lookup_net_error_transient",
			err: &url.Error{
				Op:  "Get",
				URL: "https://bigquery.googleapis.com/bigquery/v2/projects/p/datasets/d",
				Err: fmt.Errorf("looking up the universe domain of metadata server credentials: %w", &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("i/o timeout")}),
			},
			wantPerm:  false,
			wantLabel: bqi.LabelConnection,
		},
		{
			name:      "unknown_error_with_schema_and_label_in_dataset_name_is_transient",
			err:       errors.New("temporary hiccup reading tenant_schema_label_ds"),
			wantPerm:  false,
			wantLabel: bqi.LabelUnknown,
		},
		{
			name:      "typed_permanent_prepare_error_missing_dataset",
			err:       wrapPermanentPrepareError(bqi.LabelInvalidStream, errors.New("destination dataset p.d does not exist")),
			wantPerm:  true,
			wantLabel: bqi.LabelInvalidStream,
		},
		{
			name:      "typed_permanent_prepare_error_schema_mismatch",
			err:       wrapPermanentPrepareError(bqi.LabelSchemaMismatch, errors.New("incompatible schema")),
			wantPerm:  true,
			wantLabel: bqi.LabelSchemaMismatch,
		},
		{
			name:      "writer_closed_is_transient_shutdown",
			err:       errWriterClosed,
			wantPerm:  false,
			wantLabel: bqi.LabelShutdown,
		},
		{
			name: "http_403_resourceExhausted_is_transient_quota",
			err: &googleapi.Error{
				Code:    403,
				Message: "Resource exhausted",
				Errors:  []googleapi.ErrorItem{{Reason: "resourceExhausted", Message: "Resource exhausted"}},
			},
			wantPerm:  false,
			wantLabel: bqi.LabelQuota,
		},
		{
			name:      "bq_error_resourceExhausted_is_transient_quota",
			err:       &bq.Error{Reason: "resourceExhausted", Message: "Resource exhausted"},
			wantPerm:  false,
			wantLabel: bqi.LabelQuota,
		},
		{
			name: "grpc_permission_denied_RESOURCE_EXHAUSTED_is_transient_quota",
			err: func() error {
				st, err := status.New(codes.PermissionDenied, "resource exhausted").WithDetails(&errdetails.ErrorInfo{
					Reason: "RESOURCE_EXHAUSTED",
					Domain: "bigquery.googleapis.com",
				})
				require.NoError(t, err)
				return st.Err()
			}(),
			wantPerm:  false,
			wantLabel: bqi.LabelQuota,
		},
		{
			name: "grpc_permission_denied_IAM_PERMISSION_DENIED_is_permanent_permission",
			err: func() error {
				st, err := status.New(codes.PermissionDenied, "IAM permission denied").WithDetails(&errdetails.ErrorInfo{
					Reason: "IAM_PERMISSION_DENIED",
					Domain: "bigquery.googleapis.com",
				})
				require.NoError(t, err)
				return st.Err()
			}(),
			wantPerm:  true,
			wantLabel: bqi.LabelPermission,
		},
		{
			name:      "grpc_permission_denied_no_error_info_is_permanent_permission",
			err:       status.Error(codes.PermissionDenied, "Access Denied: Table p:d.t"),
			wantPerm:  true,
			wantLabel: bqi.LabelPermission,
		},
		{
			name: "http_400_jobBackendError_is_transient_unavailable",
			err: &googleapi.Error{
				Code:    400,
				Message: "Backend error during job execution",
				Errors:  []googleapi.ErrorItem{{Reason: "jobBackendError", Message: "Backend error"}},
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "http_400_storageUnusable_is_transient_unavailable",
			err: &googleapi.Error{
				Code:    400,
				Message: "Storage temporarily unusable",
				Errors:  []googleapi.ErrorItem{{Reason: "storageUnusable", Message: "Storage temporarily unusable"}},
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "http_400_jobInternalError_is_transient_internal",
			err: &googleapi.Error{
				Code:    400,
				Message: "Internal job error",
				Errors:  []googleapi.ErrorItem{{Reason: "jobInternalError", Message: "Internal job error"}},
			},
			wantPerm:  false,
			wantLabel: bqi.LabelInternal,
		},
		{
			name: "http_400_tableUnavailable_is_transient_unavailable",
			err: &googleapi.Error{
				Code:    400,
				Message: "Table temporarily unavailable",
				Errors:  []googleapi.ErrorItem{{Reason: "tableUnavailable", Message: "Table temporarily unavailable"}},
			},
			wantPerm:  false,
			wantLabel: bqi.LabelUnavailable,
		},
		{
			name: "http_400_invalid_remains_permanent",
			err: &googleapi.Error{
				Code:    400,
				Message: "Invalid table schema",
				Errors:  []googleapi.ErrorItem{{Reason: "invalid", Message: "Invalid table schema"}},
			},
			wantPerm:  true,
			wantLabel: bqi.LabelInvalidArgument,
		},
		{
			name: "http_400_invalidQuery_remains_permanent",
			err: &googleapi.Error{
				Code:    400,
				Message: "Syntax error in DDL",
				Errors:  []googleapi.ErrorItem{{Reason: "invalidQuery", Message: "Syntax error in DDL"}},
			},
			wantPerm:  true,
			wantLabel: bqi.LabelInvalidArgument,
		},
		{
			name:      "http_400_bare_remains_permanent",
			err:       &googleapi.Error{Code: 400, Message: "Bad Request"},
			wantPerm:  true,
			wantLabel: bqi.LabelInvalidArgument,
		},
		{
			name:      "http_300_multiple_choices_permanent",
			err:       &googleapi.Error{Code: 300, Message: "Multiple Choices"},
			wantPerm:  true,
			wantLabel: bqi.LabelInvalidArgument,
		},
		{
			name:      "http_301_moved_permanently_permanent",
			err:       &googleapi.Error{Code: 301, Message: "Moved Permanently"},
			wantPerm:  true,
			wantLabel: bqi.LabelInvalidArgument,
		},
		{
			name:      "http_302_found_permanent",
			err:       &googleapi.Error{Code: 302, Message: "Found"},
			wantPerm:  true,
			wantLabel: bqi.LabelInvalidArgument,
		},
		{
			name:      "http_303_see_other_permanent",
			err:       &googleapi.Error{Code: 303, Message: "See Other"},
			wantPerm:  true,
			wantLabel: bqi.LabelInvalidArgument,
		},
		{
			name:      "http_307_temporary_redirect_permanent",
			err:       &googleapi.Error{Code: 307, Message: "Temporary Redirect"},
			wantPerm:  true,
			wantLabel: bqi.LabelInvalidArgument,
		},
		{
			name:      "http_308_permanent_redirect_permanent",
			err:       &googleapi.Error{Code: 308, Message: "Permanent Redirect"},
			wantPerm:  true,
			wantLabel: bqi.LabelInvalidArgument,
		},
		{
			name:      "http_399_upper_3xx_boundary_permanent",
			err:       &googleapi.Error{Code: 399, Message: "Redirect"},
			wantPerm:  true,
			wantLabel: bqi.LabelInvalidArgument,
		},
		{
			name: "gensupport_wrapped_http_307_temporary_redirect_permanent",
			err: wrapGensupportError(t, &googleapi.Error{
				Code:    307,
				Message: "Temporary Redirect",
			}),
			wantPerm:  true,
			wantLabel: bqi.LabelInvalidArgument,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotPerm, gotLabel := classifyDestinationPrepareError(tc.err)
			assert.Equal(t, tc.wantPerm, gotPerm, "permanent mismatch for %v", tc.err)
			assert.Equal(t, tc.wantLabel, gotLabel, "label mismatch for %v", tc.err)
		})
	}
}

func TestDynamicRoutingPrepare3xxRedirectIsPermanentAndNegCached(t *testing.T) {
	for _, code := range []int{301, 302, 303, 307, 308} {
		t.Run(fmt.Sprintf("http_%d", code), func(t *testing.T) {
			origAdmin := newDestinationAdmin
			t.Cleanup(func() { newDestinationAdmin = origAdmin })

			var metaCalls atomic.Int32
			newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
				return &routingFakeAdmin{
					key: project + "." + dataset,
					onTableMetadata: func(string) (*bq.TableMetadata, error) {
						metaCalls.Add(1)
						return nil, &googleapi.Error{Code: code, Message: fmt.Sprintf("refused redirect %d", code)}
					},
				}, nil
			}

			cfg := routingTestConfig(false, false)
			require.NoError(t, cfg.Validate())

			exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
			require.NoError(t, err)
			enc, err := protoenc.New(exp.schema)
			require.NoError(t, err)
			exp.enc = enc
			exp.router = newFakeSignalRouter()
			exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
			t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

			destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}

			err = exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1))
			require.Error(t, err)
			assert.True(t, consumererror.IsPermanent(err), "HTTP %d prepare error must be permanent", code)
			assert.Equal(t, int32(1), metaCalls.Load())

			exp.destReadyMu.Lock()
			_, cached := exp.destNegCache[destA]
			exp.destReadyMu.Unlock()
			assert.True(t, cached, "HTTP %d prepare error must populate destNegCache", code)

			// A second push must hit destNegCache without re-probing BigQuery REST.
			err2 := exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1))
			require.Error(t, err2)
			assert.True(t, consumererror.IsPermanent(err2), "cached HTTP %d prepare error must remain permanent", code)
			assert.Equal(t, int32(1), metaCalls.Load(), "destNegCache must suppress repeat prepare RPCs")
		})
	}
}

func TestDynamicRoutingPrepare3xxRedirectViaRealHTTPClient(t *testing.T) {
	t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
	t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
	destHTTPTestSwapDefaultTransport(t, nil)

	for _, code := range []int{
		stdhttp.StatusMovedPermanently,
		stdhttp.StatusFound,
		stdhttp.StatusSeeOther,
		stdhttp.StatusTemporaryRedirect,
		stdhttp.StatusPermanentRedirect,
	} {
		t.Run(fmt.Sprintf("http_%d", code), func(t *testing.T) {
			origCreds := newRunningCredentials
			t.Cleanup(func() { newRunningCredentials = origCreds })
			newRunningCredentials = func(
				_ credentials.DetectOptions, _ []byte, _ googlehttp.CredentialsPolicy, _ string,
			) (*auth.Credentials, func(), error) {
				creds := auth.NewCredentials(&auth.CredentialsOptions{
					TokenProvider: destHTTPTestTokenProvider("routing-redirect-test-token"),
				})
				return creds, func() {}, nil
			}

			var (
				targetHits   atomic.Int32
				redirectHits atomic.Int32
				authMu       sync.Mutex
				firstHopAuth string
				targetAuth   string
			)
			targetSrv := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				targetHits.Add(1)
				authMu.Lock()
				targetAuth = r.Header.Get("Authorization")
				authMu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(stdhttp.StatusOK)
				const tableResp = `{"tableReference":{"projectId":"tenant-a-proj",` +
					`"datasetId":"otel_a","tableId":"spans_a"},"schema":{"fields":[]}}`
				_, _ = w.Write([]byte(tableResp))
			}))
			t.Cleanup(targetSrv.Close)

			redirectSrv := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
				redirectHits.Add(1)
				authMu.Lock()
				firstHopAuth = r.Header.Get("Authorization")
				authMu.Unlock()
				stdhttp.Redirect(w, r, targetSrv.URL+r.URL.RequestURI(), code)
			}))
			t.Cleanup(redirectSrv.Close)

			cfg := routingTestConfig(false, false)
			cfg.Endpoint.AdminURL = redirectSrv.URL
			require.NoError(t, cfg.Validate())

			exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
			require.NoError(t, err)
			enc, err := protoenc.New(exp.schema)
			require.NoError(t, err)
			exp.enc = enc
			exp.router = newFakeSignalRouter()
			exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
			t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

			destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}

			err = exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1))
			require.Error(t, err)
			assert.True(t, consumererror.IsPermanent(err), "real HTTP %d redirect must be classified permanent", code)
			assert.Equal(t, int32(1), redirectHits.Load(), "expected single HTTP probe to redirect server")
			authMu.Lock()
			gotFirstAuth := firstHopAuth
			gotTargetAuth := targetAuth
			authMu.Unlock()
			assert.Equal(t, "Bearer routing-redirect-test-token", gotFirstAuth)
			assert.Equal(
				t, int32(0), targetHits.Load(),
				"redirect target must never be followed (leaked auth=%q)", gotTargetAuth,
			)

			exp.destReadyMu.Lock()
			negEntry, cached := exp.destNegCache[destA]
			exp.destReadyMu.Unlock()
			require.True(t, cached, "real HTTP %d redirect must populate destNegCache", code)
			var gErr *googleapi.Error
			require.ErrorAs(t, negEntry.err, &gErr, "cached prepare error must wrap *googleapi.Error for HTTP %d", code)
			assert.Equal(t, code, gErr.Code)
			perm, label := classifyDestinationPrepareError(negEntry.err)
			assert.True(t, perm, "real HTTP %d redirect must classify permanent", code)
			assert.Equal(t, bqi.LabelInvalidArgument, label, "real HTTP %d redirect label", code)

			// Second push must return the cached permanent failure without re-probing.
			err2 := exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1))
			require.Error(t, err2)
			assert.True(t, consumererror.IsPermanent(err2), "cached HTTP %d redirect error must remain permanent", code)
			assert.Equal(t, int32(1), redirectHits.Load(), "destNegCache must suppress repeat HTTP probes")
			assert.Equal(t, int32(0), targetHits.Load(), "redirect target must remain unhit on cached push")
		})
	}
}

func TestDynamicRoutingLogsAndMetricsSetupFailures(t *testing.T) {
	t.Run("logs_permanent_403_and_transient_503", func(t *testing.T) {
		origAdmin := newDestinationAdmin
		t.Cleanup(func() { newDestinationAdmin = origAdmin })

		var failCode atomic.Int32
		failCode.Store(403)
		newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
			return &routingFakeAdmin{
				key: project + "." + dataset,
				onCreateTable: func(string, *bq.TableMetadata) error {
					c := int(failCode.Load())
					return &googleapi.Error{Code: c, Message: fmt.Sprintf("err-%d", c)}
				},
			}, nil
		}

		reader := sdkmetric.NewManualReader()
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		set := componenttest.NewNopTelemetrySettings()
		set.MeterProvider = mp

		cfg := routingTestConfig(true, true)
		require.NoError(t, cfg.Validate())
		exp, err := newLogsExporter(set, cfg)
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		qenc, err := protoenc.New(schema.QuarantineTableSchemaForContract(cfg.tableContract()))
		require.NoError(t, err)
		quarantine := &capturingAppender{}
		exp.enc = enc
		exp.router = newFakeSignalRouter()
		exp.quarantineEnc = qenc
		exp.quarantine = quarantine
		exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

		makeLog := func(tenant string) plog.Logs {
			ld := plog.NewLogs()
			rl := ld.ResourceLogs().AppendEmpty()
			rl.Resource().Attributes().PutStr("tenant.id", tenant)
			lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
			lr.SetTimestamp(pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0)))
			lr.Body().SetStr("msg")
			return ld
		}

		// Permanent 403 for tenant-a -> permanent error + quarantine + rejected_rows.
		err = exp.pushLogData(context.Background(), makeLog("tenant-a"))
		require.Error(t, err)
		assert.True(t, consumererror.IsPermanent(err))
		require.Len(t, quarantine.batches, 1)
		qrow := decodeDynamicRow(t, qenc.Descriptor(), quarantine.batches[0][0])
		assert.Equal(t, "REQUEST_PERMANENT", qrow["error_code"])
		assertRejectedMetricCount(t, reader, schema.SignalLogs, transformReasonRequestPermanent, metadata.RouteModeDynamic, 1)

		// Transient 503 for tenant-b -> retryable consumererror.Logs + retries metric.
		failCode.Store(503)
		err = exp.pushLogData(context.Background(), makeLog("tenant-b-proj.otel_b"))
		require.Error(t, err)
		assert.False(t, consumererror.IsPermanent(err))
		var logErr consumererror.Logs
		require.ErrorAs(t, err, &logErr)
		assert.Equal(t, 1, logErr.Data().LogRecordCount())
		assertRetryMetricCount(t, reader, schema.SignalLogs, bqi.LabelUnavailable, metadata.RouteModeDynamic, 1)
	})

	t.Run("metrics_permanent_403_and_transient_503", func(t *testing.T) {
		origAdmin := newDestinationAdmin
		t.Cleanup(func() { newDestinationAdmin = origAdmin })

		var failCode atomic.Int32
		failCode.Store(403)
		newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
			return &routingFakeAdmin{
				key: project + "." + dataset,
				onCreateTable: func(string, *bq.TableMetadata) error {
					c := int(failCode.Load())
					return &googleapi.Error{Code: c, Message: fmt.Sprintf("err-%d", c)}
				},
			}, nil
		}

		reader := sdkmetric.NewManualReader()
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		set := componenttest.NewNopTelemetrySettings()
		set.MeterProvider = mp

		cfg := routingTestConfig(true, true)
		require.NoError(t, cfg.Validate())
		exp, err := newMetricsExporter(set, cfg)
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		qenc, err := protoenc.New(schema.QuarantineTableSchemaForContract(cfg.tableContract()))
		require.NoError(t, err)
		quarantine := &capturingAppender{}
		exp.enc = enc
		exp.router = newFakeSignalRouter()
		exp.quarantineEnc = qenc
		exp.quarantine = quarantine
		exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

		makeMetric := func(tenant string) pmetric.Metrics {
			md := pmetric.NewMetrics()
			rm := md.ResourceMetrics().AppendEmpty()
			rm.Resource().Attributes().PutStr("tenant.id", tenant)
			m := rm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
			m.SetName("m.setup")
			dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
			dp.SetTimestamp(pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0)))
			dp.SetDoubleValue(1.0)
			return md
		}

		// Permanent 403 for tenant-a -> permanent error + quarantine + rejected_rows.
		err = exp.pushMetricsData(context.Background(), makeMetric("tenant-a"))
		require.Error(t, err)
		assert.True(t, consumererror.IsPermanent(err))
		require.Len(t, quarantine.batches, 1)
		qrow := decodeDynamicRow(t, qenc.Descriptor(), quarantine.batches[0][0])
		assert.Equal(t, "REQUEST_PERMANENT", qrow["error_code"])
		assertRejectedMetricCount(t, reader, schema.SignalMetrics, transformReasonRequestPermanent, metadata.RouteModeDynamic, 1)

		// Transient 503 for tenant-b -> retryable consumererror.Metrics + retries metric.
		failCode.Store(503)
		err = exp.pushMetricsData(context.Background(), makeMetric("tenant-b-proj.otel_b"))
		require.Error(t, err)
		assert.False(t, consumererror.IsPermanent(err))
		var metricErr consumererror.Metrics
		require.ErrorAs(t, err, &metricErr)
		assert.Equal(t, 1, metricErr.Data().DataPointCount())
		assertRetryMetricCount(t, reader, schema.SignalMetrics, bqi.LabelUnavailable, metadata.RouteModeDynamic, 1)
	})
}

func assertRetryMetricCount(t *testing.T, reader *sdkmetric.ManualReader, signal, class, routeMode string, want int64) {
	t.Helper()
	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))
	var got int64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != "otelcol_exporter_bigquery_retries" {
				continue
			}
			for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
				sig, _ := dp.Attributes.Value(attribute.Key(metadata.AttrSignal))
				cls, _ := dp.Attributes.Value(attribute.Key(metadata.AttrClass))
				mode, _ := dp.Attributes.Value(attribute.Key(metadata.AttrRouteMode))
				if sig.AsString() == signal && cls.AsString() == class && mode.AsString() == routeMode {
					got += dp.Value
				}
			}
		}
	}
	assert.Equal(t, want, got, "unexpected retries count for signal=%s class=%s route_mode=%s", signal, class, routeMode)
}

func TestDynamicRoutingNegativeCacheExpiresAfterTTL(t *testing.T) {
	origAdmin := newDestinationAdmin
	t.Cleanup(func() { newDestinationAdmin = origAdmin })

	var (
		adminCalls atomic.Int32
		allow      atomic.Bool
	)
	newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
		adminCalls.Add(1)
		return &routingFakeAdmin{
			key: project + "." + dataset,
			onCreateTable: func(string, *bq.TableMetadata) error {
				if !allow.Load() {
					return &googleapi.Error{Code: 403, Message: "forbidden"}
				}
				return nil
			},
		}, nil
	}

	var (
		clockMu sync.Mutex
		now     = time.Unix(1_700_000_000, 0)
	)
	cfg := routingTestConfig(false, true)
	require.NoError(t, cfg.Validate())
	exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
	require.NoError(t, err)
	enc, err := protoenc.New(exp.schema)
	require.NoError(t, err)
	exp.enc = enc
	exp.router = newFakeSignalRouter()
	exp.destNegTTL = 30 * time.Second
	exp.writerNow = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
	t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

	// t=0s: 403 populates negative cache.
	err = exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1))
	require.Error(t, err)
	assert.True(t, consumererror.IsPermanent(err))
	assert.Equal(t, int32(1), adminCalls.Load())

	// t=10s: within TTL, negative cache serves error without calling admin.
	clockMu.Lock()
	now = now.Add(10 * time.Second)
	clockMu.Unlock()
	err = exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 2))
	require.Error(t, err)
	assert.True(t, consumererror.IsPermanent(err))
	assert.Equal(t, int32(1), adminCalls.Load())

	// t=31s: past TTL, admin is re-probed and succeeds after IAM is fixed.
	allow.Store(true)
	clockMu.Lock()
	now = now.Add(21 * time.Second)
	clockMu.Unlock()
	require.NoError(t, exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 3)))
	assert.Equal(t, int32(2), adminCalls.Load())
}

func TestDynamicRoutingLatePushAfterShutdownDoesNotRacePrepareWG(t *testing.T) {
	cfg := routingTestConfig(false, true)
	require.NoError(t, cfg.Validate())
	exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
	require.NoError(t, err)
	exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())

	shutdownRoutingExporter(t, exp, true)

	destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}
	err = exp.ensureRoutedDestination(context.Background(), destA)
	require.ErrorIs(t, err, errWriterClosed)
}

type syncStatusHost struct {
	mu     sync.Mutex
	events []*componentstatus.Event
}

func (h *syncStatusHost) GetExtensions() map[component.ID]component.Component { return nil }

func (h *syncStatusHost) Report(ev *componentstatus.Event) {
	h.mu.Lock()
	h.events = append(h.events, ev)
	h.mu.Unlock()
}

func (h *syncStatusHost) statuses() []componentstatus.Status {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]componentstatus.Status, len(h.events))
	for i, ev := range h.events {
		out[i] = ev.Status()
	}
	return out
}

func TestDynamicRoutingNoHeadOfLineBlockingAcrossSignals(t *testing.T) {
	defer goleak.VerifyNone(t, goleak.IgnoreCurrent())

	t.Run("traces_stalled_append_does_not_block_healthy_tenant", func(t *testing.T) {
		cfg := routingTestConfig(false, false)
		require.NoError(t, cfg.Validate())
		exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		exp.enc = enc

		destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}
		destB := bqi.DestinationKey{Project: "tenant-b-proj", Dataset: "otel_b", Table: "otel_spans"}
		exp.destReady = map[bqi.DestinationKey]bool{destA: true, destB: true}

		var ackedB atomic.Int32
		fr := newFakeSignalRouter()
		fr.onAppend = func(ctx context.Context, dest bqi.DestinationKey, rows [][]byte) bqi.AppendOutcome {
			if dest == destA {
				<-ctx.Done()
				return bqi.AppendOutcome{
					Err:     ctx.Err(),
					Verdict: bqi.Verdict{Class: bqi.Retryable, Owner: bqi.OwnerExporterHelper, Label: bqi.LabelUnavailable},
				}
			}
			if ctx.Err() != nil {
				return bqi.AppendOutcome{
					Err:     ctx.Err(),
					Verdict: bqi.Verdict{Class: bqi.Retryable, Owner: bqi.OwnerExporterHelper, Label: bqi.LabelUnavailable},
				}
			}
			ackedB.Add(int32(len(rows)))
			return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
		}
		exp.router = fr

		now := pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0))
		td := ptrace.NewTraces()
		rsA := td.ResourceSpans().AppendEmpty()
		rsA.Resource().Attributes().PutStr("tenant.id", "tenant-a")
		spA := rsA.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		spA.SetTraceID([16]byte{1})
		spA.SetSpanID([8]byte{1})
		spA.SetStartTimestamp(now)
		spA.SetEndTimestamp(now)
		spA.SetName("stalled-a")
		rsB := td.ResourceSpans().AppendEmpty()
		rsB.Resource().Attributes().PutStr("tenant.id", "tenant-b-proj.otel_b")
		spB := rsB.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		spB.SetTraceID([16]byte{2})
		spB.SetSpanID([8]byte{2})
		spB.SetStartTimestamp(now)
		spB.SetEndTimestamp(now)
		spB.SetName("healthy-b")

		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer cancel()
		err = exp.pushTraceData(ctx, td)
		require.Error(t, err)
		assert.Equal(t, int32(1), ackedB.Load(), "healthy tenant-b must acknowledge its row on attempt 1 even while tenant-a stalls past deadline")

		var te consumererror.Traces
		require.ErrorAs(t, err, &te)
		assert.Equal(t, 1, te.Data().SpanCount())
		assert.Equal(t, "stalled-a", te.Data().ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Name())
	})

	t.Run("traces_stalled_lazy_prepare_does_not_block_healthy_tenant", func(t *testing.T) {
		origAdmin := newDestinationAdmin
		t.Cleanup(func() { newDestinationAdmin = origAdmin })

		unblockA := make(chan struct{})
		spansMDA := validTableMetadataForTable(t, schema.ContractV1, "spans_a")
		spansMDB := validTableMetadataForTable(t, schema.ContractV1, "otel_spans")

		newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
			if project == "tenant-a-proj" {
				return &routingFakeAdmin{
					key: project + "." + dataset,
					onTableMetadataCtx: func(ctx context.Context, _ string) (*bq.TableMetadata, error) {
						select {
						case <-unblockA:
							return spansMDA, nil
						case <-ctx.Done():
							return nil, ctx.Err()
						}
					},
				}, nil
			}
			return &routingFakeAdmin{
				key: project + "." + dataset,
				onTableMetadata: func(string) (*bq.TableMetadata, error) {
					return spansMDB, nil
				},
			}, nil
		}

		cfg := routingTestConfig(false, false)
		require.NoError(t, cfg.Validate())
		exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		exp.enc = enc
		var ackedB atomic.Int32
		fr := newFakeSignalRouter()
		fr.onAppend = func(ctx context.Context, _ bqi.DestinationKey, rows [][]byte) bqi.AppendOutcome {
			if ctx.Err() != nil {
				return bqi.AppendOutcome{
					Err:     ctx.Err(),
					Verdict: bqi.Verdict{Class: bqi.Retryable, Owner: bqi.OwnerExporterHelper, Label: bqi.LabelUnavailable},
				}
			}
			ackedB.Add(int32(len(rows)))
			return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
		}
		exp.router = fr
		exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })
		t.Cleanup(func() { close(unblockA) })

		now := pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0))
		td := ptrace.NewTraces()
		rsA := td.ResourceSpans().AppendEmpty()
		rsA.Resource().Attributes().PutStr("tenant.id", "tenant-a")
		spA := rsA.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		spA.SetTraceID([16]byte{3})
		spA.SetSpanID([8]byte{3})
		spA.SetStartTimestamp(now)
		spA.SetEndTimestamp(now)
		spA.SetName("prep-stall-a")
		rsB := td.ResourceSpans().AppendEmpty()
		rsB.Resource().Attributes().PutStr("tenant.id", "tenant-b-proj.otel_b")
		spB := rsB.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		spB.SetTraceID([16]byte{4})
		spB.SetSpanID([8]byte{4})
		spB.SetStartTimestamp(now)
		spB.SetEndTimestamp(now)
		spB.SetName("prep-healthy-b")

		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		err = exp.pushTraceData(ctx, td)
		require.Error(t, err)
		assert.Equal(t, int32(1), ackedB.Load(), "healthy tenant-b must succeed even while tenant-a stalls in lazy prepare")

		var te consumererror.Traces
		require.ErrorAs(t, err, &te)
		assert.Equal(t, 1, te.Data().SpanCount())
		assert.Equal(t, "prep-stall-a", te.Data().ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Name())
	})

	t.Run("logs_stalled_append_does_not_block_healthy_tenant", func(t *testing.T) {
		cfg := routingTestConfig(false, false)
		require.NoError(t, cfg.Validate())
		exp, err := newLogsExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		exp.enc = enc

		destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "logs_a"}
		destB := bqi.DestinationKey{Project: "tenant-b-proj", Dataset: "otel_b", Table: "otel_logs"}
		exp.destReady = map[bqi.DestinationKey]bool{destA: true, destB: true}

		var ackedB atomic.Int32
		fr := newFakeSignalRouter()
		fr.onAppend = func(ctx context.Context, dest bqi.DestinationKey, rows [][]byte) bqi.AppendOutcome {
			if dest == destA {
				<-ctx.Done()
				return bqi.AppendOutcome{
					Err:     ctx.Err(),
					Verdict: bqi.Verdict{Class: bqi.Retryable, Owner: bqi.OwnerExporterHelper, Label: bqi.LabelUnavailable},
				}
			}
			if ctx.Err() != nil {
				return bqi.AppendOutcome{
					Err:     ctx.Err(),
					Verdict: bqi.Verdict{Class: bqi.Retryable, Owner: bqi.OwnerExporterHelper, Label: bqi.LabelUnavailable},
				}
			}
			ackedB.Add(int32(len(rows)))
			return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
		}
		exp.router = fr

		ld := plog.NewLogs()
		rlA := ld.ResourceLogs().AppendEmpty()
		rlA.Resource().Attributes().PutStr("tenant.id", "tenant-a")
		rlA.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty().Body().SetStr("stalled-log-a")
		rlB := ld.ResourceLogs().AppendEmpty()
		rlB.Resource().Attributes().PutStr("tenant.id", "tenant-b-proj.otel_b")
		rlB.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty().Body().SetStr("healthy-log-b")

		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer cancel()
		err = exp.pushLogData(ctx, ld)
		require.Error(t, err)
		assert.Equal(t, int32(1), ackedB.Load())

		var le consumererror.Logs
		require.ErrorAs(t, err, &le)
		assert.Equal(t, 1, le.Data().LogRecordCount())
		assert.Equal(t, "stalled-log-a", le.Data().ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Body().Str())
	})

	t.Run("metrics_stalled_append_does_not_block_healthy_tenant", func(t *testing.T) {
		cfg := routingTestConfig(false, false)
		require.NoError(t, cfg.Validate())
		exp, err := newMetricsExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		exp.enc = enc

		destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "metrics_a"}
		destB := bqi.DestinationKey{Project: "tenant-b-proj", Dataset: "otel_b", Table: "otel_metrics"}
		exp.destReady = map[bqi.DestinationKey]bool{destA: true, destB: true}

		var ackedB atomic.Int32
		fr := newFakeSignalRouter()
		fr.onAppend = func(ctx context.Context, dest bqi.DestinationKey, rows [][]byte) bqi.AppendOutcome {
			if dest == destA {
				<-ctx.Done()
				return bqi.AppendOutcome{
					Err:     ctx.Err(),
					Verdict: bqi.Verdict{Class: bqi.Retryable, Owner: bqi.OwnerExporterHelper, Label: bqi.LabelUnavailable},
				}
			}
			if ctx.Err() != nil {
				return bqi.AppendOutcome{
					Err:     ctx.Err(),
					Verdict: bqi.Verdict{Class: bqi.Retryable, Owner: bqi.OwnerExporterHelper, Label: bqi.LabelUnavailable},
				}
			}
			ackedB.Add(int32(len(rows)))
			return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
		}
		exp.router = fr

		now := pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0))
		md := pmetric.NewMetrics()
		rmA := md.ResourceMetrics().AppendEmpty()
		rmA.Resource().Attributes().PutStr("tenant.id", "tenant-a")
		mA := rmA.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		mA.SetName("stalled_metric_a")
		dpA := mA.SetEmptyGauge().DataPoints().AppendEmpty()
		dpA.SetTimestamp(now)
		dpA.SetIntValue(1)
		rmB := md.ResourceMetrics().AppendEmpty()
		rmB.Resource().Attributes().PutStr("tenant.id", "tenant-b-proj.otel_b")
		mB := rmB.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		mB.SetName("healthy_metric_b")
		dpB := mB.SetEmptyGauge().DataPoints().AppendEmpty()
		dpB.SetTimestamp(now)
		dpB.SetIntValue(2)

		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer cancel()
		err = exp.pushMetricsData(ctx, md)
		require.Error(t, err)
		assert.Equal(t, int32(1), ackedB.Load())

		var me consumererror.Metrics
		require.ErrorAs(t, err, &me)
		assert.Equal(t, 1, countTotalMetricDataPoints(me.Data()))
		assert.Equal(t, "stalled_metric_a", me.Data().ResourceMetrics().At(0).ScopeMetrics().At(0).Metrics().At(0).Name())
	})
}

func TestDynamicRoutingPermanentErrorDoesNotPoisonSharedComponentStatus(t *testing.T) {
	cfg := routingTestConfig(false, false)
	require.NoError(t, cfg.Validate())
	exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
	require.NoError(t, err)
	enc, err := protoenc.New(exp.schema)
	require.NoError(t, err)
	exp.enc = enc

	host := &syncStatusHost{}
	exp.host = host

	destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}
	destB := bqi.DestinationKey{Project: "tenant-b-proj", Dataset: "otel_b", Table: "otel_spans"}
	exp.destReady = map[bqi.DestinationKey]bool{destA: true, destB: true}

	fr := newFakeSignalRouter()
	fr.onAppend = func(_ context.Context, dest bqi.DestinationKey, rows [][]byte) bqi.AppendOutcome {
		if dest == destA {
			permErr := status.Error(codes.PermissionDenied, "tenant-a denied")
			return bqi.AppendOutcome{Err: permErr, Verdict: bqi.Classify(permErr)}
		}
		return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
	}
	exp.router = fr

	now := pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0))
	td := ptrace.NewTraces()
	rsA := td.ResourceSpans().AppendEmpty()
	rsA.Resource().Attributes().PutStr("tenant.id", "tenant-a")
	spA := rsA.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	spA.SetTraceID([16]byte{5})
	spA.SetSpanID([8]byte{5})
	spA.SetStartTimestamp(now)
	spA.SetEndTimestamp(now)
	spA.SetName("denied-a")
	rsB := td.ResourceSpans().AppendEmpty()
	rsB.Resource().Attributes().PutStr("tenant.id", "tenant-b-proj.otel_b")
	spB := rsB.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	spB.SetTraceID([16]byte{6})
	spB.SetSpanID([8]byte{6})
	spB.SetStartTimestamp(now)
	spB.SetEndTimestamp(now)
	spB.SetName("ok-b")

	err = exp.pushTraceData(context.Background(), td)
	require.Error(t, err)
	assert.True(t, consumererror.IsPermanent(err))
	assert.Equal(t, 1, fr.rowCount(destB))

	statuses := host.statuses()
	assert.NotContains(t, statuses, componentstatus.StatusPermanentError,
		"single-destination permanent error in dynamic routing mode must not latch shared component into StatusPermanentError")
	assert.Contains(t, statuses, componentstatus.StatusRecoverableError)
	assert.Contains(t, statuses, componentstatus.StatusOK)
}

func TestDynamicRoutingMissingTableWithAutoCreateDisabledIsPermanent(t *testing.T) {
	origAdmin := newDestinationAdmin
	t.Cleanup(func() { newDestinationAdmin = origAdmin })

	var adminCalls atomic.Int32
	newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
		adminCalls.Add(1)
		return &routingFakeAdmin{
			key: project + "." + dataset,
			onTableMetadata: func(string) (*bq.TableMetadata, error) {
				return nil, &googleapi.Error{Code: 404, Message: "table not found"}
			},
		}, nil
	}

	cfg := routingTestConfig(true, false)
	require.NoError(t, cfg.Validate())
	exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
	require.NoError(t, err)
	enc, err := protoenc.New(exp.schema)
	require.NoError(t, err)
	exp.enc = enc
	qEnc, err := protoenc.New(schema.QuarantineTableSchema())
	require.NoError(t, err)
	exp.quarantineEnc = qEnc
	qCap := &capturingAppender{}
	exp.quarantine = qCap
	exp.router = newFakeSignalRouter()
	exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
	t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

	err = exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1))
	require.Error(t, err)
	assert.True(t, consumererror.IsPermanent(err))
	assert.Equal(t, int32(1), adminCalls.Load())
	qCap.mu.Lock()
	qBatches := len(qCap.batches)
	qCap.mu.Unlock()
	require.Equal(t, 1, qBatches)

	// Negative-cached on immediate second push.
	err = exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 2))
	require.Error(t, err)
	assert.True(t, consumererror.IsPermanent(err))
	assert.Equal(t, int32(1), adminCalls.Load())
}

func TestSanitizeIntendedDestinationControlCharsAndUTF8Boundary(t *testing.T) {
	cfg := routingTestConfig(false, false)
	require.NoError(t, cfg.Validate())
	exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
	require.NoError(t, err)

	// Control characters and DEL are replaced with spaces; invalid UTF-8 becomes U+FFFD.
	got := exp.sanitizeIntendedDestination("tenant\x00a\r\nb\x1fc\x7fd\xff")
	assert.Equal(t, "tenant a  b c d\uFFFD", got)

	// Multi-byte UTF-8 truncation respects rune boundaries and maxIntendedDestinationBytes.
	longUTF8 := strings.Repeat("é", 200) // 400 bytes, 2 bytes per rune
	trunc := exp.sanitizeIntendedDestination(longUTF8)
	assert.LessOrEqual(t, len(trunc), maxIntendedDestinationBytes)
	assert.Equal(t, 0, len(trunc)%2)
	assert.True(t, strings.HasPrefix(longUTF8, trunc))

	// Cached intended destination for allowlisted destination matches sanitizeIntendedDestination.
	destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}
	assert.Equal(t, exp.sanitizeIntendedDestination(destA.TableID()), exp.intendedDestinationFor(destA))
}

type twoTenantSameLocationFakeServer struct {
	storagepb.UnimplementedBigQueryWriteServer

	stallTenantA  atomic.Bool
	stalledConnID atomic.Int32
	connCounter   atomic.Int32
	tenantAStall  chan struct{}
	stallOnce     sync.Once
	releaseStall  chan struct{}
}

func (s *twoTenantSameLocationFakeServer) GetWriteStream(
	_ context.Context, req *storagepb.GetWriteStreamRequest,
) (*storagepb.WriteStream, error) {
	return &storagepb.WriteStream{
		Name:     req.GetName(),
		Location: "us",
	}, nil
}

func (s *twoTenantSameLocationFakeServer) AppendRows(srv storagepb.BigQueryWrite_AppendRowsServer) error {
	connID := s.connCounter.Add(1)
	var streamTable string
	for {
		req, err := srv.Recv()
		if err != nil {
			return nil
		}
		if ws := req.GetWriteStream(); ws != "" {
			streamTable = ws
		}
		// Stall tenant-a on its first stalled connection; any fresh connection
		// opened after retirement recovers cleanly, and tenant-b on its own
		// connection always acknowledges immediately.
		if s.stallTenantA.Load() && strings.Contains(streamTable, "spans_a") {
			if s.stalledConnID.CompareAndSwap(0, connID) || s.stalledConnID.Load() == connID {
				s.stallOnce.Do(func() { close(s.tenantAStall) })
				select {
				case <-s.releaseStall:
					return nil
				case <-srv.Context().Done():
					return nil
				}
			}
		}
		if err := srv.Send(&storagepb.AppendRowsResponse{
			Response: &storagepb.AppendRowsResponse_AppendResult_{
				AppendResult: &storagepb.AppendRowsResponse_AppendResult{},
			},
		}); err != nil {
			return err
		}
	}
}

// Dynamic routing disables multiplexing on each dedicated per-destination
// client so an idle same-location tenant cannot pin a stalled multiplexed
// connection and stalling tenant A does not time out healthy tenant B.
func TestDynamicRoutingTwoTenantsSameLocationNoMultiplexStallAndRecovers(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	fakeSrv := &twoTenantSameLocationFakeServer{
		tenantAStall: make(chan struct{}),
		releaseStall: make(chan struct{}),
	}
	grpcSrv := grpc.NewServer()
	storagepb.RegisterBigQueryWriteServer(grpcSrv, fakeSrv)
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = grpcSrv.Serve(lis)
	}()
	releaseStallOnce := sync.OnceFunc(func() { close(fakeSrv.releaseStall) })
	t.Cleanup(func() {
		releaseStallOnce()
		grpcSrv.Stop()
		waitRoutingClosedNonFatal(t, served, routingTestWaitTimeout, "test gRPC server shutdown")
		_ = lis.Close()
	})

	cfg := routingTestConfig(false, false)
	// Explicitly preserve defaults: EnableMultiplexing=true, StreamPoolSize=1.
	cfg.Write.EnableMultiplexing = true
	cfg.Write.StreamPoolSize = 1
	cfg.Endpoint.URL = lis.Addr().String()
	cfg.Endpoint.Insecure = true
	cfg.Endpoint.WithoutAuthentication = true
	require.NoError(t, cfg.Validate())

	origNewClient := newManagedWriterClient
	t.Cleanup(func() { newManagedWriterClient = origNewClient })
	var (
		clientsMu      sync.Mutex
		createdClients []*managedwriter.Client
	)
	newManagedWriterClient = func(ctx context.Context, projectID string, opts ...option.ClientOption) (*managedwriter.Client, error) {
		c, cErr := origNewClient(ctx, projectID, opts...)
		if cErr == nil && c != nil {
			clientsMu.Lock()
			createdClients = append(createdClients, c)
			clientsMu.Unlock()
		}
		return c, cErr
	}

	exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
	require.NoError(t, err)
	require.NoError(t, exp.start(context.Background(), componenttest.NewNopHost()))
	t.Cleanup(func() {
		releaseStallOnce()
		shutdownRoutingExporter(t, exp, true)
	})

	assert.Nil(t, exp.client, "dynamic routing must not open an unused shared primary client")

	// Warm both same-location tenants.
	require.NoError(t, exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1)))
	require.NoError(t, exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-b-proj.otel_b", 2)))

	clientsMu.Lock()
	gotClients := append([]*managedwriter.Client(nil), createdClients...)
	clientsMu.Unlock()
	require.Len(t, gotClients, 2, "each active routed destination must own a dedicated managedwriter.Client")
	assert.NotSame(t, gotClients[0], gotClients[1], "distinct destinations must not share one managedwriter.Client")
	for _, c := range gotClients {
		assert.False(t, unexportedBool(t, c, "cfg", "useMultiplex"),
			"dynamic routing must disable multiplexing on each per-destination managedwriter.Client")
	}

	// Stall tenant-a's current stream while keeping tenant-b warm and idle on the same location.
	fakeSrv.stallTenantA.Store(true)
	aBaseCtx, aBaseCancel := context.WithCancel(context.Background())
	aDone := make(chan error, 1)
	aExited := make(chan struct{})
	go func() {
		defer close(aExited)
		aCtx, aCancel := context.WithTimeout(aBaseCtx, routingTestWaitTimeout)
		defer aCancel()
		aDone <- exp.pushTraceData(aCtx, makeSingleTenantSpan("tenant-a", 3))
	}()
	t.Cleanup(func() {
		aBaseCancel()
		releaseStallOnce()
		waitRoutingClosedNonFatal(t, aExited, routingTestWaitTimeout, "stalled tenant-a push goroutine")
	})
	waitRoutingClosedBeforeDone(t, fakeSrv.tenantAStall, aDone, 3*time.Second, "tenant-a append reaching fake server")

	// (i) Healthy tenant-b on the same location must NOT time out while tenant-a's ack is stalled.
	bCtx, bCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer bCancel()
	require.NoError(t, exp.pushTraceData(bCtx, makeSingleTenantSpan("tenant-b-proj.otel_b", 4)),
		"healthy tenant-b on the same location must not stall or time out behind tenant-a")

	// Cancel tenant-a's stalled attempt so it interrupts and retires its stream.
	aBaseCancel()
	require.Error(t, waitRoutingRecv(t, aDone, routingTestWaitTimeout, "stalled tenant-a push result"))

	// (ii) Tenant-a must recover on retry even while tenant-b stays warm and idle on the same location.
	retryCtx, retryCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer retryCancel()
	require.NoError(t, exp.pushTraceData(retryCtx, makeSingleTenantSpan("tenant-a", 5)),
		"tenant-a must recover on a fresh stream even while idle tenant-b remains warm on the same location")
}

// A transient dataset GET 503 under auto_create must be returned as retryable
// without proceeding to table DDL (which would 404 on the missing dataset and
// poison destNegCache / permanently drop rows).
func TestDynamicRoutingTransientDatasetGet503RetriesAndSucceedsUnderAutoCreate(t *testing.T) {
	origAdmin := newDestinationAdmin
	t.Cleanup(func() { newDestinationAdmin = origAdmin })

	var (
		dsGetCalls     atomic.Int32
		dsCreateCalls  atomic.Int32
		tblCreateCalls atomic.Int32
		dsCreated      atomic.Bool
	)
	newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
		return &routingFakeAdmin{
			key: project + "." + dataset,
			onDatasetMetadata: func(context.Context) (*bq.DatasetMetadata, error) {
				if dsGetCalls.Add(1) == 1 {
					return nil, &googleapi.Error{Code: 503, Message: "backend temporarily unavailable"}
				}
				return nil, &googleapi.Error{Code: 404, Message: "dataset not found"}
			},
			onCreateDataset: func(context.Context, *bq.DatasetMetadata) error {
				dsCreateCalls.Add(1)
				dsCreated.Store(true)
				return nil
			},
			onTableMetadata: func(string) (*bq.TableMetadata, error) {
				return nil, &googleapi.Error{Code: 404, Message: "table not found"}
			},
			onCreateTable: func(id string, _ *bq.TableMetadata) error {
				if id == "spans_a" {
					tblCreateCalls.Add(1)
				}
				if !dsCreated.Load() {
					return &googleapi.Error{Code: 404, Message: "Not found: Dataset " + project + ":" + dataset}
				}
				return nil
			},
		}, nil
	}

	cfg := routingTestConfig(true, true)
	cfg.Location = "US"
	cfg.AutoCreate.Dataset = true
	cfg.AutoCreate.Tables = true
	require.NoError(t, cfg.Validate())

	exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
	require.NoError(t, err)
	enc, err := protoenc.New(exp.schema)
	require.NoError(t, err)
	exp.enc = enc
	qEnc, err := protoenc.New(schema.QuarantineTableSchema())
	require.NoError(t, err)
	exp.quarantineEnc = qEnc
	qCap := &capturingAppender{}
	exp.quarantine = qCap
	fr := newFakeSignalRouter()
	exp.router = fr
	exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
	t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

	// Attempt 1: DatasetMetadata returns 503 -> must be retryable, NOT 404 permanent / quarantined / neg-cached.
	err = exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1))
	require.Error(t, err)
	assert.False(t, consumererror.IsPermanent(err), "transient dataset GET 503 must be retryable, got permanent: %v", err)
	assert.Equal(t, int32(0), tblCreateCalls.Load(), "must not run CreateTable after transient dataset GET 503")
	qCap.mu.Lock()
	assert.Empty(t, qCap.batches, "transient dataset GET 503 must not quarantine rows")
	qCap.mu.Unlock()

	// Attempt 2: 503 clears -> creates dataset + table and delivers rows.
	require.NoError(t, exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 2)))
	assert.Equal(t, int32(1), dsCreateCalls.Load())
	assert.Equal(t, int32(1), tblCreateCalls.Load())
	destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}
	assert.Equal(t, 1, fr.rowCount(destA))
}

// A transient table GET 503 with auto_create.tables=false must be retried and
// must NOT mark destReady[dest]=true.
func TestDynamicRoutingTransientTableGet503DoesNotPoisonDestReady(t *testing.T) {
	origAdmin := newDestinationAdmin
	t.Cleanup(func() { newDestinationAdmin = origAdmin })

	var tblGetCalls atomic.Int32
	newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
		return &routingFakeAdmin{
			key: project + "." + dataset,
			onTableMetadata: func(string) (*bq.TableMetadata, error) {
				if tblGetCalls.Add(1) == 1 {
					return nil, &googleapi.Error{Code: 503, Message: "table metadata temporarily unavailable"}
				}
				return nil, &googleapi.Error{Code: 404, Message: "table not found"}
			},
		}, nil
	}

	cfg := routingTestConfig(false, false)
	cfg.AutoCreate.Dataset = false
	cfg.AutoCreate.Tables = false
	require.NoError(t, cfg.Validate())

	exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
	require.NoError(t, err)
	enc, err := protoenc.New(exp.schema)
	require.NoError(t, err)
	exp.enc = enc
	fr := newFakeSignalRouter()
	exp.router = fr
	exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
	t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

	destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}

	// Attempt 1: TableMetadata 503 -> retryable error, must NOT append or set destReady.
	err = exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1))
	require.Error(t, err)
	assert.False(t, consumererror.IsPermanent(err), "transient table GET 503 must be retryable")
	assert.Equal(t, 0, fr.rowCount(destA))
	exp.destReadyMu.Lock()
	readyAfter503 := exp.destReady[destA]
	exp.destReadyMu.Unlock()
	assert.False(t, readyAfter503, "transient table GET 503 must not poison destReady")

	// Attempt 2: re-probes TableMetadata and observes the real 404 permanent error.
	err = exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 2))
	require.Error(t, err)
	assert.True(t, consumererror.IsPermanent(err), "second attempt must re-probe and see real 404")
	assert.Equal(t, int32(2), tblGetCalls.Load())
}

// Slow unmatched-route quarantine must not consume the primary attempt
// deadline before matched healthy partitions in the same batch run across all
// three signals (traces, logs, metrics).
func TestDynamicRoutingSlowUnmatchedQuarantineDoesNotStarveMatchedPartitions(t *testing.T) {
	newSlowQuarantine := func(qRows *atomic.Int32) *slowFuncAppender {
		return &slowFuncAppender{
			onAppend: func(ctx context.Context, rows [][]byte) bqi.AppendOutcome {
				timer := time.NewTimer(300 * time.Millisecond)
				defer timer.Stop()
				select {
				case <-timer.C:
				case <-ctx.Done():
					return bqi.AppendOutcome{Err: ctx.Err()}
				}
				qRows.Add(int32(len(rows)))
				return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
			},
		}
	}
	newDeadlineCheckingRouter := func() *fakeSignalRouter {
		fr := newFakeSignalRouter()
		fr.onAppend = func(ctx context.Context, _ bqi.DestinationKey, rows [][]byte) bqi.AppendOutcome {
			if err := ctx.Err(); err != nil {
				return bqi.AppendOutcome{
					Err:     err,
					Verdict: bqi.Verdict{Class: bqi.Retryable, Owner: bqi.OwnerExporterHelper, Label: bqi.LabelUnavailable},
				}
			}
			return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
		}
		return fr
	}
	newCfg := func(t *testing.T) *Config {
		t.Helper()
		cfg := routingTestConfig(true, false)
		cfg.Endpoint.URL = "localhost:19050"
		cfg.Endpoint.Insecure = true
		cfg.Endpoint.WithoutAuthentication = true
		cfg.Quarantine.Timeout = 2 * time.Second
		require.NoError(t, cfg.Validate())
		return cfg
	}

	now := pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0))

	t.Run("traces", func(t *testing.T) {
		exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), newCfg(t))
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		exp.enc = enc
		qEnc, err := protoenc.New(schema.QuarantineTableSchema())
		require.NoError(t, err)
		exp.quarantineEnc = qEnc

		var qRows atomic.Int32
		exp.quarantine = newSlowQuarantine(&qRows)
		destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}
		fr := newDeadlineCheckingRouter()
		exp.router = fr
		exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

		td := ptrace.NewTraces()
		rsUnm := td.ResourceSpans().AppendEmpty()
		rsUnm.Resource().Attributes().PutStr("tenant.id", "unknown-tenant")
		spUnm := rsUnm.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		spUnm.SetTraceID([16]byte{11})
		spUnm.SetSpanID([8]byte{11})
		spUnm.SetStartTimestamp(now)
		spUnm.SetEndTimestamp(now)
		spUnm.SetName("unmatched")

		rsA := td.ResourceSpans().AppendEmpty()
		rsA.Resource().Attributes().PutStr("tenant.id", "tenant-a")
		spA := rsA.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		spA.SetTraceID([16]byte{12})
		spA.SetSpanID([8]byte{12})
		spA.SetStartTimestamp(now)
		spA.SetEndTimestamp(now)
		spA.SetName("matched-a")

		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		err = exp.pushTraceData(ctx, td)
		require.NoError(t, err, "slow unmatched-route quarantine must not starve matched healthy tenant-a traces")
		assert.Equal(t, 1, fr.rowCount(destA))
		assert.Equal(t, int32(1), qRows.Load())
	})

	t.Run("logs", func(t *testing.T) {
		exp, err := newLogsExporter(componenttest.NewNopTelemetrySettings(), newCfg(t))
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		exp.enc = enc
		qEnc, err := protoenc.New(schema.QuarantineTableSchema())
		require.NoError(t, err)
		exp.quarantineEnc = qEnc

		var qRows atomic.Int32
		exp.quarantine = newSlowQuarantine(&qRows)
		destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "logs_a"}
		fr := newDeadlineCheckingRouter()
		exp.router = fr
		exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

		ld := plog.NewLogs()
		rlUnm := ld.ResourceLogs().AppendEmpty()
		rlUnm.Resource().Attributes().PutStr("tenant.id", "unknown-tenant")
		lrUnm := rlUnm.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lrUnm.SetTimestamp(now)
		lrUnm.Body().SetStr("unmatched-log")

		rlA := ld.ResourceLogs().AppendEmpty()
		rlA.Resource().Attributes().PutStr("tenant.id", "tenant-a")
		lrA := rlA.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lrA.SetTimestamp(now)
		lrA.Body().SetStr("matched-log")

		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		err = exp.pushLogData(ctx, ld)
		require.NoError(t, err, "slow unmatched-route quarantine must not starve matched healthy tenant-a logs")
		assert.Equal(t, 1, fr.rowCount(destA))
		assert.Equal(t, int32(1), qRows.Load())
	})

	t.Run("metrics", func(t *testing.T) {
		exp, err := newMetricsExporter(componenttest.NewNopTelemetrySettings(), newCfg(t))
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		exp.enc = enc
		qEnc, err := protoenc.New(schema.QuarantineTableSchema())
		require.NoError(t, err)
		exp.quarantineEnc = qEnc

		var qRows atomic.Int32
		exp.quarantine = newSlowQuarantine(&qRows)
		destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "metrics_a"}
		fr := newDeadlineCheckingRouter()
		exp.router = fr
		exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

		md := pmetric.NewMetrics()
		rmUnm := md.ResourceMetrics().AppendEmpty()
		rmUnm.Resource().Attributes().PutStr("tenant.id", "unknown-tenant")
		mUnm := rmUnm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		mUnm.SetName("unmatched.gauge")
		dpUnm := mUnm.SetEmptyGauge().DataPoints().AppendEmpty()
		dpUnm.SetTimestamp(now)
		dpUnm.SetIntValue(1)

		rmA := md.ResourceMetrics().AppendEmpty()
		rmA.Resource().Attributes().PutStr("tenant.id", "tenant-a")
		mA := rmA.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		mA.SetName("matched.gauge")
		dpA := mA.SetEmptyGauge().DataPoints().AppendEmpty()
		dpA.SetTimestamp(now)
		dpA.SetIntValue(2)

		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		err = exp.pushMetricsData(ctx, md)
		require.NoError(t, err, "slow unmatched-route quarantine must not starve matched healthy tenant-a metrics")
		assert.Equal(t, 1, fr.rowCount(destA))
		assert.Equal(t, int32(1), qRows.Load())
	})
}

type slowFuncAppender struct {
	onAppend func(ctx context.Context, rows [][]byte) bqi.AppendOutcome
}

func (s *slowFuncAppender) Append(ctx context.Context, rows [][]byte) bqi.AppendOutcome {
	return s.onAppend(ctx, rows)
}
func (s *slowFuncAppender) Close() error                       { return nil }
func (s *slowFuncAppender) CloseContext(context.Context) error { return nil }

// Non-blocking #1: Canceled callers must not launch new lifetime-scoped
// metadata probes, and concurrent metadata probes must stay bounded by
// maxRoutedBatchConcurrency until each probe actually exits.
func TestDynamicRoutingCanceledCallerDoesNotStartProbesAndBoundsConcurrency(t *testing.T) {
	origAdmin := newDestinationAdmin
	t.Cleanup(func() { newDestinationAdmin = origAdmin })

	var (
		probeCalls    atomic.Int32
		activeProbes  atomic.Int32
		maxActive     atomic.Int32
		saturatedCh   = make(chan struct{})
		saturatedOnce sync.Once
		releaseGate   = make(chan struct{})
		releaseOnce   sync.Once
	)
	defer releaseOnce.Do(func() { close(releaseGate) })

	newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
		probeCalls.Add(1)
		return &routingFakeAdmin{
			key: project + "." + dataset,
			onTableMetadataCtx: func(ctx context.Context, _ string) (*bq.TableMetadata, error) {
				cur := activeProbes.Add(1)
				for {
					prev := maxActive.Load()
					if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
						break
					}
				}
				if cur >= int32(maxRoutedBatchConcurrency) {
					saturatedOnce.Do(func() { close(saturatedCh) })
				}
				defer activeProbes.Add(-1)
				select {
				case <-releaseGate:
				case <-ctx.Done():
					return nil, ctx.Err()
				}
				return &bq.TableMetadata{
					Schema: mustBQSchemaForTest(t, schema.SpansTableSchema()),
					Labels: schema.ContractLabels(schema.ContractV1Candidate),
				}, nil
			},
		}, nil
	}

	cfg := validConfig()
	cfg.Routing = RoutingConfig{
		FromResourceAttribute: "tenant.id",
		MaxDestinations:       64,
		IdleTTL:               10 * time.Minute,
	}
	for i := range 40 {
		cfg.Routing.AllowedDestinations = append(cfg.Routing.AllowedDestinations, RoutingDestination{
			Alias:   fmt.Sprintf("tenant-%02d", i),
			Project: fmt.Sprintf("proj-%02d", i),
			Dataset: "otel",
		})
	}
	require.NoError(t, cfg.Validate())

	exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
	require.NoError(t, err)
	enc, err := protoenc.New(exp.schema)
	require.NoError(t, err)
	exp.enc = enc
	exp.router = newFakeSignalRouter()
	exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
	t.Cleanup(func() {
		releaseOnce.Do(func() { close(releaseGate) })
		shutdownRoutingExporter(t, exp, false)
	})

	// (a) Pre-canceled caller starts zero metadata probes and returns all partitions for retry.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	err = exp.pushTraceData(canceledCtx, makeSingleTenantSpan("tenant-00", 1))
	require.Error(t, err)
	assert.False(t, consumererror.IsPermanent(err))
	assert.Equal(t, int32(0), probeCalls.Load(), "pre-canceled caller must not launch metadata probes")

	makeTenantBatch := func(startIdx, count int) ptrace.Traces {
		td := ptrace.NewTraces()
		now := pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0))
		for i := startIdx; i < startIdx+count; i++ {
			rs := td.ResourceSpans().AppendEmpty()
			rs.Resource().Attributes().PutStr("tenant.id", fmt.Sprintf("tenant-%02d", i))
			sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
			sp.SetTraceID([16]byte{byte(i + 1)})
			sp.SetSpanID([8]byte{byte(i + 1)})
			sp.SetStartTimestamp(now)
			sp.SetEndTimestamp(now)
			sp.SetName("s")
		}
		return td
	}

	// (b) Wave 1 fires 24 distinct destinations (tenant-00..tenant-23) and cancels
	// once all maxRoutedBatchConcurrency (16) semaphore permits are occupied by
	// live probes blocked on releaseGate.
	wave1Ctx, stopWave1Cancel := cancelOnSignalWithTimeout(t, saturatedCh, 2*time.Second)
	err1 := exp.pushTraceData(wave1Ctx, makeTenantBatch(0, 24))
	stopWave1Cancel()
	require.Error(t, err1)
	var te1 consumererror.Traces
	require.ErrorAs(t, err1, &te1, "timed-out/canceled routed partitions must be returned for retry")
	assert.Equal(t, 24, te1.Data().SpanCount(), "all 24 uncompleted/queued partitions must be preserved for retry")
	assert.Equal(t, int32(maxRoutedBatchConcurrency), activeProbes.Load(),
		"wave 1 must have saturated all semaphore permits before wave 2 runs")

	// (c) Wave 2 sends a completely disjoint set of 16 unprobed destinations
	// (tenant-24..tenant-39) while all 16 wave-1 probes are still blocked.
	// Because permits are held until each probe exits, wave 2 cannot start any
	// additional concurrent probes.
	wave2Ctx, wave2Cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer wave2Cancel()
	err2 := exp.pushTraceData(wave2Ctx, makeTenantBatch(24, 16))
	require.Error(t, err2)
	var te2 consumererror.Traces
	require.ErrorAs(t, err2, &te2, "wave 2 partitions blocked on full prepare semaphore must be returned for retry")
	assert.Equal(t, 16, te2.Data().SpanCount(), "all 16 disjoint wave 2 partitions must be preserved for retry")

	assert.Equal(t, int32(maxRoutedBatchConcurrency), maxActive.Load(),
		"concurrent lifetime-scoped metadata probes must stay bounded by maxRoutedBatchConcurrency until probes exit")
	assert.Equal(t, int32(maxRoutedBatchConcurrency), probeCalls.Load(),
		"disjoint wave 2 tenants must not launch new metadata probes while wave 1 holds all permits")
	releaseOnce.Do(func() { close(releaseGate) })
}

// Write-only 403 on TableMetadata with auto_create.tables=false defers
// authorization to the real append without falsely marking destReady, and
// unresolved DatasetMetadata 403 + CreateTable 404 under auto_create.tables=true
// stays retryable rather than poisoning destNegCache.
func TestDynamicRoutingWriteOnly403AndUnresolvedDatasetCreateTable404(t *testing.T) {
	t.Run("write_only_403_defers_without_setting_destReady", func(t *testing.T) {
		origAdmin := newDestinationAdmin
		t.Cleanup(func() { newDestinationAdmin = origAdmin })

		var tblCalls atomic.Int32
		newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
			return &routingFakeAdmin{
				key: project + "." + dataset,
				onTableMetadata: func(string) (*bq.TableMetadata, error) {
					tblCalls.Add(1)
					return nil, &googleapi.Error{Code: 403, Message: "bigquery.tables.get denied"}
				},
			}, nil
		}

		cfg := routingTestConfig(false, false)
		cfg.AutoCreate.Dataset = false
		cfg.AutoCreate.Tables = false
		require.NoError(t, cfg.Validate())

		exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		exp.enc = enc
		fr := newFakeSignalRouter()
		exp.router = fr
		exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

		destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}
		require.NoError(t, exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1)))
		require.NoError(t, exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 2)))
		assert.Equal(t, 2, fr.rowCount(destA))
		assert.Equal(t, int32(1), tblCalls.Load(), "write-only 403 deferral should avoid repeating metadata GET on subsequent batches")

		exp.destReadyMu.Lock()
		ready := exp.destReady[destA]
		deferred := exp.destDeferred[destA]
		exp.destReadyMu.Unlock()
		assert.False(t, ready, "write-only 403 fallback must not falsely mark destReady")
		assert.True(t, deferred, "write-only 403 fallback must record destDeferred")
	})

	t.Run("unresolved_dataset_403_with_create_table_404_not_neg_cached", func(t *testing.T) {
		origAdmin := newDestinationAdmin
		t.Cleanup(func() { newDestinationAdmin = origAdmin })

		var tblCreateCalls atomic.Int32
		newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
			return &routingFakeAdmin{
				key: project + "." + dataset,
				onDatasetMetadata: func(context.Context) (*bq.DatasetMetadata, error) {
					return nil, &googleapi.Error{Code: 403, Message: "bigquery.datasets.get denied"}
				},
				onTableMetadata: func(string) (*bq.TableMetadata, error) {
					return nil, &googleapi.Error{Code: 404, Message: "table not found"}
				},
				onCreateTable: func(string, *bq.TableMetadata) error {
					tblCreateCalls.Add(1)
					return &googleapi.Error{Code: 404, Message: "Not found: Dataset " + project + ":" + dataset}
				},
			}, nil
		}

		cfg := routingTestConfig(false, true)
		cfg.AutoCreate.Dataset = true
		cfg.AutoCreate.Tables = true
		cfg.Location = "US"
		require.NoError(t, cfg.Validate())

		exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		exp.enc = enc
		exp.router = newFakeSignalRouter()
		exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

		destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}
		err = exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1))
		require.Error(t, err)
		assert.False(t, consumererror.IsPermanent(err), "CreateTable 404 after unresolved DatasetMetadata 403 must remain retryable")
		assert.Equal(t, int32(1), tblCreateCalls.Load())

		exp.destReadyMu.Lock()
		_, cached := exp.destNegCache[destA]
		exp.destReadyMu.Unlock()
		assert.False(t, cached, "CreateTable 404 after unresolved DatasetMetadata 403 must not poison destNegCache")
	})
}

// Quota and rate-limit 403 / gRPC PermissionDenied errors on routed dataset or
// table metadata GETs must stay retryable rather than being treated as
// write-only permission deferral, marking destReady/destDeferred, or poisoning
// destNegCache.
func TestDynamicRoutingQuota403MetadataGetRetriesWithoutDeferralOrNegCache(t *testing.T) {
	grpcQuotaErr := func(reason string) error {
		st, err := status.New(codes.PermissionDenied, "quota exceeded").WithDetails(&errdetails.ErrorInfo{
			Reason: reason,
			Domain: "bigquery.googleapis.com",
		})
		require.NoError(t, err)
		return st.Err()
	}

	cases := []struct {
		name string
		err  error
	}{
		{
			name: "http_403_rateLimitExceeded",
			err: &googleapi.Error{
				Code:    403,
				Message: "Exceeded rate limits",
				Errors:  []googleapi.ErrorItem{{Reason: "rateLimitExceeded", Message: "Exceeded rate limits"}},
			},
		},
		{
			name: "http_403_quotaExceeded",
			err: &googleapi.Error{
				Code:    403,
				Message: "Quota exceeded",
				Errors:  []googleapi.ErrorItem{{Reason: "quotaExceeded", Message: "Quota exceeded"}},
			},
		},
		{
			name: "http_403_userRateLimitExceeded",
			err: &googleapi.Error{
				Code:    403,
				Message: "User rate limit exceeded",
				Errors:  []googleapi.ErrorItem{{Reason: "userRateLimitExceeded", Message: "User rate limit exceeded"}},
			},
		},
		{
			name: "grpc_permission_denied_RATE_LIMIT_EXCEEDED",
			err:  grpcQuotaErr("RATE_LIMIT_EXCEEDED"),
		},
		{
			name: "grpc_permission_denied_QUOTA_EXCEEDED",
			err:  grpcQuotaErr("QUOTA_EXCEEDED"),
		},
	}

	for _, surface := range []string{"dataset_get", "table_get"} {
		for _, tc := range cases {
			t.Run(surface+"/"+tc.name, func(t *testing.T) {
				origAdmin := newDestinationAdmin
				t.Cleanup(func() { newDestinationAdmin = origAdmin })

				var probeCalls atomic.Int32
				newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
					return &routingFakeAdmin{
						key: project + "." + dataset,
						onDatasetMetadata: func(context.Context) (*bq.DatasetMetadata, error) {
							if surface == "dataset_get" && probeCalls.Add(1) == 1 {
								return nil, tc.err
							}
							return &bq.DatasetMetadata{}, nil
						},
						onTableMetadata: func(id string) (*bq.TableMetadata, error) {
							if surface == "table_get" && probeCalls.Add(1) == 1 {
								return nil, tc.err
							}
							return validTableMetadataForTable(t, schema.ContractV1Candidate, id), nil
						},
					}, nil
				}

				cfg := routingTestConfig(false, false)
				cfg.AutoCreate.Dataset = false
				cfg.AutoCreate.Tables = false
				require.NoError(t, cfg.Validate())

				exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
				require.NoError(t, err)
				enc, err := protoenc.New(exp.schema)
				require.NoError(t, err)
				exp.enc = enc
				fr := newFakeSignalRouter()
				exp.router = fr
				exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
				t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

				destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}

				// Attempt 1: quota-403 on metadata GET must be retryable and leave no readiness/deferral/neg-cache state.
				err = exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1))
				require.Error(t, err)
				assert.False(t, consumererror.IsPermanent(err), "quota-403 on routed %s must be retryable", surface)
				assert.Equal(t, 0, fr.rowCount(destA), "quota-403 on routed %s must not append rows", surface)

				exp.destReadyMu.Lock()
				ready := exp.destReady[destA]
				deferred := exp.destDeferred[destA]
				_, negCached := exp.destNegCache[destA]
				exp.destReadyMu.Unlock()
				assert.False(t, ready, "quota-403 must not mark destReady")
				assert.False(t, deferred, "quota-403 must not be treated as write-only deferral")
				assert.False(t, negCached, "quota-403 must not populate destNegCache")

				// Attempt 2: re-probes metadata GET and succeeds once quota recovers.
				require.NoError(t, exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 2)))
				assert.Equal(t, int32(2), probeCalls.Load(), "attempt 2 must re-probe %s after quota-403", surface)
				assert.Equal(t, 1, fr.rowCount(destA))
			})
		}
	}
}

// Non-blocking #2: An empty rejected route string must authoritatively
// override/clear any pre-existing routing.intended_destination span attribute
// in quarantine raw_attributes.
func TestDynamicRoutingEmptyRejectedRouteOverridesPreExistingAttribute(t *testing.T) {
	cfg := routingTestConfig(true, false)
	cfg.Endpoint.URL = "localhost:19050"
	cfg.Endpoint.Insecure = true
	cfg.Endpoint.WithoutAuthentication = true
	require.NoError(t, cfg.Validate())

	exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
	require.NoError(t, err)
	enc, err := protoenc.New(exp.schema)
	require.NoError(t, err)
	exp.enc = enc
	qDesc, err := protoenc.New(schema.QuarantineTableSchema())
	require.NoError(t, err)
	exp.quarantineEnc = qDesc
	qCap := &capturingAppender{}
	exp.quarantine = qCap
	exp.router = newFakeSignalRouter()
	exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
	t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

	now := pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0))
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("tenant.id", "") // empty rejected route
	sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	sp.SetTraceID([16]byte{9})
	sp.SetSpanID([8]byte{9})
	sp.SetStartTimestamp(now)
	sp.SetEndTimestamp(now)
	sp.SetName("spoofed")
	sp.Attributes().PutStr("routing.intended_destination", "spoofed-tenant")
	sp.Attributes().PutStr("keep", "yes")

	require.NoError(t, exp.pushTraceData(context.Background(), td))
	qCap.mu.Lock()
	require.Len(t, qCap.batches, 1)
	require.Len(t, qCap.batches[0], 1)
	wire := qCap.batches[0][0]
	qCap.mu.Unlock()

	row := decodeDynamicRow(t, qDesc.Descriptor(), wire)
	rawAttrsStr, _ := row["raw_attributes"].(string)
	var attrs map[string]any
	require.NoError(t, json.Unmarshal([]byte(rawAttrsStr), &attrs))
	assert.Equal(t, "yes", attrs["keep"])
	assert.NotEqual(t, "spoofed-tenant", attrs["routing.intended_destination"],
		"pre-existing routing.intended_destination attribute must not survive an empty rejected route")
}

// Retryable BigQuery apiLimitExceeded / resourceExhausted 403 / gRPC
// PermissionDenied / bq.Error errors must be classified as transient quota
// errors across both metadata GET (auto_create=false, must not set destDeferred)
// and CreateTable (auto_create=true, must not poison destNegCache), retrying and
// succeeding, while real gRPC PermissionDenied errors remain permanent.
func TestDynamicRoutingAPILimitExceeded403RetriesOnGetAndCreateTable(t *testing.T) {
	grpcErrWithReason := func(reason, msg string) error {
		st, err := status.New(codes.PermissionDenied, msg).WithDetails(&errdetails.ErrorInfo{
			Reason: reason,
			Domain: "bigquery.googleapis.com",
		})
		require.NoError(t, err)
		return st.Err()
	}

	errCases := []struct {
		name string
		err  error
	}{
		{
			name: "http_403_apiLimitExceeded",
			err: &googleapi.Error{
				Code:    403,
				Message: "Exceeded rate limits: too many api requests per user per method",
				Errors:  []googleapi.ErrorItem{{Reason: "apiLimitExceeded", Message: "Exceeded rate limits"}},
			},
		},
		{
			name: "grpc_permission_denied_API_LIMIT_EXCEEDED",
			err:  grpcErrWithReason("API_LIMIT_EXCEEDED", "API limit exceeded"),
		},
		{
			name: "bq_error_apiLimitExceeded",
			err:  &bq.Error{Reason: "apiLimitExceeded", Message: "Exceeded rate limits"},
		},
		{
			name: "http_403_resourceExhausted",
			err: &googleapi.Error{
				Code:    403,
				Message: "Resource exhausted",
				Errors:  []googleapi.ErrorItem{{Reason: "resourceExhausted", Message: "Resource exhausted"}},
			},
		},
		{
			name: "grpc_permission_denied_RESOURCE_EXHAUSTED",
			err:  grpcErrWithReason("RESOURCE_EXHAUSTED", "Resource exhausted"),
		},
		{
			name: "bq_error_resourceExhausted",
			err:  &bq.Error{Reason: "resourceExhausted", Message: "Resource exhausted"},
		},
	}

	for _, tc := range errCases {
		t.Run("get_table/"+tc.name, func(t *testing.T) {
			origAdmin := newDestinationAdmin
			t.Cleanup(func() { newDestinationAdmin = origAdmin })

			var getCalls atomic.Int32
			newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
				return &routingFakeAdmin{
					key: project + "." + dataset,
					onTableMetadata: func(id string) (*bq.TableMetadata, error) {
						if getCalls.Add(1) == 1 {
							return nil, tc.err
						}
						return validTableMetadataForTable(t, schema.ContractV1Candidate, id), nil
					},
				}, nil
			}

			cfg := routingTestConfig(false, false)
			cfg.AutoCreate.Dataset = false
			cfg.AutoCreate.Tables = false
			require.NoError(t, cfg.Validate())

			exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
			require.NoError(t, err)
			enc, err := protoenc.New(exp.schema)
			require.NoError(t, err)
			exp.enc = enc
			fr := newFakeSignalRouter()
			exp.router = fr
			exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
			t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

			destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}

			err = exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1))
			require.Error(t, err)
			assert.False(t, consumererror.IsPermanent(err), "apiLimitExceeded on metadata GET must be retryable")
			assert.Equal(t, 0, fr.rowCount(destA))

			exp.destReadyMu.Lock()
			ready := exp.destReady[destA]
			deferred := exp.destDeferred[destA]
			_, negCached := exp.destNegCache[destA]
			exp.destReadyMu.Unlock()
			assert.False(t, ready, "apiLimitExceeded must not mark destReady")
			assert.False(t, deferred, "apiLimitExceeded must not set destDeferred")
			assert.False(t, negCached, "apiLimitExceeded must not poison destNegCache")

			require.NoError(t, exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 2)))
			assert.Equal(t, int32(2), getCalls.Load(), "attempt 2 must re-probe after apiLimitExceeded")
			assert.Equal(t, 1, fr.rowCount(destA))
		})

		t.Run("create_table/"+tc.name, func(t *testing.T) {
			origAdmin := newDestinationAdmin
			t.Cleanup(func() { newDestinationAdmin = origAdmin })

			var createCalls atomic.Int32
			newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
				return &routingFakeAdmin{
					key: project + "." + dataset,
					onTableMetadata: func(string) (*bq.TableMetadata, error) {
						return nil, &googleapi.Error{Code: 404, Message: "table not found"}
					},
					onCreateTable: func(id string, _ *bq.TableMetadata) error {
						if id == "spans_a" && createCalls.Add(1) == 1 {
							return tc.err
						}
						return nil
					},
				}, nil
			}

			cfg := routingTestConfig(false, true)
			cfg.AutoCreate.Dataset = false
			cfg.AutoCreate.Tables = true
			require.NoError(t, cfg.Validate())

			exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
			require.NoError(t, err)
			enc, err := protoenc.New(exp.schema)
			require.NoError(t, err)
			exp.enc = enc
			fr := newFakeSignalRouter()
			exp.router = fr
			exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
			t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

			destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}

			err = exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1))
			require.Error(t, err)
			assert.False(t, consumererror.IsPermanent(err), "apiLimitExceeded on CreateTable must be retryable")
			assert.Equal(t, 0, fr.rowCount(destA))

			exp.destReadyMu.Lock()
			_, negCached := exp.destNegCache[destA]
			exp.destReadyMu.Unlock()
			assert.False(t, negCached, "apiLimitExceeded on CreateTable must not poison destNegCache")

			require.NoError(t, exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 2)))
			assert.Equal(t, int32(2), createCalls.Load(), "attempt 2 must retry CreateTable after apiLimitExceeded")
			assert.Equal(t, 1, fr.rowCount(destA))
		})
	}

	// Real gRPC PermissionDenied errors (IAM_PERMISSION_DENIED or bare status
	// without quota ErrorInfo) must remain permanent permission denials.
	permCases := []struct {
		name string
		err  error
	}{
		{
			name: "grpc_permission_denied_IAM_PERMISSION_DENIED",
			err:  grpcErrWithReason("IAM_PERMISSION_DENIED", "IAM permission denied"),
		},
		{
			name: "grpc_permission_denied_no_error_info",
			err:  status.Error(codes.PermissionDenied, "Access Denied: Table tenant-a-proj:otel_a.spans_a"),
		},
	}
	for _, tc := range permCases {
		t.Run("create_table_permanent/"+tc.name, func(t *testing.T) {
			origAdmin := newDestinationAdmin
			t.Cleanup(func() { newDestinationAdmin = origAdmin })

			newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
				return &routingFakeAdmin{
					key: project + "." + dataset,
					onTableMetadata: func(string) (*bq.TableMetadata, error) {
						return nil, &googleapi.Error{Code: 404, Message: "table not found"}
					},
					onCreateTable: func(string, *bq.TableMetadata) error {
						return tc.err
					},
				}, nil
			}

			cfg := routingTestConfig(false, true)
			cfg.AutoCreate.Dataset = false
			cfg.AutoCreate.Tables = true
			require.NoError(t, cfg.Validate())

			exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
			require.NoError(t, err)
			enc, err := protoenc.New(exp.schema)
			require.NoError(t, err)
			exp.enc = enc
			fr := newFakeSignalRouter()
			exp.router = fr
			exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
			t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

			destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}

			err = exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1))
			require.Error(t, err)
			assert.True(t, consumererror.IsPermanent(err), "real gRPC PermissionDenied on CreateTable must be permanent")
			assert.Equal(t, 0, fr.rowCount(destA))

			exp.destReadyMu.Lock()
			_, negCached := exp.destNegCache[destA]
			exp.destReadyMu.Unlock()
			assert.True(t, negCached, "real gRPC PermissionDenied on CreateTable must enter destNegCache")
		})
	}
}

func mustBQSchemaForTest(t *testing.T, ts *storagepb.TableSchema) bq.Schema {
	t.Helper()
	var fields bq.Schema
	for _, f := range ts.GetFields() {
		fields = append(fields, &bq.FieldSchema{Name: f.GetName(), Type: bq.StringFieldType})
	}
	return fields
}

var _ = (*storagepb.TableSchema)(nil)

// Retryable HTTP 400 BigQuery job/storage errors (such as jobBackendError and
// storageUnusable from search-index DDL / jobs.getQueryResults) must stay
// transient, bypass destNegCache, and succeed on retry, while genuine HTTP 400
// invalid errors remain permanent and enter destNegCache.
func TestDynamicRoutingHTTP400JobBackendAndStorageUnusableRetryOnSearchIndex(t *testing.T) {
	retryCases := []struct {
		name   string
		reason string
	}{
		{name: "jobBackendError", reason: "jobBackendError"},
		{name: "storageUnusable", reason: "storageUnusable"},
	}

	for _, tc := range retryCases {
		t.Run("retryable_"+tc.name, func(t *testing.T) {
			origAdmin := newDestinationAdmin
			t.Cleanup(func() { newDestinationAdmin = origAdmin })

			var ddlCalls atomic.Int32
			newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
				return &routingFakeAdmin{
					key: project + "." + dataset,
					onTableMetadata: func(id string) (*bq.TableMetadata, error) {
						return validTableMetadataForTable(t, schema.ContractV1Candidate, id), nil
					},
					onRunDDL: func(_ context.Context, _ string) error {
						if ddlCalls.Add(1) == 1 {
							return &googleapi.Error{
								Code:    400,
								Message: "transient job failure: " + tc.reason,
								Errors:  []googleapi.ErrorItem{{Reason: tc.reason, Message: "transient job failure"}},
							}
						}
						return nil
					},
				}, nil
			}

			cfg := routingTestConfig(false, true)
			cfg.AutoCreate.Dataset = false
			cfg.AutoCreate.Tables = true
			cfg.AutoCreate.SearchIndexes = true
			require.NoError(t, cfg.Validate())

			exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
			require.NoError(t, err)
			enc, err := protoenc.New(exp.schema)
			require.NoError(t, err)
			exp.enc = enc
			fr := newFakeSignalRouter()
			exp.router = fr
			exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
			t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

			destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}

			// Attempt 1: HTTP 400 with retryable job/storage reason must stay retryable and not poison destNegCache.
			err = exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1))
			require.Error(t, err)
			assert.False(t, consumererror.IsPermanent(err), "HTTP 400 %s must be retryable", tc.reason)
			assert.Equal(t, 0, fr.rowCount(destA))

			exp.destReadyMu.Lock()
			_, negCached := exp.destNegCache[destA]
			exp.destReadyMu.Unlock()
			assert.False(t, negCached, "HTTP 400 %s must not poison destNegCache", tc.reason)

			// Attempt 2: DDL succeeds -> destination becomes ready and rows deliver.
			require.NoError(t, exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 2)))
			assert.Equal(t, int32(2), ddlCalls.Load())
			assert.Equal(t, 1, fr.rowCount(destA))
		})
	}

	t.Run("permanent_http_400_invalid", func(t *testing.T) {
		origAdmin := newDestinationAdmin
		t.Cleanup(func() { newDestinationAdmin = origAdmin })

		newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
			return &routingFakeAdmin{
				key: project + "." + dataset,
				onTableMetadata: func(id string) (*bq.TableMetadata, error) {
					return validTableMetadataForTable(t, schema.ContractV1Candidate, id), nil
				},
				onRunDDL: func(_ context.Context, _ string) error {
					return &googleapi.Error{
						Code:    400,
						Message: "invalid DDL syntax",
						Errors:  []googleapi.ErrorItem{{Reason: "invalid", Message: "invalid DDL syntax"}},
					}
				},
			}, nil
		}

		cfg := routingTestConfig(false, true)
		cfg.AutoCreate.Dataset = false
		cfg.AutoCreate.Tables = true
		cfg.AutoCreate.SearchIndexes = true
		require.NoError(t, cfg.Validate())

		exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		exp.enc = enc
		exp.router = newFakeSignalRouter()
		exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

		destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}

		err = exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1))
		require.Error(t, err)
		assert.True(t, consumererror.IsPermanent(err), "HTTP 400 invalid must stay permanent")

		exp.destReadyMu.Lock()
		_, negCached := exp.destNegCache[destA]
		exp.destReadyMu.Unlock()
		assert.True(t, negCached, "HTTP 400 invalid must enter destNegCache")
	})
}

// With quarantine.metadata_only=true and redaction OFF, raw unmatched resource
// attribute values must never be persisted into error_message, raw_payload, or
// raw_attributes across spans, logs, and metrics, while operator-config matched
// destinations on permanent prep errors retain their config destination safely.
func TestDynamicRoutingMetadataOnlyQuarantineNeverLeaksUnmatchedAttribute(t *testing.T) {
	const sensitiveVal = "customer-ssn-123-45-6789"
	now := pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0))

	newCfg := func(t *testing.T) *Config {
		t.Helper()
		cfg := routingTestConfig(true, false)
		cfg.Quarantine.MetadataOnly = true
		cfg.Redaction.Enabled = false
		require.NoError(t, cfg.Validate())
		return cfg
	}

	assertUnmatchedRowClean := func(t *testing.T, qEnc *protoenc.Encoder, qCap *capturingAppender) {
		t.Helper()
		qCap.mu.Lock()
		defer qCap.mu.Unlock()
		require.Len(t, qCap.batches, 1)
		require.Len(t, qCap.batches[0], 1)
		row := decodeDynamicRow(t, qEnc.Descriptor(), qCap.batches[0][0])
		msg, _ := row["error_message"].(string)
		assert.NotContains(t, msg, sensitiveVal, "metadata_only quarantine must not leak raw unmatched telemetry attribute in error_message")
		assert.Contains(t, msg, "unmatched_route")
		_, hasPayload := row["raw_payload"]
		_, hasAttrs := row["raw_attributes"]
		assert.False(t, hasPayload, "raw_payload must be omitted in metadata_only mode")
		assert.False(t, hasAttrs, "raw_attributes must be omitted in metadata_only mode")
	}

	t.Run("spans_unmatched_and_matched_perm_prep", func(t *testing.T) {
		origAdmin := newDestinationAdmin
		t.Cleanup(func() { newDestinationAdmin = origAdmin })
		newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
			return &routingFakeAdmin{
				key: project + "." + dataset,
				onTableMetadata: func(string) (*bq.TableMetadata, error) {
					return nil, &googleapi.Error{Code: 404, Message: "table missing raw secret"}
				},
			}, nil
		}

		exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), newCfg(t))
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		exp.enc = enc
		qEnc, err := protoenc.New(schema.QuarantineTableSchema())
		require.NoError(t, err)
		exp.quarantineEnc = qEnc
		qCap := &capturingAppender{}
		exp.quarantine = qCap
		exp.router = newFakeSignalRouter()
		exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

		require.NoError(t, exp.pushTraceData(context.Background(), makeSingleTenantSpan(sensitiveVal, 1)))
		assertUnmatchedRowClean(t, qEnc, qCap)

		qCap.mu.Lock()
		qCap.batches = nil
		qCap.mu.Unlock()

		err = exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 2))
		require.Error(t, err)
		assert.True(t, consumererror.IsPermanent(err))
		qCap.mu.Lock()
		require.Len(t, qCap.batches, 1)
		row := decodeDynamicRow(t, qEnc.Descriptor(), qCap.batches[0][0])
		qCap.mu.Unlock()
		msg, _ := row["error_message"].(string)
		assert.Contains(t, msg, "intended_destination=tenant-a-proj.otel_a.spans_a")
		assert.NotContains(t, msg, "table missing raw secret")
	})

	t.Run("logs_unmatched", func(t *testing.T) {
		exp, err := newLogsExporter(componenttest.NewNopTelemetrySettings(), newCfg(t))
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		exp.enc = enc
		qEnc, err := protoenc.New(schema.QuarantineTableSchema())
		require.NoError(t, err)
		exp.quarantineEnc = qEnc
		qCap := &capturingAppender{}
		exp.quarantine = qCap
		exp.router = newFakeSignalRouter()
		exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("tenant.id", sensitiveVal)
		lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(now)
		lr.Body().SetStr("log-body")

		require.NoError(t, exp.pushLogData(context.Background(), ld))
		assertUnmatchedRowClean(t, qEnc, qCap)
	})

	t.Run("metrics_unmatched", func(t *testing.T) {
		exp, err := newMetricsExporter(componenttest.NewNopTelemetrySettings(), newCfg(t))
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		exp.enc = enc
		qEnc, err := protoenc.New(schema.QuarantineTableSchema())
		require.NoError(t, err)
		exp.quarantineEnc = qEnc
		qCap := &capturingAppender{}
		exp.quarantine = qCap
		exp.router = newFakeSignalRouter()
		exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

		md := pmetric.NewMetrics()
		rm := md.ResourceMetrics().AppendEmpty()
		rm.Resource().Attributes().PutStr("tenant.id", sensitiveVal)
		m := rm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		m.SetName("unmatched.gauge")
		dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
		dp.SetTimestamp(now)
		dp.SetIntValue(1)

		require.NoError(t, exp.pushMetricsData(context.Background(), md))
		assertUnmatchedRowClean(t, qEnc, qCap)
	})
}

// When redaction.blocked_keys masks the route attribute or
// routing.intended_destination, permanent destination-preparation quarantine
// rows must not repeat the unredacted project.dataset.table in error_message
// or raw_attributes.
func TestDynamicRoutingMaskedRouteKeyDoesNotLeakDestinationInQuarantineDetail(t *testing.T) {
	for _, blockedKey := range []string{"tenant.id", "routing.intended_destination"} {
		t.Run("blocked_key_"+blockedKey, func(t *testing.T) {
			origAdmin := newDestinationAdmin
			t.Cleanup(func() { newDestinationAdmin = origAdmin })

			newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
				return &routingFakeAdmin{
					key: project + "." + dataset,
					onTableMetadata: func(id string) (*bq.TableMetadata, error) {
						return nil, &googleapi.Error{
							Code:    404,
							Message: fmt.Sprintf("Not found: Table %s:%s.%s", project, dataset, id),
						}
					},
				}, nil
			}

			cfg := routingTestConfig(true, false)
			cfg.Redaction.Enabled = true
			cfg.Redaction.BlockedKeys = []string{blockedKey}
			cfg.Redaction.MaskReplacement = "[MASKED]"
			require.NoError(t, cfg.Validate())

			exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
			require.NoError(t, err)
			enc, err := protoenc.New(exp.schema)
			require.NoError(t, err)
			exp.enc = enc
			qEnc, err := protoenc.New(schema.QuarantineTableSchema())
			require.NoError(t, err)
			exp.quarantineEnc = qEnc
			qCap := &capturingAppender{}
			exp.quarantine = qCap
			exp.router = newFakeSignalRouter()
			exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
			t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

			err = exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1))
			require.Error(t, err)
			assert.True(t, consumererror.IsPermanent(err))

			qCap.mu.Lock()
			require.Len(t, qCap.batches, 1)
			require.Len(t, qCap.batches[0], 1)
			row := decodeDynamicRow(t, qEnc.Descriptor(), qCap.batches[0][0])
			qCap.mu.Unlock()

			msg, _ := row["error_message"].(string)
			assert.NotContains(t, msg, "tenant-a-proj", "masked route destination must not leak in error_message: %q", msg)
			assert.NotContains(t, msg, "otel_a", "masked route dataset must not leak in error_message: %q", msg)
			assert.Contains(t, msg, "[MASKED]", "expected masked destination in error_message: %q", msg)

			attrsStr, _ := row["raw_attributes"].(string)
			assert.NotContains(t, attrsStr, "tenant-a-proj", "masked route destination must not leak in raw_attributes: %q", attrsStr)
			assert.Contains(t, attrsStr, "[MASKED]")
		})
	}
}

// When quarantine is disabled, unmatched resource groups are dropped and
// accounted for without copying unmatched pdata, while matched partitions still
// deliver cleanly across spans, logs, and metrics.
func TestDynamicRoutingSkipsUnmatchedCopyWhenQuarantineDisabled(t *testing.T) {
	now := pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0))
	cfg := routingTestConfig(false, false)
	cfg.Endpoint.URL = "localhost:19050"
	cfg.Endpoint.Insecure = true
	cfg.Endpoint.WithoutAuthentication = true
	require.NoError(t, cfg.Validate())

	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	set := componenttest.NewNopTelemetrySettings()
	set.MeterProvider = mp

	exp, err := newTracesExporter(set, cfg)
	require.NoError(t, err)
	enc, err := protoenc.New(exp.schema)
	require.NoError(t, err)
	exp.enc = enc
	fr := newFakeSignalRouter()
	exp.router = fr
	exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
	t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

	td := ptrace.NewTraces()
	rsUnm := td.ResourceSpans().AppendEmpty()
	rsUnm.Resource().Attributes().PutStr("tenant.id", "unknown-tenant")
	spUnm := rsUnm.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	spUnm.SetTraceID([16]byte{1})
	spUnm.SetSpanID([8]byte{1})
	spUnm.SetStartTimestamp(now)
	spUnm.SetEndTimestamp(now)
	spUnm.SetName("unm")

	rsA := td.ResourceSpans().AppendEmpty()
	rsA.Resource().Attributes().PutStr("tenant.id", "tenant-a")
	spA := rsA.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	spA.SetTraceID([16]byte{2})
	spA.SetSpanID([8]byte{2})
	spA.SetStartTimestamp(now)
	spA.SetEndTimestamp(now)
	spA.SetName("matched")

	require.NoError(t, exp.pushTraceData(context.Background(), td))
	destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}
	assert.Equal(t, 1, fr.rowCount(destA))

	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))
	var unmatchedRejected int64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != "otelcol_exporter_bigquery_rejected_rows" {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			require.True(t, ok)
			for _, dp := range sum.DataPoints {
				if v, ok := dp.Attributes.Value("reason"); ok && v.AsString() == "unmatched_route" {
					unmatchedRejected += dp.Value
				}
			}
		}
	}
	assert.Equal(t, int64(1), unmatchedRejected)
}

// Exact identical (project, dataset, table) aliases share a single
// DestinationKey/writer, while case-only collisions are rejected at Validate()
// and never silently case-folded across tenants at runtime.
func TestDynamicRoutingExactDuplicateAllowlistSharesSingleWriterAndNeverFoldsCase(t *testing.T) {
	t.Run("exact_identical_aliases_share_single_writer", func(t *testing.T) {
		cfg := validConfig()
		cfg.Endpoint.URL = "localhost:19050"
		cfg.Endpoint.Insecure = true
		cfg.Endpoint.WithoutAuthentication = true
		cfg.Routing = RoutingConfig{
			FromResourceAttribute: "tenant.id",
			MaxDestinations:       4,
			IdleTTL:               10 * time.Minute,
			AllowedDestinations: []RoutingDestination{
				{
					Alias:       "tenant-primary",
					Project:     "shared-proj",
					Dataset:     "otel_shared",
					TracesTable: "spans_shared",
				},
				{
					Alias:       "tenant-alias",
					Project:     "shared-proj",
					Dataset:     "otel_shared",
					TracesTable: "spans_shared",
				},
			},
		}
		require.NoError(t, cfg.Validate())

		exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		exp.enc = enc
		fr := newFakeSignalRouter()
		exp.router = fr
		exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

		now := pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0))
		td := ptrace.NewTraces()
		for idx, alias := range []string{"tenant-primary", "tenant-alias"} {
			rs := td.ResourceSpans().AppendEmpty()
			rs.Resource().Attributes().PutStr("tenant.id", alias)
			sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
			sp.SetTraceID([16]byte{byte(idx + 1)})
			sp.SetSpanID([8]byte{byte(idx + 1)})
			sp.SetStartTimestamp(now)
			sp.SetEndTimestamp(now)
			sp.SetName(alias)
		}
		require.NoError(t, exp.pushTraceData(context.Background(), td))

		assert.Equal(t, exp.routeTable["tenant-primary"], exp.routeTable["tenant-alias"],
			"exact identical allowlist destinations must share one DestinationKey")
		fr.mu.Lock()
		numDistinctDests := len(fr.batches)
		fr.mu.Unlock()
		assert.Equal(t, 1, numDistinctDests, "exact identical allowlist destinations must share one writer")
	})

	t.Run("case_only_difference_rejected_at_validate_and_never_folded_at_runtime", func(t *testing.T) {
		cfg := validConfig()
		cfg.Endpoint.URL = "localhost:19050"
		cfg.Endpoint.Insecure = true
		cfg.Endpoint.WithoutAuthentication = true
		cfg.Routing = RoutingConfig{
			FromResourceAttribute: "tenant.id",
			MaxDestinations:       4,
			IdleTTL:               10 * time.Minute,
			AllowedDestinations: []RoutingDestination{
				{
					Project: "shared-proj",
					Dataset: "Acme",
				},
				{
					Project: "shared-proj",
					Dataset: "acme",
				},
			},
		}
		err := cfg.Validate()
		require.Error(t, err)
		assert.ErrorContains(t, err, "differs only by case")

		// Even if constructed directly without Validate(), routeTable must
		// preserve exact case-sensitive DestinationKey values and never fold
		// tenant "shared-proj.acme" into "shared-proj.Acme".
		exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		assert.Equal(t, "Acme", exp.routeTable["shared-proj.Acme"].Dataset)
		assert.Equal(t, "acme", exp.routeTable["shared-proj.acme"].Dataset)
		assert.NotEqual(t, exp.routeTable["shared-proj.Acme"], exp.routeTable["shared-proj.acme"])
	})
}

// Routed permanent write/stream-open failures must never copy raw out.Err.Error()
// (which embeds project.dataset.table) into quarantine error_message, so a
// blocked or pseudonymized routing attribute cannot leak into any quarantine
// field across traces, logs, or metrics in either structured or metadata_only mode.
func TestDynamicRoutingPermanentWriteFailureDoesNotLeakBlockedRouteInQuarantineErrorMessage(t *testing.T) {
	const (
		secretProj = "tenant-secret-proj"
		secretDS   = "secret_acme_ds"
		routeVal   = secretProj + "." + secretDS
	)
	now := pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0))

	modes := []struct {
		name         string
		metadataOnly bool
		pseudonymize bool
	}{
		{name: "structured_blocked_key", metadataOnly: false, pseudonymize: false},
		{name: "metadata_only_blocked_key", metadataOnly: true, pseudonymize: false},
		{name: "structured_pseudonymize_key", metadataOnly: false, pseudonymize: true},
		{name: "metadata_only_pseudonymize_key", metadataOnly: true, pseudonymize: true},
	}

	errCases := []struct {
		name  string
		label string
		err   error
	}{
		{
			name:  "permanent_stream_open",
			label: bqi.LabelPermission,
			err:   fmt.Errorf("creating stream for projects/%s/datasets/%s/tables/otel_spans: rpc error: code = PermissionDenied desc = permission denied on %s.%s", secretProj, secretDS, secretProj, secretDS),
		},
		{
			name:  "permanent_append",
			label: bqi.LabelInvalidArgument,
			err:   fmt.Errorf("append to projects/%s/datasets/%s/tables/otel_spans failed: invalid request for %s.%s.otel_spans", secretProj, secretDS, secretProj, secretDS),
		},
	}

	buildCfg := func(metadataOnly, pseudonymize bool) *Config {
		cfg := validConfig()
		cfg.Endpoint.URL = "localhost:19050"
		cfg.Endpoint.Insecure = true
		cfg.Endpoint.WithoutAuthentication = true
		cfg.Quarantine.Enabled = true
		cfg.Quarantine.MetadataOnly = metadataOnly
		cfg.Redaction.Enabled = true
		if pseudonymize {
			cfg.Redaction.PseudonymizeKeys = []string{"tenant.id"}
			cfg.Redaction.HMACKey = "0123456789abcdef0123456789abcdef"
		} else {
			cfg.Redaction.BlockedKeys = []string{"tenant.id"}
		}
		cfg.Routing = RoutingConfig{
			FromResourceAttribute: "tenant.id",
			MaxDestinations:       4,
			IdleTTL:               10 * time.Minute,
			AllowedDestinations: []RoutingDestination{
				{
					Project: secretProj,
					Dataset: secretDS,
				},
			},
		}
		require.NoError(t, cfg.Validate())
		return cfg
	}

	assertNoLeak := func(t *testing.T, qCap *capturingAppender, qDesc *descriptorpb.DescriptorProto) {
		t.Helper()
		qCap.mu.Lock()
		batches := append([][][]byte(nil), qCap.batches...)
		qCap.mu.Unlock()
		require.NotEmpty(t, batches, "expected quarantined row")
		for _, batch := range batches {
			for _, wire := range batch {
				row := decodeDynamicRow(t, qDesc, wire)
				assert.Equal(t, "REQUEST_PERMANENT", row["error_code"])
				for fieldName, val := range row {
					s, ok := val.(string)
					if !ok {
						continue
					}
					assert.NotContains(t, s, secretProj, "quarantine field %s must not leak secret project", fieldName)
					assert.NotContains(t, s, secretDS, "quarantine field %s must not leak secret dataset", fieldName)
				}
			}
		}
	}

	for _, mode := range modes {
		for _, ec := range errCases {
			t.Run("traces_"+mode.name+"_"+ec.name, func(t *testing.T) {
				cfg := buildCfg(mode.metadataOnly, mode.pseudonymize)
				exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
				require.NoError(t, err)
				enc, err := protoenc.New(exp.schema)
				require.NoError(t, err)
				exp.enc = enc
				qEnc, err := protoenc.New(schema.QuarantineTableSchema())
				require.NoError(t, err)
				qCap := &capturingAppender{}
				exp.quarantineEnc = qEnc
				exp.quarantine = qCap
				fr := newFakeSignalRouter()
				dest := bqi.DestinationKey{Project: secretProj, Dataset: secretDS, Table: cfg.Traces.Table}
				fr.onAppend = func(_ context.Context, gotDest bqi.DestinationKey, _ [][]byte) bqi.AppendOutcome {
					if gotDest == dest {
						return bqi.AppendOutcome{
							Err:     ec.err,
							Verdict: bqi.Verdict{Class: bqi.Permanent, Owner: bqi.OwnerExporterHelper, Label: ec.label},
						}
					}
					return bqi.AppendOutcome{}
				}
				exp.router = fr
				exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
				t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

				td := ptrace.NewTraces()
				rs := td.ResourceSpans().AppendEmpty()
				rs.Resource().Attributes().PutStr("tenant.id", routeVal)
				sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
				sp.SetTraceID([16]byte{1})
				sp.SetSpanID([8]byte{1})
				sp.SetStartTimestamp(now)
				sp.SetEndTimestamp(now)
				sp.SetName("perm-fail-span")

				err = exp.pushTraceData(context.Background(), td)
				require.Error(t, err)
				assert.True(t, consumererror.IsPermanent(err))
				assertNoLeak(t, qCap, qEnc.Descriptor())
			})

			t.Run("logs_"+mode.name+"_"+ec.name, func(t *testing.T) {
				cfg := buildCfg(mode.metadataOnly, mode.pseudonymize)
				exp, err := newLogsExporter(componenttest.NewNopTelemetrySettings(), cfg)
				require.NoError(t, err)
				enc, err := protoenc.New(exp.schema)
				require.NoError(t, err)
				exp.enc = enc
				qEnc, err := protoenc.New(schema.QuarantineTableSchema())
				require.NoError(t, err)
				qCap := &capturingAppender{}
				exp.quarantineEnc = qEnc
				exp.quarantine = qCap
				fr := newFakeSignalRouter()
				dest := bqi.DestinationKey{Project: secretProj, Dataset: secretDS, Table: cfg.Logs.Table}
				fr.onAppend = func(_ context.Context, gotDest bqi.DestinationKey, _ [][]byte) bqi.AppendOutcome {
					if gotDest == dest {
						return bqi.AppendOutcome{
							Err:     ec.err,
							Verdict: bqi.Verdict{Class: bqi.Permanent, Owner: bqi.OwnerExporterHelper, Label: ec.label},
						}
					}
					return bqi.AppendOutcome{}
				}
				exp.router = fr
				exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
				t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

				ld := plog.NewLogs()
				rl := ld.ResourceLogs().AppendEmpty()
				rl.Resource().Attributes().PutStr("tenant.id", routeVal)
				lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
				lr.SetTimestamp(now)
				lr.Body().SetStr("perm-fail-log")

				err = exp.pushLogData(context.Background(), ld)
				require.Error(t, err)
				assert.True(t, consumererror.IsPermanent(err))
				assertNoLeak(t, qCap, qEnc.Descriptor())
			})

			t.Run("metrics_"+mode.name+"_"+ec.name, func(t *testing.T) {
				cfg := buildCfg(mode.metadataOnly, mode.pseudonymize)
				exp, err := newMetricsExporter(componenttest.NewNopTelemetrySettings(), cfg)
				require.NoError(t, err)
				enc, err := protoenc.New(exp.schema)
				require.NoError(t, err)
				exp.enc = enc
				qEnc, err := protoenc.New(schema.QuarantineTableSchema())
				require.NoError(t, err)
				qCap := &capturingAppender{}
				exp.quarantineEnc = qEnc
				exp.quarantine = qCap
				fr := newFakeSignalRouter()
				dest := bqi.DestinationKey{Project: secretProj, Dataset: secretDS, Table: cfg.Metrics.Table}
				fr.onAppend = func(_ context.Context, gotDest bqi.DestinationKey, _ [][]byte) bqi.AppendOutcome {
					if gotDest == dest {
						return bqi.AppendOutcome{
							Err:     ec.err,
							Verdict: bqi.Verdict{Class: bqi.Permanent, Owner: bqi.OwnerExporterHelper, Label: ec.label},
						}
					}
					return bqi.AppendOutcome{}
				}
				exp.router = fr
				exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
				t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

				md := pmetric.NewMetrics()
				rm := md.ResourceMetrics().AppendEmpty()
				rm.Resource().Attributes().PutStr("tenant.id", routeVal)
				m := rm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
				m.SetName("perm_fail_metric")
				dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
				dp.SetTimestamp(now)
				dp.SetIntValue(1)

				err = exp.pushMetricsData(context.Background(), md)
				require.Error(t, err)
				assert.True(t, consumererror.IsPermanent(err))
				assertNoLeak(t, qCap, qEnc.Descriptor())
			})
		}
	}
}

type coldStreamStallFakeServer struct {
	storagepb.UnimplementedBigQueryWriteServer

	tenantAGetStreamStarted chan struct{}
	tenantAStartOnce        sync.Once
	releaseTenantA          chan struct{}
	tenantBAppends          atomic.Int32
}

func (s *coldStreamStallFakeServer) GetWriteStream(
	ctx context.Context, req *storagepb.GetWriteStreamRequest,
) (*storagepb.WriteStream, error) {
	if strings.Contains(req.GetName(), "spans_a") {
		s.tenantAStartOnce.Do(func() { close(s.tenantAGetStreamStarted) })
		select {
		case <-s.releaseTenantA:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return &storagepb.WriteStream{
		Name:     req.GetName(),
		Location: "us",
	}, nil
}

func (s *coldStreamStallFakeServer) AppendRows(srv storagepb.BigQueryWrite_AppendRowsServer) error {
	var streamTable string
	for {
		req, err := srv.Recv()
		if err != nil {
			return nil
		}
		if ws := req.GetWriteStream(); ws != "" {
			streamTable = ws
		}
		if strings.Contains(streamTable, "otel_b") {
			s.tenantBAppends.Add(1)
		}
		if err := srv.Send(&storagepb.AppendRowsResponse{
			Response: &storagepb.AppendRowsResponse_AppendResult_{
				AppendResult: &storagepb.AppendRowsResponse_AppendResult{},
			},
		}); err != nil {
			return err
		}
	}
}

// Each routed destination owns a dedicated managedwriter.Client so a stalled
// GetWriteStream RPC for one cold tenant cannot hold a shared client mutex and
// block a healthy co-batched cold tenant from opening its stream and appending.
func TestDynamicRoutingColdStreamGetWriteStreamStallDoesNotBlockHealthyCoBatchedTenant(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	fakeSrv := &coldStreamStallFakeServer{
		tenantAGetStreamStarted: make(chan struct{}),
		releaseTenantA:          make(chan struct{}),
	}
	grpcSrv := grpc.NewServer()
	storagepb.RegisterBigQueryWriteServer(grpcSrv, fakeSrv)
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = grpcSrv.Serve(lis)
	}()
	var releaseOnce sync.Once
	t.Cleanup(func() {
		releaseOnce.Do(func() { close(fakeSrv.releaseTenantA) })
		grpcSrv.Stop()
		waitRoutingClosedNonFatal(t, served, routingTestWaitTimeout, "test gRPC server shutdown")
		_ = lis.Close()
	})

	cfg := routingTestConfig(false, false)
	cfg.Endpoint.URL = lis.Addr().String()
	cfg.Endpoint.Insecure = true
	cfg.Endpoint.WithoutAuthentication = true
	require.NoError(t, cfg.Validate())

	exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
	require.NoError(t, err)
	require.NoError(t, exp.start(context.Background(), componenttest.NewNopHost()))
	t.Cleanup(func() {
		releaseOnce.Do(func() { close(fakeSrv.releaseTenantA) })
		shutdownRoutingExporter(t, exp, true)
	})

	// Push cold tenant-a first in a goroutine so its GetWriteStream RPC is
	// demonstrably in flight and stalled before cold tenant-b arrives.
	aBaseCtx, aBaseCancel := context.WithCancel(context.Background())
	aDone := make(chan error, 1)
	aExited := make(chan struct{})
	go func() {
		defer close(aExited)
		aCtx, aCancel := context.WithTimeout(aBaseCtx, routingTestWaitTimeout)
		defer aCancel()
		aDone <- exp.pushTraceData(aCtx, makeSingleTenantSpan("tenant-a", 1))
	}()
	t.Cleanup(func() {
		aBaseCancel()
		releaseOnce.Do(func() { close(fakeSrv.releaseTenantA) })
		waitRoutingClosedNonFatal(t, aExited, routingTestWaitTimeout, "stalled tenant-a GetWriteStream push goroutine")
	})
	waitRoutingClosedBeforeDone(t, fakeSrv.tenantAGetStreamStarted, aDone, 3*time.Second, "tenant-a GetWriteStream reaching fake server")

	// While tenant-a is stalled inside GetWriteStream, push a co-batched batch
	// targeting cold tenant-b alongside tenant-a: tenant-b must open its cold
	// stream and acknowledge immediately without waiting on tenant-a.
	bCtx, bCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer bCancel()
	require.NoError(t, exp.pushTraceData(bCtx, makeSingleTenantSpan("tenant-b-proj.otel_b", 2)),
		"cold healthy tenant-b must not block behind tenant-a's stalled GetWriteStream")
	assert.Equal(t, int32(1), fakeSrv.tenantBAppends.Load(),
		"tenant-b append must be acknowledged while tenant-a GetWriteStream is still stalled")

	// Also verify a single co-batched push containing both stalled tenant-a and
	// healthy tenant-b delivers tenant-b and only returns tenant-a for retry.
	mixCtx, mixCancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer mixCancel()
	mixed := ptrace.NewTraces()
	makeSingleTenantSpan("tenant-a", 3).ResourceSpans().MoveAndAppendTo(mixed.ResourceSpans())
	makeSingleTenantSpan("tenant-b-proj.otel_b", 4).ResourceSpans().MoveAndAppendTo(mixed.ResourceSpans())
	mixErr := exp.pushTraceData(mixCtx, mixed)
	require.Error(t, mixErr)
	var te consumererror.Traces
	require.True(t, errors.As(mixErr, &te), "expected partial retry consumererror.Traces")
	assert.Equal(t, 1, te.Data().SpanCount(), "only stalled tenant-a should be returned for retry")
	assert.Equal(t, int32(2), fakeSrv.tenantBAppends.Load(), "co-batched tenant-b must succeed")

	aBaseCancel()
	require.Error(t, waitRoutingRecv(t, aDone, routingTestWaitTimeout, "stalled tenant-a GetWriteStream push result"))

	// Unblock tenant-a and verify shutdown closes all per-destination clients cleanly.
	releaseOnce.Do(func() { close(fakeSrv.releaseTenantA) })
}

type stalledSendCreditFakeServer struct {
	storagepb.UnimplementedBigQueryWriteServer
	stallTenantA             atomic.Bool
	tenantAStallEntered      chan struct{}
	stallEnteredOnce         sync.Once
	stallQuarantine          atomic.Bool
	stallQuarantineFirstOnly bool
	quarantineStreamSeq      atomic.Int32
	quarantineStallEntered   chan struct{}
	quarantineStallOnce      sync.Once
	releaseStall             chan struct{}
	tenantAAppends           atomic.Int32
	tenantBAppends           atomic.Int32
	tenantCAppends           atomic.Int32
	quarantineAppends        atomic.Int32
}

func (s *stalledSendCreditFakeServer) GetWriteStream(_ context.Context, req *storagepb.GetWriteStreamRequest) (*storagepb.WriteStream, error) {
	return &storagepb.WriteStream{
		Name:     req.GetName(),
		Location: "US",
	}, nil
}

func (s *stalledSendCreditFakeServer) AppendRows(stream storagepb.BigQueryWrite_AppendRowsServer) error {
	var streamName string
	var quarantineStreamID int32
	shouldStallQuarantine := func() bool {
		if !s.stallQuarantine.Load() {
			return false
		}
		if s.stallQuarantineFirstOnly {
			return quarantineStreamID == 1
		}
		return true
	}
	for {
		if strings.Contains(streamName, "tenant-a-proj") && s.stallTenantA.Load() {
			// Stop reading from the HTTP/2 stream without acknowledging so
			// multiple large client requests exhaust HTTP/2 flow-control send
			// credit and block managedwriter's (*arc).Send while holding co.mu.
			s.stallEnteredOnce.Do(func() { close(s.tenantAStallEntered) })
			select {
			case <-s.releaseStall:
				return status.Error(codes.Unavailable, "stalled stream released")
			case <-stream.Context().Done():
				return stream.Context().Err()
			}
		}
		if strings.Contains(streamName, "otel_quarantine") && shouldStallQuarantine() {
			s.quarantineStallOnce.Do(func() {
				if s.quarantineStallEntered != nil {
					close(s.quarantineStallEntered)
				}
			})
			select {
			case <-s.releaseStall:
				return status.Error(codes.Unavailable, "stalled quarantine stream released")
			case <-stream.Context().Done():
				return stream.Context().Err()
			}
		}
		req, err := stream.Recv()
		if err != nil {
			return err
		}
		if req.GetWriteStream() != "" {
			streamName = req.GetWriteStream()
			if strings.Contains(streamName, "otel_quarantine") && quarantineStreamID == 0 {
				quarantineStreamID = s.quarantineStreamSeq.Add(1)
			}
		}
		switch {
		case strings.Contains(streamName, "otel_quarantine"):
			if shouldStallQuarantine() {
				s.quarantineStallOnce.Do(func() {
					if s.quarantineStallEntered != nil {
						close(s.quarantineStallEntered)
					}
				})
				select {
				case <-s.releaseStall:
					return status.Error(codes.Unavailable, "stalled quarantine stream released")
				case <-stream.Context().Done():
					return stream.Context().Err()
				}
			}
			s.quarantineAppends.Add(1)
		case strings.Contains(streamName, "tenant-a-proj"):
			if s.stallTenantA.Load() {
				s.stallEnteredOnce.Do(func() { close(s.tenantAStallEntered) })
				select {
				case <-s.releaseStall:
					return status.Error(codes.Unavailable, "stalled stream released")
				case <-stream.Context().Done():
					return stream.Context().Err()
				}
			}
			s.tenantAAppends.Add(1)
		case strings.Contains(streamName, "tenant-b-proj"):
			s.tenantBAppends.Add(1)
		case strings.Contains(streamName, "tenant-c-proj"):
			s.tenantCAppends.Add(1)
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

func makeHeavyTenantSpans(tenant string, count int, attrValBytes int) ptrace.Traces {
	td := ptrace.NewTraces()
	rs := td.ResourceSpans().AppendEmpty()
	rs.Resource().Attributes().PutStr("tenant.id", tenant)
	rs.Resource().Attributes().PutStr("service.name", "svc-"+tenant)
	ss := rs.ScopeSpans().AppendEmpty()
	now := pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0))
	payload := strings.Repeat("x", attrValBytes)
	for i := range count {
		sp := ss.Spans().AppendEmpty()
		sp.SetName(fmt.Sprintf("heavy-span-%d", i))
		var tid pcommon.TraceID
		tid[0] = byte(i + 1)
		tid[15] = 1
		sp.SetTraceID(tid)
		var sid pcommon.SpanID
		sid[0] = byte(i + 1)
		sid[7] = 1
		sp.SetSpanID(sid)
		sp.SetStartTimestamp(now)
		sp.SetEndTimestamp(now + 1000)
		for k := range 16 {
			sp.Attributes().PutStr(fmt.Sprintf("blob_%02d", k), payload)
		}
	}
	return td
}

// When one routed destination stops reading from its AppendRows stream and
// exhausts HTTP/2 send credit across multiple requests, canceling the export
// context must interrupt that destination's transport, return only its
// uncertain rows as retryable within the interrupt budget, preserve
// liveWriters slot accounting until teardown completes, allow co-batched and
// subsequent healthy destinations to proceed immediately, and shut down
// without leaks.
func TestDynamicRoutingStalledSendCreditExhaustionDoesNotBlockMixedBatchOrHealthyTenants(t *testing.T) {
	defer goleak.VerifyNone(
		t,
		goleak.IgnoreCurrent(),
		// managedwriter.connection.getStream schedules a fixed 20s sleep to
		// cancel the initial context on first open (upstream library behavior).
		goleak.IgnoreAnyFunction("cloud.google.com/go/bigquery/storage/managedwriter.(*connection).getStream.func1"),
	)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	fakeSrv := &stalledSendCreditFakeServer{
		tenantAStallEntered: make(chan struct{}),
		releaseStall:        make(chan struct{}),
	}
	grpcSrv := grpc.NewServer(
		grpc.InitialWindowSize(64*1024),
		grpc.InitialConnWindowSize(64*1024),
		grpc.ReadBufferSize(4*1024),
	)
	storagepb.RegisterBigQueryWriteServer(grpcSrv, fakeSrv)
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = grpcSrv.Serve(lis)
	}()
	var releaseOnce sync.Once
	defer func() {
		releaseOnce.Do(func() { close(fakeSrv.releaseStall) })
		grpcSrv.Stop()
		waitRoutingClosedNonFatal(t, served, routingTestWaitTimeout, "test gRPC server shutdown")
		_ = lis.Close()
	}()

	cfg := routingTestConfig(false, false)
	cfg.Routing.MaxDestinations = 2
	cfg.Routing.AllowedDestinations = append(cfg.Routing.AllowedDestinations, RoutingDestination{
		Alias:   "tenant-c",
		Project: "tenant-c-proj",
		Dataset: "otel_c",
	})
	cfg.Write.MaxRequestBytes = 64 * 1024
	cfg.Write.MaxRowBytes = 64 * 1024
	cfg.Write.MaxInflightRequests = 8
	cfg.Write.StreamPoolSize = 1
	cfg.Endpoint.URL = lis.Addr().String()
	cfg.Endpoint.Insecure = true
	cfg.Endpoint.WithoutAuthentication = true
	require.NoError(t, cfg.Validate())

	exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
	require.NoError(t, err)
	require.NoError(t, exp.start(context.Background(), componenttest.NewNopHost()))
	defer func() {
		releaseOnce.Do(func() { close(fakeSrv.releaseStall) })
		shutdownRoutingExporter(t, exp, true)
	}()

	// Warm both tenant-a and tenant-b so both live writers are open.
	require.NoError(t, exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1)))
	require.NoError(t, exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-b-proj.otel_b", 2)))

	// Stall tenant-a without reading from its AppendRows stream and push a
	// mixed batch whose tenant-a partition (~640 KiB across ~16 sub-requests)
	// exhausts the 64 KiB HTTP/2 send window while tenant-b stays healthy.
	fakeSrv.stallTenantA.Store(true)
	mixed := ptrace.NewTraces()
	makeHeavyTenantSpans("tenant-a", 16, 2048).ResourceSpans().MoveAndAppendTo(mixed.ResourceSpans())
	makeSingleTenantSpan("tenant-b-proj.otel_b", 3).ResourceSpans().MoveAndAppendTo(mixed.ResourceSpans())

	mixBaseCtx, mixBaseCancel := context.WithCancel(context.Background())
	mixDone := make(chan error, 1)
	mixExited := make(chan struct{})
	go func() {
		defer close(mixExited)
		mixCtx, mixCancel := context.WithTimeout(mixBaseCtx, routingTestWaitTimeout)
		defer mixCancel()
		mixDone <- exp.pushTraceData(mixCtx, mixed)
	}()
	defer func() {
		mixBaseCancel()
		releaseOnce.Do(func() { close(fakeSrv.releaseStall) })
		waitRoutingClosedNonFatal(t, mixExited, routingTestWaitTimeout, "stalled tenant-a mixed push goroutine")
	}()

	waitRoutingClosedBeforeDone(t, fakeSrv.tenantAStallEntered, mixDone, 3*time.Second, "tenant-a stalled stream entering server handler")

	require.Eventually(t, func() bool {
		return fakeSrv.tenantBAppends.Load() == 2
	}, routingTestWaitTimeout, 5*time.Millisecond, "co-batched healthy tenant-b must be acknowledged while tenant-a is stalled")

	// Allow tenant-a to fill the 64 KiB HTTP/2 send window before canceling
	// mixBaseCtx so pre-RPC scheduling lag under -race cannot expire it early.
	stallTimer := time.NewTimer(150 * time.Millisecond)
	defer stallTimer.Stop()
	select {
	case earlyErr := <-mixDone:
		t.Fatalf("stalled tenant-a mixed push exited prematurely before cancellation: %v", earlyErr)
	case <-stallTimer.C:
	}
	canceledAt := time.Now()
	mixBaseCancel()

	mixTimer := time.NewTimer(routingTestWaitTimeout)
	defer mixTimer.Stop()
	var mixErr error
	select {
	case mixErr = <-mixDone:
	case <-mixTimer.C:
		releaseOnce.Do(func() { close(fakeSrv.releaseStall) })
		grpcSrv.Stop()
		errAfterStop, ok := waitRoutingRecvOptional(mixDone, routingTestWaitTimeout)
		if !ok {
			t.Fatalf("mixed batch hung after export context cancellation when stalled tenant-a exhausted send credit (still blocked %v after grpcSrv.Stop)", routingTestWaitTimeout)
		}
		t.Fatalf("mixed batch hung after export context cancellation when stalled tenant-a exhausted send credit (after stop: %v)", errAfterStop)
	}

	// stalledRetireInterruptGrace is 500ms; require cancel-to-return to outlast
	// 400ms (proving HTTP/2 send credit was exhausted and the stalled-retire
	// interrupt path fired) while allowing generous upper headroom under -race.
	cancelToReturn := time.Since(canceledAt)
	assert.GreaterOrEqual(t, cancelToReturn, 400*time.Millisecond,
		"stalled tenant-a must exhaust send credit and wait for stalledRetireInterruptGrace before returning")
	assert.Less(t, cancelToReturn, 2500*time.Millisecond,
		"stalled tenant-a must be interrupted and returned within the interrupt budget")

	require.Error(t, mixErr)
	assert.False(t, consumererror.IsPermanent(mixErr), "interrupted stalled tenant-a rows must be retryable, not permanently dropped")
	var te consumererror.Traces
	require.True(t, errors.As(mixErr, &te), "expected partial retry consumererror.Traces")
	assert.Equal(t, 16, te.Data().SpanCount(), "all uncertain tenant-a spans must be returned for retry")
	for _, rs := range te.Data().ResourceSpans().All() {
		tv, _ := rs.Resource().Attributes().Get("tenant.id")
		assert.Equal(t, "tenant-a", tv.AsString(), "healthy tenant-b spans must not be returned in retry batch")
	}
	assert.Equal(t, int32(2), fakeSrv.tenantBAppends.Load(), "co-batched healthy tenant-b must be acknowledged")
	router, ok := exp.activeRouter().(*bqi.Router)
	require.True(t, ok, "expected concrete *bqi.Router")
	assert.LessOrEqual(t, router.ActiveStreamCount(), cfg.Routing.MaxDestinations,
		"router liveWriters must stay within max_destinations during teardown")

	// Subsequent healthy traffic for tenant-b and cold tenant-c must proceed
	// immediately without stalling behind tenant-a's teardown.
	bCtx, bCancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer bCancel()
	require.NoError(t, exp.pushTraceData(bCtx, makeSingleTenantSpan("tenant-b-proj.otel_b", 4)))
	assert.Equal(t, int32(3), fakeSrv.tenantBAppends.Load())

	cCtx, cCancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cCancel()
	require.NoError(t, exp.pushTraceData(cCtx, makeSingleTenantSpan("tenant-c", 5)))
	assert.Equal(t, int32(1), fakeSrv.tenantCAppends.Load())
	assert.LessOrEqual(t, router.ActiveStreamCount(), cfg.Routing.MaxDestinations)

	// Once tenant-a stops stalling, a retry must recover cleanly on a fresh client.
	fakeSrv.stallTenantA.Store(false)
	releaseOnce.Do(func() { close(fakeSrv.releaseStall) })
	aRetryCtx, aRetryCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer aRetryCancel()
	require.NoError(t, exp.pushTraceData(aRetryCtx, makeSingleTenantSpan("tenant-a", 6)))
	assert.Equal(t, int32(2), fakeSrv.tenantAAppends.Load())
}

// When the quarantine AppendRows stream stops reading and exhausts HTTP/2
// send credit during a mixed routed batch, expiring quarantine.timeout must
// cancel the quarantine transport independently without holding unmWG.Wait()
// or affecting healthy routed destinations, and a subsequent quarantine write
// must lazily reconnect on a fresh transport without releasing the stuck stream.
func TestDynamicRoutingStalledQuarantineSendCreditDoesNotBlockMixedBatchAndReconnects(t *testing.T) {
	defer goleak.VerifyNone(
		t,
		goleak.IgnoreCurrent(),
		// managedwriter.connection.getStream schedules a fixed 20s sleep to
		// cancel the initial context on first open (upstream library behavior).
		goleak.IgnoreAnyFunction("cloud.google.com/go/bigquery/storage/managedwriter.(*connection).getStream.func1"),
	)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	fakeSrv := &stalledSendCreditFakeServer{
		stallQuarantineFirstOnly: true,
		quarantineStallEntered:   make(chan struct{}),
		releaseStall:             make(chan struct{}),
	}
	grpcSrv := grpc.NewServer(
		grpc.InitialWindowSize(64*1024),
		grpc.InitialConnWindowSize(64*1024),
		grpc.ReadBufferSize(4*1024),
	)
	storagepb.RegisterBigQueryWriteServer(grpcSrv, fakeSrv)
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = grpcSrv.Serve(lis)
	}()
	var releaseOnce sync.Once
	defer func() {
		releaseOnce.Do(func() { close(fakeSrv.releaseStall) })
		grpcSrv.Stop()
		waitRoutingClosedNonFatal(t, served, routingTestWaitTimeout, "test gRPC server shutdown")
		_ = lis.Close()
	}()

	cfg := routingTestConfig(false, false)
	cfg.Quarantine.Enabled = true
	cfg.Quarantine.Table = "otel_quarantine"
	cfg.Quarantine.Timeout = 750 * time.Millisecond
	cfg.Write.MaxRequestBytes = 64 * 1024
	cfg.Write.MaxRowBytes = 64 * 1024
	cfg.Write.MaxInflightRequests = 8
	cfg.Write.StreamPoolSize = 1
	cfg.Endpoint.URL = lis.Addr().String()
	cfg.Endpoint.Insecure = true
	cfg.Endpoint.WithoutAuthentication = true
	require.NoError(t, cfg.Validate())

	exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
	require.NoError(t, err)
	require.NoError(t, exp.start(context.Background(), componenttest.NewNopHost()))
	defer shutdownRoutingExporter(t, exp, true)

	// Warm both the healthy tenant-b stream and quarantine stream #1.
	require.NoError(t, exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-b-proj.otel_b", 1)))
	require.NoError(t, exp.pushTraceData(context.Background(), makeSingleTenantSpan("unmatched-warm", 2)))
	require.Equal(t, int32(1), fakeSrv.tenantBAppends.Load())
	require.Equal(t, int32(1), fakeSrv.quarantineAppends.Load())

	// Stall quarantine stream #1 without reading and push a mixed batch with
	// heavy unmatched spans (~640 KiB across ~16 quarantine sub-requests) plus
	// a healthy tenant-b span.
	fakeSrv.stallQuarantine.Store(true)
	mixed := ptrace.NewTraces()
	makeHeavyTenantSpans("unmatched-stalled", 16, 2048).ResourceSpans().MoveAndAppendTo(mixed.ResourceSpans())
	makeSingleTenantSpan("tenant-b-proj.otel_b", 3).ResourceSpans().MoveAndAppendTo(mixed.ResourceSpans())

	mixBaseCtx, mixBaseCancel := context.WithCancel(context.Background())
	mixDone := make(chan error, 1)
	mixExited := make(chan struct{})
	mixFinished := false
	go func() {
		defer close(mixExited)
		mixCtx, mixCancel := context.WithTimeout(mixBaseCtx, routingTestWaitTimeout)
		defer mixCancel()
		mixDone <- exp.pushTraceData(mixCtx, mixed)
	}()
	defer func() {
		mixBaseCancel()
		if !mixFinished {
			releaseOnce.Do(func() { close(fakeSrv.releaseStall) })
		}
		waitRoutingClosedNonFatal(t, mixExited, routingTestWaitTimeout, "stalled quarantine mixed push goroutine")
	}()

	waitRoutingClosedBeforeDone(t, fakeSrv.quarantineStallEntered, mixDone, 3*time.Second, "quarantine stalled stream entering server handler")
	stallAt := time.Now()

	mixTimer := time.NewTimer(routingTestWaitTimeout)
	defer mixTimer.Stop()
	var mixErr error
	select {
	case mixErr = <-mixDone:
		mixFinished = true
	case <-mixTimer.C:
		releaseOnce.Do(func() { close(fakeSrv.releaseStall) })
		grpcSrv.Stop()
		errAfterStop, ok := waitRoutingRecvOptional(mixDone, routingTestWaitTimeout)
		if !ok {
			t.Fatalf("mixed routed batch hung past quarantine and export deadlines when quarantine stream exhausted send credit (still blocked %v after grpcSrv.Stop)", routingTestWaitTimeout)
		}
		t.Fatalf("mixed routed batch hung past quarantine and export deadlines when quarantine stream exhausted send credit (after stop: %v)", errAfterStop)
	}

	// stalledRetireInterruptGrace is 500ms; allow generous scheduling headroom
	// past quarantine.timeout under -race while still catching multi-second
	// teardown regressions.
	assert.Less(t, time.Since(stallAt), cfg.Quarantine.Timeout+2*time.Second,
		"quarantine.timeout must bound the mixed routed batch")

	// Best-effort quarantine failure must not fail the healthy tenant-b write.
	require.NoError(t, mixErr)
	assert.Equal(t, int32(2), fakeSrv.tenantBAppends.Load(), "co-batched healthy tenant-b must be acknowledged")

	// Still WITHOUT releasing the original stuck stream, a follow-up quarantine
	// write must lazily reconnect on a fresh transport and succeed.
	nextCtx, nextCancel := context.WithTimeout(context.Background(), 2*time.Second)
	require.NoError(t, exp.pushTraceData(nextCtx, makeSingleTenantSpan("unmatched-after-reconnect", 4)))
	// Explicitly cancel the reconnect attempt's per-call context and verify the
	// reconnected quarantine handle remains healthy for subsequent pushes on the
	// same stream (proving stopDial()/stopShut() unbound the dial context).
	nextCancel()
	assert.Equal(t, int32(2), fakeSrv.quarantineAppends.Load(), "follow-up quarantine write must reconnect and succeed on fresh transport")
	assert.Equal(t, int32(2), fakeSrv.quarantineStreamSeq.Load(), "quarantine must have opened a fresh stream after interrupt")

	for i := byte(5); i <= 6; i++ {
		followCtx, followCancel := context.WithTimeout(context.Background(), 2*time.Second)
		require.NoError(t, exp.pushTraceData(followCtx, makeSingleTenantSpan("unmatched-post-cancel", i)))
		followCancel()
	}
	assert.Equal(t, int32(4), fakeSrv.quarantineAppends.Load(), "subsequent quarantine writes must succeed after reconnect attempt context is canceled")
	assert.Equal(t, int32(2), fakeSrv.quarantineStreamSeq.Load(), "reconnected quarantine handle must stay alive across subsequent pushes")
}

// Routed Storage Write clients must be created with the destination's target
// project rather than the exporter's static fallback project.
func TestDynamicRoutingNewClientUsesDestinationProject(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	fakeSrv := &stalledSendCreditFakeServer{
		releaseStall: make(chan struct{}),
	}
	grpcSrv := grpc.NewServer()
	storagepb.RegisterBigQueryWriteServer(grpcSrv, fakeSrv)
	served := make(chan struct{})
	go func() {
		defer close(served)
		_ = grpcSrv.Serve(lis)
	}()
	defer func() {
		close(fakeSrv.releaseStall)
		grpcSrv.Stop()
		waitRoutingClosedNonFatal(t, served, routingTestWaitTimeout, "test gRPC server shutdown")
		_ = lis.Close()
	}()

	var (
		mu       sync.Mutex
		projects []string
	)
	origNewClient := newManagedWriterClient
	t.Cleanup(func() { newManagedWriterClient = origNewClient })
	newManagedWriterClient = func(ctx context.Context, projectID string, opts ...option.ClientOption) (*managedwriter.Client, error) {
		mu.Lock()
		projects = append(projects, projectID)
		mu.Unlock()
		return origNewClient(ctx, projectID, opts...)
	}

	cfg := routingTestConfig(false, false)
	cfg.Project = "default-static-proj"
	cfg.Endpoint.URL = lis.Addr().String()
	cfg.Endpoint.Insecure = true
	cfg.Endpoint.WithoutAuthentication = true
	require.NoError(t, cfg.Validate())

	exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
	require.NoError(t, err)
	require.NoError(t, exp.start(context.Background(), componenttest.NewNopHost()))
	defer shutdownRoutingExporter(t, exp, true)

	require.NoError(t, exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1)))
	mu.Lock()
	got := append([]string(nil), projects...)
	mu.Unlock()
	require.Equal(t, []string{"tenant-a-proj"}, got)
}

func wrapGensupportError(t *testing.T, ge *googleapi.Error) error {
	t.Helper()
	parsed, ok := apierror.ParseError(ge, false)
	require.True(t, ok, "apierror.ParseError should parse googleapi.Error")
	ge.Wrap(parsed)
	return ge
}

func TestDynamicRoutingGensupportWrappedTransientPrepareErrorsNotNegativeCached(t *testing.T) {
	cases := []struct {
		name string
		err  func(t *testing.T) error
	}{
		{
			name: "http_403_rate_limit_exceeded",
			err: func(t *testing.T) error {
				return wrapGensupportError(t, &googleapi.Error{
					Code:    403,
					Message: "rate limit",
					Body:    `{"error":{"code":403,"message":"rate limit","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"RATE_LIMIT_EXCEEDED","domain":"bigquery.googleapis.com"}]}}`,
				})
			},
		},
		{
			name: "http_400_table_unavailable",
			err: func(t *testing.T) error {
				return wrapGensupportError(t, &googleapi.Error{
					Code:    400,
					Message: "table unavailable",
					Body:    `{"error":{"code":400,"message":"table unavailable","status":"INVALID_ARGUMENT","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"TABLE_UNAVAILABLE","domain":"bigquery.googleapis.com"}]}}`,
				})
			},
		},
		{
			name: "http_403_resource_quota_exceeded",
			err: func(t *testing.T) error {
				return wrapGensupportError(t, &googleapi.Error{
					Code:    403,
					Message: "resource quota exceeded",
					Body:    `{"error":{"code":403,"message":"resource quota exceeded","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.ErrorInfo","reason":"RESOURCE_QUOTA_EXCEEDED","domain":"bigquery.googleapis.com"}]}}`,
				})
			},
		},
		{
			name: "http_403_quota_failure_with_retry_info",
			err: func(t *testing.T) error {
				return wrapGensupportError(t, &googleapi.Error{
					Code:    403,
					Message: "quota exceeded",
					Body:    `{"error":{"code":403,"message":"quota exceeded","status":"PERMISSION_DENIED","details":[{"@type":"type.googleapis.com/google.rpc.QuotaFailure","violations":[{"subject":"project:123","description":"Too many table updates"}]},{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay":"5s"}]}}`,
				})
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			origAdmin := newDestinationAdmin
			t.Cleanup(func() { newDestinationAdmin = origAdmin })

			var probeCalls atomic.Int32
			prepareErr := tc.err(t)
			newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
				return &routingFakeAdmin{
					key: project + "." + dataset,
					onDatasetMetadata: func(context.Context) (*bq.DatasetMetadata, error) {
						return &bq.DatasetMetadata{}, nil
					},
					onTableMetadata: func(id string) (*bq.TableMetadata, error) {
						if probeCalls.Add(1) == 1 {
							return nil, prepareErr
						}
						return validTableMetadataForTable(t, schema.ContractV1Candidate, id), nil
					},
				}, nil
			}

			cfg := routingTestConfig(false, false)
			cfg.AutoCreate.Dataset = false
			cfg.AutoCreate.Tables = false
			require.NoError(t, cfg.Validate())

			exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
			require.NoError(t, err)
			enc, err := protoenc.New(exp.schema)
			require.NoError(t, err)
			exp.enc = enc
			fr := newFakeSignalRouter()
			exp.router = fr
			exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
			t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

			destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}

			err = exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1))
			require.Error(t, err)
			assert.False(t, consumererror.IsPermanent(err), "gensupport-wrapped transient error must be retryable")
			assert.Equal(t, 0, fr.rowCount(destA))

			exp.destReadyMu.Lock()
			ready := exp.destReady[destA]
			_, negCached := exp.destNegCache[destA]
			exp.destReadyMu.Unlock()
			assert.False(t, ready, "transient error must not mark destReady")
			assert.False(t, negCached, "gensupport-wrapped transient error must not populate destNegCache")

			require.NoError(t, exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 2)))
			assert.Equal(t, int32(2), probeCalls.Load())
			assert.Equal(t, 1, fr.rowCount(destA))
		})
	}
}

func putDeepNestedMap(dst pcommon.Map, key string, depth int, leaf string) {
	cur := dst.PutEmptyMap(key)
	for range depth - 1 {
		cur = cur.PutEmptyMap("n")
	}
	cur.PutStr("leaf", leaf)
}

func measureValueDepth(v pcommon.Value) int {
	switch v.Type() {
	case pcommon.ValueTypeMap:
		maxChild := 0
		for _, child := range v.Map().All() {
			if d := measureValueDepth(child); d > maxChild {
				maxChild = d
			}
		}
		return 1 + maxChild
	case pcommon.ValueTypeSlice:
		maxChild := 0
		for i := range v.Slice().Len() {
			if d := measureValueDepth(v.Slice().At(i)); d > maxChild {
				maxChild = d
			}
		}
		return 1 + maxChild
	default:
		return 0
	}
}

func TestDynamicRoutingOverDepthPayloadsBoundedCopyAndPreservedRejection(t *testing.T) {
	const (
		inputDepth   = 200
		leafSentinel = "deep-leaf-sentinel"
	)
	maxDepth := transform.DefaultLimits().MaxNestingDepth

	t.Run("traces_transient_retry_and_mixed_partition", func(t *testing.T) {
		origAdmin := newDestinationAdmin
		t.Cleanup(func() { newDestinationAdmin = origAdmin })

		var failA atomic.Bool
		failA.Store(true)
		newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
			return &routingFakeAdmin{
				key: project + "." + dataset,
				onTableMetadata: func(id string) (*bq.TableMetadata, error) {
					if project == "tenant-a-proj" && failA.Load() {
						return nil, &googleapi.Error{Code: 503, Message: "backend unavailable"}
					}
					return validTableMetadataForTable(t, schema.ContractV1Candidate, id), nil
				},
			}, nil
		}

		cfg := routingTestConfig(true, false)
		require.NoError(t, cfg.Validate())
		exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		exp.enc = enc
		qEnc, err := protoenc.New(schema.QuarantineTableSchema())
		require.NoError(t, err)
		exp.quarantineEnc = qEnc
		qa := &capturingAppender{}
		exp.quarantine = qa
		fr := newFakeSignalRouter()
		exp.router = fr
		exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

		// 1. Single-destination transient prepare retry must return depth-bounded retry payload.
		td := makeSingleTenantSpan("tenant-a", 1)
		putDeepNestedMap(td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes(), "deep", inputDepth, leafSentinel)

		err = exp.pushTraceData(context.Background(), td)
		require.Error(t, err)
		require.False(t, consumererror.IsPermanent(err))
		var te consumererror.Traces
		require.ErrorAs(t, err, &te)
		retryTD := te.Data()
		require.Equal(t, 1, retryTD.ResourceSpans().Len())
		tenantVal, ok := retryTD.ResourceSpans().At(0).Resource().Attributes().Get("tenant.id")
		require.True(t, ok)
		assert.Equal(t, "tenant-a", tenantVal.Str())
		deepVal, ok := retryTD.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("deep")
		require.True(t, ok)
		gotDepth := measureValueDepth(deepVal)
		assert.LessOrEqual(t, gotDepth, maxDepth+2, "retry copy must cap nesting depth near maxDepth instead of copying all %d levels", inputDepth)
		retryRows, retryRejects := transform.SpanRows(retryTD, exp.opts)
		assert.Empty(t, retryRows, "bounded retry copy must preserve over-depth condition so retry still rejects")
		require.Len(t, retryRejects, 1)
		assert.Equal(t, transform.ReasonNestingDepth, retryRejects[0].Reason)
		rawRetry, err := (&ptrace.JSONMarshaler{}).MarshalTraces(retryTD)
		require.NoError(t, err)
		assert.NotContains(t, string(rawRetry), leafSentinel)

		// 2. Mixed batch with over-depth tenant-a + healthy tenant-b + over-depth unmatched.
		failA.Store(false)
		mixed := ptrace.NewTraces()
		overA := makeSingleTenantSpan("tenant-a", 2)
		putDeepNestedMap(overA.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes(), "deep", inputDepth, leafSentinel)
		overA.ResourceSpans().MoveAndAppendTo(mixed.ResourceSpans())
		makeSingleTenantSpan("tenant-b-proj.otel_b", 3).ResourceSpans().MoveAndAppendTo(mixed.ResourceSpans())
		unm := makeSingleTenantSpan("unknown-tenant", 4)
		putDeepNestedMap(unm.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes(), "deep", inputDepth, leafSentinel)
		unm.ResourceSpans().MoveAndAppendTo(mixed.ResourceSpans())

		require.NoError(t, exp.pushTraceData(context.Background(), mixed))
		destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "spans_a"}
		destB := bqi.DestinationKey{Project: "tenant-b-proj", Dataset: "otel_b", Table: exp.table}
		assert.Equal(t, 0, fr.rowCount(destA), "over-depth tenant-a span must still be rejected")
		assert.Equal(t, 1, fr.rowCount(destB), "healthy tenant-b span must succeed")
		assert.Equal(t, 2, qa.rowCount(), "both over-depth and unmatched spans must quarantine")
		for _, row := range qa.allRows() {
			assert.NotContains(t, string(row), leafSentinel)
		}
	})

	t.Run("logs_transient_retry_and_mixed_partition", func(t *testing.T) {
		origAdmin := newDestinationAdmin
		t.Cleanup(func() { newDestinationAdmin = origAdmin })

		var failA atomic.Bool
		failA.Store(true)
		newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
			return &routingFakeAdmin{
				key: project + "." + dataset,
				onTableMetadata: func(id string) (*bq.TableMetadata, error) {
					if project == "tenant-a-proj" && failA.Load() {
						return nil, &googleapi.Error{Code: 503, Message: "backend unavailable"}
					}
					return validTableMetadataForTable(t, schema.ContractV1Candidate, id), nil
				},
			}, nil
		}

		cfg := routingTestConfig(true, false)
		require.NoError(t, cfg.Validate())
		exp, err := newLogsExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		exp.enc = enc
		qEnc, err := protoenc.New(schema.QuarantineTableSchema())
		require.NoError(t, err)
		exp.quarantineEnc = qEnc
		qa := &capturingAppender{}
		exp.quarantine = qa
		fr := newFakeSignalRouter()
		exp.router = fr
		exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

		makeLog := func(tenant string, overDepth bool) plog.Logs {
			ld := plog.NewLogs()
			rl := ld.ResourceLogs().AppendEmpty()
			rl.Resource().Attributes().PutStr("tenant.id", tenant)
			lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
			lr.SetTimestamp(pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0)))
			if overDepth {
				putDeepNestedMap(lr.Body().SetEmptyMap(), "deep", inputDepth, leafSentinel)
			} else {
				lr.Body().SetStr("ok")
			}
			return ld
		}

		err = exp.pushLogData(context.Background(), makeLog("tenant-a", true))
		require.Error(t, err)
		require.False(t, consumererror.IsPermanent(err))
		var le consumererror.Logs
		require.ErrorAs(t, err, &le)
		retryLD := le.Data()
		tenantVal, ok := retryLD.ResourceLogs().At(0).Resource().Attributes().Get("tenant.id")
		require.True(t, ok)
		assert.Equal(t, "tenant-a", tenantVal.Str())
		gotDepth := measureValueDepth(retryLD.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Body())
		assert.LessOrEqual(t, gotDepth, maxDepth+2)
		retryRows, retryRejects := transform.LogRows(retryLD, exp.opts)
		assert.Empty(t, retryRows, "bounded retry copy must preserve over-depth condition so retry still rejects")
		require.Len(t, retryRejects, 1)
		assert.Equal(t, transform.ReasonNestingDepth, retryRejects[0].Reason)
		rawRetry, err := (&plog.JSONMarshaler{}).MarshalLogs(retryLD)
		require.NoError(t, err)
		assert.NotContains(t, string(rawRetry), leafSentinel)

		failA.Store(false)
		mixed := plog.NewLogs()
		makeLog("tenant-a", true).ResourceLogs().MoveAndAppendTo(mixed.ResourceLogs())
		makeLog("tenant-b-proj.otel_b", false).ResourceLogs().MoveAndAppendTo(mixed.ResourceLogs())
		makeLog("unknown-tenant", true).ResourceLogs().MoveAndAppendTo(mixed.ResourceLogs())

		require.NoError(t, exp.pushLogData(context.Background(), mixed))
		destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "logs_a"}
		destB := bqi.DestinationKey{Project: "tenant-b-proj", Dataset: "otel_b", Table: exp.table}
		assert.Equal(t, 0, fr.rowCount(destA))
		assert.Equal(t, 1, fr.rowCount(destB))
		assert.Equal(t, 2, qa.rowCount())
		for _, row := range qa.allRows() {
			assert.NotContains(t, string(row), leafSentinel)
		}
	})

	t.Run("metrics_transient_retry_and_mixed_partition", func(t *testing.T) {
		origAdmin := newDestinationAdmin
		t.Cleanup(func() { newDestinationAdmin = origAdmin })

		var failA atomic.Bool
		failA.Store(true)
		newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
			return &routingFakeAdmin{
				key: project + "." + dataset,
				onTableMetadata: func(id string) (*bq.TableMetadata, error) {
					if project == "tenant-a-proj" && failA.Load() {
						return nil, &googleapi.Error{Code: 503, Message: "backend unavailable"}
					}
					return validTableMetadataForTable(t, schema.ContractV1Candidate, id), nil
				},
			}, nil
		}

		cfg := routingTestConfig(true, false)
		require.NoError(t, cfg.Validate())
		exp, err := newMetricsExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		exp.enc = enc
		qEnc, err := protoenc.New(schema.QuarantineTableSchema())
		require.NoError(t, err)
		exp.quarantineEnc = qEnc
		qa := &capturingAppender{}
		exp.quarantine = qa
		fr := newFakeSignalRouter()
		exp.router = fr
		exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

		makeMetric := func(tenant string, overDepth bool) pmetric.Metrics {
			md := pmetric.NewMetrics()
			rm := md.ResourceMetrics().AppendEmpty()
			rm.Resource().Attributes().PutStr("tenant.id", tenant)
			m := rm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
			m.SetName("cpu.usage")
			dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
			dp.SetTimestamp(pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0)))
			dp.SetDoubleValue(1.5)
			if overDepth {
				putDeepNestedMap(dp.Attributes(), "deep", inputDepth, leafSentinel)
			}
			return md
		}

		err = exp.pushMetricsData(context.Background(), makeMetric("tenant-a", true))
		require.Error(t, err)
		require.False(t, consumererror.IsPermanent(err))
		var me consumererror.Metrics
		require.ErrorAs(t, err, &me)
		retryMD := me.Data()
		tenantVal, ok := retryMD.ResourceMetrics().At(0).Resource().Attributes().Get("tenant.id")
		require.True(t, ok)
		assert.Equal(t, "tenant-a", tenantVal.Str())
		deepVal, ok := retryMD.ResourceMetrics().At(0).ScopeMetrics().At(0).Metrics().At(0).Gauge().DataPoints().At(0).Attributes().Get("deep")
		require.True(t, ok)
		gotDepth := measureValueDepth(deepVal)
		assert.LessOrEqual(t, gotDepth, maxDepth+2)
		retryRows, retryRejects := transform.MetricRows(retryMD, exp.opts)
		assert.Empty(t, retryRows, "bounded retry copy must preserve over-depth condition so retry still rejects")
		require.Len(t, retryRejects, 1)
		assert.Equal(t, transform.ReasonNestingDepth, retryRejects[0].Reason)
		rawRetry, err := (&pmetric.JSONMarshaler{}).MarshalMetrics(retryMD)
		require.NoError(t, err)
		assert.NotContains(t, string(rawRetry), leafSentinel)

		failA.Store(false)
		mixed := pmetric.NewMetrics()
		makeMetric("tenant-a", true).ResourceMetrics().MoveAndAppendTo(mixed.ResourceMetrics())
		makeMetric("tenant-b-proj.otel_b", false).ResourceMetrics().MoveAndAppendTo(mixed.ResourceMetrics())
		makeMetric("unknown-tenant", true).ResourceMetrics().MoveAndAppendTo(mixed.ResourceMetrics())

		require.NoError(t, exp.pushMetricsData(context.Background(), mixed))
		destA := bqi.DestinationKey{Project: "tenant-a-proj", Dataset: "otel_a", Table: "metrics_a"}
		destB := bqi.DestinationKey{Project: "tenant-b-proj", Dataset: "otel_b", Table: exp.table}
		assert.Equal(t, 0, fr.rowCount(destA))
		assert.Equal(t, 1, fr.rowCount(destB))
		assert.Equal(t, 2, qa.rowCount())
		for _, row := range qa.allRows() {
			assert.NotContains(t, string(row), leafSentinel)
		}
	})
}

type evictedGetWriteStreamFakeServer struct {
	storagepb.UnimplementedBigQueryWriteServer

	mu            sync.Mutex
	failSpansAErr error

	tenantAAppends atomic.Int32
	tenantBAppends atomic.Int32
}

func (s *evictedGetWriteStreamFakeServer) setFailSpansA(err error) {
	s.mu.Lock()
	s.failSpansAErr = err
	s.mu.Unlock()
}

func (s *evictedGetWriteStreamFakeServer) GetWriteStream(
	_ context.Context, req *storagepb.GetWriteStreamRequest,
) (*storagepb.WriteStream, error) {
	if strings.Contains(req.GetName(), "spans_a") {
		s.mu.Lock()
		err := s.failSpansAErr
		s.mu.Unlock()
		if err != nil {
			return nil, err
		}
	}
	return &storagepb.WriteStream{
		Name:     req.GetName(),
		Location: "us",
	}, nil
}

func (s *evictedGetWriteStreamFakeServer) AppendRows(srv storagepb.BigQueryWrite_AppendRowsServer) error {
	var streamTable string
	for {
		req, err := srv.Recv()
		if err != nil {
			return nil
		}
		if ws := req.GetWriteStream(); ws != "" {
			streamTable = ws
		}
		switch {
		case strings.Contains(streamTable, "spans_a"):
			s.tenantAAppends.Add(1)
		case strings.Contains(streamTable, "otel_b"):
			s.tenantBAppends.Add(1)
		}
		if err := srv.Send(&storagepb.AppendRowsResponse{
			Response: &storagepb.AppendRowsResponse_AppendResult_{
				AppendResult: &storagepb.AppendRowsResponse_AppendResult{},
			},
		}); err != nil {
			return err
		}
	}
}

func TestDynamicRoutingEvictedDestinationGetWriteStreamQuotaPermissionDeniedRetriesOnlyEvictedTenant(t *testing.T) {
	cases := []struct {
		name      string
		streamErr func(t *testing.T) error
		wantPerm  bool
	}{
		{
			name: "errorinfo_resource_quota_exceeded_retries_only_evicted_tenant",
			streamErr: func(t *testing.T) error {
				st, err := status.New(codes.PermissionDenied, "resource quota exceeded").WithDetails(&errdetails.ErrorInfo{
					Reason: "RESOURCE_QUOTA_EXCEEDED",
					Domain: "bigquery.googleapis.com",
				})
				require.NoError(t, err)
				return st.Err()
			},
			wantPerm: false,
		},
		{
			name: "quota_failure_with_retry_info_retries_only_evicted_tenant",
			streamErr: func(t *testing.T) error {
				st, err := status.New(codes.PermissionDenied, "quota exhausted").WithDetails(
					&errdetails.QuotaFailure{Violations: []*errdetails.QuotaFailure_Violation{{Subject: "project:tenant-a-proj", Description: "stream creation rate"}}},
					&errdetails.RetryInfo{RetryDelay: durationpb.New(5 * time.Second)},
				)
				require.NoError(t, err)
				return st.Err()
			},
			wantPerm: false,
		},
		{
			name: "iam_permission_denied_remains_permanent",
			streamErr: func(t *testing.T) error {
				st, err := status.New(codes.PermissionDenied, "access denied").WithDetails(&errdetails.ErrorInfo{
					Reason: "IAM_PERMISSION_DENIED",
					Domain: "bigquery.googleapis.com",
				})
				require.NoError(t, err)
				return st.Err()
			},
			wantPerm: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lis, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			fakeSrv := &evictedGetWriteStreamFakeServer{}
			grpcSrv := grpc.NewServer()
			storagepb.RegisterBigQueryWriteServer(grpcSrv, fakeSrv)
			served := make(chan struct{})
			go func() {
				defer close(served)
				_ = grpcSrv.Serve(lis)
			}()
			t.Cleanup(func() {
				grpcSrv.Stop()
				waitRoutingClosedNonFatal(t, served, routingTestWaitTimeout, "test gRPC server shutdown")
				_ = lis.Close()
			})

			cfg := routingTestConfig(false, false)
			cfg.Routing.MaxDestinations = 1
			cfg.Write.StreamPoolSize = 1
			cfg.Endpoint.URL = lis.Addr().String()
			cfg.Endpoint.Insecure = true
			cfg.Endpoint.WithoutAuthentication = true
			require.NoError(t, cfg.Validate())

			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			rootTestShutdownCleanup(t, "meter provider Shutdown", mp.Shutdown)
			ts := componenttest.NewNopTelemetrySettings()
			ts.MeterProvider = mp

			exp, err := newTracesExporter(ts, cfg)
			require.NoError(t, err)
			require.NoError(t, exp.start(context.Background(), componenttest.NewNopHost()))
			qEnc, err := protoenc.New(schema.QuarantineTableSchema())
			require.NoError(t, err)
			qa := &capturingAppender{}
			exp.quarantineEnc = qEnc
			exp.quarantine = qa
			t.Cleanup(func() { shutdownRoutingExporter(t, exp, true) })

			// 1. Warm tenant-a (opens stream #1).
			require.NoError(t, exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-a", 1)))
			require.Equal(t, int32(1), fakeSrv.tenantAAppends.Load())

			// 2. Push tenant-b with max_destinations=1 to evict tenant-a's idle writer.
			require.NoError(t, exp.pushTraceData(context.Background(), makeSingleTenantSpan("tenant-b-proj.otel_b", 2)))
			require.Equal(t, int32(1), fakeSrv.tenantBAppends.Load())

			// 3. Inject GetWriteStream PermissionDenied on tenant-a's reopen and push mixed batch.
			fakeSrv.setFailSpansA(tc.streamErr(t))
			mixed := ptrace.NewTraces()
			makeSingleTenantSpan("tenant-a", 3).ResourceSpans().MoveAndAppendTo(mixed.ResourceSpans())
			makeSingleTenantSpan("tenant-b-proj.otel_b", 4).ResourceSpans().MoveAndAppendTo(mixed.ResourceSpans())

			err = exp.pushTraceData(context.Background(), mixed)
			require.Error(t, err)
			assert.Equal(t, int32(2), fakeSrv.tenantBAppends.Load(), "healthy tenant-b must deliver immediately")
			assert.Equal(t, int32(1), fakeSrv.tenantAAppends.Load(), "failing tenant-a must not append during fault")

			if tc.wantPerm {
				assert.True(t, consumererror.IsPermanent(err), "IAM PermissionDenied must remain permanent")
				assert.Equal(t, 1, qa.rowCount(), "permanent IAM PermissionDenied must quarantine tenant-a")
				return
			}

			assert.False(t, consumererror.IsPermanent(err), "quota PermissionDenied on GetWriteStream must be retryable")
			assert.Equal(t, 0, qa.rowCount(), "retryable quota PermissionDenied must not quarantine tenant-a")

			var rm metricdata.ResourceMetrics
			require.NoError(t, reader.Collect(context.Background(), &rm))
			for _, sm := range rm.ScopeMetrics {
				for _, m := range sm.Metrics {
					if m.Name == "otelcol_exporter_bigquery_rejected_rows" || m.Name == "otelcol_exporter_bigquery_quarantined_rows" {
						sum, ok := m.Data.(metricdata.Sum[int64])
						if ok {
							for _, dp := range sum.DataPoints {
								assert.Zero(t, dp.Value, "metric %s must remain zero on retryable quota PermissionDenied", m.Name)
							}
						}
					}
				}
			}

			var te consumererror.Traces
			require.ErrorAs(t, err, &te)
			retryTD := te.Data()
			require.Equal(t, 1, retryTD.ResourceSpans().Len(), "retry payload must contain only evicted tenant-a")
			require.Equal(t, 1, retryTD.SpanCount())
			tenantVal, ok := retryTD.ResourceSpans().At(0).Resource().Attributes().Get("tenant.id")
			require.True(t, ok)
			assert.Equal(t, "tenant-a", tenantVal.Str())

			// 4. Clear fault and replay retry payload -> tenant-a succeeds, tenant-b unchanged.
			fakeSrv.setFailSpansA(nil)
			require.NoError(t, exp.pushTraceData(context.Background(), retryTD))
			assert.Equal(t, int32(2), fakeSrv.tenantAAppends.Load(), "replayed tenant-a must deliver cleanly")
			assert.Equal(t, int32(2), fakeSrv.tenantBAppends.Load(), "tenant-b must not be duplicated on replay")
			assert.Equal(t, 0, qa.rowCount())
		})
	}
}

type stalledTailFakeServer struct {
	storagepb.UnimplementedBigQueryWriteServer

	stallThreshold int32
	stalledActive  atomic.Int32
	all16Stalled   chan struct{}
	all16Once      sync.Once
	releaseStalled chan struct{}
	releaseOnce    sync.Once

	mu           sync.Mutex
	healthyRows  [][]byte
	healthyCalls int
}

func newStalledTailFakeServer() *stalledTailFakeServer {
	return newStalledTailFakeServerWithThreshold(int32(maxRoutedBatchConcurrency))
}

func newStalledTailFakeServerWithThreshold(threshold int32) *stalledTailFakeServer {
	return &stalledTailFakeServer{
		stallThreshold: threshold,
		all16Stalled:   make(chan struct{}),
		releaseStalled: make(chan struct{}),
	}
}

func (s *stalledTailFakeServer) release() {
	s.releaseOnce.Do(func() { close(s.releaseStalled) })
}

func (s *stalledTailFakeServer) GetWriteStream(
	_ context.Context, req *storagepb.GetWriteStreamRequest,
) (*storagepb.WriteStream, error) {
	return &storagepb.WriteStream{
		Name:     req.GetName(),
		Location: "us",
	}, nil
}

func (s *stalledTailFakeServer) AppendRows(srv storagepb.BigQueryWrite_AppendRowsServer) error {
	var streamName string
	for {
		req, err := srv.Recv()
		if err != nil {
			return nil
		}
		if ws := req.GetWriteStream(); ws != "" {
			streamName = ws
		}
		if strings.Contains(streamName, "stalled-proj-") {
			if s.stalledActive.Add(1) >= s.stallThreshold {
				s.all16Once.Do(func() { close(s.all16Stalled) })
			}
			select {
			case <-s.releaseStalled:
			case <-srv.Context().Done():
				return srv.Context().Err()
			}
		}
		if strings.Contains(streamName, "healthy-tail-proj") {
			rows := req.GetProtoRows().GetRows().GetSerializedRows()
			s.mu.Lock()
			s.healthyCalls++
			for _, r := range rows {
				s.healthyRows = append(s.healthyRows, append([]byte(nil), r...))
			}
			s.mu.Unlock()
		}
		if err := srv.Send(&storagepb.AppendRowsResponse{
			Response: &storagepb.AppendRowsResponse_AppendResult_{
				AppendResult: &storagepb.AppendRowsResponse_AppendResult{},
			},
		}); err != nil {
			return err
		}
	}
}

func (s *stalledTailFakeServer) snapshotHealthy() (calls int, rows [][]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([][]byte, len(s.healthyRows))
	copy(out, s.healthyRows)
	return s.healthyCalls, out
}

type ackNotifyRouter struct {
	signalRouter
	healthyProject string
	acked          chan struct{}
	ackOnce        sync.Once
}

func wrapHealthyAckRouter(exp *signalExporter, healthyProject string) *ackNotifyRouter {
	w := &ackNotifyRouter{
		healthyProject: healthyProject,
		acked:          make(chan struct{}),
	}
	exp.writerMu.Lock()
	w.signalRouter = exp.router
	exp.router = w
	exp.writerMu.Unlock()
	return w
}

func (r *ackNotifyRouter) Append(ctx context.Context, dest bqi.DestinationKey, rows [][]byte) bqi.AppendOutcome {
	out := r.signalRouter.Append(ctx, dest, rows)
	if dest.Project == r.healthyProject && out.Err == nil {
		r.ackOnce.Do(func() { close(r.acked) })
	}
	return out
}

func buildStalledTailRoutingConfig(t *testing.T, endpoint string) *Config {
	t.Helper()
	cfg := validConfig()
	cfg.Endpoint.URL = endpoint
	cfg.Endpoint.Insecure = true
	cfg.Endpoint.WithoutAuthentication = true
	cfg.Write.StreamPoolSize = 1
	cfg.Routing = RoutingConfig{
		FromResourceAttribute: "tenant.id",
		MaxDestinations:       64,
		IdleTTL:               10 * time.Minute,
	}
	for i := range maxRoutedBatchConcurrency {
		cfg.Routing.AllowedDestinations = append(cfg.Routing.AllowedDestinations, RoutingDestination{
			Alias:   fmt.Sprintf("stalled-%02d", i),
			Project: fmt.Sprintf("stalled-proj-%02d", i),
			Dataset: "otel",
		})
	}
	cfg.Routing.AllowedDestinations = append(cfg.Routing.AllowedDestinations, RoutingDestination{
		Alias:   "healthy-tail",
		Project: "healthy-tail-proj",
		Dataset: "otel",
	})
	require.NoError(t, cfg.Validate())
	return cfg
}

// Rebuilding a routed retry payload must place partitions that were skipped
// before dispatch (due to maxRoutedBatchConcurrency saturation and attempt
// deadline) ahead of attempted-and-failed partitions, across all three signals,
// while preserving relative partition order and within-destination record order.
func TestDynamicRoutingRetryOrderPreventsTailStarvation(t *testing.T) {
	now := pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0))

	startServer := func(t *testing.T) (string, *stalledTailFakeServer) {
		t.Helper()
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		fakeSrv := newStalledTailFakeServer()
		grpcSrv := grpc.NewServer()
		storagepb.RegisterBigQueryWriteServer(grpcSrv, fakeSrv)
		served := make(chan struct{})
		go func() {
			defer close(served)
			_ = grpcSrv.Serve(lis)
		}()
		t.Cleanup(func() {
			fakeSrv.release()
			grpcSrv.Stop()
			waitRoutingClosedNonFatal(t, served, routingTestWaitTimeout, "test gRPC server shutdown")
			_ = lis.Close()
		})
		return lis.Addr().String(), fakeSrv
	}

	t.Run("traces", func(t *testing.T) {
		addr, fakeSrv := startServer(t)
		cfg := buildStalledTailRoutingConfig(t, addr)
		exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		require.NoError(t, exp.start(context.Background(), componenttest.NewNopHost()))
		ack := wrapHealthyAckRouter(exp.signalExporter, "healthy-tail-proj")
		qEnc, err := protoenc.New(schema.QuarantineTableSchema())
		require.NoError(t, err)
		qa := &capturingAppender{}
		exp.quarantineEnc = qEnc
		exp.quarantine = qa
		t.Cleanup(func() {
			fakeSrv.release()
			shutdownRoutingExporter(t, exp, true)
		})

		td := ptrace.NewTraces()
		for i := range maxRoutedBatchConcurrency {
			rs := td.ResourceSpans().AppendEmpty()
			rs.Resource().Attributes().PutStr("tenant.id", fmt.Sprintf("stalled-%02d", i))
			sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
			sp.SetTraceID([16]byte{byte(i + 1)})
			sp.SetSpanID([8]byte{byte(i + 1)})
			sp.SetStartTimestamp(now)
			sp.SetEndTimestamp(now)
			sp.SetName(fmt.Sprintf("stalled-span-%02d", i))
		}
		for seq, name := range []string{"tail-span-0", "tail-span-1"} {
			rs := td.ResourceSpans().AppendEmpty()
			rs.Resource().Attributes().PutStr("tenant.id", "healthy-tail")
			sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
			sp.SetTraceID([16]byte{0xee, byte(seq + 1)})
			sp.SetSpanID([8]byte{0xee, byte(seq + 1)})
			sp.SetStartTimestamp(now)
			sp.SetEndTimestamp(now)
			sp.SetName(name)
		}

		ctx1, stopCancel1 := cancelOnSignalWithTimeout(t, fakeSrv.all16Stalled, 10*time.Second)
		err1 := exp.pushTraceData(ctx1, td)
		stopCancel1()
		require.Error(t, err1)
		assert.False(t, consumererror.IsPermanent(err1))
		var te1 consumererror.Traces
		require.ErrorAs(t, err1, &te1)
		retry1 := te1.Data()
		require.Equal(t, maxRoutedBatchConcurrency+2, retry1.SpanCount())
		firstTenant, ok := retry1.ResourceSpans().At(0).Resource().Attributes().Get("tenant.id")
		require.True(t, ok)
		assert.Equal(t, "healthy-tail", firstTenant.Str(), "skipped healthy tail must be moved ahead of attempted stalled partitions")
		for i := range maxRoutedBatchConcurrency {
			stalledTenant, ok := retry1.ResourceSpans().At(i + 2).Resource().Attributes().Get("tenant.id")
			require.True(t, ok)
			assert.Equal(t, fmt.Sprintf("stalled-%02d", i), stalledTenant.Str(), "failed partitions must preserve relative order")
		}

		ctx2, stopCancel2 := cancelOnSignalWithTimeout(t, ack.acked, 10*time.Second)
		err2 := exp.pushTraceData(ctx2, retry1)
		stopCancel2()
		require.Error(t, err2)
		var te2 consumererror.Traces
		require.ErrorAs(t, err2, &te2)
		assert.Equal(t, maxRoutedBatchConcurrency, te2.Data().SpanCount(), "healthy tail must be drained on Attempt 2")

		calls, rows := fakeSrv.snapshotHealthy()
		require.Equal(t, 1, calls, "healthy tail must deliver in a single append on Attempt 2")
		require.Len(t, rows, 2)
		rowEnc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		row0 := decodeDynamicRow(t, rowEnc.Descriptor(), rows[0])
		row1 := decodeDynamicRow(t, rowEnc.Descriptor(), rows[1])
		assert.Equal(t, []any{"tail-span-0", "tail-span-1"}, []any{row0["name"], row1["name"]},
			"within-destination span order must be preserved")
		assert.Equal(t, 0, qa.rowCount())
	})

	t.Run("logs", func(t *testing.T) {
		addr, fakeSrv := startServer(t)
		cfg := buildStalledTailRoutingConfig(t, addr)
		exp, err := newLogsExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		require.NoError(t, exp.start(context.Background(), componenttest.NewNopHost()))
		ack := wrapHealthyAckRouter(exp.signalExporter, "healthy-tail-proj")
		qEnc, err := protoenc.New(schema.QuarantineTableSchema())
		require.NoError(t, err)
		qa := &capturingAppender{}
		exp.quarantineEnc = qEnc
		exp.quarantine = qa
		t.Cleanup(func() {
			fakeSrv.release()
			shutdownRoutingExporter(t, exp, true)
		})

		ld := plog.NewLogs()
		for i := range maxRoutedBatchConcurrency {
			rl := ld.ResourceLogs().AppendEmpty()
			rl.Resource().Attributes().PutStr("tenant.id", fmt.Sprintf("stalled-%02d", i))
			lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
			lr.SetTimestamp(now)
			lr.Body().SetStr(fmt.Sprintf("stalled-log-%02d", i))
		}
		for _, body := range []string{"tail-log-0", "tail-log-1"} {
			rl := ld.ResourceLogs().AppendEmpty()
			rl.Resource().Attributes().PutStr("tenant.id", "healthy-tail")
			lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
			lr.SetTimestamp(now)
			lr.Body().SetStr(body)
		}

		ctx1, stopCancel1 := cancelOnSignalWithTimeout(t, fakeSrv.all16Stalled, 10*time.Second)
		err1 := exp.pushLogData(ctx1, ld)
		stopCancel1()
		require.Error(t, err1)
		assert.False(t, consumererror.IsPermanent(err1))
		var le1 consumererror.Logs
		require.ErrorAs(t, err1, &le1)
		retry1 := le1.Data()
		require.Equal(t, maxRoutedBatchConcurrency+2, retry1.LogRecordCount())
		firstTenant, ok := retry1.ResourceLogs().At(0).Resource().Attributes().Get("tenant.id")
		require.True(t, ok)
		assert.Equal(t, "healthy-tail", firstTenant.Str(), "skipped healthy tail must be moved ahead of attempted stalled partitions")
		for i := range maxRoutedBatchConcurrency {
			stalledTenant, ok := retry1.ResourceLogs().At(i + 2).Resource().Attributes().Get("tenant.id")
			require.True(t, ok)
			assert.Equal(t, fmt.Sprintf("stalled-%02d", i), stalledTenant.Str(), "failed partitions must preserve relative order")
		}

		ctx2, stopCancel2 := cancelOnSignalWithTimeout(t, ack.acked, 10*time.Second)
		err2 := exp.pushLogData(ctx2, retry1)
		stopCancel2()
		require.Error(t, err2)
		var le2 consumererror.Logs
		require.ErrorAs(t, err2, &le2)
		assert.Equal(t, maxRoutedBatchConcurrency, le2.Data().LogRecordCount(), "healthy tail must be drained on Attempt 2")

		calls, rows := fakeSrv.snapshotHealthy()
		require.Equal(t, 1, calls, "healthy tail must deliver in a single append on Attempt 2")
		require.Len(t, rows, 2)
		rowEnc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		row0 := decodeDynamicRow(t, rowEnc.Descriptor(), rows[0])
		row1 := decodeDynamicRow(t, rowEnc.Descriptor(), rows[1])
		assert.Contains(t, fmt.Sprint(row0["body"]), "tail-log-0")
		assert.Contains(t, fmt.Sprint(row1["body"]), "tail-log-1")
		assert.Equal(t, 0, qa.rowCount())
	})

	t.Run("metrics", func(t *testing.T) {
		addr, fakeSrv := startServer(t)
		cfg := buildStalledTailRoutingConfig(t, addr)
		exp, err := newMetricsExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		require.NoError(t, exp.start(context.Background(), componenttest.NewNopHost()))
		ack := wrapHealthyAckRouter(exp.signalExporter, "healthy-tail-proj")
		qEnc, err := protoenc.New(schema.QuarantineTableSchema())
		require.NoError(t, err)
		qa := &capturingAppender{}
		exp.quarantineEnc = qEnc
		exp.quarantine = qa
		t.Cleanup(func() {
			fakeSrv.release()
			shutdownRoutingExporter(t, exp, true)
		})

		md := pmetric.NewMetrics()
		for i := range maxRoutedBatchConcurrency {
			rm := md.ResourceMetrics().AppendEmpty()
			rm.Resource().Attributes().PutStr("tenant.id", fmt.Sprintf("stalled-%02d", i))
			m := rm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
			m.SetName(fmt.Sprintf("stalled_metric_%02d", i))
			dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
			dp.SetTimestamp(now)
			dp.SetIntValue(int64(i + 1))
		}
		for seq, name := range []string{"tail_metric_0", "tail_metric_1"} {
			rm := md.ResourceMetrics().AppendEmpty()
			rm.Resource().Attributes().PutStr("tenant.id", "healthy-tail")
			m := rm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
			m.SetName(name)
			dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
			dp.SetTimestamp(now)
			dp.SetIntValue(int64((seq + 1) * 100))
		}

		ctx1, stopCancel1 := cancelOnSignalWithTimeout(t, fakeSrv.all16Stalled, 10*time.Second)
		err1 := exp.pushMetricsData(ctx1, md)
		stopCancel1()
		require.Error(t, err1)
		assert.False(t, consumererror.IsPermanent(err1))
		var me1 consumererror.Metrics
		require.ErrorAs(t, err1, &me1)
		retry1 := me1.Data()
		require.Equal(t, maxRoutedBatchConcurrency+2, countTotalMetricDataPoints(retry1))
		firstTenant, ok := retry1.ResourceMetrics().At(0).Resource().Attributes().Get("tenant.id")
		require.True(t, ok)
		assert.Equal(t, "healthy-tail", firstTenant.Str(), "skipped healthy tail must be moved ahead of attempted stalled partitions")
		for i := range maxRoutedBatchConcurrency {
			stalledTenant, ok := retry1.ResourceMetrics().At(i + 2).Resource().Attributes().Get("tenant.id")
			require.True(t, ok)
			assert.Equal(t, fmt.Sprintf("stalled-%02d", i), stalledTenant.Str(), "failed partitions must preserve relative order")
		}

		ctx2, stopCancel2 := cancelOnSignalWithTimeout(t, ack.acked, 10*time.Second)
		err2 := exp.pushMetricsData(ctx2, retry1)
		stopCancel2()
		require.Error(t, err2)
		var me2 consumererror.Metrics
		require.ErrorAs(t, err2, &me2)
		assert.Equal(t, maxRoutedBatchConcurrency, countTotalMetricDataPoints(me2.Data()), "healthy tail must be drained on Attempt 2")

		calls, rows := fakeSrv.snapshotHealthy()
		require.Equal(t, 1, calls, "healthy tail must deliver in a single append on Attempt 2")
		require.Len(t, rows, 2)
		rowEnc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		row0 := decodeDynamicRow(t, rowEnc.Descriptor(), rows[0])
		row1 := decodeDynamicRow(t, rowEnc.Descriptor(), rows[1])
		assert.Equal(t, []any{"tail_metric_0", "tail_metric_1"}, []any{row0["metric_name"], row1["metric_name"]},
			"within-destination metric order must be preserved")
		assert.Equal(t, 0, qa.rowCount())
	})

	t.Run("rotates_over_32_stalled_partitions", func(t *testing.T) {
		const stalledCount = 2 * maxRoutedBatchConcurrency
		cfg := validConfig()
		cfg.Endpoint.URL = "localhost:19050"
		cfg.Endpoint.Insecure = true
		cfg.Endpoint.WithoutAuthentication = true
		cfg.Routing = RoutingConfig{
			FromResourceAttribute: "tenant.id",
			MaxDestinations:       64,
			IdleTTL:               10 * time.Minute,
		}
		for i := range stalledCount {
			cfg.Routing.AllowedDestinations = append(cfg.Routing.AllowedDestinations, RoutingDestination{
				Alias:   fmt.Sprintf("stalled-%02d", i),
				Project: fmt.Sprintf("stalled-proj-%02d", i),
				Dataset: "otel",
			})
		}
		cfg.Routing.AllowedDestinations = append(cfg.Routing.AllowedDestinations, RoutingDestination{
			Alias:   "healthy-tail",
			Project: "healthy-tail-proj",
			Dataset: "otel",
		})
		require.NoError(t, cfg.Validate())

		exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		enc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		exp.enc = enc

		var (
			attemptActive atomic.Int32
			attemptSatCh  chan struct{}
			attemptSatMu  sync.Mutex
			healthyCount  atomic.Int32
		)
		resetWave := func() chan struct{} {
			ch := make(chan struct{})
			attemptActive.Store(0)
			attemptSatMu.Lock()
			attemptSatCh = ch
			attemptSatMu.Unlock()
			return ch
		}

		fr := newFakeSignalRouter()
		fr.onAppend = func(ctx context.Context, dest bqi.DestinationKey, _ [][]byte) bqi.AppendOutcome {
			if dest.Project == "healthy-tail-proj" {
				healthyCount.Add(1)
				return bqi.AppendOutcome{}
			}
			if attemptActive.Add(1) == int32(maxRoutedBatchConcurrency) {
				attemptSatMu.Lock()
				select {
				case <-attemptSatCh:
				default:
					close(attemptSatCh)
				}
				attemptSatMu.Unlock()
			}
			<-ctx.Done()
			return bqi.AppendOutcome{
				Err:     ctx.Err(),
				Verdict: bqi.Verdict{Class: bqi.Retryable, Owner: bqi.OwnerExporterHelper, Label: bqi.LabelCanceled},
			}
		}
		exp.router = fr
		exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

		td := ptrace.NewTraces()
		for i := range stalledCount {
			makeSingleTenantSpan(fmt.Sprintf("stalled-%02d", i), byte(i+1)).ResourceSpans().MoveAndAppendTo(td.ResourceSpans())
		}
		makeSingleTenantSpan("healthy-tail", 0xff).ResourceSpans().MoveAndAppendTo(td.ResourceSpans())

		cur := td
		for attempt := 1; attempt <= 3; attempt++ {
			satCh := resetWave()
			ctx, stopCancel := cancelOnSignalWithTimeout(t, satCh, 3*time.Second)
			pushErr := exp.pushTraceData(ctx, cur)
			stopCancel()
			require.Error(t, pushErr)
			var te consumererror.Traces
			require.ErrorAs(t, pushErr, &te)
			cur = te.Data()
			if attempt == 1 {
				gotOrder := make([]string, 0, cur.ResourceSpans().Len())
				for i := range cur.ResourceSpans().Len() {
					v, ok := cur.ResourceSpans().At(i).Resource().Attributes().Get("tenant.id")
					require.True(t, ok)
					gotOrder = append(gotOrder, v.Str())
				}
				wantOrder := make([]string, 0, stalledCount+1)
				for i := maxRoutedBatchConcurrency; i < stalledCount; i++ {
					wantOrder = append(wantOrder, fmt.Sprintf("stalled-%02d", i))
				}
				wantOrder = append(wantOrder, "healthy-tail")
				for i := range maxRoutedBatchConcurrency {
					wantOrder = append(wantOrder, fmt.Sprintf("stalled-%02d", i))
				}
				assert.Equal(t, wantOrder, gotOrder, "Attempt 1 retry must place skipped tail before attempted stalled partitions in relative order")
			}
		}
		assert.Equal(t, int32(1), healthyCount.Load(), "healthy tail behind 32 stalled destinations must deliver by Attempt 3")
		assert.Equal(t, stalledCount, cur.SpanCount(), "only the 32 stalled spans must remain after Attempt 3")
	})
}

// When routing.max_destinations is small (e.g. 1 or 2), capping per-batch
// dispatch width to min(maxRoutedBatchConcurrency, max_destinations) prevents
// small stalled leading partitions from racing ahead of a larger healthy tail
// partition (512 records), occupying all writer slots, and starving the healthy
// tail across every retry attempt.
func TestDynamicRoutingSaturatedSmallPoolPreventsStarvation(t *testing.T) {
	const healthyCount = 512
	now := pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0))

	startServer := func(t *testing.T, stallThreshold int32) (string, *stalledTailFakeServer) {
		t.Helper()
		lis, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		fakeSrv := newStalledTailFakeServerWithThreshold(stallThreshold)
		grpcSrv := grpc.NewServer()
		storagepb.RegisterBigQueryWriteServer(grpcSrv, fakeSrv)
		served := make(chan struct{})
		go func() {
			defer close(served)
			_ = grpcSrv.Serve(lis)
		}()
		t.Cleanup(func() {
			fakeSrv.release()
			grpcSrv.Stop()
			waitRoutingClosedNonFatal(t, served, routingTestWaitTimeout, "test gRPC server shutdown")
			_ = lis.Close()
		})
		return lis.Addr().String(), fakeSrv
	}

	buildSmallPoolCfg := func(t *testing.T, endpoint string, maxDest int) *Config {
		t.Helper()
		cfg := validConfig()
		cfg.Endpoint.URL = endpoint
		cfg.Endpoint.Insecure = true
		cfg.Endpoint.WithoutAuthentication = true
		cfg.Write.StreamPoolSize = 1
		cfg.Routing = RoutingConfig{
			FromResourceAttribute: "tenant.id",
			MaxDestinations:       maxDest,
			IdleTTL:               10 * time.Minute,
		}
		for i := range maxDest {
			cfg.Routing.AllowedDestinations = append(cfg.Routing.AllowedDestinations, RoutingDestination{
				Alias:   fmt.Sprintf("stalled-%02d", i),
				Project: fmt.Sprintf("stalled-proj-%02d", i),
				Dataset: "otel",
			})
		}
		cfg.Routing.AllowedDestinations = append(cfg.Routing.AllowedDestinations, RoutingDestination{
			Alias:   "healthy-tail",
			Project: "healthy-tail-proj",
			Dataset: "otel",
		})
		require.NoError(t, cfg.Validate())
		return cfg
	}

	for _, maxDest := range []int{1, 2} {
		t.Run(fmt.Sprintf("traces_max_destinations_%d", maxDest), func(t *testing.T) {
			addr, fakeSrv := startServer(t, int32(maxDest))
			cfg := buildSmallPoolCfg(t, addr, maxDest)
			exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
			require.NoError(t, err)
			require.NoError(t, exp.start(context.Background(), componenttest.NewNopHost()))
			ack := wrapHealthyAckRouter(exp.signalExporter, "healthy-tail-proj")
			t.Cleanup(func() {
				fakeSrv.release()
				shutdownRoutingExporter(t, exp, true)
			})

			td := ptrace.NewTraces()
			for i := range maxDest {
				rs := td.ResourceSpans().AppendEmpty()
				rs.Resource().Attributes().PutStr("tenant.id", fmt.Sprintf("stalled-%02d", i))
				sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
				sp.SetTraceID([16]byte{byte(i + 1)})
				sp.SetSpanID([8]byte{byte(i + 1)})
				sp.SetStartTimestamp(now)
				sp.SetEndTimestamp(now)
				sp.SetName(fmt.Sprintf("stalled-span-%02d", i))
			}
			hrs := td.ResourceSpans().AppendEmpty()
			hrs.Resource().Attributes().PutStr("tenant.id", "healthy-tail")
			hSpans := hrs.ScopeSpans().AppendEmpty().Spans()
			for i := range healthyCount {
				sp := hSpans.AppendEmpty()
				sp.SetTraceID([16]byte{0xdd, byte(i >> 8), byte(i)})
				sp.SetSpanID([8]byte{0xdd, byte(i >> 8), byte(i)})
				sp.SetStartTimestamp(now)
				sp.SetEndTimestamp(now)
				sp.SetName(fmt.Sprintf("healthy-span-%03d", i))
			}

			ctx1, stopCancel1 := cancelOnSignalWithTimeout(t, fakeSrv.all16Stalled, 10*time.Second)
			err1 := exp.pushTraceData(ctx1, td)
			stopCancel1()
			require.Error(t, err1)
			assert.False(t, consumererror.IsPermanent(err1))
			var te1 consumererror.Traces
			require.ErrorAs(t, err1, &te1)
			retry1 := te1.Data()
			require.Equal(t, maxDest+healthyCount, retry1.SpanCount())
			firstTenant, ok := retry1.ResourceSpans().At(0).Resource().Attributes().Get("tenant.id")
			require.True(t, ok)
			assert.Equal(t, "healthy-tail", firstTenant.Str(),
				"unacquired healthy partition must move ahead of stalled partition(s) on retry")

			ctx2, stopCancel2 := cancelOnSignalWithTimeout(t, ack.acked, 10*time.Second)
			err2 := exp.pushTraceData(ctx2, retry1)
			stopCancel2()
			require.Error(t, err2)
			var te2 consumererror.Traces
			require.ErrorAs(t, err2, &te2)
			assert.Equal(t, maxDest, te2.Data().SpanCount(), "all 512 healthy spans must be drained on Attempt 2")

			calls, rows := fakeSrv.snapshotHealthy()
			require.Equal(t, 1, calls, "healthy tenant must deliver in a single append on Attempt 2")
			require.Len(t, rows, healthyCount)
			rowEnc, err := protoenc.New(exp.schema)
			require.NoError(t, err)
			firstRow := decodeDynamicRow(t, rowEnc.Descriptor(), rows[0])
			lastRow := decodeDynamicRow(t, rowEnc.Descriptor(), rows[healthyCount-1])
			assert.Equal(t, "healthy-span-000", firstRow["name"])
			assert.Equal(t, fmt.Sprintf("healthy-span-%03d", healthyCount-1), lastRow["name"])
		})
	}

	t.Run("logs_max_destinations_1", func(t *testing.T) {
		addr, fakeSrv := startServer(t, 1)
		cfg := buildSmallPoolCfg(t, addr, 1)
		exp, err := newLogsExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		require.NoError(t, exp.start(context.Background(), componenttest.NewNopHost()))
		ack := wrapHealthyAckRouter(exp.signalExporter, "healthy-tail-proj")
		t.Cleanup(func() {
			fakeSrv.release()
			shutdownRoutingExporter(t, exp, true)
		})

		ld := plog.NewLogs()
		srl := ld.ResourceLogs().AppendEmpty()
		srl.Resource().Attributes().PutStr("tenant.id", "stalled-00")
		slr := srl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		slr.SetTimestamp(now)
		slr.Body().SetStr("stalled-log-00")

		hrl := ld.ResourceLogs().AppendEmpty()
		hrl.Resource().Attributes().PutStr("tenant.id", "healthy-tail")
		hLogs := hrl.ScopeLogs().AppendEmpty().LogRecords()
		for i := range healthyCount {
			lr := hLogs.AppendEmpty()
			lr.SetTimestamp(now)
			lr.Body().SetStr(fmt.Sprintf("healthy-log-%03d", i))
		}

		ctx1, stopCancel1 := cancelOnSignalWithTimeout(t, fakeSrv.all16Stalled, 10*time.Second)
		err1 := exp.pushLogData(ctx1, ld)
		stopCancel1()
		require.Error(t, err1)
		var le1 consumererror.Logs
		require.ErrorAs(t, err1, &le1)
		retry1 := le1.Data()
		require.Equal(t, 1+healthyCount, retry1.LogRecordCount())
		firstTenant, ok := retry1.ResourceLogs().At(0).Resource().Attributes().Get("tenant.id")
		require.True(t, ok)
		assert.Equal(t, "healthy-tail", firstTenant.Str())

		ctx2, stopCancel2 := cancelOnSignalWithTimeout(t, ack.acked, 10*time.Second)
		err2 := exp.pushLogData(ctx2, retry1)
		stopCancel2()
		require.Error(t, err2)
		var le2 consumererror.Logs
		require.ErrorAs(t, err2, &le2)
		assert.Equal(t, 1, le2.Data().LogRecordCount())
		calls, rows := fakeSrv.snapshotHealthy()
		require.Equal(t, 1, calls)
		require.Len(t, rows, healthyCount)
	})

	t.Run("metrics_max_destinations_1", func(t *testing.T) {
		addr, fakeSrv := startServer(t, 1)
		cfg := buildSmallPoolCfg(t, addr, 1)
		exp, err := newMetricsExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		require.NoError(t, exp.start(context.Background(), componenttest.NewNopHost()))
		ack := wrapHealthyAckRouter(exp.signalExporter, "healthy-tail-proj")
		t.Cleanup(func() {
			fakeSrv.release()
			shutdownRoutingExporter(t, exp, true)
		})

		md := pmetric.NewMetrics()
		srm := md.ResourceMetrics().AppendEmpty()
		srm.Resource().Attributes().PutStr("tenant.id", "stalled-00")
		sm := srm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		sm.SetName("stalled_metric_00")
		sdp := sm.SetEmptyGauge().DataPoints().AppendEmpty()
		sdp.SetTimestamp(now)
		sdp.SetIntValue(1)

		hrm := md.ResourceMetrics().AppendEmpty()
		hrm.Resource().Attributes().PutStr("tenant.id", "healthy-tail")
		hm := hrm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		hm.SetName("healthy_metric")
		hDPs := hm.SetEmptyGauge().DataPoints()
		for i := range healthyCount {
			dp := hDPs.AppendEmpty()
			dp.SetTimestamp(now)
			dp.SetIntValue(int64(i))
		}

		ctx1, stopCancel1 := cancelOnSignalWithTimeout(t, fakeSrv.all16Stalled, 10*time.Second)
		err1 := exp.pushMetricsData(ctx1, md)
		stopCancel1()
		require.Error(t, err1)
		var me1 consumererror.Metrics
		require.ErrorAs(t, err1, &me1)
		retry1 := me1.Data()
		require.Equal(t, 1+healthyCount, countTotalMetricDataPoints(retry1))
		firstTenant, ok := retry1.ResourceMetrics().At(0).Resource().Attributes().Get("tenant.id")
		require.True(t, ok)
		assert.Equal(t, "healthy-tail", firstTenant.Str())

		ctx2, stopCancel2 := cancelOnSignalWithTimeout(t, ack.acked, 10*time.Second)
		err2 := exp.pushMetricsData(ctx2, retry1)
		stopCancel2()
		require.Error(t, err2)
		var me2 consumererror.Metrics
		require.ErrorAs(t, err2, &me2)
		assert.Equal(t, 1, countTotalMetricDataPoints(me2.Data()))
		calls, rows := fakeSrv.snapshotHealthy()
		require.Equal(t, 1, calls)
		require.Len(t, rows, healthyCount)
	})

	t.Run("capacity_wait_sentinel_promotes_unacquired_partition_all_signals", func(t *testing.T) {
		cfg := validConfig()
		cfg.Endpoint.URL = "localhost:19050"
		cfg.Endpoint.Insecure = true
		cfg.Endpoint.WithoutAuthentication = true
		cfg.Routing = RoutingConfig{
			FromResourceAttribute: "tenant.id",
			MaxDestinations:       64,
			IdleTTL:               10 * time.Minute,
			AllowedDestinations: []RoutingDestination{
				{Alias: "stalled-00", Project: "stalled-proj-00", Dataset: "otel"},
				{Alias: "healthy-tail", Project: "healthy-tail-proj", Dataset: "otel"},
			},
		}
		require.NoError(t, cfg.Validate())

		capWaitErr := fmt.Errorf("%w: %w", bqi.ErrRouterPoolCapacityWait, context.DeadlineExceeded)
		newCapWaitRouter := func() *fakeSignalRouter {
			fr := newFakeSignalRouter()
			fr.onAppend = func(_ context.Context, dest bqi.DestinationKey, _ [][]byte) bqi.AppendOutcome {
				if dest.Project == "healthy-tail-proj" {
					return bqi.AppendOutcome{
						Err:     capWaitErr,
						Verdict: bqi.Verdict{Class: bqi.Retryable, Owner: bqi.OwnerExporterHelper, Label: bqi.LabelUnavailable},
					}
				}
				return bqi.AppendOutcome{
					Err:     context.DeadlineExceeded,
					Verdict: bqi.Verdict{Class: bqi.Retryable, Owner: bqi.OwnerExporterHelper, Label: bqi.LabelUnavailable},
				}
			}
			return fr
		}

		// Traces
		tExp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		tEnc, err := protoenc.New(tExp.schema)
		require.NoError(t, err)
		tExp.enc = tEnc
		tExp.router = newCapWaitRouter()
		tExp.lifetimeCtx, tExp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, tExp, false) })

		td := ptrace.NewTraces()
		makeSingleTenantSpan("stalled-00", 1).ResourceSpans().MoveAndAppendTo(td.ResourceSpans())
		makeSingleTenantSpan("healthy-tail", 2).ResourceSpans().MoveAndAppendTo(td.ResourceSpans())
		err = tExp.pushTraceData(context.Background(), td)
		require.Error(t, err)
		var te consumererror.Traces
		require.ErrorAs(t, err, &te)
		v, ok := te.Data().ResourceSpans().At(0).Resource().Attributes().Get("tenant.id")
		require.True(t, ok)
		assert.Equal(t, "healthy-tail", v.Str(), "traces capacity-wait partition must be placed ahead of writer-acquired failure")

		// Logs
		lExp, err := newLogsExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		lEnc, err := protoenc.New(lExp.schema)
		require.NoError(t, err)
		lExp.enc = lEnc
		lExp.router = newCapWaitRouter()
		lExp.lifetimeCtx, lExp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, lExp, false) })

		ld := plog.NewLogs()
		for _, tenant := range []string{"stalled-00", "healthy-tail"} {
			rl := ld.ResourceLogs().AppendEmpty()
			rl.Resource().Attributes().PutStr("tenant.id", tenant)
			lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
			lr.SetTimestamp(now)
			lr.Body().SetStr(tenant)
		}
		err = lExp.pushLogData(context.Background(), ld)
		require.Error(t, err)
		var le consumererror.Logs
		require.ErrorAs(t, err, &le)
		v, ok = le.Data().ResourceLogs().At(0).Resource().Attributes().Get("tenant.id")
		require.True(t, ok)
		assert.Equal(t, "healthy-tail", v.Str(), "logs capacity-wait partition must be placed ahead of writer-acquired failure")

		// Metrics
		mExp, err := newMetricsExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		mEnc, err := protoenc.New(mExp.schema)
		require.NoError(t, err)
		mExp.enc = mEnc
		mExp.router = newCapWaitRouter()
		mExp.lifetimeCtx, mExp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, mExp, false) })

		md := pmetric.NewMetrics()
		for _, tenant := range []string{"stalled-00", "healthy-tail"} {
			rm := md.ResourceMetrics().AppendEmpty()
			rm.Resource().Attributes().PutStr("tenant.id", tenant)
			m := rm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
			m.SetName("cap_wait_metric")
			dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
			dp.SetTimestamp(now)
			dp.SetIntValue(1)
		}
		err = mExp.pushMetricsData(context.Background(), md)
		require.Error(t, err)
		var me consumererror.Metrics
		require.ErrorAs(t, err, &me)
		v, ok = me.Data().ResourceMetrics().At(0).Resource().Attributes().Get("tenant.id")
		require.True(t, ok)
		assert.Equal(t, "healthy-tail", v.Str(), "metrics capacity-wait partition must be placed ahead of writer-acquired failure")
	})

	t.Run("cross_consumer_resident_healthy_tail_beats_capacity_wait", func(t *testing.T) {
		addr, fakeSrv := startServer(t, 3)
		cfg := buildSmallPoolCfg(t, addr, 2)
		cfg.Routing.AllowedDestinations = append(cfg.Routing.AllowedDestinations, RoutingDestination{
			Alias:   "stalled-02",
			Project: "stalled-proj-02",
			Dataset: "otel",
		})
		require.NoError(t, cfg.Validate())

		exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		require.NoError(t, exp.start(context.Background(), componenttest.NewNopHost()))
		realRouter, ok := exp.activeRouter().(*bqi.Router)
		require.True(t, ok)
		ack := wrapHealthyAckRouter(exp.signalExporter, "healthy-tail-proj")
		t.Cleanup(func() {
			realRouter.SetOnCapacityWait(nil)
			fakeSrv.release()
			shutdownRoutingExporter(t, exp, true)
		})

		// Pin both pool slots via concurrent leases on stalled-00 and an
		// already-resident healthy-tail so stalled-01 and stalled-02 both enter
		// Router.Acquire capacity wait while healthy-tail remains immediately
		// servable on its resident entry.
		leaseStalled00, err := realRouter.Acquire(context.Background(), exp.routeTable["stalled-00"])
		require.NoError(t, err)
		defer leaseStalled00.Release()

		leaseHealthy, err := realRouter.Acquire(context.Background(), exp.routeTable["healthy-tail"])
		require.NoError(t, err)
		defer leaseHealthy.Release()

		td := ptrace.NewTraces()
		for i, alias := range []string{"stalled-01", "stalled-02"} {
			rs := td.ResourceSpans().AppendEmpty()
			rs.Resource().Attributes().PutStr("tenant.id", alias)
			sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
			sp.SetTraceID([16]byte{byte(i + 1)})
			sp.SetSpanID([8]byte{byte(i + 1)})
			sp.SetStartTimestamp(now)
			sp.SetEndTimestamp(now)
			sp.SetName("stalled-span-" + alias)
		}
		hrs := td.ResourceSpans().AppendEmpty()
		hrs.Resource().Attributes().PutStr("tenant.id", "healthy-tail")
		hSpans := hrs.ScopeSpans().AppendEmpty().Spans()
		for i := range healthyCount {
			sp := hSpans.AppendEmpty()
			sp.SetTraceID([16]byte{0xcc, byte(i >> 8), byte(i)})
			sp.SetSpanID([8]byte{0xcc, byte(i >> 8), byte(i)})
			sp.SetStartTimestamp(now)
			sp.SetEndTimestamp(now)
			sp.SetName(fmt.Sprintf("healthy-span-%03d", i))
		}

		ctx1, cancel1 := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel1()
		var waited atomic.Int32
		realRouter.SetOnCapacityWait(func(d bqi.DestinationKey) {
			if d.Project == "stalled-proj-01" || d.Project == "stalled-proj-02" {
				if waited.Add(1) == 2 {
					cancel1()
				}
			}
		})

		err1 := exp.pushTraceData(ctx1, td)
		require.Error(t, err1)
		assert.False(t, consumererror.IsPermanent(err1))
		var te1 consumererror.Traces
		require.ErrorAs(t, err1, &te1)
		retry1 := te1.Data()
		require.Equal(t, 2+healthyCount, retry1.SpanCount())
		require.Equal(t, 3, retry1.ResourceSpans().Len())

		gotOrder := make([]string, 3)
		for i := range 3 {
			v, ok := retry1.ResourceSpans().At(i).Resource().Attributes().Get("tenant.id")
			require.True(t, ok)
			gotOrder[i] = v.Str()
		}
		assert.Equal(t, []string{"healthy-tail", "stalled-01", "stalled-02"}, gotOrder,
			"skipped resident healthy-tail must move ahead of capacity-wait stalled partitions on retry")

		// Replay Attempt 2 while BOTH pool slots remain pinned on stalled-00
		// and healthy-tail: healthy-tail must hit its already-resident entry
		// immediately and deliver all 512 spans cleanly.
		realRouter.SetOnCapacityWait(nil)
		ctx2, stopCancel2 := cancelOnSignalWithTimeout(t, ack.acked, 10*time.Second)
		err2 := exp.pushTraceData(ctx2, retry1)
		stopCancel2()
		require.Error(t, err2)
		var te2 consumererror.Traces
		require.ErrorAs(t, err2, &te2)
		assert.Equal(t, 2, te2.Data().SpanCount(), "all 512 healthy spans must drain while stalled-00 and healthy-tail remain pinned")

		calls, rows := fakeSrv.snapshotHealthy()
		require.Equal(t, 1, calls, "resident healthy-tail must deliver in a single append on Attempt 2")
		require.Len(t, rows, healthyCount)
		rowEnc, err := protoenc.New(exp.schema)
		require.NoError(t, err)
		firstRow := decodeDynamicRow(t, rowEnc.Descriptor(), rows[0])
		lastRow := decodeDynamicRow(t, rowEnc.Descriptor(), rows[healthyCount-1])
		assert.Equal(t, "healthy-span-000", firstRow["name"])
		assert.Equal(t, fmt.Sprintf("healthy-span-%03d", healthyCount-1), lastRow["name"])
	})

	t.Run("three_tier_retry_order_all_signals", func(t *testing.T) {
		cfg := validConfig()
		cfg.Endpoint.URL = "localhost:19050"
		cfg.Endpoint.Insecure = true
		cfg.Endpoint.WithoutAuthentication = true
		cfg.Routing = RoutingConfig{
			FromResourceAttribute: "tenant.id",
			MaxDestinations:       2,
			IdleTTL:               10 * time.Minute,
			AllowedDestinations: []RoutingDestination{
				{Alias: "attempted-00", Project: "attempted-proj-00", Dataset: "otel"},
				{Alias: "capwait-01", Project: "capwait-proj-01", Dataset: "otel"},
				{Alias: "skipped-02", Project: "skipped-proj-02", Dataset: "otel"},
			},
		}
		require.NoError(t, cfg.Validate())

		capWaitErr := fmt.Errorf("%w: %w", bqi.ErrRouterPoolCapacityWait, context.Canceled)
		newThreeTierRouter := func(cancel context.CancelFunc) *fakeSignalRouter {
			var entered atomic.Int32
			fr := newFakeSignalRouter()
			fr.onAppend = func(ctx context.Context, dest bqi.DestinationKey, _ [][]byte) bqi.AppendOutcome {
				if entered.Add(1) == 2 {
					cancel()
				}
				<-ctx.Done()
				if dest.Project == "capwait-proj-01" {
					return bqi.AppendOutcome{
						Err:     capWaitErr,
						Verdict: bqi.Verdict{Class: bqi.Retryable, Owner: bqi.OwnerExporterHelper, Label: bqi.LabelCanceled},
					}
				}
				return bqi.AppendOutcome{
					Err:     context.Canceled,
					Verdict: bqi.Verdict{Class: bqi.Retryable, Owner: bqi.OwnerExporterHelper, Label: bqi.LabelCanceled},
				}
			}
			return fr
		}

		wantOrder := []string{"skipped-02", "capwait-01", "attempted-00"}

		// Traces
		tExp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		tEnc, err := protoenc.New(tExp.schema)
		require.NoError(t, err)
		tExp.enc = tEnc
		tCtx, tCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer tCancel()
		tExp.router = newThreeTierRouter(tCancel)
		tExp.lifetimeCtx, tExp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, tExp, false) })

		td := ptrace.NewTraces()
		for i, alias := range []string{"attempted-00", "capwait-01", "skipped-02"} {
			makeSingleTenantSpan(alias, byte(i+1)).ResourceSpans().MoveAndAppendTo(td.ResourceSpans())
		}
		err = tExp.pushTraceData(tCtx, td)
		require.Error(t, err)
		var te consumererror.Traces
		require.ErrorAs(t, err, &te)
		require.Equal(t, 3, te.Data().ResourceSpans().Len())
		gotTraces := make([]string, 3)
		for i := range 3 {
			v, ok := te.Data().ResourceSpans().At(i).Resource().Attributes().Get("tenant.id")
			require.True(t, ok)
			gotTraces[i] = v.Str()
		}
		assert.Equal(t, wantOrder, gotTraces)

		// Logs
		lExp, err := newLogsExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		lEnc, err := protoenc.New(lExp.schema)
		require.NoError(t, err)
		lExp.enc = lEnc
		lCtx, lCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer lCancel()
		lExp.router = newThreeTierRouter(lCancel)
		lExp.lifetimeCtx, lExp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, lExp, false) })

		ld := plog.NewLogs()
		for _, alias := range []string{"attempted-00", "capwait-01", "skipped-02"} {
			rl := ld.ResourceLogs().AppendEmpty()
			rl.Resource().Attributes().PutStr("tenant.id", alias)
			lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
			lr.SetTimestamp(now)
			lr.Body().SetStr(alias)
		}
		err = lExp.pushLogData(lCtx, ld)
		require.Error(t, err)
		var le consumererror.Logs
		require.ErrorAs(t, err, &le)
		require.Equal(t, 3, le.Data().ResourceLogs().Len())
		gotLogs := make([]string, 3)
		for i := range 3 {
			v, ok := le.Data().ResourceLogs().At(i).Resource().Attributes().Get("tenant.id")
			require.True(t, ok)
			gotLogs[i] = v.Str()
		}
		assert.Equal(t, wantOrder, gotLogs)

		// Metrics
		mExp, err := newMetricsExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		mEnc, err := protoenc.New(mExp.schema)
		require.NoError(t, err)
		mExp.enc = mEnc
		mCtx, mCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer mCancel()
		mExp.router = newThreeTierRouter(mCancel)
		mExp.lifetimeCtx, mExp.lifetimeCancel = context.WithCancel(context.Background())
		t.Cleanup(func() { shutdownRoutingExporter(t, mExp, false) })

		md := pmetric.NewMetrics()
		for _, alias := range []string{"attempted-00", "capwait-01", "skipped-02"} {
			rm := md.ResourceMetrics().AppendEmpty()
			rm.Resource().Attributes().PutStr("tenant.id", alias)
			m := rm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
			m.SetName("three_tier_metric")
			dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
			dp.SetTimestamp(now)
			dp.SetIntValue(1)
		}
		err = mExp.pushMetricsData(mCtx, md)
		require.Error(t, err)
		var me consumererror.Metrics
		require.ErrorAs(t, err, &me)
		require.Equal(t, 3, me.Data().ResourceMetrics().Len())
		gotMetrics := make([]string, 3)
		for i := range 3 {
			v, ok := me.Data().ResourceMetrics().At(i).Resource().Attributes().Get("tenant.id")
			require.True(t, ok)
			gotMetrics[i] = v.Str()
		}
		assert.Equal(t, wantOrder, gotMetrics)
	})
}

func TestRoutedBatchConcurrency(t *testing.T) {
	cases := []struct {
		maxDestinations int
		want            int
	}{
		{maxDestinations: 0, want: maxRoutedBatchConcurrency},
		{maxDestinations: -1, want: maxRoutedBatchConcurrency},
		{maxDestinations: 1, want: 1},
		{maxDestinations: 2, want: 2},
		{maxDestinations: 15, want: 15},
		{maxDestinations: 16, want: 16},
		{maxDestinations: 17, want: maxRoutedBatchConcurrency},
		{maxDestinations: 64, want: maxRoutedBatchConcurrency},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("max_destinations_%d", tc.maxDestinations), func(t *testing.T) {
			exp := &signalExporter{
				cfg: &Config{
					Routing: RoutingConfig{MaxDestinations: tc.maxDestinations},
				},
			}
			assert.Equal(t, tc.want, exp.routedBatchConcurrency())
		})
	}
}

func TestRunRoutedPartitionsSingleWorkerMultiSkip(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var (
		ran      []int
		canceled []int
	)
	runRoutedPartitions(ctx, 4, 1, func(i int) {
		ran = append(ran, i)
		cancel()
	}, func(i int) {
		canceled = append(canceled, i)
	})

	assert.Equal(t, []int{0}, ran, "only partition 0 should run before ctx cancellation")
	assert.Equal(t, []int{1, 2, 3}, canceled, "single-worker loop must invoke onCanceled for every remaining partition")
}

// sanitizeIntendedDestination must evaluate both routing.from_resource_attribute
// and routing.intended_destination against the original raw value in a single
// pass: masking takes precedence over pseudonymization, pseudonymization runs
// at most once (correlating with raw_payload), and value patterns apply cleanly
// when neither key is blocked or pseudonymized.
func TestDynamicRoutingQuarantineRouteTagSinglePassRedaction(t *testing.T) {
	const hmacKey = "0123456789abcdef0123456789abcdef"
	now := pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0))

	cases := []struct {
		name             string
		rawTenant        string
		blockedKeys      []string
		pseudonymizeKeys []string
		valuePatterns    []string
		disableDefaults  bool
		check            func(t *testing.T, exp *tracesExporter, rawTenant, intendedTag, rawPayload, errMsg string)
	}{
		{
			name:             "both_keys_pseudonymized_no_double_hmac",
			rawTenant:        "unlisted-secret-tenant",
			pseudonymizeKeys: []string{"tenant.id", "routing.intended_destination"},
			check: func(t *testing.T, exp *tracesExporter, rawTenant, intendedTag, rawPayload, errMsg string) {
				t.Helper()
				src := pcommon.NewMap()
				src.PutStr("tenant.id", rawTenant)
				dst := pcommon.NewMap()
				exp.opts.Redactor.CopyMap(dst, src)
				v, ok := dst.Get("tenant.id")
				require.True(t, ok)
				wantDigest := v.AsString()

				assert.Equal(t, wantDigest, intendedTag,
					"quarantine tag must equal single-pass HMAC(raw) and never be double-pseudonymized")
				assert.Contains(t, rawPayload, wantDigest,
					"quarantine tag must correlate with single-pass pseudonymized raw_payload")
				assert.NotContains(t, errMsg, rawTenant)
				assert.Contains(t, errMsg, wantDigest)
			},
		},
		{
			name:             "route_pseudonymized_intended_blocked_masks",
			rawTenant:        "unlisted-secret-tenant",
			pseudonymizeKeys: []string{"tenant.id"},
			blockedKeys:      []string{"routing.intended_destination"},
			check: func(t *testing.T, _ *tracesExporter, rawTenant, intendedTag, _, errMsg string) {
				t.Helper()
				assert.Equal(t, "[REDACTED]", intendedTag, "blocked routing.intended_destination must mask over pseudonymized route key")
				assert.NotContains(t, errMsg, rawTenant)
			},
		},
		{
			name:             "route_blocked_intended_pseudonymized_masks",
			rawTenant:        "unlisted-secret-tenant",
			blockedKeys:      []string{"tenant.id"},
			pseudonymizeKeys: []string{"routing.intended_destination"},
			check: func(t *testing.T, _ *tracesExporter, rawTenant, intendedTag, _, errMsg string) {
				t.Helper()
				assert.Equal(t, "[REDACTED]", intendedTag, "blocked route key must mask over pseudonymized routing.intended_destination")
				assert.NotContains(t, errMsg, rawTenant)
			},
		},
		{
			name:            "value_pattern_redaction_without_key_rules",
			rawTenant:       "tenant-secret-42-prod",
			valuePatterns:   []string{`secret-[0-9]+`},
			disableDefaults: true,
			check: func(t *testing.T, _ *tracesExporter, _, intendedTag, _, errMsg string) {
				t.Helper()
				assert.Equal(t, "tenant-[REDACTED]-prod", intendedTag)
				assert.NotContains(t, errMsg, "secret-42")
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfig()
			cfg.Endpoint.URL = "localhost:19050"
			cfg.Endpoint.Insecure = true
			cfg.Endpoint.WithoutAuthentication = true
			cfg.Quarantine.Enabled = true
			cfg.Redaction.Enabled = true
			cfg.Redaction.DisableDefaultKeys = tc.disableDefaults
			cfg.Redaction.BlockedKeys = tc.blockedKeys
			cfg.Redaction.PseudonymizeKeys = tc.pseudonymizeKeys
			cfg.Redaction.BlockedValuePatterns = tc.valuePatterns
			if len(tc.pseudonymizeKeys) > 0 {
				cfg.Redaction.HMACKey = hmacKey
			}
			cfg.Routing = RoutingConfig{
				FromResourceAttribute: "tenant.id",
				MaxDestinations:       4,
				IdleTTL:               10 * time.Minute,
				AllowedDestinations: []RoutingDestination{
					{Alias: "allowed-tenant", Project: "allowed-proj", Dataset: "otel"},
				},
			}
			require.NoError(t, cfg.Validate())

			exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
			require.NoError(t, err)
			enc, err := protoenc.New(exp.schema)
			require.NoError(t, err)
			exp.enc = enc
			qEnc, err := protoenc.New(schema.QuarantineTableSchema())
			require.NoError(t, err)
			qa := &capturingAppender{}
			exp.quarantineEnc = qEnc
			exp.quarantine = qa
			exp.router = newFakeSignalRouter()
			exp.lifetimeCtx, exp.lifetimeCancel = context.WithCancel(context.Background())
			t.Cleanup(func() { shutdownRoutingExporter(t, exp, false) })

			td := ptrace.NewTraces()
			rs := td.ResourceSpans().AppendEmpty()
			rs.Resource().Attributes().PutStr("tenant.id", tc.rawTenant)
			sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
			sp.SetTraceID([16]byte{1})
			sp.SetSpanID([8]byte{1})
			sp.SetStartTimestamp(now)
			sp.SetEndTimestamp(now)
			sp.SetName("unmatched-span")

			require.NoError(t, exp.pushTraceData(context.Background(), td))
			require.Equal(t, 1, qa.rowCount())
			qrow := decodeDynamicRow(t, qEnc.Descriptor(), qa.allRows()[0])
			rawAttrsStr, ok := qrow["raw_attributes"].(string)
			require.True(t, ok && rawAttrsStr != "")
			var attrs map[string]any
			require.NoError(t, json.Unmarshal([]byte(rawAttrsStr), &attrs))
			intendedTag, ok := attrs["routing.intended_destination"].(string)
			require.True(t, ok)
			rawPayload, _ := qrow["raw_payload"].(string)
			errMsg, _ := qrow["error_message"].(string)

			tc.check(t, exp, tc.rawTenant, intendedTag, rawPayload, errMsg)
		})
	}
}

// routedRetryHarness drives one signal's push path the way exporterhelper
// does: push sends the current payload and, on a retryable failure, replaces it
// with the payload that failure carries.
type routedRetryHarness struct {
	exp     *signalExporter
	push    func(ctx context.Context) error
	records func() []string
	// rowField names the column that holds a record's name.
	rowField string
}

// putOffloadPayload gives a record whose name starts with "offload-" a value
// large enough to be offloaded.
func putOffloadPayload(cfg *Config, attrs pcommon.Map, name string) {
	if strings.HasPrefix(name, "offload-") {
		attrs.PutStr("gen_ai.prompt", name+strings.Repeat("x", cfg.Offload.MinBytes))
	}
}

// newRoutedRetryHarness builds an exporter for signal whose first payload holds
// one resource per record, in order. Each record is "tenant/name"; see
// putOffloadPayload for span and log names with a special meaning.
func newRoutedRetryHarness(t *testing.T, signal string, cfg *Config, records ...string) *routedRetryHarness {
	t.Helper()
	now := pcommon.NewTimestampFromTime(time.Unix(1_700_000_000, 0))
	tenantOf := func(res pcommon.Resource) string {
		v, ok := res.Attributes().Get("tenant.id")
		require.True(t, ok)
		return v.Str()
	}
	switch signal {
	case "traces":
		exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		cur := ptrace.NewTraces()
		for i, rec := range records {
			tenant, name, _ := strings.Cut(rec, "/")
			rs := cur.ResourceSpans().AppendEmpty()
			rs.Resource().Attributes().PutStr("tenant.id", tenant)
			sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
			sp.SetTraceID([16]byte{byte(i + 1)})
			sp.SetSpanID([8]byte{byte(i + 1)})
			sp.SetStartTimestamp(now)
			sp.SetEndTimestamp(now)
			sp.SetName(name)
			putOffloadPayload(cfg, sp.Attributes(), name)
		}
		return &routedRetryHarness{
			exp:      exp.signalExporter,
			rowField: "name",
			push: func(ctx context.Context) error {
				err := exp.pushTraceData(ctx, cur)
				var te consumererror.Traces
				if errors.As(err, &te) {
					cur = te.Data()
				}
				return err
			},
			records: func() []string {
				var out []string
				for _, rs := range cur.ResourceSpans().All() {
					for _, ss := range rs.ScopeSpans().All() {
						for _, sp := range ss.Spans().All() {
							out = append(out, tenantOf(rs.Resource())+"/"+sp.Name())
						}
					}
				}
				return out
			},
		}
	case "logs":
		exp, err := newLogsExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		cur := plog.NewLogs()
		for _, rec := range records {
			tenant, name, _ := strings.Cut(rec, "/")
			rl := cur.ResourceLogs().AppendEmpty()
			rl.Resource().Attributes().PutStr("tenant.id", tenant)
			lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
			lr.SetTimestamp(now)
			lr.Body().SetStr(name)
			putOffloadPayload(cfg, lr.Attributes(), name)
		}
		return &routedRetryHarness{
			exp:      exp.signalExporter,
			rowField: "body",
			push: func(ctx context.Context) error {
				err := exp.pushLogData(ctx, cur)
				var le consumererror.Logs
				if errors.As(err, &le) {
					cur = le.Data()
				}
				return err
			},
			records: func() []string {
				var out []string
				for _, rl := range cur.ResourceLogs().All() {
					for _, sl := range rl.ScopeLogs().All() {
						for _, lr := range sl.LogRecords().All() {
							out = append(out, tenantOf(rl.Resource())+"/"+lr.Body().Str())
						}
					}
				}
				return out
			},
		}
	case "metrics":
		exp, err := newMetricsExporter(componenttest.NewNopTelemetrySettings(), cfg)
		require.NoError(t, err)
		cur := pmetric.NewMetrics()
		for i, rec := range records {
			tenant, name, _ := strings.Cut(rec, "/")
			rm := cur.ResourceMetrics().AppendEmpty()
			rm.Resource().Attributes().PutStr("tenant.id", tenant)
			m := rm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
			m.SetName(name)
			dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
			dp.SetTimestamp(now)
			dp.SetIntValue(int64(i + 1))
		}
		return &routedRetryHarness{
			exp:      exp.signalExporter,
			rowField: "metric_name",
			push: func(ctx context.Context) error {
				err := exp.pushMetricsData(ctx, cur)
				var me consumererror.Metrics
				if errors.As(err, &me) {
					cur = me.Data()
				}
				return err
			},
			records: func() []string {
				var out []string
				for _, rm := range cur.ResourceMetrics().All() {
					for _, sm := range rm.ScopeMetrics().All() {
						for _, m := range sm.Metrics().All() {
							out = append(out, tenantOf(rm.Resource())+"/"+m.Name())
						}
					}
				}
				return out
			},
		}
	default:
		t.Fatalf("unknown signal %q", signal)
		return nil
	}
}

// lateStarterFakeServer scripts the time budget of each attempt instead of
// measuring it. A slow tenant's append spends the budget and fails Unavailable.
// A stream lookup for the healthy tenant that starts after that cannot finish
// in time: it ends the attempt and completes only once the next one begins, as
// a lookup that outlives its attempt completes during the retry backoff.
type lateStarterFakeServer struct {
	storagepb.UnimplementedBigQueryWriteServer

	mu             sync.Mutex
	budgetSpent    bool
	endAttempt     context.CancelFunc
	nextAttempt    chan struct{}
	slowAppends    int
	healthyLookups int
	healthyRows    [][]byte
}

func (s *lateStarterFakeServer) beginAttempt(end context.CancelFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.nextAttempt != nil {
		close(s.nextAttempt)
	}
	s.nextAttempt = make(chan struct{})
	s.budgetSpent = false
	s.endAttempt = end
}

func (s *lateStarterFakeServer) GetWriteStream(
	ctx context.Context, req *storagepb.GetWriteStreamRequest,
) (*storagepb.WriteStream, error) {
	resp := &storagepb.WriteStream{Name: req.GetName(), Location: "us"}
	if !strings.Contains(req.GetName(), "healthy-proj") {
		return resp, nil
	}
	s.mu.Lock()
	s.healthyLookups++
	late, end, next := s.budgetSpent, s.endAttempt, s.nextAttempt
	s.mu.Unlock()
	if late {
		end()
		select {
		case <-next:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return resp, nil
}

func (s *lateStarterFakeServer) AppendRows(srv storagepb.BigQueryWrite_AppendRowsServer) error {
	var streamName string
	for {
		req, err := srv.Recv()
		if err != nil {
			return nil
		}
		if ws := req.GetWriteStream(); ws != "" {
			streamName = ws
		}
		s.mu.Lock()
		if strings.Contains(streamName, "slow-proj") {
			s.slowAppends++
			s.budgetSpent = true
			s.mu.Unlock()
			return status.Error(codes.Unavailable, "tenant backend unavailable")
		}
		if strings.Contains(streamName, "healthy-proj") {
			for _, r := range req.GetProtoRows().GetRows().GetSerializedRows() {
				s.healthyRows = append(s.healthyRows, append([]byte(nil), r...))
			}
		}
		s.mu.Unlock()
		if err := srv.Send(&storagepb.AppendRowsResponse{
			Response: &storagepb.AppendRowsResponse_AppendResult_{
				AppendResult: &storagepb.AppendRowsResponse_AppendResult{},
			},
		}); err != nil {
			return err
		}
	}
}

// A healthy tenant that starts late, gets a writer and runs out of time opening
// its stream has sent nothing. Its retry must go ahead of the tenants that spent
// the attempt sending: behind them it starts late every time, and the bounded
// pool evicts its half-open writer, so its data is dropped once the retries run
// out.
func TestDynamicRoutingLateUnsentPartitionRetriesAheadOfSentPartitions(t *testing.T) {
	const maxAttempts = 4
	for _, signal := range []string{"traces", "logs", "metrics"} {
		t.Run(signal, func(t *testing.T) {
			lis, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			fakeSrv := &lateStarterFakeServer{}
			grpcSrv := grpc.NewServer()
			storagepb.RegisterBigQueryWriteServer(grpcSrv, fakeSrv)
			served := make(chan struct{})
			go func() {
				defer close(served)
				_ = grpcSrv.Serve(lis)
			}()
			t.Cleanup(func() {
				grpcSrv.Stop()
				waitRoutingClosedNonFatal(t, served, routingTestWaitTimeout, "test gRPC server shutdown")
				_ = lis.Close()
			})

			cfg := validConfig()
			cfg.Endpoint.URL = lis.Addr().String()
			cfg.Endpoint.Insecure = true
			cfg.Endpoint.WithoutAuthentication = true
			cfg.Routing = RoutingConfig{
				FromResourceAttribute: "tenant.id",
				MaxDestinations:       1,
				IdleTTL:               10 * time.Minute,
				AllowedDestinations: []RoutingDestination{
					{Alias: "slow-0", Project: "slow-proj-0", Dataset: "otel"},
					{Alias: "slow-1", Project: "slow-proj-1", Dataset: "otel"},
					{Alias: "healthy", Project: "healthy-proj", Dataset: "otel"},
				},
			}
			require.NoError(t, cfg.Validate())

			h := newRoutedRetryHarness(t, signal, cfg,
				"slow-0/a", "slow-1/a", "healthy/a", "slow-0/b", "healthy/b")
			require.NoError(t, h.exp.start(context.Background(), componenttest.NewNopHost()))
			t.Cleanup(func() { shutdownRoutingExporter(t, h.exp, true) })

			attempts := 0
			for delivered := false; !delivered && attempts < maxAttempts; attempts++ {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				fakeSrv.beginAttempt(cancel)
				pushErr := h.push(ctx)
				cancel()
				require.Error(t, pushErr, "the slow tenants never succeed")
				require.False(t, consumererror.IsPermanent(pushErr))
				if attempts == 0 {
					assert.Equal(t, []string{"healthy/a", "healthy/b", "slow-0/a", "slow-0/b", "slow-1/a"}, h.records(),
						"the unsent partition must lead the retry, with relative and per-destination order kept")
				}
				fakeSrv.mu.Lock()
				delivered = len(fakeSrv.healthyRows) > 0
				fakeSrv.mu.Unlock()
			}

			fakeSrv.mu.Lock()
			lookups, slowAppends, rows := fakeSrv.healthyLookups, fakeSrv.slowAppends, fakeSrv.healthyRows
			fakeSrv.mu.Unlock()
			require.Len(t, rows, 2, "healthy tenant sent nothing in %d attempts (%d stream lookups, %d slow appends)",
				attempts, lookups, slowAppends)
			assert.Equal(t, 2, attempts, "healthy tenant must deliver on the first retry")
			assert.Equal(t, 1, lookups, "the stream opened late on attempt 1 must survive to attempt 2")
			rowEnc, err := protoenc.New(h.exp.schema)
			require.NoError(t, err)
			for i, want := range []string{"a", "b"} {
				row := decodeDynamicRow(t, rowEnc.Descriptor(), rows[i])
				assert.Contains(t, fmt.Sprint(row[h.rowField]), want, "within-destination order must be preserved")
			}
			assert.Equal(t, []string{"slow-0/a", "slow-0/b", "slow-1/a"}, h.records(),
				"only the slow tenants may remain")
		})
	}
}

// One failed attempt can leave a partition in every retry tier. The rebuilt
// payload must order them skipped, capacity wait, unsent, attempted, and keep
// each destination's records in order.
func TestDynamicRoutingRetryTierOrderAllSignals(t *testing.T) {
	retryable := func(err error, label string) bqi.AppendOutcome {
		return bqi.AppendOutcome{
			Err:     err,
			Verdict: bqi.Verdict{Class: bqi.Retryable, Owner: bqi.OwnerExporterHelper, Label: label},
		}
	}
	for _, signal := range []string{"traces", "logs", "metrics"} {
		t.Run(signal, func(t *testing.T) {
			cfg := validConfig()
			cfg.Endpoint.URL = "localhost:19050"
			cfg.Endpoint.Insecure = true
			cfg.Endpoint.WithoutAuthentication = true
			cfg.Routing = RoutingConfig{
				FromResourceAttribute: "tenant.id",
				// One worker, so partitions run in payload order.
				MaxDestinations: 1,
				IdleTTL:         10 * time.Minute,
			}
			for _, alias := range []string{"sent", "unsent", "capwait", "skipped"} {
				cfg.Routing.AllowedDestinations = append(cfg.Routing.AllowedDestinations,
					RoutingDestination{Alias: alias, Project: alias + "-proj", Dataset: "otel"})
			}
			require.NoError(t, cfg.Validate())

			h := newRoutedRetryHarness(t, signal, cfg,
				"sent/a", "unsent/a", "capwait/a", "skipped/a", "unsent/b", "sent/b", "skipped/b")
			enc, err := protoenc.New(h.exp.schema)
			require.NoError(t, err)
			h.exp.enc = enc
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			fr := newFakeSignalRouter()
			fr.onAppend = func(_ context.Context, dest bqi.DestinationKey, _ [][]byte) bqi.AppendOutcome {
				switch dest.Project {
				case "sent-proj":
					return retryable(status.Error(codes.Unavailable, "unavailable"), bqi.LabelUnavailable)
				case "unsent-proj":
					return retryable(fmt.Errorf("%w: %w", bqi.ErrAttemptEndedBeforeSend, context.Canceled), bqi.LabelCanceled)
				case "capwait-proj":
					// A capacity wait ends before anything is sent too, and
					// must still rank as a capacity wait.
					cancel()
					return retryable(fmt.Errorf("%w: %w: %w",
						bqi.ErrAttemptEndedBeforeSend, bqi.ErrRouterPoolCapacityWait, context.Canceled), bqi.LabelCanceled)
				default:
					t.Errorf("partition %s dispatched after the attempt ended", dest.Project)
					return bqi.AppendOutcome{}
				}
			}
			h.exp.router = fr
			h.exp.lifetimeCtx, h.exp.lifetimeCancel = context.WithCancel(context.Background())
			t.Cleanup(func() { shutdownRoutingExporter(t, h.exp, false) })

			require.Error(t, h.push(ctx))
			assert.Equal(t, []string{
				"skipped/a", "skipped/b", "capwait/a", "unsent/a", "unsent/b", "sent/a", "sent/b",
			}, h.records())
		})
	}
}

// A late partition whose attempt ends while its destination is still being
// prepared has sent nothing either, so it retries ahead of the partitions that
// did. A preparation that fails on its own account stays behind them.
func TestDynamicRoutingLatePrepareTimeoutRetriesAheadOfSentPartitions(t *testing.T) {
	origAdmin := newDestinationAdmin
	t.Cleanup(func() { newDestinationAdmin = origAdmin })

	for _, signal := range []string{"traces", "logs", "metrics"} {
		for _, tc := range []struct {
			name       string
			attemptEnd bool
			want       []string
		}{
			{name: "attempt_ends_during_prepare", attemptEnd: true, want: []string{"tenant-b-proj.otel_b/a", "tenant-a/a"}},
			{name: "prepare_fails_with_time_left", attemptEnd: false, want: []string{"tenant-a/a", "tenant-b-proj.otel_b/a"}},
		} {
			t.Run(signal+"/"+tc.name, func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				release := make(chan struct{})
				defer close(release)
				newDestinationAdmin = func(_ context.Context, project, dataset string, _ ...option.ClientOption) (destinationAdmin, error) {
					return &routingFakeAdmin{
						key: project + "." + dataset,
						onDatasetMetadata: func(prepCtx context.Context) (*bq.DatasetMetadata, error) {
							if tc.attemptEnd {
								cancel()
								// prepCtx.Done only breaks hangs if a regression stops honoring
								// caller context; keep falling through to the non-context 503
								// return so MarkEndedBeforeSend cannot mask that regression.
								select {
								case <-release:
								case <-prepCtx.Done():
								}
							}
							return nil, &googleapi.Error{Code: 503, Message: "backend temporarily unavailable"}
						},
						onTableMetadata: func(string) (*bq.TableMetadata, error) {
							return nil, &googleapi.Error{Code: 503, Message: "backend temporarily unavailable"}
						},
					}, nil
				}

				cfg := routingTestConfig(false, false)
				cfg.Routing.MaxDestinations = 1
				require.NoError(t, cfg.Validate())
				h := newRoutedRetryHarness(t, signal, cfg, "tenant-a/a", "tenant-b-proj.otel_b/a")
				enc, err := protoenc.New(h.exp.schema)
				require.NoError(t, err)
				h.exp.enc = enc
				destA := h.exp.routeTable["tenant-a"]
				h.exp.destReady = map[bqi.DestinationKey]bool{destA: true}
				fr := newFakeSignalRouter()
				fr.onAppend = func(context.Context, bqi.DestinationKey, [][]byte) bqi.AppendOutcome {
					return bqi.AppendOutcome{
						Err:     status.Error(codes.Unavailable, "unavailable"),
						Verdict: bqi.Verdict{Class: bqi.Retryable, Owner: bqi.OwnerExporterHelper, Label: bqi.LabelUnavailable},
					}
				}
				h.exp.router = fr
				h.exp.lifetimeCtx, h.exp.lifetimeCancel = context.WithCancel(context.Background())
				t.Cleanup(func() { shutdownRoutingExporter(t, h.exp, false) })

				pushErr := h.push(ctx)
				require.Error(t, pushErr)
				require.False(t, consumererror.IsPermanent(pushErr))
				require.Equal(t, 1, fr.batchCount(destA))
				assert.Equal(t, tc.want, h.records())
			})
		}
	}
}

// awaitContextEnd holds a fake's work until ctx ends and returns ctx's error. If
// the end of the attempt stops reaching ctx it gives up with another error, so
// the test fails instead of hanging. It takes no testing.T because the work may
// outlive the test.
func awaitContextEnd(ctx context.Context) error {
	watchdog := time.NewTimer(5 * time.Second)
	defer watchdog.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-watchdog.C:
		return errors.New("context still live long after the attempt's deadline")
	}
}

// A late partition can run out of time before it even has a client. The client is
// dialed under the router's own context, so the attempt's deadline reaches the
// constructor as a cancellation; the partition has still sent nothing and must
// retry ahead of the ones that did.
func TestDynamicRoutingClientCreationDeadlineRetriesAheadOfSentPartitions(t *testing.T) {
	const maxAttempts = 4
	origClient := newManagedWriterClient
	t.Cleanup(func() { newManagedWriterClient = origClient })

	for _, signal := range []string{"traces", "logs", "metrics"} {
		t.Run(signal, func(t *testing.T) {
			lis, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			fakeSrv := &lateStarterFakeServer{}
			grpcSrv := grpc.NewServer()
			storagepb.RegisterBigQueryWriteServer(grpcSrv, fakeSrv)
			served := make(chan struct{})
			go func() {
				defer close(served)
				_ = grpcSrv.Serve(lis)
			}()
			t.Cleanup(func() {
				grpcSrv.Stop()
				waitRoutingClosedNonFatal(t, served, routingTestWaitTimeout, "test gRPC server shutdown")
				_ = lis.Close()
			})

			// A client the healthy tenant asks for once the slow one has spent
			// the attempt's time cannot be ready before the deadline.
			var stoppedDials atomic.Int32
			newManagedWriterClient = func(
				ctx context.Context, project string, opts ...option.ClientOption,
			) (*managedwriter.Client, error) {
				fakeSrv.mu.Lock()
				late := fakeSrv.budgetSpent
				fakeSrv.mu.Unlock()
				if project == "healthy-proj" && late {
					stoppedDials.Add(1)
					return nil, awaitContextEnd(ctx)
				}
				return origClient(ctx, project, opts...)
			}

			cfg := validConfig()
			cfg.Endpoint.URL = lis.Addr().String()
			cfg.Endpoint.Insecure = true
			cfg.Endpoint.WithoutAuthentication = true
			cfg.Routing = RoutingConfig{
				FromResourceAttribute: "tenant.id",
				// One worker, so partitions run in payload order.
				MaxDestinations: 1,
				IdleTTL:         10 * time.Minute,
				AllowedDestinations: []RoutingDestination{
					{Alias: "slow", Project: "slow-proj", Dataset: "otel"},
					{Alias: "healthy", Project: "healthy-proj", Dataset: "otel"},
					{Alias: "cold", Project: "cold-proj", Dataset: "otel"},
				},
			}
			require.NoError(t, cfg.Validate())

			h := newRoutedRetryHarness(t, signal, cfg, "slow/a", "healthy/a", "cold/a", "healthy/b")
			require.NoError(t, h.exp.start(context.Background(), componenttest.NewNopHost()))
			t.Cleanup(func() { shutdownRoutingExporter(t, h.exp, true) })

			attempts, delivered := 0, 0
			for ; delivered == 0 && attempts < maxAttempts; attempts++ {
				ctx, cancel := context.WithTimeout(context.Background(), time.Second)
				fakeSrv.beginAttempt(cancel)
				pushErr := h.push(ctx)
				cancel()
				require.Error(t, pushErr, "the slow tenant never succeeds")
				require.False(t, consumererror.IsPermanent(pushErr))
				if attempts == 0 {
					assert.Equal(t, []string{"cold/a", "healthy/a", "healthy/b", "slow/a"}, h.records(),
						"want skipped, then unsent, then sent partitions, each in order")
				}
				fakeSrv.mu.Lock()
				delivered = len(fakeSrv.healthyRows)
				fakeSrv.mu.Unlock()
			}
			require.Equal(t, 2, delivered, "healthy tenant rows delivered in %d attempts (%d dials stopped by the deadline)",
				attempts, stoppedDials.Load())
			assert.Equal(t, 2, attempts, "healthy tenant must deliver on the first retry")
			assert.EqualValues(t, 1, stoppedDials.Load())
			assert.Equal(t, []string{"slow/a"}, h.records(), "only the slow tenant may remain")
		})
	}
}

// When every record of a partition is still uploading its payload as the
// deadline passes, no row was encoded and the writer never ran, so the partition
// is unsent. One that got any row out has had its turn and stays behind.
func TestDynamicRoutingOffloadDeadlineRetriesAheadOfSentPartitions(t *testing.T) {
	const maxAttempts = 4
	for _, signal := range []string{"traces", "logs"} {
		for _, tc := range []struct {
			name         string
			healthy      []string
			wantRetry    []string
			wantAttempts int
		}{
			{
				name:         "nothing_sent",
				healthy:      []string{"healthy/offload-a", "healthy/offload-b"},
				wantRetry:    []string{"cold/a", "healthy/offload-a", "healthy/offload-b", "slow/a"},
				wantAttempts: 2,
			},
			{
				name:      "some_rows_sent",
				healthy:   []string{"healthy/offload-a", "healthy/b"},
				wantRetry: []string{"cold/a", "slow/a", "healthy/offload-a"},
				// Behind the slow tenant once more, with nothing sent this
				// time, it goes first on the third attempt.
				wantAttempts: 3,
			},
		} {
			t.Run(signal+"/"+tc.name, func(t *testing.T) {
				cfg := validConfig()
				cfg.Endpoint.URL = "localhost:19050"
				cfg.Endpoint.Insecure = true
				cfg.Endpoint.WithoutAuthentication = true
				cfg.Offload.Enabled = true
				cfg.Offload.Bucket = "otel-offload-bucket"
				cfg.Offload.MinBytes = 1024
				cfg.Routing = RoutingConfig{
					FromResourceAttribute: "tenant.id",
					// One worker, so partitions run in payload order.
					MaxDestinations: 1,
					IdleTTL:         10 * time.Minute,
				}
				for _, alias := range []string{"slow", "healthy", "cold"} {
					cfg.Routing.AllowedDestinations = append(cfg.Routing.AllowedDestinations,
						RoutingDestination{Alias: alias, Project: alias + "-proj", Dataset: "otel"})
				}
				require.NoError(t, cfg.Validate())

				records := append([]string{"slow/a"}, tc.healthy...)
				h := newRoutedRetryHarness(t, signal, cfg, append(records, "cold/a")...)
				enc, err := protoenc.New(h.exp.schema)
				require.NoError(t, err)
				h.exp.enc = enc

				// The slow tenant spends the attempt's time, and an upload that
				// starts after that cannot finish before the deadline. An upload
				// has a deadline timer of its own, which can fire just before
				// the attempt's. It fails only once both have, or the next
				// partition could still start in between.
				var (
					budgetSpent atomic.Bool
					attemptCtx  atomic.Pointer[context.Context]
				)
				fr := newFakeSignalRouter()
				fr.onAppend = func(_ context.Context, dest bqi.DestinationKey, rows [][]byte) bqi.AppendOutcome {
					if dest.Project != "slow-proj" {
						return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
					}
					budgetSpent.Store(true)
					return bqi.AppendOutcome{
						Err:     status.Error(codes.Unavailable, "unavailable"),
						Verdict: bqi.Verdict{Class: bqi.Retryable, Owner: bqi.OwnerExporterHelper, Label: bqi.LabelUnavailable},
					}
				}
				h.exp.router = fr
				h.exp.offloader.SetStore(funcBlobStore{
					writeFn: func(ctx context.Context, _, _, _ string, _ []byte) (string, error) {
						if !budgetSpent.Load() {
							return "1", nil
						}
						attempt := *attemptCtx.Load()
						return "", errors.Join(awaitContextEnd(ctx), awaitContextEnd(attempt))
					},
				})
				h.exp.lifetimeCtx, h.exp.lifetimeCancel = context.WithCancel(context.Background())
				t.Cleanup(func() { shutdownRoutingExporter(t, h.exp, false) })

				healthy := h.exp.routeTable["healthy"]
				attempts := 0
				for ; fr.rowCount(healthy) < 2 && attempts < maxAttempts; attempts++ {
					budgetSpent.Store(false)
					ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
					attemptCtx.Store(&ctx)
					pushErr := h.push(ctx)
					cancel()
					require.Error(t, pushErr, "the slow tenant never succeeds")
					require.False(t, consumererror.IsPermanent(pushErr))
					if attempts == 0 {
						assert.Equal(t, tc.wantRetry, h.records())
					}
				}
				require.Equal(t, 2, fr.rowCount(healthy), "healthy tenant rows delivered in %d attempts", attempts)
				assert.Equal(t, tc.wantAttempts, attempts)
				assert.Equal(t, []string{"slow/a"}, h.records(), "only the slow tenant may remain")
			})
		}
	}
}

// An offload failure marks a batch unsent only when the end of the attempt cut
// an upload short and no row went to the writer.
func TestOffloadFailuresMarkAttemptEndedBeforeSend(t *testing.T) {
	expired, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	unavailable := errors.New("simulated GCS 503")

	for _, tc := range []struct {
		name     string
		ctx      context.Context
		encoded  [][]byte
		outcome  bqi.AppendOutcome
		failures []error
		want     bool
	}{
		{name: "deadline", ctx: expired, failures: []error{context.DeadlineExceeded}, want: true},
		{name: "deadline_reported_as_cancellation", ctx: expired, failures: []error{context.Canceled}, want: true},
		{name: "deadline_after_another_failure", ctx: expired, failures: []error{unavailable, context.DeadlineExceeded}, want: true},
		{name: "another_failure_only", ctx: expired, failures: []error{unavailable}},
		{name: "upload_timeout_with_time_left", ctx: context.Background(), failures: []error{context.DeadlineExceeded}},
		{
			name: "other_rows_acknowledged", ctx: expired, encoded: [][]byte{{1}},
			outcome: bqi.AppendOutcome{AcknowledgedRows: 1, AckedRanges: [][2]int{{0, 1}}}, failures: []error{context.DeadlineExceeded},
		},
		{
			name: "other_rows_sent_and_failed", ctx: expired, encoded: [][]byte{{1}},
			outcome: bqi.AppendOutcome{
				Err:     context.DeadlineExceeded,
				Verdict: bqi.Verdict{Class: bqi.Uncertain, Owner: bqi.OwnerExporterHelper, Label: bqi.LabelUncertainAck},
			},
			failures: []error{context.DeadlineExceeded},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), validConfig())
			require.NoError(t, err)
			app := &fakeAppender{outcome: tc.outcome}
			keptIndex := make([]int, len(tc.encoded))
			var failures []offloadFailure
			for i, ferr := range tc.failures {
				failures = append(failures, offloadFailure{index: len(tc.encoded) + i, err: ferr})
			}

			decision := exp.appendEncodedWith(tc.ctx, app, "p.d.t", "", tc.encoded, keptIndex, "op")
			decision, retry := exp.mergeOutcomeWithOffloadFailures(tc.ctx, "p.d.t", decision, failures, "op")
			require.Error(t, decision.err)
			assert.Len(t, retry, len(tc.failures))
			assert.Equal(t, tc.want, errors.Is(decision.err, bqi.ErrAttemptEndedBeforeSend), "err = %v", decision.err)
			assert.ErrorIs(t, decision.err, tc.failures[0], "the first failure must stay reachable")
		})
	}
}

// Router dials one client per stream slot, so each routed client must hold a
// single connection: sizing it to write.stream_pool_size would square the
// destination's connection count.
func TestRoutedWriterOptionsUseOneConnectionPerSlotClient(t *testing.T) {
	cfg := routingTestConfig(false, false)
	cfg.Write.StreamPoolSize = 3
	cfg.Write.ConnectionPoolSize = 8
	require.NoError(t, cfg.Validate())
	exp, err := newTracesExporter(componenttest.NewNopTelemetrySettings(), cfg)
	require.NoError(t, err)

	pool, ok := findGRPCConnectionPoolOption(exp.routedWriterOptions("", nil))
	require.True(t, ok, "routed clients must set WithGRPCConnectionPool")
	assert.Equal(t, 1, pool)
}
