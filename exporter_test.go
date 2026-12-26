// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	stdhttp "net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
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
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componentstatus"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/config/configopaque"
	"go.opentelemetry.io/collector/config/configoptional"
	"go.opentelemetry.io/collector/confmap"
	"go.opentelemetry.io/collector/consumer/consumererror"
	"go.opentelemetry.io/collector/exporter"
	"go.opentelemetry.io/collector/exporter/exporterhelper"
	"go.opentelemetry.io/collector/exporter/exportertest"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/pipeline"
	"go.opentelemetry.io/collector/receiver"
	"go.opentelemetry.io/collector/receiver/receivertest"
	"go.opentelemetry.io/collector/service"
	"go.opentelemetry.io/collector/service/pipelines"
	"go.opentelemetry.io/collector/service/telemetry"
	"go.opentelemetry.io/collector/service/telemetry/telemetrytest"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric/noop"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/oauth2"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/impersonate"
	"google.golang.org/api/option"
	"google.golang.org/api/option/internaloption"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"

	bqi "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/googlehttp"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/metadata"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/offload"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

const exporterTestWaitTimeout = 5 * time.Second

func exporterTestShutdown(exp interface{ shutdown(context.Context) error }) error {
	ctx, cancel := context.WithTimeout(context.Background(), exporterTestWaitTimeout)
	defer cancel()
	err := exp.shutdown(ctx)
	if ctx.Err() != nil {
		if err == nil {
			return ctx.Err()
		}
		if !errors.Is(err, ctx.Err()) {
			return errors.Join(err, ctx.Err())
		}
	}
	return err
}

func exporterTestShutdownChecked(t *testing.T, exp interface{ shutdown(context.Context) error }, requireNoErr bool) {
	t.Helper()
	shutCtx, cancel := context.WithTimeout(context.Background(), exporterTestWaitTimeout)
	defer cancel()
	err := exp.shutdown(shutCtx)
	if err == nil && shutCtx.Err() != nil {
		err = shutCtx.Err()
	}
	if requireNoErr {
		if shutCtx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("exporter shutdown timed out after %v: %v", exporterTestWaitTimeout, err)
		}
		if err != nil {
			t.Fatalf("exporter shutdown failed: %v", err)
		}
	} else if shutCtx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("exporter shutdown timed out after %v: %v", exporterTestWaitTimeout, err)
	}
}

func exporterTestShutdownStatusCleanup(t *testing.T, exp interface {
	shutdownStatus(context.Context, bool) error
}) {
	t.Helper()
	shutCtx, cancel := context.WithTimeout(context.Background(), exporterTestWaitTimeout)
	defer cancel()
	err := exp.shutdownStatus(shutCtx, false)
	if err == nil && shutCtx.Err() != nil {
		err = shutCtx.Err()
	}
	if shutCtx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("exporter shutdownStatus timed out after %v: %v", exporterTestWaitTimeout, err)
	}
}

func exporterTestComponentShutdownCleanup(t *testing.T, exp interface{ Shutdown(context.Context) error }) {
	t.Helper()
	shutCtx, cancel := context.WithTimeout(context.Background(), exporterTestWaitTimeout)
	defer cancel()
	err := exp.Shutdown(shutCtx)
	if err == nil && shutCtx.Err() != nil {
		err = shutCtx.Err()
	}
	if shutCtx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("exporter Shutdown timed out after %v: %v", exporterTestWaitTimeout, err)
	}
}

func exporterTestWaitClosed(t *testing.T, ch <-chan struct{}, timeout time.Duration, desc string) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case _, ok := <-ch:
		if ok {
			t.Fatalf("channel received unexpected value instead of closing while waiting for %s", desc)
		}
	case <-timer.C:
		t.Fatalf("timed out after %v waiting for %s", timeout, desc)
	}
}

func exporterTestWaitClosedNonFatal(t *testing.T, ch <-chan struct{}, timeout time.Duration, desc string) {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case _, ok := <-ch:
		if ok {
			t.Errorf("channel received unexpected value instead of closing while waiting for %s", desc)
		}
	case <-timer.C:
		t.Errorf("timed out after %v waiting for %s", timeout, desc)
	}
}

func exporterTestWaitRecv[T any](t *testing.T, ch <-chan T, timeout time.Duration, desc string) T {
	t.Helper()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case v, ok := <-ch:
		if !ok {
			t.Fatalf("channel closed without sending while waiting for %s", desc)
		}
		return v
	case <-timer.C:
		t.Fatalf("timed out after %v waiting for %s", timeout, desc)
		var zero T
		return zero
	}
}

func exporterTestWaitGroup(t *testing.T, wg *sync.WaitGroup, timeout time.Duration, desc string) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		wg.Wait()
	}()
	exporterTestWaitClosed(t, done, timeout, desc)
}

func exporterTestWaitCondition(t *testing.T, timeout, interval time.Duration, desc string, cond func() bool) {
	t.Helper()
	if cond() {
		return
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if cond() {
				return
			}
		case <-timer.C:
			if cond() {
				return
			}
			t.Fatalf("timed out after %v waiting for %s", timeout, desc)
		}
	}
}

type fakeAppender struct {
	outcome        bqi.AppendOutcome
	appendFn       func(context.Context, [][]byte) bqi.AppendOutcome
	closeContextFn func(context.Context) error
	closeErr       error
	gotRows        int
	appended       int
	closed         int
}

func (f *fakeAppender) Append(ctx context.Context, rows [][]byte) bqi.AppendOutcome {
	f.gotRows = len(rows)
	f.appended++
	if f.appendFn != nil {
		return f.appendFn(ctx, rows)
	}
	return f.outcome
}

func (f *fakeAppender) Close() error { f.closed++; return f.closeErr }

func (f *fakeAppender) CloseContext(ctx context.Context) error {
	f.closed++
	if f.closeContextFn != nil {
		return f.closeContextFn(ctx)
	}
	return f.closeErr
}

func newTestTraces(spans int) ptrace.Traces {
	td := ptrace.NewTraces()
	ss := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty()
	for i := 0; i < spans; i++ {
		s := ss.Spans().AppendEmpty()
		s.SetName(string(rune('a' + i)))
		s.SetTraceID(pcommon.TraceID{byte(i + 1)})
		s.SetSpanID(pcommon.SpanID{byte(i + 1)})
		s.SetStartTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		s.SetEndTimestamp(pcommon.Timestamp(1_700_000_001_000_000_000))
	}
	return td
}

func newTestTracesExporter(t *testing.T, out bqi.AppendOutcome) (*tracesExporter, *fakeAppender) {
	t.Helper()
	cfg := validConfig()
	tel, err := metadata.NewTelemetry(noop.NewMeterProvider())
	if err != nil {
		t.Fatal(err)
	}
	enc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	app := &fakeAppender{outcome: out}

	se := &signalExporter{
		cfg:    cfg,
		table:  cfg.Traces.Table,
		logger: zap.NewNop(),
		tel:    tel,
		writer: app,
		enc:    enc,
		schema: schema.SpansTableSchema(),
		opts:   transform.Options{Limits: cfg.Limits.toTransform()},
	}
	return &tracesExporter{se}, app
}

func TestPushTracesSuccess(t *testing.T) {
	e, app := newTestTracesExporter(t, bqi.AppendOutcome{AcknowledgedRows: 3})

	if err := e.pushTraceData(context.Background(), newTestTraces(3)); err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if app.gotRows != 3 {
		t.Fatalf("appended %d rows, want 3", app.gotRows)
	}
}

// FR6: when the service reports row errors, no rows in that request were
// appended. The invalid rows are dropped, and the valid ones that travelled
// with them must come back for re-sending.
func TestPushTracesReturnsValidSubsetOnRowErrors(t *testing.T) {
	e, _ := newTestTracesExporter(t, bqi.AppendOutcome{
		RowErrors: []bqi.RowError{{Index: 1, Code: "FIELDS_ERROR", Message: "bad field body"}},
	})

	err := e.pushTraceData(context.Background(), newTestTraces(3))
	if err == nil {
		t.Fatal("expected an error carrying the retryable subset")
	}

	var traceErr consumererror.Traces
	if !errors.As(err, &traceErr) {
		t.Fatalf("expected a consumererror.Traces, got %T: %v", err, err)
	}

	got := traceErr.Data()
	if got.SpanCount() != 2 {
		t.Fatalf("returned %d spans for retry, want the 2 valid ones", got.SpanCount())
	}

	// The rejected span must not be among them: it is permanently invalid, and
	// routing it back would have exporterhelper replay it forever.
	spans := got.ResourceSpans().At(0).ScopeSpans().At(0).Spans()
	for i := 0; i < spans.Len(); i++ {
		if spans.At(i).Name() == "b" {
			t.Fatal("the permanently rejected span was routed back for retry")
		}
	}
}

// A permanent transport failure must be marked permanent so exporterhelper
// drops it rather than retrying to the horizon.
func TestPushTracesPermanentError(t *testing.T) {
	e, _ := newTestTracesExporter(t, bqi.AppendOutcome{
		Verdict: bqi.Classify(status.Error(codes.PermissionDenied, "denied")),
		Err:     status.Error(codes.PermissionDenied, "denied"),
	})

	err := e.pushTraceData(context.Background(), newTestTraces(2))
	if err == nil {
		t.Fatal("expected an error")
	}
	if !consumererror.IsPermanent(err) {
		t.Fatalf("permission denied must be permanent, got %v", err)
	}
}

// A retryable transport failure returns the whole batch: nothing in it was
// acknowledged.
func TestPushTracesRetryableReturnsWholeBatch(t *testing.T) {
	e, _ := newTestTracesExporter(t, bqi.AppendOutcome{
		Verdict: bqi.Classify(status.Error(codes.Unavailable, "down")),
		Err:     status.Error(codes.Unavailable, "down"),
	})

	err := e.pushTraceData(context.Background(), newTestTraces(3))
	if consumererror.IsPermanent(err) {
		t.Fatal("a transient failure must not be permanent")
	}
	var traceErr consumererror.Traces
	if !errors.As(err, &traceErr) {
		t.Fatalf("expected a consumererror.Traces, got %T", err)
	}
	if traceErr.Data().SpanCount() != 3 {
		t.Fatalf("returned %d spans, want the whole batch of 3", traceErr.Data().SpanCount())
	}
}

func TestPushTracesMixedOutcomeRetriesOnlyNonRejectedRows(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })

	e, _ := newTestTracesExporter(t, bqi.AppendOutcome{
		AcknowledgedRows: 1,
		RowErrors:        []bqi.RowError{{Index: 1, Code: "FIELDS_ERROR", Message: "bad field body"}},
		Verdict:          bqi.Classify(status.Error(codes.Unavailable, "partial transport failure")),
		Err:              status.Error(codes.Unavailable, "partial transport failure"),
	})
	tel, err := metadata.NewTelemetry(provider)
	if err != nil {
		t.Fatal(err)
	}
	e.tel = tel

	err = e.pushTraceData(context.Background(), newTestTraces(3))
	var traceErr consumererror.Traces
	if !errors.As(err, &traceErr) {
		t.Fatalf("expected retryable trace subset, got %T: %v", err, err)
	}
	spans := traceErr.Data().ResourceSpans().At(0).ScopeSpans().At(0).Spans()
	if spans.Len() != 2 || spans.At(0).Name() != "a" || spans.At(1).Name() != "c" {
		t.Fatalf("retry subset = %v/%d, want only non-rejected spans a and c", spanNames(spans), spans.Len())
	}
	if got := metricInt64Sum(t, reader, "otelcol_exporter_bigquery_acknowledged_rows"); got != 1 {
		t.Fatalf("acknowledged metric = %d, want confirmed count 1", got)
	}
}

func TestPushTracesSplitBatchExcludesAckedSubRequestsFromRetry(t *testing.T) {
	e, _ := newTestTracesExporter(t, bqi.AppendOutcome{
		AcknowledgedRows: 2,
		AckedRanges:      [][2]int{{0, 2}},
		Verdict:          bqi.Classify(status.Error(codes.Unavailable, "second sub-request failed")),
		Err:              status.Error(codes.Unavailable, "second sub-request failed"),
	})

	err := e.pushTraceData(context.Background(), newTestTraces(4))
	var traceErr consumererror.Traces
	if !errors.As(err, &traceErr) {
		t.Fatalf("expected retryable trace subset, got %T: %v", err, err)
	}
	spans := traceErr.Data().ResourceSpans().At(0).ScopeSpans().At(0).Spans()
	if got := spanNames(spans); !equalStrings(got, []string{"c", "d"}) {
		t.Fatalf("retry subset = %v, want only unacknowledged spans [c d]", got)
	}
}

// A request refused for row errors appended none of its rows, so its valid
// rows still owe delivery. A permanent rejection of another request in the
// same batch must not drop them with it.
func TestPushTracesPermanentSiblingKeepsRowErrorSubset(t *testing.T) {
	e, _ := newTestTracesExporter(t, bqi.AppendOutcome{
		RowErrors: []bqi.RowError{{Index: 1, Code: "FIELDS_ERROR", Message: "bad field body"}},
		Verdict:   bqi.Classify(status.Error(codes.InvalidArgument, "request rejected")),
		Err:       status.Error(codes.InvalidArgument, "request rejected"),
	})

	err := e.pushTraceData(context.Background(), newTestTraces(3))
	if consumererror.IsPermanent(err) {
		t.Fatalf("batch with valid rows still owed was dropped as permanent: %v", err)
	}
	var traceErr consumererror.Traces
	if !errors.As(err, &traceErr) {
		t.Fatalf("expected a retryable trace subset, got %T: %v", err, err)
	}
	spans := traceErr.Data().ResourceSpans().At(0).ScopeSpans().At(0).Spans()
	if spans.Len() != 2 || spans.At(0).Name() != "a" || spans.At(1).Name() != "c" {
		t.Fatalf("retry subset = %v, want the rows that were not rejected: a and c", spanNames(spans))
	}
}

// Records dropped for breaching a structural limit are never handed back:
// they are permanently invalid, and the surviving records must still be sent.
func TestPushTracesDropsStructurallyInvalidRecords(t *testing.T) {
	e, app := newTestTracesExporter(t, bqi.AppendOutcome{AcknowledgedRows: 2})
	e.opts.Limits.MaxAttributeCount = 1

	td := newTestTraces(3)
	bad := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(1)
	for i := 0; i < 5; i++ {
		bad.Attributes().PutStr(string(rune('x'+i)), "v")
	}

	if err := e.pushTraceData(context.Background(), td); err != nil {
		t.Fatalf("surviving records should still be delivered, got %v", err)
	}
	if app.gotRows != 2 {
		t.Fatalf("appended %d rows, want the 2 that passed the limits", app.gotRows)
	}
}

// Spans that cannot fill the table's required columns (an empty trace ID, a
// missing end time) are dropped and counted before the append. Like limit
// breaches they are permanent, so they are never handed back for retry, and
// the spans around them must still be delivered.
func TestPushTracesDropsSpansViolatingTheContract(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })

	e, app := newTestTracesExporter(t, bqi.AppendOutcome{AcknowledgedRows: 2})
	tel, err := metadata.NewTelemetry(provider)
	if err != nil {
		t.Fatal(err)
	}
	e.tel = tel

	td := newTestTraces(4)
	spans := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans()
	spans.At(1).SetTraceID(pcommon.NewTraceIDEmpty())
	spans.At(2).SetEndTimestamp(0)

	if err := e.pushTraceData(context.Background(), td); err != nil {
		t.Fatalf("surviving spans should still be delivered, got %v", err)
	}
	if app.gotRows != 2 {
		t.Fatalf("appended %d rows, want the 2 spans that satisfy the contract", app.gotRows)
	}
	if got := metricInt64Sum(t, reader, "otelcol_exporter_bigquery_rejected_rows"); got != 2 {
		t.Fatalf("rejected metric = %d, want the 2 contract violations", got)
	}
}

// An empty batch must not reach the service at all.
func TestPushTracesEmptyBatch(t *testing.T) {
	e, app := newTestTracesExporter(t, bqi.AppendOutcome{})
	if err := e.pushTraceData(context.Background(), ptrace.NewTraces()); err != nil {
		t.Fatalf("empty batch should succeed, got %v", err)
	}
	if app.appended != 0 {
		t.Fatal("empty batch should not have produced an append")
	}
}

func newTestLogsExporter(t *testing.T, out bqi.AppendOutcome) (*logsExporter, *fakeAppender) {
	t.Helper()
	cfg := validConfig()
	tel, err := metadata.NewTelemetry(noop.NewMeterProvider())
	if err != nil {
		t.Fatal(err)
	}
	enc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	app := &fakeAppender{outcome: out}
	e := &logsExporter{&signalExporter{
		cfg: cfg, table: cfg.Logs.Table, logger: zap.NewNop(), tel: tel,
		writer: app, enc: enc, schema: schema.LogsTableSchema(),
		opts: transform.Options{Limits: cfg.Limits.toTransform()},
	}}
	return e, app
}

func TestPushLogs(t *testing.T) {
	e, app := newTestLogsExporter(t, bqi.AppendOutcome{AcknowledgedRows: 2})

	ld := plog.NewLogs()
	sl := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
	for _, body := range []string{"one", "two"} {
		lr := sl.LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		lr.Body().SetStr(body)
	}

	if err := e.pushLogData(context.Background(), ld); err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if app.gotRows != 2 {
		t.Fatalf("appended %d rows, want 2", app.gotRows)
	}
}

// Log records whose times do not fit the table's INT64 columns are dropped
// and counted before the append. Like limit breaches they are permanent, so
// they are never handed back for retry, and the records around them must
// still be delivered.
func TestPushLogsDropsRecordsViolatingTheContract(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })

	e, app := newTestLogsExporter(t, bqi.AppendOutcome{AcknowledgedRows: 2})
	tel, err := metadata.NewTelemetry(provider)
	if err != nil {
		t.Fatal(err)
	}
	e.tel = tel

	ld := plog.NewLogs()
	records := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords()
	for _, body := range []string{"a", "b", "c", "d"} {
		lr := records.AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		lr.Body().SetStr(body)
	}
	records.At(1).SetTimestamp(math.MaxInt64 + 1)
	records.At(2).SetObservedTimestamp(math.MaxUint64)

	if err := e.pushLogData(context.Background(), ld); err != nil {
		t.Fatalf("surviving records should still be delivered, got %v", err)
	}
	if app.gotRows != 2 {
		t.Fatalf("appended %d rows, want the 2 records that satisfy the contract", app.gotRows)
	}
	if got := metricInt64Sum(t, reader, "otelcol_exporter_bigquery_rejected_rows"); got != 2 {
		t.Fatalf("rejected metric = %d, want the 2 contract violations", got)
	}
}

// The log identity attributes are configured on the exporter and must reach
// the row builder, or log_name and insert_id would silently ignore them.
func TestNewSignalExporterWiresLogIdentityOptions(t *testing.T) {
	cfg := validConfig()
	cfg.Logs.LogNameAttribute = "log.file.name"
	cfg.Logs.InsertIDAttribute = "log.record.uid"

	e, err := newLogsExporter(component.TelemetrySettings{
		Logger:        zap.NewNop(),
		MeterProvider: noop.NewMeterProvider(),
	}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if e.opts.LogNameAttribute != "log.file.name" || e.opts.InsertIDAttribute != "log.record.uid" {
		t.Fatalf("log_name attribute = %q, insert_id attribute = %q, want the configured ones",
			e.opts.LogNameAttribute, e.opts.InsertIDAttribute)
	}
}

// Collector shutdown can be invoked again after a partial lifecycle failure.
// Resource ownership must be consumed exactly once rather than closing an
// already-closed stream a second time.
func TestSignalExporterShutdownIsIdempotent(t *testing.T) {
	app := &fakeAppender{}
	e := &signalExporter{writer: app}

	if err := exporterTestShutdown(e); err != nil {
		t.Fatalf("first shutdown failed: %v", err)
	}
	if err := exporterTestShutdown(e); err != nil {
		t.Fatalf("second shutdown failed: %v", err)
	}
	if app.closed != 1 {
		t.Fatalf("writer closed %d times, want exactly once", app.closed)
	}
}

// managedwriter retains its constructor context for background connection
// management. Even a partial Start failure must cancel the exporter-owned
// context instead of leaking that background lifetime.
func TestSignalExporterStartFailureCancelsOwnedLifetime(t *testing.T) {
	original := newManagedWriterClient
	originalAdmin := newDestinationAdmin
	t.Cleanup(func() {
		newManagedWriterClient = original
		newDestinationAdmin = originalAdmin
	})
	newDestinationAdmin = func(
		context.Context, string, string, ...option.ClientOption,
	) (destinationAdmin, error) {
		return &fakeDestinationAdmin{
			datasetMetadata: &bq.DatasetMetadata{},
			tableMetadata: &bq.TableMetadata{
				Schema: testsupport.MustBigQuerySchema(t, schema.SpansTableSchema()),
			},
		}, nil
	}

	wantErr := errors.New("client construction failed")
	var retained context.Context
	newManagedWriterClient = func(
		ctx context.Context, _ string, _ ...option.ClientOption,
	) (*managedwriter.Client, error) {
		retained = ctx
		return nil, wantErr
	}

	cfg := validConfig()
	e := newSignalExporter(
		component.TelemetrySettings{Logger: zap.NewNop()},
		cfg,
		cfg.Traces.Table,
		schema.SpansTableSchema(),
	)
	if err := e.start(context.Background(), nil); !errors.Is(err, wantErr) {
		t.Fatalf("start error = %v, want %v", err, wantErr)
	}
	if retained == nil {
		t.Fatal("managedwriter constructor did not receive a context")
	}
	select {
	case <-retained.Done():
	default:
		t.Fatal("partial Start failure left the managedwriter lifetime context live")
	}
}

func TestSignalExporterStartBoundsBlockingMetadata(t *testing.T) {
	originalAdmin := newDestinationAdmin
	originalWriter := newManagedWriterClient
	t.Cleanup(func() {
		newDestinationAdmin = originalAdmin
		newManagedWriterClient = originalWriter
	})
	admin := &fakeDestinationAdmin{blockDatasetRead: true}
	newDestinationAdmin = func(
		context.Context, string, string, ...option.ClientOption,
	) (destinationAdmin, error) {
		return admin, nil
	}
	newManagedWriterClient = func(
		context.Context, string, ...option.ClientOption,
	) (*managedwriter.Client, error) {
		t.Fatal("writer construction must not run after metadata startup times out")
		return nil, nil
	}

	cfg := validConfig()
	cfg.TimeoutSettings.Timeout = 20 * time.Millisecond
	e := newSignalExporter(component.TelemetrySettings{Logger: zap.NewNop()}, cfg, cfg.Traces.Table, schema.SpansTableSchema())
	started := time.Now()
	err := e.start(context.Background(), nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("start error = %v, want bounded metadata deadline", err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("blocking metadata startup returned after %v, want bounded return", elapsed)
	}
}

func TestSignalExporterStartSkipsMetadataForNoAuthLoopback(t *testing.T) {
	originalAdmin := newDestinationAdmin
	t.Cleanup(func() { newDestinationAdmin = originalAdmin })
	newDestinationAdmin = func(
		context.Context, string, string, ...option.ClientOption,
	) (destinationAdmin, error) {
		t.Fatal("no-auth loopback mode must not construct a metadata client")
		return nil, nil
	}
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filepath.Join(t.TempDir(), "missing-adc.json"))

	cfg := validConfig()
	cfg.Endpoint.URL = "localhost:19050"
	cfg.Endpoint.Insecure = true
	cfg.Endpoint.WithoutAuthentication = true
	e := newSignalExporter(component.TelemetrySettings{Logger: zap.NewNop()}, cfg, cfg.Traces.Table, schema.SpansTableSchema())
	if err := e.start(context.Background(), nil); err != nil {
		t.Fatalf("no-auth loopback startup must not require ADC or metadata: %v", err)
	}
	if err := exporterTestShutdown(e); err != nil {
		t.Fatalf("no-auth loopback shutdown failed: %v", err)
	}
}

func TestSignalExporterStartLogsAdminCloseFailureAfterSuccess(t *testing.T) {
	originalAdmin := newDestinationAdmin
	originalWriter := newManagedWriterClient
	t.Cleanup(func() {
		newDestinationAdmin = originalAdmin
		newManagedWriterClient = originalWriter
	})
	closeErr := errors.New("metadata close failed")
	admin := &fakeDestinationAdmin{
		datasetMetadata: &bq.DatasetMetadata{},
		tableMetadata: &bq.TableMetadata{
			Schema: testsupport.MustBigQuerySchema(t, schema.SpansTableSchema()),
		},
		closeErr: closeErr,
	}
	newDestinationAdmin = func(
		context.Context, string, string, ...option.ClientOption,
	) (destinationAdmin, error) {
		return admin, nil
	}
	newManagedWriterClient = func(
		context.Context, string, ...option.ClientOption,
	) (*managedwriter.Client, error) {
		return &managedwriter.Client{}, nil
	}
	core, logs := observer.New(zap.WarnLevel)
	cfg := validConfig()
	e := newSignalExporter(component.TelemetrySettings{Logger: zap.New(core)}, cfg, cfg.Traces.Table, schema.SpansTableSchema())

	if err := e.start(context.Background(), nil); err != nil {
		t.Fatalf("successful start must not fail because metadata client close failed: %v", err)
	}
	if logs.FilterMessage("closing BigQuery metadata client failed").Len() != 1 {
		t.Fatalf("close warning count = %d, want 1", logs.Len())
	}
	// The zero-value managedwriter client is a constructor test double and
	// cannot be closed. Release the remaining owned resources directly.
	e.client = nil
	exporterTestShutdownChecked(t, e, true)
}

func TestSignalExporterStartJoinsAdminCloseWithExistingFailure(t *testing.T) {
	originalAdmin := newDestinationAdmin
	originalWriter := newManagedWriterClient
	t.Cleanup(func() {
		newDestinationAdmin = originalAdmin
		newManagedWriterClient = originalWriter
	})
	closeErr := errors.New("metadata close failed")
	writerErr := errors.New("writer construction failed")
	newDestinationAdmin = func(
		context.Context, string, string, ...option.ClientOption,
	) (destinationAdmin, error) {
		return &fakeDestinationAdmin{
			datasetMetadata: &bq.DatasetMetadata{},
			tableMetadata: &bq.TableMetadata{
				Schema: testsupport.MustBigQuerySchema(t, schema.SpansTableSchema()),
			},
			closeErr: closeErr,
		}, nil
	}
	newManagedWriterClient = func(
		context.Context, string, ...option.ClientOption,
	) (*managedwriter.Client, error) {
		return nil, writerErr
	}

	cfg := validConfig()
	e := newSignalExporter(component.TelemetrySettings{Logger: zap.NewNop()}, cfg, cfg.Traces.Table, schema.SpansTableSchema())
	err := e.start(context.Background(), nil)
	if !errors.Is(err, writerErr) || !errors.Is(err, closeErr) {
		t.Fatalf("start error = %v, want both writer and metadata-close failures", err)
	}
}

// recordingEncoder records every row it is asked to encode, then encodes it
// with next.
type recordingEncoder struct {
	next rowEncoder
	rows []transform.Row
}

func (r *recordingEncoder) Encode(row transform.Row) ([]byte, error) {
	r.rows = append(r.rows, row)
	return r.next.Encode(row)
}

// faultyEncoder fails rows whose key column holds fail, and returns a row one
// byte over maxRowBytes for rows whose key column holds oversize. It encodes
// every other row with next.
type faultyEncoder struct {
	next        rowEncoder
	key         string
	fail        string
	oversize    string
	maxRowBytes int
}

func (f faultyEncoder) Encode(row transform.Row) ([]byte, error) {
	switch v := row[f.key]; {
	case f.fail != "" && v == f.fail:
		return nil, errors.New("cannot encode secret-value")
	case f.oversize != "" && v == f.oversize:
		return make([]byte, f.maxRowBytes+1), nil
	}
	return f.next.Encode(row)
}

// withQuarantine enables quarantine on e, recording each quarantine row before
// the real quarantine encoder serializes it, and returns the recorder and the
// quarantine stream.
func withQuarantine(t *testing.T, e *signalExporter, out bqi.AppendOutcome) (*recordingEncoder, *fakeAppender) {
	t.Helper()
	enc, err := protoenc.New(schema.QuarantineTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	rec := &recordingEncoder{next: enc}
	stream := &fakeAppender{outcome: out}
	e.cfg.Quarantine.Enabled = true
	e.quarantineEnc = rec
	e.quarantine = stream
	return rec, stream
}

// column returns one string column of rows, with "" where it is unset.
func column(rows []transform.Row, name string) []string {
	out := make([]string, 0, len(rows))
	for _, r := range rows {
		s, _ := r[name].(string)
		out = append(out, s)
	}
	return out
}

// logsMention reports whether any log entry carries needle in its message or
// fields.
func logsMention(logs *observer.ObservedLogs, needle string) bool {
	for _, entry := range logs.All() {
		if strings.Contains(entry.Message, needle) || strings.Contains(fmt.Sprint(entry.ContextMap()), needle) {
			return true
		}
	}
	return false
}

// With quarantine enabled, every span the push drops permanently reaches the
// quarantine table once, in batch order and with its error code: a contract
// violation, a row that cannot be serialized, a row over the size limit, and
// a row the service rejected. The push result and the rejected count are what
// they would be without quarantine, and no log carries the content that only
// the quarantine table may hold.
func TestPushTracesQuarantinesEveryDroppedSpan(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })

	e, app := newTestTracesExporter(t, bqi.AppendOutcome{
		RowErrors: []bqi.RowError{{Index: 1, Code: "FIELDS_ERROR", Message: "bad value secret-value"}},
	})
	tel, err := metadata.NewTelemetry(provider)
	if err != nil {
		t.Fatal(err)
	}
	e.tel = tel
	core, logs := observer.New(zap.DebugLevel)
	e.logger = zap.New(core)
	maxRow := e.cfg.Write.MaxRowBytes
	e.enc = faultyEncoder{next: e.enc, key: "name", fail: "b", oversize: "c", maxRowBytes: maxRow}
	e.opts.ExporterInstance = "collector-1"
	quarantined, stream := withQuarantine(t, e.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 4})

	td := newTestTraces(5)
	td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).SetTraceID(pcommon.NewTraceIDEmpty())

	err = e.pushTraceData(context.Background(), td)
	var traceErr consumererror.Traces
	if !errors.As(err, &traceErr) {
		t.Fatalf("expected the retryable subset, got %T: %v", err, err)
	}
	if got := spanNames(traceErr.Data().ResourceSpans().At(0).ScopeSpans().At(0).Spans()); !equalStrings(got, []string{"d"}) {
		t.Fatalf("retry subset = %v, want only d", got)
	}
	if app.gotRows != 2 {
		t.Fatalf("appended %d signal rows, want d and e", app.gotRows)
	}

	if stream.appended != 1 || stream.gotRows != 4 {
		t.Fatalf("quarantine appends = %d of %d rows, want one append of 4 rows", stream.appended, stream.gotRows)
	}
	wantCodes := []string{"INVALID_TRACE_ID", "SERIALIZATION", "OVERSIZE_ROW", "ROW_ERROR"}
	if got := column(quarantined.rows, "error_code"); !equalStrings(got, wantCodes) {
		t.Errorf("error codes = %v, want %v", got, wantCodes)
	}
	wantSpans := []string{
		pcommon.SpanID{1}.String(), pcommon.SpanID{2}.String(), pcommon.SpanID{3}.String(), pcommon.SpanID{5}.String(),
	}
	if got := column(quarantined.rows, "span_id"); !equalStrings(got, wantSpans) {
		t.Errorf("quarantined span IDs = %v, want those of a, b, c and e: %v", got, wantSpans)
	}
	messages := column(quarantined.rows, "error_message")
	for i, want := range []string{
		"invalid_id: trace_id",
		"serialization: cannot encode secret-value",
		fmt.Sprintf("row_bytes exceeds limit (%d > %d)", maxRow+1, maxRow),
		"row_error: FIELDS_ERROR: bad value secret-value",
	} {
		if i < len(messages) && messages[i] != want {
			t.Errorf("error_message[%d] = %q, want %q", i, messages[i], want)
		}
	}
	for i, r := range quarantined.rows {
		if r["signal"] != schema.SignalSpans || r["exporter_instance"] != "collector-1" {
			t.Errorf("row %d signal = %v, exporter_instance = %v, want %s and collector-1",
				i, r["signal"], r["exporter_instance"], schema.SignalSpans)
		}
	}
	if got := metricInt64Sum(t, reader, "otelcol_exporter_bigquery_rejected_rows"); got != 4 {
		t.Errorf("rejected metric = %d, want each of the 4 dropped spans counted once", got)
	}
	if logsMention(logs, "secret-value") {
		t.Error("a log carries telemetry content that only the quarantine table may hold")
	}
}

// Log records route the same way. The encode drops come after a contract
// violation, so their row positions must be mapped back to record positions.
func TestPushLogsQuarantinesEveryDroppedRecord(t *testing.T) {
	e, app := newTestLogsExporter(t, bqi.AppendOutcome{
		RowErrors: []bqi.RowError{{Index: 1, Code: "FIELDS_ERROR"}},
	})
	e.enc = faultyEncoder{
		next: e.enc, key: "severity_text", fail: "FAIL", oversize: "HUGE", maxRowBytes: e.cfg.Write.MaxRowBytes,
	}
	quarantined, stream := withQuarantine(t, e.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 4})

	ld := plog.NewLogs()
	records := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords()
	for i, severity := range []string{"INFO", "FAIL", "HUGE", "INFO", "INFO"} {
		lr := records.AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		lr.SetSeverityText(severity)
		lr.SetSpanID(pcommon.SpanID{byte(i + 1)})
	}
	records.At(0).SetTimestamp(math.MaxInt64 + 1)

	err := e.pushLogData(context.Background(), ld)
	var logsErr consumererror.Logs
	if !errors.As(err, &logsErr) {
		t.Fatalf("expected the retryable subset, got %T: %v", err, err)
	}
	retry := logsErr.Data()
	if retry.LogRecordCount() != 1 ||
		retry.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).SpanID() != (pcommon.SpanID{4}) {
		t.Fatalf("retry subset has %d records, want only the fourth", retry.LogRecordCount())
	}
	if app.gotRows != 2 {
		t.Fatalf("appended %d signal rows, want the fourth and fifth records", app.gotRows)
	}

	if stream.appended != 1 || stream.gotRows != 4 {
		t.Fatalf("quarantine appends = %d of %d rows, want one append of 4 rows", stream.appended, stream.gotRows)
	}
	wantCodes := []string{"TIMESTAMP_OVERFLOW", "SERIALIZATION", "OVERSIZE_ROW", "ROW_ERROR"}
	if got := column(quarantined.rows, "error_code"); !equalStrings(got, wantCodes) {
		t.Errorf("error codes = %v, want %v", got, wantCodes)
	}
	wantSpans := []string{
		pcommon.SpanID{1}.String(), pcommon.SpanID{2}.String(), pcommon.SpanID{3}.String(), pcommon.SpanID{5}.String(),
	}
	if got := column(quarantined.rows, "span_id"); !equalStrings(got, wantSpans) {
		t.Errorf("quarantined span IDs = %v, want records 1, 2, 3 and 5: %v", got, wantSpans)
	}
	if got := column(quarantined.rows, "error_message"); len(got) == 4 && got[3] != "row_error: FIELDS_ERROR" {
		t.Errorf("row error message = %q, want the bare code when the service sends no message", got[3])
	}
	for i, r := range quarantined.rows {
		if r["signal"] != schema.SignalLogs {
			t.Errorf("row %d signal = %v, want %s", i, r["signal"], schema.SignalLogs)
		}
	}
}

// Quarantine is best effort: a quarantine append that fails is logged once,
// without telemetry content, and the push result is unchanged.
func TestPushTracesQuarantineFailureLeavesResultUnchanged(t *testing.T) {
	unavailable := status.Error(codes.Unavailable, "down")
	for _, tc := range []struct {
		name      string
		outcome   bqi.AppendOutcome
		wantCode  string
		rowErrors int64
	}{
		{
			name:     "transport failure",
			outcome:  bqi.AppendOutcome{Verdict: bqi.Classify(unavailable), Err: unavailable},
			wantCode: bqi.Classify(unavailable).Label,
		},
		{
			name: "row errors",
			outcome: bqi.AppendOutcome{
				RowErrors: []bqi.RowError{{Index: 0, Code: "FIELDS_ERROR", Message: "bad value secret-value"}},
			},
			rowErrors: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, app := newTestTracesExporter(t, bqi.AppendOutcome{AcknowledgedRows: 1})
			core, logs := observer.New(zap.DebugLevel)
			e.logger = zap.New(core)
			_, stream := withQuarantine(t, e.signalExporter, tc.outcome)

			td := newTestTraces(2)
			bad := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(1)
			bad.SetEndTimestamp(0)
			bad.Attributes().PutStr("prompt", "secret-value")

			if err := e.pushTraceData(context.Background(), td); err != nil {
				t.Fatalf("a failed quarantine append changed the push result: %v", err)
			}
			if app.gotRows != 1 || stream.appended != 1 {
				t.Fatalf("signal rows = %d, quarantine appends = %d, want 1 and 1", app.gotRows, stream.appended)
			}
			warned := logs.FilterMessage("quarantine append failed; unacknowledged quarantine rows are dropped").All()
			if len(warned) != 1 {
				t.Fatalf("quarantine failure warnings = %d, want 1", len(warned))
			}
			fields := warned[0].ContextMap()
			if fields["destination"] != quarantineTableID || fields["rows"] != int64(1) || fields["row_errors"] != tc.rowErrors {
				t.Errorf("warning fields = %v, want the quarantine table, 1 row and %d row errors", fields, tc.rowErrors)
			}
			if got, _ := fields["error_code"].(string); got != tc.wantCode {
				t.Errorf("error_code = %q, want %q", got, tc.wantCode)
			}
			if logsMention(logs, "secret-value") {
				t.Error("a log carries telemetry content that only the quarantine table may hold")
			}
		})
	}
}

// Nothing reaches the quarantine table when quarantine is disabled, or when a
// push drops nothing.
func TestPushTracesQuarantinesOnlyDroppedSpansWhenEnabled(t *testing.T) {
	t.Run("disabled", func(t *testing.T) {
		e, app := newTestTracesExporter(t, bqi.AppendOutcome{AcknowledgedRows: 1})
		enc, err := protoenc.New(schema.QuarantineTableSchema())
		if err != nil {
			t.Fatal(err)
		}
		rec := &recordingEncoder{next: enc}
		e.quarantineEnc = rec

		td := newTestTraces(2)
		td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(1).SetEndTimestamp(0)
		if err := e.pushTraceData(context.Background(), td); err != nil {
			t.Fatal(err)
		}
		if app.gotRows != 1 || len(rec.rows) != 0 {
			t.Fatalf("signal rows = %d, quarantine rows built = %d, want 1 and none", app.gotRows, len(rec.rows))
		}
	})
	t.Run("nothing dropped", func(t *testing.T) {
		e, _ := newTestTracesExporter(t, bqi.AppendOutcome{AcknowledgedRows: 3})
		rec, stream := withQuarantine(t, e.signalExporter, bqi.AppendOutcome{})

		if err := e.pushTraceData(context.Background(), newTestTraces(3)); err != nil {
			t.Fatal(err)
		}
		if len(rec.rows) != 0 || stream.appended != 0 {
			t.Fatalf("quarantine rows built = %d, appends = %d, want none", len(rec.rows), stream.appended)
		}
	})
}

// A quarantine row that cannot be serialized, or is still over the row limit,
// is skipped and the rest are appended. When none is left nothing is appended.
func TestQuarantineRowsSkipsRowsItCannotEncode(t *testing.T) {
	for _, tc := range []struct {
		name     string
		spans    int
		wantRows int
	}{
		{name: "some left", spans: 4, wantRows: 1},
		{name: "none left", spans: 3, wantRows: 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, _ := newTestTracesExporter(t, bqi.AppendOutcome{AcknowledgedRows: 1})
			core, logs := observer.New(zap.DebugLevel)
			e.logger = zap.New(core)
			_, stream := withQuarantine(t, e.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 1})
			e.quarantineEnc = faultyEncoder{
				next: e.quarantineEnc, key: "error_code",
				fail: "INVALID_TRACE_ID", oversize: "INVALID_SPAN_ID", maxRowBytes: e.cfg.Write.MaxRowBytes,
			}

			td := newTestTraces(tc.spans)
			spans := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans()
			spans.At(0).SetTraceID(pcommon.NewTraceIDEmpty())
			spans.At(1).SetSpanID(pcommon.NewSpanIDEmpty())
			if tc.spans > 3 {
				spans.At(3).SetEndTimestamp(0)
			}

			if err := e.pushTraceData(context.Background(), td); err != nil {
				t.Fatal(err)
			}
			wantAppends := min(tc.wantRows, 1)
			if stream.appended != wantAppends || stream.gotRows != tc.wantRows {
				t.Fatalf("quarantine appends = %d of %d rows, want %d of %d", stream.appended, stream.gotRows, wantAppends, tc.wantRows)
			}
			for _, msg := range []string{"dropping quarantine row that failed serialization", "dropping oversized quarantine row"} {
				if got := logs.FilterMessage(msg).Len(); got != 1 {
					t.Errorf("%q logged %d times, want once", msg, got)
				}
			}
		})
	}
}

// Shutdown closes the quarantine stream exactly once and reports its close
// failure.
func TestSignalExporterShutdownClosesQuarantineStream(t *testing.T) {
	closeErr := errors.New("quarantine stream close failed")
	writer := &fakeAppender{}
	quarantine := &fakeAppender{closeErr: closeErr}
	e := &signalExporter{writer: writer, quarantine: quarantine}

	if err := exporterTestShutdown(e); !errors.Is(err, closeErr) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("first shutdown error = %v, want %v (without timeout)", err, closeErr)
	}
	if err := exporterTestShutdown(e); err != nil {
		t.Fatalf("second shutdown failed: %v", err)
	}
	if writer.closed != 1 || quarantine.closed != 1 {
		t.Fatalf("closed the writer %d and the quarantine stream %d times, want each exactly once",
			writer.closed, quarantine.closed)
	}
}

// With quarantine enabled, start opens a second stream for the quarantine
// table and names it in the startup log. Without it, no stream is opened.
func TestSignalExporterStartOpensQuarantineStreamOnlyWhenEnabled(t *testing.T) {
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filepath.Join(t.TempDir(), "missing-adc.json"))
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("enabled=%v", enabled), func(t *testing.T) {
			originalAdmin := newDestinationAdmin
			t.Cleanup(func() { newDestinationAdmin = originalAdmin })
			newDestinationAdmin = func(
				context.Context, string, string, ...option.ClientOption,
			) (destinationAdmin, error) {
				t.Error("no-auth loopback mode must not construct a metadata client")
				return nil, errors.New("unexpected metadata client")
			}

			cfg := validConfig()
			cfg.Endpoint.URL = "localhost:19050"
			cfg.Endpoint.Insecure = true
			cfg.Endpoint.WithoutAuthentication = true
			cfg.Quarantine.Enabled = enabled
			core, logs := observer.New(zap.InfoLevel)
			e := newSignalExporter(component.TelemetrySettings{Logger: zap.New(core)}, cfg, cfg.Traces.Table, schema.SpansTableSchema())

			if err := e.start(context.Background(), nil); err != nil {
				t.Fatalf("start failed: %v", err)
			}
			if opened := e.quarantine != nil && e.quarantineEnc != nil && e.quarantineClient != nil; opened != enabled {
				t.Errorf("quarantine stream opened = %v, want %v", opened, enabled)
			}
			if enabled && e.quarantineClient == e.client {
				t.Error("quarantine client must be distinct from the primary writer client")
			}
			started := logs.FilterMessage("BigQuery exporter started").All()
			if len(started) != 1 {
				t.Fatalf("startup logs = %d, want 1", len(started))
			}
			want := ""
			if enabled {
				want = quarantineTableID
			}
			if got, _ := started[0].ContextMap()["quarantine"].(string); got != want {
				t.Errorf("startup log quarantine = %q, want %q", got, want)
			}
			exporterTestShutdownChecked(t, e, true)
			if e.quarantine != nil || e.quarantineClient != nil {
				t.Error("shutdown kept the quarantine stream or client")
			}
		})
	}
}

// When a split batch acknowledges earlier sub-requests and every remaining row
// in a later sub-request is permanently rejected by the service, retryable is
// empty. Both traces and logs push paths must quarantine the rejected row once
// and return nil so exporterhelper does not replay the whole original batch.
func TestPushSplitBatchAllRemainingRowsRejectedCompletesWithoutRetry(t *testing.T) {
	for _, withTransportErr := range []bool{false, true} {
		t.Run(fmt.Sprintf("withTransportErr=%v", withTransportErr), func(t *testing.T) {
			outcome := bqi.AppendOutcome{
				AcknowledgedRows: 2,
				AckedRanges:      [][2]int{{0, 2}},
				RowErrors:        []bqi.RowError{{Index: 2, Code: "FIELDS_ERROR", Message: "bad row"}},
			}
			if withTransportErr {
				outcome.Verdict = bqi.Classify(status.Error(codes.InvalidArgument, "row rejected"))
				outcome.Err = status.Error(codes.InvalidArgument, "row rejected")
			}

			te, tApp := newTestTracesExporter(t, outcome)
			tQuarantined, tStream := withQuarantine(t, te.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 1})
			if err := te.pushTraceData(context.Background(), newTestTraces(3)); err != nil {
				t.Fatalf("pushTraceData returned %v, want nil when all non-acked rows are permanently rejected", err)
			}
			if tApp.appended != 1 || tStream.appended != 1 || len(tQuarantined.rows) != 1 {
				t.Fatalf("traces appends = %d, quarantine appends = %d (%d rows), want 1, 1, 1",
					tApp.appended, tStream.appended, len(tQuarantined.rows))
			}
			if got := tQuarantined.rows[0]["span_id"]; got != (pcommon.SpanID{3}).String() {
				t.Errorf("quarantined trace span_id = %v, want span 3", got)
			}

			le, lApp := newTestLogsExporter(t, outcome)
			lQuarantined, lStream := withQuarantine(t, le.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 1})
			ld := plog.NewLogs()
			records := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords()
			for i := range 3 {
				lr := records.AppendEmpty()
				lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
				lr.SetSpanID(pcommon.SpanID{byte(i + 1)})
			}
			if err := le.pushLogData(context.Background(), ld); err != nil {
				t.Fatalf("pushLogData returned %v, want nil when all non-acked rows are permanently rejected", err)
			}
			if lApp.appended != 1 || lStream.appended != 1 || len(lQuarantined.rows) != 1 {
				t.Fatalf("logs appends = %d, quarantine appends = %d (%d rows), want 1, 1, 1",
					lApp.appended, lStream.appended, len(lQuarantined.rows))
			}
			if got := lQuarantined.rows[0]["span_id"]; got != (pcommon.SpanID{3}).String() {
				t.Errorf("quarantined log span_id = %v, want record 3", got)
			}
		})
	}
}

// logsWithBodies builds one scope's log records, one per body, all else equal.
// Records with the same body are identical, so the nth of them takes
// intra_batch_ordinal n. A body of "invalid" also gets a time that does not fit
// the table's INT64 columns, so the transform stage drops that record.
func logsWithBodies(bodies ...string) plog.Logs {
	ld := plog.NewLogs()
	records := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords()
	for _, body := range bodies {
		lr := records.AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		lr.Body().SetStr(body)
		if body == "invalid" {
			lr.SetTimestamp(math.MaxInt64 + 1)
		}
	}
	return ld
}

// A log record's insert_id encodes how many identical records precede it in
// its batch, and a retry payload is fingerprinted from scratch. When a split
// batch has some sub-requests acknowledged and one failed, the payload handed
// back must still give every record it carries the identity it had in the
// original batch. If an acknowledged record were left out ahead of an identical
// retried one, the retried one would be sent under the acknowledged copy's
// insert_id, and the dedup view would collapse two distinct records into one.
func TestPushLogDataSplitBatchPreservesOrdinalForIdenticalRecordsAcrossSplit(t *testing.T) {
	unavailable := status.Error(codes.Unavailable, "later sub-request failed")
	// splitAfter acknowledges the given row ranges of the batch sent and fails
	// the rest of it.
	splitAfter := func(acked ...[2]int) bqi.AppendOutcome {
		out := bqi.AppendOutcome{
			AckedRanges: acked,
			Verdict:     bqi.Classify(unavailable),
			Err:         unavailable,
		}
		for _, r := range acked {
			out.AcknowledgedRows += r[1] - r[0]
		}
		return out
	}

	// Row positions are positions among the rows sent, which leave out any
	// record the transform stage dropped.
	tests := []struct {
		name   string
		bodies []string
		out    bqi.AppendOutcome
		// retry lists, by row position, the rows the payload must carry.
		retry []int
	}{
		{
			name:   "identical records split one and one",
			bodies: []string{"same", "same"},
			out:    splitAfter([2]int{0, 1}),
			retry:  []int{0, 1},
		},
		{
			name:   "identical records after a distinct one",
			bodies: []string{"other", "same", "same"},
			out:    splitAfter([2]int{0, 2}),
			retry:  []int{1, 2},
		},
		{
			name:   "identical records over three sub-requests",
			bodies: []string{"same", "same", "same"},
			out:    splitAfter([2]int{0, 1}, [2]int{1, 2}),
			retry:  []int{0, 1, 2},
		},
		{
			name:   "a record the transform stage dropped between identical records",
			bodies: []string{"same", "invalid", "same"},
			out:    splitAfter([2]int{0, 1}),
			retry:  []int{0, 1},
		},
		{
			name:   "distinct acknowledged records stay out of the retry",
			bodies: []string{"a", "b", "c"},
			out:    splitAfter([2]int{0, 2}),
			retry:  []int{2},
		},
		{
			name:   "nothing acknowledged",
			bodies: []string{"same", "same", "other"},
			out:    splitAfter(),
			retry:  []int{0, 1, 2},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e, _ := newTestLogsExporter(t, tc.out)
			e.opts.SynthesizeInsertID = true
			ld := logsWithBodies(tc.bodies...)

			sent, _ := transform.LogRows(ld, e.opts)
			seen := make(map[string]bool, len(sent))
			for _, id := range column(sent, "insert_id") {
				if seen[id] {
					t.Fatalf("setup: insert_id %q is shared by two rows of the batch", id)
				}
				seen[id] = true
			}

			err := e.pushLogData(context.Background(), ld)
			var logsErr consumererror.Logs
			if !errors.As(err, &logsErr) {
				t.Fatalf("expected a retryable consumererror.Logs, got %T: %v", err, err)
			}
			replay, rejects := transform.LogRows(logsErr.Data(), e.opts)
			if len(rejects) != 0 {
				t.Fatalf("the retry payload carries records the transform stage drops: %+v", rejects)
			}
			if len(replay) != len(tc.retry) {
				t.Fatalf("retry payload holds %d records, want %d: rows %v of those sent",
					len(replay), len(tc.retry), tc.retry)
			}
			for i, row := range tc.retry {
				if got, want := replay[i]["insert_id"], sent[row]["insert_id"]; got != want {
					t.Errorf("retry record %d has insert_id %v, want %v, the value of row %d in the original batch",
						i, got, want, row)
				}
			}
		})
	}
}

// A record the service rejected is dropped for good, even when it is identical
// to one that must be retried: returning it would have the service reject it,
// and exporterhelper replay it, over and over.
func TestPushLogDataSplitBatchDoesNotReturnServiceRejectedIdenticalRecord(t *testing.T) {
	unavailable := status.Error(codes.Unavailable, "last sub-request failed")
	e, _ := newTestLogsExporter(t, bqi.AppendOutcome{
		AcknowledgedRows: 1,
		AckedRanges:      [][2]int{{0, 1}},
		RowErrors:        []bqi.RowError{{Index: 1, Code: "FIELDS_ERROR", Message: "bad field body"}},
		Verdict:          bqi.Classify(unavailable),
		Err:              unavailable,
	})
	e.opts.SynthesizeInsertID = true

	err := e.pushLogData(context.Background(), logsWithBodies("same", "same", "same"))
	var logsErr consumererror.Logs
	if !errors.As(err, &logsErr) {
		t.Fatalf("expected a retryable consumererror.Logs, got %T: %v", err, err)
	}
	// The retried record comes back with its acknowledged predecessor, and the
	// rejected record in between stays out.
	if got := logsErr.Data().LogRecordCount(); got != 2 {
		t.Fatalf("retry payload holds %d records, want 2: the rejected record must not come back", got)
	}
}

// Quarantine rows are fitted to the configured row limit and labelled with
// the collector's own service.instance.id, when it has one.
func TestNewSignalExporterWiresQuarantineOptions(t *testing.T) {
	withID := pcommon.NewResource()
	withID.Attributes().PutStr("service.instance.id", "collector-7")
	withoutID := pcommon.NewResource()
	withoutID.Attributes().PutStr("service.name", "otelcol")
	for _, tc := range []struct {
		name     string
		resource pcommon.Resource
		want     string
	}{
		{"service.instance.id", withID, "collector-7"},
		{"no service.instance.id", withoutID, ""},
		{"no resource", pcommon.Resource{}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfig()
			cfg.Write.MaxRowBytes = 12345
			e, err := newTracesExporter(component.TelemetrySettings{
				Logger:        zap.NewNop(),
				MeterProvider: noop.NewMeterProvider(),
				Resource:      tc.resource,
			}, cfg)
			if err != nil {
				t.Fatal(err)
			}
			if e.opts.ExporterInstance != tc.want || e.opts.MaxRowBytes != 12345 {
				t.Fatalf("exporter instance = %q, max row bytes = %d, want %q and 12345",
					e.opts.ExporterInstance, e.opts.MaxRowBytes, tc.want)
			}
		})
	}
}

func spanNames(spans ptrace.SpanSlice) []string {
	names := make([]string, 0, spans.Len())
	for i := 0; i < spans.Len(); i++ {
		names = append(names, spans.At(i).Name())
	}
	return names
}

func metricInt64Sum(t *testing.T, reader *sdkmetric.ManualReader, name string) int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != name {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok {
				t.Fatalf("metric %s data = %T, want int64 sum", name, m.Data)
			}
			var total int64
			for _, point := range sum.DataPoints {
				total += point.Value
			}
			return total
		}
	}
	t.Fatalf("metric %s was not collected", name)
	return 0
}

func TestNewSignalExporterWiresOffloadAndQuarantinePIIOptions(t *testing.T) {
	cfg := validConfig()
	cfg.Offload.Enabled = true
	cfg.Offload.Bucket = "otel-offload-bucket"
	cfg.Quarantine.MetadataOnly = true
	cfg.Quarantine.MaxRawPayloadBytes = 4096

	e, err := newTracesExporter(component.TelemetrySettings{
		Logger:        zap.NewNop(),
		MeterProvider: noop.NewMeterProvider(),
	}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if e.opts.PayloadOffloader == nil || e.opts.QuarantinePayloadOffloader == nil {
		t.Fatal("expected PayloadOffloader and QuarantinePayloadOffloader to be wired when offload.enabled is set")
	}
	if !e.opts.QuarantineMetadataOnly || e.opts.MaxQuarantinePayloadBytes != 4096 {
		t.Fatalf("QuarantineMetadataOnly=%v MaxQuarantinePayloadBytes=%d, want true and 4096",
			e.opts.QuarantineMetadataOnly, e.opts.MaxQuarantinePayloadBytes)
	}
}

func TestPushTracesOffloadsOversizedPayloadEndToEnd(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

	cfg := validConfig()
	cfg.Offload.Enabled = true
	cfg.Offload.Bucket = "otel-offload-bucket"
	cfg.Offload.MinBytes = 256 * 1024
	cfg.Offload.MaxObjectBytes = 64 * 1024 * 1024

	e, err := newTracesExporter(component.TelemetrySettings{
		Logger:        zap.NewNop(),
		MeterProvider: mp,
	}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	memStore := offload.NewMemoryBlobStore()
	e.offloader.SetStore(memStore)

	enc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	rec := &recordingEncoder{next: enc}
	app := &fakeAppender{outcome: bqi.AppendOutcome{AcknowledgedRows: 1}}
	e.enc = rec
	e.writer = app

	td := newTestTraces(1)
	largePrompt := strings.Repeat("P", 512*1024)
	td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().PutStr("gen_ai.prompt", largePrompt)

	if err := e.pushTraceData(context.Background(), td); err != nil {
		t.Fatalf("pushTraceData failed on 512KiB prompt with offload enabled: %v", err)
	}
	if app.gotRows != 1 || len(rec.rows) != 1 {
		t.Fatalf("appended %d rows (encoded %d), want 1", app.gotRows, len(rec.rows))
	}
	if memStore.Count() != 1 {
		t.Fatalf("MemoryBlobStore count = %d, want 1 offloaded object", memStore.Count())
	}
	refs, ok := rec.rows[0]["object_refs"].([]transform.Row)
	if !ok || len(refs) != 1 {
		t.Fatalf("object_refs = %#v, want 1 entry", rec.rows[0]["object_refs"])
	}
	uri, _ := refs[0]["uri"].(string)
	if !strings.HasPrefix(uri, "gs://") {
		t.Errorf("object_refs[0].uri = %v, want gs:// URI", refs[0]["uri"])
	}
	details, _ := refs[0]["details"].(string)
	if !strings.Contains(details, `"gcs_metadata"`) {
		t.Errorf("object_refs[0].details = %v, want gcs_metadata", details)
	}
	if got := metricInt64Sum(t, reader, "otelcol_exporter_bigquery_offloaded_payloads"); got != 1 {
		t.Errorf("offloaded_payloads = %d, want 1", got)
	}
	if got := metricInt64Sum(t, reader, "otelcol_exporter_bigquery_offloaded_bytes"); got != int64(len(largePrompt)) {
		t.Errorf("offloaded_bytes = %d, want %d", got, len(largePrompt))
	}

	// Simulate an offload upload failure on an uncached payload and verify offload_errors increments.
	memStore.SetError(errors.New("gcs write error"))
	tdFail := newTestTraces(1)
	tdFail.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().PutStr("gen_ai.prompt", strings.Repeat("Q", 512*1024))
	_ = e.pushTraceData(context.Background(), tdFail)
	if got := metricInt64Sum(t, reader, "otelcol_exporter_bigquery_offload_errors"); got != 1 {
		t.Errorf("offload_errors = %d, want 1", got)
	}
}

func TestQuarantineAppendUsesBoundedDetachedContext(t *testing.T) {
	e, app := newTestTracesExporter(t, bqi.AppendOutcome{AcknowledgedRows: 1})
	e.cfg.Quarantine.Timeout = 30 * time.Millisecond

	var sawDeadline bool
	var sawParentCancelled bool
	_, stream := withQuarantine(t, e.signalExporter, bqi.AppendOutcome{})
	stream.appendFn = func(qCtx context.Context, _ [][]byte) bqi.AppendOutcome {
		_, sawDeadline = qCtx.Deadline()
		// Even if parent was already cancelled before quarantineRows, qCtx must
		// not inherit its immediate cancellation.
		sawParentCancelled = qCtx.Err() == context.Canceled
		<-qCtx.Done()
		return bqi.AppendOutcome{
			Verdict: bqi.Classify(qCtx.Err()),
			Err:     qCtx.Err(),
		}
	}

	parentCtx, parentCancel := context.WithCancel(context.Background())
	parentCancel() // Cancel caller context before quarantineRows runs; signal fakeAppender ignores ctx.

	td := newTestTraces(2)
	td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(1).SetEndTimestamp(0)

	start := time.Now()
	if err := e.pushTraceData(parentCtx, td); err != nil {
		t.Fatalf("quarantine timeout must not fail signal push: %v", err)
	}
	elapsed := time.Since(start)
	if app.gotRows != 1 {
		t.Fatalf("signal rows = %d, want 1", app.gotRows)
	}
	if !sawDeadline {
		t.Error("quarantine Append context had no deadline")
	}
	if sawParentCancelled {
		t.Error("quarantine Append context inherited caller cancellation instead of detaching via context.WithoutCancel")
	}
	if elapsed > time.Second {
		t.Errorf("blocking quarantine stream stalled pushTraceData for %v, want bounded ~30ms timeout", elapsed)
	}
}

type funcBlobStore struct {
	writeFn func(ctx context.Context, bucket, object, contentType string, data []byte) (string, error)
}

func (f funcBlobStore) WriteObject(ctx context.Context, bucket, object, contentType string, data []byte) (string, error) {
	return f.writeFn(ctx, bucket, object, contentType, data)
}

func TestPushTracesOffloadUploadFailureReturnsRetryableSpansWithoutQuarantining(t *testing.T) {
	t.Run("append succeeds for surviving spans", func(t *testing.T) {
		cfg := validConfig()
		cfg.Offload.Enabled = true
		cfg.Offload.Bucket = "otel-offload-bucket"
		cfg.Offload.MinBytes = 1024
		cfg.Offload.MaxObjectBytes = 64 * 1024 * 1024

		e, err := newTracesExporter(component.TelemetrySettings{
			Logger:        zap.NewNop(),
			MeterProvider: noop.NewMeterProvider(),
		}, cfg)
		if err != nil {
			t.Fatal(err)
		}
		uploadErr := errors.New("simulated GCS 503")
		e.offloader.SetStore(funcBlobStore{
			writeFn: func(_ context.Context, _, _, _ string, data []byte) (string, error) {
				if strings.HasPrefix(string(data), "FAIL") {
					return "", uploadErr
				}
				return "1", nil
			},
		})

		enc, err := protoenc.New(schema.SpansTableSchema())
		if err != nil {
			t.Fatal(err)
		}
		app := &fakeAppender{outcome: bqi.AppendOutcome{AcknowledgedRows: 2}}
		e.enc = enc
		e.writer = app
		quarantined, qStream := withQuarantine(t, e.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 1})

		// Span 0 ("a"): normal
		// Span 1 ("b"): 2KiB attribute whose offload upload fails -> must be retryable, NOT quarantined
		// Span 2 ("c"): permanently invalid (EndTimestamp=0) -> must be quarantined, NOT retried
		// Span 3 ("d"): normal
		td := newTestTraces(4)
		spans := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans()
		spans.At(1).Attributes().PutStr("gen_ai.prompt", "FAIL"+strings.Repeat("x", 2048))
		spans.At(2).SetEndTimestamp(0)

		pushErr := e.pushTraceData(context.Background(), td)
		if pushErr == nil {
			t.Fatal("expected retryable error for span whose offload upload failed")
		}
		if consumererror.IsPermanent(pushErr) {
			t.Fatalf("offload upload failure must be retryable, got permanent: %v", pushErr)
		}
		var traceErr consumererror.Traces
		if !errors.As(pushErr, &traceErr) {
			t.Fatalf("expected consumererror.Traces, got %T: %v", pushErr, pushErr)
		}
		got := traceErr.Data().ResourceSpans().At(0).ScopeSpans().At(0).Spans()
		if !equalStrings(spanNames(got), []string{"b"}) {
			t.Fatalf("retryable spans = %v, want [b]", spanNames(got))
		}
		if app.gotRows != 2 {
			t.Fatalf("appended signal rows = %d, want 2 (spans a and d)", app.gotRows)
		}
		if qStream.gotRows != 1 || len(quarantined.rows) != 1 {
			t.Fatalf("quarantined rows = %d, want 1 (only span c)", len(quarantined.rows))
		}
		if quarantined.rows[0]["span_id"] != (pcommon.SpanID{3}).String() {
			t.Errorf("quarantined span_id = %v, want span c (%s)", quarantined.rows[0]["span_id"], (pcommon.SpanID{3}).String())
		}
	})

	t.Run("row error index mapping accounts for skipped offload failures", func(t *testing.T) {
		cfg := validConfig()
		cfg.Offload.Enabled = true
		cfg.Offload.Bucket = "otel-offload-bucket"
		cfg.Offload.MinBytes = 1024
		cfg.Offload.MaxObjectBytes = 64 * 1024 * 1024

		e, err := newTracesExporter(component.TelemetrySettings{
			Logger:        zap.NewNop(),
			MeterProvider: noop.NewMeterProvider(),
		}, cfg)
		if err != nil {
			t.Fatal(err)
		}
		e.offloader.SetStore(funcBlobStore{
			writeFn: func(_ context.Context, _, _, _ string, _ []byte) (string, error) {
				return "", errors.New("simulated GCS 503")
			},
		})

		enc, err := protoenc.New(schema.SpansTableSchema())
		if err != nil {
			t.Fatal(err)
		}
		// Encoded rows sent to BigQuery are [span "a" (idx 0), span "d" (idx 3)].
		// RowError at Index 1 refers to encoded row 1 -> original span "d" (idx 3).
		app := &fakeAppender{outcome: bqi.AppendOutcome{
			RowErrors: []bqi.RowError{{Index: 1, Code: "FIELDS_ERROR", Message: "bad row"}},
		}}
		e.enc = enc
		e.writer = app
		quarantined, _ := withQuarantine(t, e.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 2})

		td := newTestTraces(4)
		spans := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans()
		spans.At(1).Attributes().PutStr("gen_ai.prompt", strings.Repeat("x", 2048)) // idx 1: offload fails
		spans.At(2).SetEndTimestamp(0)                                              // idx 2: pre-offload rejected

		pushErr := e.pushTraceData(context.Background(), td)
		if pushErr == nil || consumererror.IsPermanent(pushErr) {
			t.Fatalf("expected retryable error, got %v", pushErr)
		}
		var traceErr consumererror.Traces
		if !errors.As(pushErr, &traceErr) {
			t.Fatalf("expected consumererror.Traces, got %T: %v", pushErr, pushErr)
		}
		// Span "a" (idx 0, valid row in failed Append) and span "b" (idx 1, offload failed) must be retried.
		got := traceErr.Data().ResourceSpans().At(0).ScopeSpans().At(0).Spans()
		if !equalStrings(spanNames(got), []string{"a", "b"}) {
			t.Fatalf("retryable spans = %v, want [a b]", spanNames(got))
		}
		// Span "c" (idx 2) and span "d" (idx 3) must be quarantined.
		wantQuarantinedSpans := []string{pcommon.SpanID{3}.String(), pcommon.SpanID{4}.String()}
		if gotSpans := column(quarantined.rows, "span_id"); !equalStrings(gotSpans, wantQuarantinedSpans) {
			t.Fatalf("quarantined span_ids = %v, want %v", gotSpans, wantQuarantinedSpans)
		}
	})
}

func TestPushLogsOffloadUploadFailureReturnsRetryableLogsWithoutQuarantining(t *testing.T) {
	cfg := validConfig()
	cfg.Offload.Enabled = true
	cfg.Offload.Bucket = "otel-offload-bucket"
	cfg.Offload.MinBytes = 1024
	cfg.Offload.MaxObjectBytes = 64 * 1024 * 1024

	e, err := newLogsExporter(component.TelemetrySettings{
		Logger:        zap.NewNop(),
		MeterProvider: noop.NewMeterProvider(),
	}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.offloader.SetStore(funcBlobStore{
		writeFn: func(_ context.Context, _, _, _ string, _ []byte) (string, error) {
			return "", errors.New("simulated GCS 503")
		},
	})

	enc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	app := &fakeAppender{outcome: bqi.AppendOutcome{AcknowledgedRows: 1}}
	e.enc = enc
	e.writer = app
	quarantined, qStream := withQuarantine(t, e.signalExporter, bqi.AppendOutcome{})

	ld := plog.NewLogs()
	sl := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
	lr0 := sl.LogRecords().AppendEmpty()
	lr0.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	lr0.Body().SetStr(strings.Repeat("L", 2048)) // offload upload fails
	lr1 := sl.LogRecords().AppendEmpty()
	lr1.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	lr1.Body().SetStr("small-surviving-log")

	pushErr := e.pushLogData(context.Background(), ld)
	if pushErr == nil || consumererror.IsPermanent(pushErr) {
		t.Fatalf("expected retryable consumererror.Logs, got %v", pushErr)
	}
	var logErr consumererror.Logs
	if !errors.As(pushErr, &logErr) {
		t.Fatalf("expected consumererror.Logs, got %T: %v", pushErr, pushErr)
	}
	if logErr.Data().LogRecordCount() != 1 {
		t.Fatalf("retryable log count = %d, want 1", logErr.Data().LogRecordCount())
	}
	if app.gotRows != 1 {
		t.Fatalf("appended log rows = %d, want 1", app.gotRows)
	}
	if qStream.appended != 0 || len(quarantined.rows) != 0 {
		t.Fatalf("quarantine appends = %d (rows = %d), want 0", qStream.appended, len(quarantined.rows))
	}
}

func TestQuarantineOffloadAndAppendShareSingleTimeoutBudget(t *testing.T) {
	cfg := validConfig()
	cfg.Quarantine.Enabled = true
	cfg.Quarantine.Timeout = 60 * time.Millisecond
	cfg.Offload.Enabled = true
	cfg.Offload.Bucket = "otel-offload-bucket"
	cfg.Offload.MinBytes = 512
	cfg.Offload.MaxObjectBytes = 64 * 1024 * 1024
	cfg.Offload.Timeout = 5 * time.Second

	e, err := newTracesExporter(component.TelemetrySettings{
		Logger:        zap.NewNop(),
		MeterProvider: noop.NewMeterProvider(),
	}, cfg)
	if err != nil {
		t.Fatal(err)
	}

	var uploadBudget time.Duration
	e.offloader.SetStore(funcBlobStore{
		writeFn: func(ctx context.Context, _, _, _ string, _ []byte) (string, error) {
			if dl, ok := ctx.Deadline(); ok {
				uploadBudget = time.Until(dl)
			}
			timer := time.NewTimer(25 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-timer.C:
				return "1", nil
			case <-ctx.Done():
				return "", ctx.Err()
			}
		},
	})

	enc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	e.enc = enc
	e.writer = &fakeAppender{outcome: bqi.AppendOutcome{AcknowledgedRows: 1}}

	var appendBudget time.Duration
	_, qStream := withQuarantine(t, e.signalExporter, bqi.AppendOutcome{})
	qStream.appendFn = func(qCtx context.Context, _ [][]byte) bqi.AppendOutcome {
		if dl, ok := qCtx.Deadline(); ok {
			appendBudget = time.Until(dl)
		}
		<-qCtx.Done()
		return bqi.AppendOutcome{Verdict: bqi.Classify(qCtx.Err()), Err: qCtx.Err()}
	}

	td := newTestTraces(2)
	bad := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(1)
	bad.SetEndTimestamp(0)
	bad.Attributes().PutStr("large", strings.Repeat("Q", 1024))

	start := time.Now()
	if err := e.pushTraceData(context.Background(), td); err != nil {
		t.Fatalf("pushTraceData failed: %v", err)
	}
	elapsed := time.Since(start)

	if uploadBudget <= 0 || uploadBudget > 70*time.Millisecond {
		t.Errorf("quarantine upload context remaining budget = %v, want bounded by ~60ms quarantine.timeout (not 5s offload.timeout)", uploadBudget)
	}
	if appendBudget <= 0 || appendBudget >= uploadBudget {
		t.Errorf("quarantine append remaining budget = %v, want < uploadBudget (%v) under shared deadline", appendBudget, uploadBudget)
	}
	if elapsed > 300*time.Millisecond {
		t.Errorf("quarantine upload + append took %v, want bounded by single ~60ms quarantine.timeout", elapsed)
	}
}

func TestPushTracesMetadataOnlyQuarantineStripsRowErrorMessageDetail(t *testing.T) {
	e, _ := newTestTracesExporter(t, bqi.AppendOutcome{
		RowErrors: []bqi.RowError{{Index: 0, Code: "FIELDS_ERROR", Message: "invalid value secret-pii-token"}},
	})
	e.opts.QuarantineMetadataOnly = true
	quarantined, _ := withQuarantine(t, e.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 1})

	_ = e.pushTraceData(context.Background(), newTestTraces(1))
	if len(quarantined.rows) != 1 {
		t.Fatalf("quarantined rows = %d, want 1", len(quarantined.rows))
	}
	gotMsg, _ := quarantined.rows[0]["error_message"].(string)
	if gotMsg != "row_error" {
		t.Errorf("metadata_only error_message = %q, want %q", gotMsg, "row_error")
	}
	if strings.Contains(gotMsg, "secret-pii-token") {
		t.Errorf("metadata_only error_message leaked raw service detail: %q", gotMsg)
	}
}

func TestPushTracesDeduplicatesRepeatedContentAddressedUploadsInPush(t *testing.T) {
	cfg := validConfig()
	cfg.Offload.Enabled = true
	cfg.Offload.Bucket = "otel-offload-bucket"
	cfg.Offload.MinBytes = 256 * 1024
	cfg.Offload.MaxObjectBytes = 64 * 1024 * 1024
	cfg.Offload.MaxConcurrency = 8

	e, err := newTracesExporter(component.TelemetrySettings{
		Logger:        zap.NewNop(),
		MeterProvider: noop.NewMeterProvider(),
	}, cfg)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	writesByKey := make(map[string]int)
	e.offloader.SetStore(funcBlobStore{
		writeFn: func(_ context.Context, bucket, object, _ string, _ []byte) (string, error) {
			key := bucket + "/" + object
			mu.Lock()
			writesByKey[key]++
			count := writesByKey[key]
			mu.Unlock()
			if count > 1 {
				return "", fmt.Errorf("duplicate WriteObject call #%d for key %q within a single push", count, key)
			}
			return "gen-1", nil
		},
	})

	enc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	rec := &recordingEncoder{next: enc}
	app := &fakeAppender{outcome: bqi.AppendOutcome{AcknowledgedRows: 3}}
	e.enc = rec
	e.writer = app

	sharedPayload := strings.Repeat("S", 300*1024)
	td := newTestTraces(3)
	spans := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans()
	for i := 0; i < spans.Len(); i++ {
		spans.At(i).Attributes().PutStr("gen_ai.prompt", sharedPayload)
	}

	if err := e.pushTraceData(context.Background(), td); err != nil {
		t.Fatalf("pushTraceData failed on 3 spans sharing identical 300KiB value: %v", err)
	}
	if app.gotRows != 3 || len(rec.rows) != 3 {
		t.Fatalf("appended %d rows (encoded %d), want 3", app.gotRows, len(rec.rows))
	}
	mu.Lock()
	totalWrites := len(writesByKey)
	mu.Unlock()
	if totalWrites != 1 {
		t.Fatalf("unique keys written = %d, want 1", totalWrites)
	}
}

func TestPushTracesConcurrentOffloadWithinAttemptBudget(t *testing.T) {
	for _, tc := range []struct {
		name  string
		spans int
		attrs int
	}{
		{name: "10_spans_1_attr_each", spans: 10, attrs: 1},
		{name: "1_span_10_attrs", spans: 1, attrs: 10},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfig()
			cfg.Offload.Enabled = true
			cfg.Offload.Bucket = "otel-offload-bucket"
			cfg.Offload.MinBytes = 1024
			cfg.Offload.MaxObjectBytes = 64 * 1024 * 1024
			cfg.Offload.MaxConcurrency = 8

			e, err := newTracesExporter(component.TelemetrySettings{
				Logger:        zap.NewNop(),
				MeterProvider: noop.NewMeterProvider(),
			}, cfg)
			if err != nil {
				t.Fatal(err)
			}

			var inFlight atomic.Int32
			var maxInFlight atomic.Int32
			e.offloader.SetStore(funcBlobStore{
				writeFn: func(ctx context.Context, _, _, _ string, _ []byte) (string, error) {
					cur := inFlight.Add(1)
					for {
						prev := maxInFlight.Load()
						if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
							break
						}
					}
					defer inFlight.Add(-1)
					timer := time.NewTimer(20 * time.Millisecond)
					defer timer.Stop()
					select {
					case <-timer.C:
						return "1", nil
					case <-ctx.Done():
						return "", ctx.Err()
					}
				},
			})

			enc, err := protoenc.New(schema.SpansTableSchema())
			if err != nil {
				t.Fatal(err)
			}
			app := &fakeAppender{outcome: bqi.AppendOutcome{AcknowledgedRows: tc.spans}}
			e.enc = enc
			e.writer = app

			td := newTestTraces(tc.spans)
			spans := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans()
			for i := 0; i < tc.spans; i++ {
				for j := 0; j < tc.attrs; j++ {
					val := fmt.Sprintf("span-%d-attr-%d-%s", i, j, strings.Repeat("Z", 1500))
					spans.At(i).Attributes().PutStr(fmt.Sprintf("blob_%d", j), val)
				}
			}

			// 10 distinct 20ms uploads would take 200ms sequentially and exceed the
			// 110ms context deadline; with MaxConcurrency=8 they finish in 2 waves (~40ms).
			ctx, cancel := context.WithTimeout(context.Background(), 110*time.Millisecond)
			defer cancel()

			start := time.Now()
			if err := e.pushTraceData(ctx, td); err != nil {
				t.Fatalf("pushTraceData timed out or failed (%v); sequential uploads would take ~200ms", err)
			}
			elapsed := time.Since(start)
			if elapsed >= 110*time.Millisecond {
				t.Errorf("pushTraceData took %v, want < 110ms", elapsed)
			}
			if gotMax := maxInFlight.Load(); gotMax <= 1 || gotMax > 8 {
				t.Errorf("max concurrent WriteObject calls = %d, want in (1, 8]", gotMax)
			}
		})
	}
}

func TestPushLogsPreservesOrdinalPeersWhenOffloadFailsOnce(t *testing.T) {
	cfg := validConfig()
	cfg.Offload.Enabled = true
	cfg.Offload.Bucket = "otel-offload-bucket"
	cfg.Offload.MinBytes = 1024
	cfg.Offload.MaxObjectBytes = 64 * 1024 * 1024
	cfg.Offload.MaxConcurrency = 1

	e, err := newLogsExporter(component.TelemetrySettings{
		Logger:        zap.NewNop(),
		MeterProvider: noop.NewMeterProvider(),
	}, cfg)
	if err != nil {
		t.Fatal(err)
	}

	var uploadCount atomic.Int32
	e.offloader.SetStore(funcBlobStore{
		writeFn: func(_ context.Context, _, _, _ string, _ []byte) (string, error) {
			if uploadCount.Add(1) == 1 {
				return "", errors.New("simulated transient upload failure on 1st record")
			}
			return "1", nil
		},
	})

	enc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	app := &fakeAppender{outcome: bqi.AppendOutcome{AcknowledgedRows: 1}}
	e.enc = enc
	e.writer = app

	ld := plog.NewLogs()
	sl := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
	lr0 := sl.LogRecords().AppendEmpty()
	lr0.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	lr0.Body().SetStr(strings.Repeat("IDENTICAL_LOG_PAYLOAD", 100))
	lr1 := sl.LogRecords().AppendEmpty()
	lr1.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	lr1.Body().SetStr(strings.Repeat("IDENTICAL_LOG_PAYLOAD", 100))

	pushErr := e.pushLogData(context.Background(), ld)
	if pushErr == nil || consumererror.IsPermanent(pushErr) {
		t.Fatalf("expected retryable consumererror.Logs, got %v", pushErr)
	}
	var logErr consumererror.Logs
	if !errors.As(pushErr, &logErr) {
		t.Fatalf("expected consumererror.Logs, got %T: %v", pushErr, pushErr)
	}
	// Because lr0 and lr1 are identical logs and lr1 was accepted with ordinal 0,
	// the retry payload MUST preserve ordinal peers and include BOTH logs (not just lr0),
	// preventing insert_id collision in BigQuery dedup view.
	if got := logErr.Data().LogRecordCount(); got != 2 {
		t.Fatalf("retryable log count = %d, want 2 (ordinal peers preserved)", got)
	}
}

func TestQuarantineStopsProcessingOnceBudgetIsExhausted(t *testing.T) {
	cfg := validConfig()
	cfg.Quarantine.Enabled = true
	cfg.Quarantine.Timeout = 250 * time.Millisecond
	cfg.Offload.Enabled = true
	cfg.Offload.Bucket = "otel-offload-bucket"
	cfg.Offload.MinBytes = 512
	cfg.Offload.MaxObjectBytes = 64 * 1024 * 1024

	e, err := newTracesExporter(component.TelemetrySettings{
		Logger:        zap.NewNop(),
		MeterProvider: noop.NewMeterProvider(),
	}, cfg)
	if err != nil {
		t.Fatal(err)
	}

	var callbackCalls atomic.Int32
	e.offloader.SetStore(funcBlobStore{
		writeFn: func(ctx context.Context, _, _, _ string, _ []byte) (string, error) {
			callbackCalls.Add(1)
			// Block strictly until the quarantine budget ctx expires so wave 1
			// cancels cleanly without starting a second wave.
			<-ctx.Done()
			return "", ctx.Err()
		},
	})

	enc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	e.enc = enc
	e.writer = &fakeAppender{outcome: bqi.AppendOutcome{AcknowledgedRows: 1}}
	_, qStream := withQuarantine(t, e.signalExporter, bqi.AppendOutcome{})

	// 32 rejected records with offload-eligible payloads (2 KiB >= MinBytes 512).
	const count = 32
	td := newTestTraces(count)
	spans := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans()
	for i := 0; i < count; i++ {
		spans.At(i).SetEndTimestamp(0) // rejection reason
		spans.At(i).Attributes().PutStr("large", strings.Repeat("X", 2048))
	}

	start := time.Now()
	_ = e.pushTraceData(context.Background(), td)
	elapsed := time.Since(start)

	// Eligible quarantine payloads run through the MaxConcurrency offload worker
	// pool, so at most one initial wave starts before the 250ms deadline expires
	// and the remaining records are skipped rather than uploading all 32.
	maxCalls := int32(cfg.Offload.MaxConcurrency)
	if calls := callbackCalls.Load(); calls < 1 || calls > maxCalls {
		t.Errorf("quarantine payload offload callback called %d times, want in [1, %d] after deadline expiry", calls, maxCalls)
	}
	if elapsed > 2*time.Second {
		t.Errorf("pushTraceData delayed by %v, want <= 2s (bounded by 250ms quarantine budget)", elapsed)
	}
	if qStream.appended != 0 {
		t.Errorf("quarantine appends = %d, want 0 after deadline expiry", qStream.appended)
	}
}

// A record whose payload upload fails is withheld from the rows sent and does
// not take an intra_batch_ordinal, so an identical record behind it is written
// under the ordinal, and the insert_id, the withheld one would have had. The
// retries must still leave every record with an insert_id of its own: across
// the first attempt and its retries, the distinct insert_ids written must be
// those a run without upload failures writes. Otherwise the dedup view
// collapses identical records into one.
func TestPushLogsOffloadRetryKeepsDistinctInsertIDs(t *testing.T) {
	payload := func(s string) string { return strings.Repeat(s, 2048) }
	tests := []struct {
		name        string
		bodies      []string
		concurrency int
		// fail reports whether the nth upload, counted from 1, fails.
		fail func(n int) bool
	}{
		{
			name:        "two identical records, the first upload fails once",
			bodies:      []string{payload("A"), payload("A")},
			concurrency: 1,
			fail:        func(n int) bool { return n == 1 },
		},
		{
			name:        "three identical records, the second upload fails once",
			bodies:      []string{payload("A"), payload("A"), payload("A")},
			concurrency: 1,
			fail:        func(n int) bool { return n == 2 },
		},
		{
			name:        "identical records among distinct ones, two uploads fail",
			bodies:      []string{payload("B"), payload("A"), payload("A"), payload("C"), payload("A")},
			concurrency: 1,
			fail:        func(n int) bool { return n == 2 || n == 5 },
		},
		{
			name:        "concurrent uploads, the first fails",
			bodies:      []string{payload("A"), payload("A")},
			concurrency: 8,
			fail:        func(n int) bool { return n == 1 },
		},
		{
			name:        "inline identical records around a failed upload",
			bodies:      []string{"x", "x", payload("Z"), "x"},
			concurrency: 1,
			fail:        func(n int) bool { return n == 1 },
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			want := insertIDsWrittenUntilDelivered(t, tc.concurrency, func(int) bool { return false }, logsWithBodies(tc.bodies...))
			if len(want) != len(tc.bodies) {
				t.Fatalf("setup: a run without upload failures wrote %d distinct insert_ids, want %d", len(want), len(tc.bodies))
			}
			got := insertIDsWrittenUntilDelivered(t, tc.concurrency, tc.fail, logsWithBodies(tc.bodies...))
			if !slices.Equal(got, want) {
				t.Fatalf("distinct insert_ids written = %d %v, want the %d of a run without upload failures %v",
					len(got), got, len(want), want)
			}
		})
	}
}

// insertIDsWrittenUntilDelivered pushes ld through a logs exporter whose
// payload uploads fail as fail says, pushes each retry payload it returns
// until a push succeeds, and returns the sorted distinct insert_ids of every
// row appended along the way. The writer acknowledges every row it is given.
func insertIDsWrittenUntilDelivered(t *testing.T, concurrency int, fail func(n int) bool, ld plog.Logs) []string {
	t.Helper()
	cfg := validConfig()
	cfg.Offload.Enabled = true
	cfg.Offload.Bucket = "otel-offload-bucket"
	cfg.Offload.MinBytes = 1024
	cfg.Offload.MaxObjectBytes = 64 * 1024 * 1024
	cfg.Offload.MaxConcurrency = concurrency
	e, err := newLogsExporter(component.TelemetrySettings{
		Logger:        zap.NewNop(),
		MeterProvider: noop.NewMeterProvider(),
	}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	var uploads atomic.Int32
	e.offloader.SetStore(funcBlobStore{
		writeFn: func(_ context.Context, _, _, _ string, _ []byte) (string, error) {
			if fail(int(uploads.Add(1))) {
				return "", errors.New("simulated transient upload failure")
			}
			return "1", nil
		},
	})
	enc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	rec := &recordingEncoder{next: enc}
	e.enc = rec
	e.writer = &fakeAppender{appendFn: func(_ context.Context, rows [][]byte) bqi.AppendOutcome {
		return bqi.AppendOutcome{AcknowledgedRows: len(rows), AckedRanges: [][2]int{{0, len(rows)}}}
	}}

	payload := ld
	for range 10 {
		err := e.pushLogData(context.Background(), payload)
		if err == nil {
			ids := column(rec.rows, "insert_id")
			slices.Sort(ids)
			return slices.Compact(ids)
		}
		var logsErr consumererror.Logs
		if !errors.As(err, &logsErr) {
			t.Fatalf("expected a retryable consumererror.Logs, got %T: %v", err, err)
		}
		payload = logsErr.Data()
	}
	t.Fatal("the batch was not delivered within 10 pushes")
	return nil
}

func newTestMetrics(points int) pmetric.Metrics {
	md := pmetric.NewMetrics()
	sm := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty()
	m := sm.Metrics().AppendEmpty()
	m.SetName("gen_ai.client.token.usage")
	g := m.SetEmptyGauge()
	for i := 0; i < points; i++ {
		dp := g.DataPoints().AppendEmpty()
		dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000 + uint64(i)*1_000_000_000))
		dp.SetIntValue(int64(i + 1))
	}
	return md
}

func newTestMetricsExporter(t *testing.T, out bqi.AppendOutcome) (*metricsExporter, *fakeAppender) {
	t.Helper()
	cfg := validConfig()
	tel, err := metadata.NewTelemetry(noop.NewMeterProvider())
	if err != nil {
		t.Fatal(err)
	}
	enc, err := protoenc.New(schema.MetricsTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	app := &fakeAppender{outcome: out}

	se := &signalExporter{
		cfg:    cfg,
		table:  cfg.Metrics.Table,
		logger: zap.NewNop(),
		tel:    tel,
		writer: app,
		enc:    enc,
		schema: schema.MetricsTableSchema(),
		opts:   transform.Options{Limits: cfg.Limits.toTransform()},
	}
	return &metricsExporter{se}, app
}

func TestPushMetricsSuccess(t *testing.T) {
	e, app := newTestMetricsExporter(t, bqi.AppendOutcome{AcknowledgedRows: 3})

	if err := e.pushMetricsData(context.Background(), newTestMetrics(3)); err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if app.gotRows != 3 {
		t.Fatalf("appended %d rows, want 3", app.gotRows)
	}
}

func TestPushMetricsReturnsValidSubsetOnRowErrors(t *testing.T) {
	e, _ := newTestMetricsExporter(t, bqi.AppendOutcome{
		RowErrors: []bqi.RowError{{Index: 1, Code: "FIELDS_ERROR", Message: "bad field metric_name"}},
	})

	err := e.pushMetricsData(context.Background(), newTestMetrics(3))
	if err == nil || consumererror.IsPermanent(err) {
		t.Fatalf("error = %v, want retryable subset error", err)
	}
	var mdErr consumererror.Metrics
	if !errors.As(err, &mdErr) {
		t.Fatalf("error %T does not carry pmetric.Metrics", err)
	}
	dps := mdErr.Data().ResourceMetrics().At(0).ScopeMetrics().At(0).Metrics().At(0).Gauge().DataPoints()
	if dps.Len() != 2 || dps.At(0).IntValue() != 1 || dps.At(1).IntValue() != 3 {
		t.Fatalf("retry subset len=%d, want 2 points with values [1, 3]", dps.Len())
	}
}

func TestPushMetricsQuarantinesEveryDroppedDataPoint(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
	tel, err := metadata.NewTelemetry(mp)
	if err != nil {
		t.Fatal(err)
	}
	e, _ := newTestMetricsExporter(t, bqi.AppendOutcome{
		AcknowledgedRows: 1,
		RowErrors:        []bqi.RowError{{Index: 1, Code: "FIELDS_ERROR", Message: "bad metric row"}},
	})
	e.tel = tel
	e.cfg.Limits.MaxAttributeCount = 1
	e.opts.Limits = e.cfg.Limits.toTransform()
	_, stream := withQuarantine(t, e.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 2})

	md := newTestMetrics(3)
	dps := md.ResourceMetrics().At(0).ScopeMetrics().At(0).Metrics().At(0).Gauge().DataPoints()
	dps.At(0).Attributes().PutStr("a", "1")
	dps.At(0).Attributes().PutStr("b", "2") // exceeds MaxAttributeCount=1

	err = e.pushMetricsData(context.Background(), md)
	if err == nil || consumererror.IsPermanent(err) {
		t.Fatalf("pushMetricsData error = %v, want retryable subset error for surviving point", err)
	}
	if stream.gotRows != 2 {
		t.Fatalf("quarantined %d rows, want 2 (1 limit breach + 1 row rejection)", stream.gotRows)
	}
	if got := metricInt64Sum(t, reader, "otelcol_exporter_bigquery_quarantined_rows"); got != 2 {
		t.Errorf("quarantined_rows = %d, want 2", got)
	}
	if got := metricInt64Sum(t, reader, "otelcol_exporter_bigquery_append_bytes"); got <= 0 {
		t.Errorf("append_bytes = %d, want > 0", got)
	}
}

type fakeStatusHost struct {
	events []*componentstatus.Event
}

func (f *fakeStatusHost) GetExtensions() map[component.ID]component.Component { return nil }

func (f *fakeStatusHost) Report(ev *componentstatus.Event) {
	f.events = append(f.events, ev)
}

func TestComponentStatusReportedAcrossLifecycleAndAppend(t *testing.T) {
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filepath.Join(t.TempDir(), "missing-adc.json"))
	originalAdmin := newDestinationAdmin
	t.Cleanup(func() { newDestinationAdmin = originalAdmin })
	newDestinationAdmin = func(
		context.Context, string, string, ...option.ClientOption,
	) (destinationAdmin, error) {
		return &fakeDestinationAdmin{datasetMetadata: &bq.DatasetMetadata{}, tableMetadata: &bq.TableMetadata{Schema: testsupport.MustBigQuerySchema(t, schema.SpansTableSchema())}}, nil
	}

	cfg := validConfig()
	cfg.Endpoint.URL = "localhost:19050"
	cfg.Endpoint.Insecure = true
	cfg.Endpoint.WithoutAuthentication = true
	e := newSignalExporter(componentTelemetryForTest(), cfg, cfg.Traces.Table, schema.SpansTableSchema())
	host := &fakeStatusHost{}

	if err := e.start(context.Background(), host); err != nil {
		t.Fatalf("start failed: %v", err)
	}
	// Replace writer with fakeAppender to test appendEncoded status transitions.
	_ = e.writer.Close()
	tempErr := status.Error(codes.Unavailable, "temp")
	app := &fakeAppender{outcome: bqi.AppendOutcome{Verdict: bqi.Classify(tempErr), Err: tempErr}}
	e.writer = app

	_ = e.appendEncoded(context.Background(), [][]byte{[]byte("row")}, []int{0}, "op-1")
	app.outcome = bqi.AppendOutcome{AcknowledgedRows: 1}
	_ = e.appendEncoded(context.Background(), [][]byte{[]byte("row")}, []int{0}, "op-2")
	permErr := status.Error(codes.PermissionDenied, "denied")
	app.outcome = bqi.AppendOutcome{Verdict: bqi.Classify(permErr), Err: permErr}
	_ = e.appendEncoded(context.Background(), [][]byte{[]byte("row")}, []int{0}, "op-3")

	exporterTestShutdownChecked(t, e, true)

	var gotStatuses []componentstatus.Status
	for _, ev := range host.events {
		gotStatuses = append(gotStatuses, ev.Status())
	}
	wantStatuses := []componentstatus.Status{
		componentstatus.StatusStarting,
		componentstatus.StatusOK,
		componentstatus.StatusRecoverableError,
		componentstatus.StatusOK,
		componentstatus.StatusPermanentError,
		componentstatus.StatusStopping,
		componentstatus.StatusStopped,
	}
	if len(gotStatuses) != len(wantStatuses) {
		t.Fatalf("reported statuses = %v, want %v", gotStatuses, wantStatuses)
	}
	for i := range wantStatuses {
		if gotStatuses[i] != wantStatuses[i] {
			t.Errorf("status[%d] = %v, want %v", i, gotStatuses[i], wantStatuses[i])
		}
	}
}

// The quarantine self-telemetry exists to expose dead-letter loss, so a
// quarantine append that only partly succeeds must count each row by its own
// fate: quarantined when its sub-request was acknowledged and the service did
// not reject it, failed otherwise. A real writer reports AckedRanges alongside
// AcknowledgedRows, and rows outside the acknowledged ranges were not written
// even though another sub-request was.
func TestQuarantineTelemetryCountsEachRowOfAPartiallyFailedAppend(t *testing.T) {
	unavailable := status.Error(codes.Unavailable, "later quarantine sub-request failed")
	rejected := status.Error(codes.InvalidArgument, "quarantine row rejected")
	tests := []struct {
		name                   string
		out                    bqi.AppendOutcome
		quarantined, failedRow int64
	}{
		{
			name: "first sub-request acknowledged, the second failed",
			out: bqi.AppendOutcome{
				AcknowledgedRows: 2, AckedRanges: [][2]int{{0, 2}},
				Verdict: bqi.Classify(unavailable), Err: unavailable,
			},
			quarantined: 2, failedRow: 1,
		},
		{
			name: "a row error fails the sub-request it travelled in",
			out: bqi.AppendOutcome{
				AcknowledgedRows: 1, AckedRanges: [][2]int{{0, 1}},
				RowErrors: []bqi.RowError{{Index: 2, Code: "FIELDS_ERROR", Message: "bad quarantine row"}},
				Verdict:   bqi.Classify(rejected), Err: rejected,
			},
			quarantined: 1, failedRow: 2,
		},
		{
			name:        "every sub-request acknowledged",
			out:         bqi.AppendOutcome{AcknowledgedRows: 3, AckedRanges: [][2]int{{0, 2}, {2, 3}}},
			quarantined: 3, failedRow: 0,
		},
		{
			name:        "nothing acknowledged",
			out:         bqi.AppendOutcome{Verdict: bqi.Classify(unavailable), Err: unavailable},
			quarantined: 0, failedRow: 3,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
			tel, err := metadata.NewTelemetry(mp)
			if err != nil {
				t.Fatal(err)
			}
			e, app := newTestTracesExporter(t, bqi.AppendOutcome{})
			e.tel = tel
			_, stream := withQuarantine(t, e.signalExporter, tc.out)

			// Three spans without an end time: the transform stage rejects all
			// three, so the signal table receives nothing and the quarantine
			// append carries three rows.
			td := newTestTraces(3)
			spans := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans()
			for i := range spans.Len() {
				spans.At(i).SetEndTimestamp(0)
			}
			if err := e.pushTraceData(context.Background(), td); err != nil {
				t.Fatalf("pushTraceData returned %v, want nil: every span was rejected", err)
			}
			if app.appended != 0 || stream.gotRows != 3 {
				t.Fatalf("signal appends = %d, quarantine rows = %d, want 0 and 3", app.appended, stream.gotRows)
			}
			if got := metricInt64SumOrZero(t, reader, "otelcol_exporter_bigquery_quarantined_rows"); got != tc.quarantined {
				t.Errorf("quarantined_rows = %d, want %d", got, tc.quarantined)
			}
			if got := metricInt64SumOrZero(t, reader, "otelcol_exporter_bigquery_quarantine_failed_rows"); got != tc.failedRow {
				t.Errorf("quarantine_failed_rows = %d, want %d", got, tc.failedRow)
			}
		})
	}
}

// metricInt64SumOrZero is metricInt64Sum for a counter that may never have
// been incremented, and so never collected.
func metricInt64SumOrZero(t *testing.T, reader *sdkmetric.ManualReader, name string) int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == name {
				return metricInt64Sum(t, reader, name)
			}
		}
	}
	return 0
}

func metricInt64ByReasonForSignal(
	t *testing.T, reader *sdkmetric.ManualReader, name, wantSignal string,
) map[string]int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &rm); err != nil {
		t.Fatal(err)
	}
	out := make(map[string]int64)
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != name {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok {
				t.Fatalf("%s is %T, want Sum[int64]", name, m.Data)
			}
			for _, dp := range sum.DataPoints {
				sig, hasSig := dp.Attributes.Value(attribute.Key(metadata.AttrSignal))
				if !hasSig || sig.AsString() != wantSignal {
					continue
				}
				reason, _ := dp.Attributes.Value(attribute.Key(metadata.AttrReason))
				out[reason.AsString()] += dp.Value
			}
		}
	}
	return out
}

func metricInt64ByAttr(t *testing.T, reader *sdkmetric.ManualReader, name, attrKey string) map[string]int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	out := make(map[string]int64)
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != name {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok {
				t.Fatalf("metric %s data = %T, want int64 sum", name, m.Data)
			}
			for _, point := range sum.DataPoints {
				for _, kv := range point.Attributes.ToSlice() {
					if string(kv.Key) == attrKey {
						out[kv.Value.AsString()] += point.Value
					}
				}
			}
		}
	}
	return out
}

// metricFloat64Gauge returns the single data point of a float64 gauge.
func metricFloat64Gauge(t *testing.T, reader *sdkmetric.ManualReader, name string) float64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != name {
				continue
			}
			gauge, ok := m.Data.(metricdata.Gauge[float64])
			if !ok {
				t.Fatalf("metric %s data = %T, want float64 gauge", name, m.Data)
			}
			if len(gauge.DataPoints) != 1 {
				t.Fatalf("metric %s has %d data points, want 1", name, len(gauge.DataPoints))
			}
			return gauge.DataPoints[0].Value
		}
	}
	t.Fatalf("metric %s was not recorded", name)
	return 0
}

// slowQuarantineStore is a payload store whose every upload outlasts the
// quarantine budget until ctx is canceled, counting the uploads it was asked for.
func slowQuarantineStore(calls *atomic.Int32) funcBlobStore {
	return funcBlobStore{
		writeFn: func(ctx context.Context, _, _, _ string, _ []byte) (string, error) {
			calls.Add(1)
			timer := time.NewTimer(250 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-timer.C:
				return "1", nil
			case <-ctx.Done():
				return "", ctx.Err()
			}
		},
	}
}

// Metric points dropped for quarantine get the same quarantine budget as spans
// and log records: their payload uploads run under quarantine.timeout rather
// than offload.timeout from a background context, and building rows stops once
// the budget is spent. Every point that never reaches the quarantine table is
// counted in quarantine_failed_rows.
func TestPushMetricsQuarantineStopsOnceBudgetIsExhausted(t *testing.T) {
	cfg := validConfig()
	cfg.Quarantine.Enabled = true
	cfg.Quarantine.Timeout = 75 * time.Millisecond
	cfg.Offload.Enabled = true
	cfg.Offload.Bucket = "otel-offload-bucket"
	cfg.Offload.MinBytes = 512
	cfg.Offload.MaxObjectBytes = 64 * 1024 * 1024
	cfg.Limits.MaxAttributeCount = 1

	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
	e, err := newMetricsExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: mp}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	e.offloader.SetStore(slowQuarantineStore(&calls))
	enc, err := protoenc.New(schema.MetricsTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	e.enc = enc
	e.writer = &fakeAppender{}
	_, stream := withQuarantine(t, e.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 32})

	// Two attributes against a limit of one reject every point, and the large
	// one makes each point's quarantine payload eligible for upload.
	const count = 32
	md := newTestMetrics(count)
	dps := md.ResourceMetrics().At(0).ScopeMetrics().At(0).Metrics().At(0).Gauge().DataPoints()
	for i := range dps.Len() {
		dps.At(i).Attributes().PutStr("large", strings.Repeat("X", 2048))
		dps.At(i).Attributes().PutStr("b", "2")
	}

	start := time.Now()
	if err := e.pushMetricsData(context.Background(), md); err != nil {
		t.Fatalf("pushMetricsData returned %v, want nil: every point was rejected", err)
	}
	elapsed := time.Since(start)

	// Eligible quarantine payloads run through the MaxConcurrency offload worker
	// pool, so at most one initial wave starts before the 75ms budget expires
	// and the remaining points are not uploaded.
	maxCalls := int32(cfg.Offload.MaxConcurrency)
	if got := calls.Load(); got < 1 || got > maxCalls {
		t.Errorf("quarantine payload uploads = %d, want in [1, %d] once the 75ms budget is spent", got, maxCalls)
	}
	if elapsed > 500*time.Millisecond {
		t.Errorf("pushMetricsData took %v, want <= 500ms (bounded by the 75ms quarantine budget)", elapsed)
	}
	if stream.appended != 0 {
		t.Errorf("quarantine appends = %d, want 0 after the budget expired", stream.appended)
	}
	quarantined := metricInt64SumOrZero(t, reader, "otelcol_exporter_bigquery_quarantined_rows")
	failed := metricInt64SumOrZero(t, reader, "otelcol_exporter_bigquery_quarantine_failed_rows")
	if quarantined != 0 || failed != count {
		t.Errorf("quarantined_rows = %d, quarantine_failed_rows = %d, want 0 and %d", quarantined, failed, count)
	}
}

// Spans and log records whose quarantine rows are given up on when the budget
// runs out, whether before their row was built or before it was written, are
// counted in quarantine_failed_rows: it covers every row targeted for
// quarantine that never reached the table.
func TestQuarantineBudgetExpiryCountsEveryUnwrittenRow(t *testing.T) {
	const count = 32
	for _, signal := range []string{"traces", "logs"} {
		t.Run(signal, func(t *testing.T) {
			cfg := validConfig()
			cfg.Quarantine.Enabled = true
			cfg.Quarantine.Timeout = 10 * time.Millisecond
			cfg.Offload.Enabled = true
			cfg.Offload.Bucket = "otel-offload-bucket"
			cfg.Offload.MinBytes = 512
			cfg.Offload.MaxObjectBytes = 64 * 1024 * 1024
			cfg.Limits.MaxAttributeCount = 1

			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
			set := component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: mp}
			var calls atomic.Int32

			var push func() error
			switch signal {
			case "traces":
				e, err := newTracesExporter(set, cfg)
				if err != nil {
					t.Fatal(err)
				}
				e.offloader.SetStore(slowQuarantineStore(&calls))
				e.writer = &fakeAppender{}
				withQuarantine(t, e.signalExporter, bqi.AppendOutcome{AcknowledgedRows: count})
				td := newTestTraces(count)
				spans := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans()
				for i := range spans.Len() {
					spans.At(i).Attributes().PutStr("large", strings.Repeat("X", 2048))
					spans.At(i).Attributes().PutStr("b", "2")
				}
				push = func() error { return e.pushTraceData(context.Background(), td) }
			case "logs":
				e, err := newLogsExporter(set, cfg)
				if err != nil {
					t.Fatal(err)
				}
				e.offloader.SetStore(slowQuarantineStore(&calls))
				e.writer = &fakeAppender{}
				withQuarantine(t, e.signalExporter, bqi.AppendOutcome{AcknowledgedRows: count})
				ld := logsWithBodies(make([]string, count)...)
				records := ld.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords()
				for i := range records.Len() {
					records.At(i).Attributes().PutStr("large", strings.Repeat("X", 2048))
					records.At(i).Attributes().PutStr("b", "2")
				}
				push = func() error { return e.pushLogData(context.Background(), ld) }
			}

			if err := push(); err != nil {
				t.Fatalf("push returned %v, want nil: every record was rejected", err)
			}
			quarantined := metricInt64SumOrZero(t, reader, "otelcol_exporter_bigquery_quarantined_rows")
			failed := metricInt64SumOrZero(t, reader, "otelcol_exporter_bigquery_quarantine_failed_rows")
			if quarantined+failed != count || quarantined != 0 {
				t.Errorf("quarantined_rows = %d, quarantine_failed_rows = %d, want 0 and %d", quarantined, failed, count)
			}
		})
	}
}

// lateTimerContext has passed its deadline but still reports no error, as a
// timeout context does on a loaded machine until the runtime runs its timer.
type lateTimerContext struct {
	context.Context
	deadline time.Time
}

func (c lateTimerContext) Deadline() (time.Time, bool) { return c.deadline, true }

// The quarantine budget is spent once its deadline passes, before the context's
// timer fires. The row builders stop there, so the rows they built as the
// budget ran out are counted in quarantine_failed_rows and never appended.
// Appending them made TestPushMetricsQuarantineStopsOnceBudgetIsExhausted flaky.
func TestQuarantineRowsPastTheDeadlineAreNotAppended(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
	e, err := newTracesExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: mp}, validConfig())
	if err != nil {
		t.Fatal(err)
	}
	_, stream := withQuarantine(t, e.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 1})

	ctx := lateTimerContext{Context: context.Background(), deadline: time.Now().Add(-time.Millisecond)}
	e.quarantineRows(ctx, []transform.Row{{
		"ingest_time":   time.Now().UnixMicro(),
		"signal":        schema.SignalSpans,
		"error_code":    "MISSING_END_TIME",
		"error_message": "span has no end time",
	}}, "op")

	if stream.appended != 0 {
		t.Errorf("quarantine appends = %d, want 0 past the deadline", stream.appended)
	}
	quarantined := metricInt64SumOrZero(t, reader, "otelcol_exporter_bigquery_quarantined_rows")
	failed := metricInt64SumOrZero(t, reader, "otelcol_exporter_bigquery_quarantine_failed_rows")
	if quarantined != 0 || failed != 1 {
		t.Errorf("quarantined_rows = %d, quarantine_failed_rows = %d, want 0 and 1", quarantined, failed)
	}
}

func TestPushMetricsPreservesRetryIdentityWhenEarlierOrdinalPeerDroppedByEncodeRows(t *testing.T) {
	// Construct 3 otherwise identical delta-sum points whose metric descriptions differ.
	// Point 0 has a long description that makes its proto-encoded row exceed max_row_bytes.
	// Point 1 and Point 2 fit within max_row_bytes and are sent to the writer.
	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	rm.Resource().Attributes().PutStr("service.name", "test-svc")
	sm := rm.ScopeMetrics().AppendEmpty()
	sm.Scope().SetName("test-scope")

	addDeltaSum := func(desc string, val int64) {
		m := sm.Metrics().AppendEmpty()
		m.SetName("test.counter")
		m.SetDescription(desc)
		sum := m.SetEmptySum()
		sum.SetAggregationTemporality(pmetric.AggregationTemporalityDelta)
		sum.SetIsMonotonic(true)
		dp := sum.DataPoints().AppendEmpty()
		dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		dp.SetIntValue(val)
	}

	// 3 identical delta-sum points (same timestamp, value, metric name, scope, resource).
	// Because metric description is excluded from canonicalMetricPoint, all 3 points share
	// the same fingerprint group and consume ordinals 0, 1, 2.
	addDeltaSum(strings.Repeat("X", 2048), 7) // Point 0: oversized, will be dropped by encodeRows
	addDeltaSum("short", 7)                   // Point 1: kept in request 0 (fails)
	addDeltaSum("short", 7)                   // Point 2: kept in request 1 (acknowledged)

	// Verify original row fingerprints: ordinals 0, 1, 2
	rows, rejects := transform.MetricRows(md, transform.Options{Limits: transform.DefaultLimits()})
	if len(rejects) != 0 || len(rows) != 3 {
		t.Fatalf("MetricRows got %d rows, %d rejects; want 3 rows, 0 rejects", len(rows), len(rejects))
	}
	fp0 := rows[0]["point_fingerprint"].(string)
	fp1 := rows[1]["point_fingerprint"].(string)
	fp2 := rows[2]["point_fingerprint"].(string)
	if fp0 == fp1 || fp1 == fp2 || fp0 == fp2 {
		t.Fatalf("expected distinct ordinals/fingerprints; got fps: %s, %s, %s", fp0, fp1, fp2)
	}

	cfg := validConfig()
	cfg.Write.MaxRowBytes = 1024 // point 0 exceeds 1024, points 1 and 2 fit
	tel, err := metadata.NewTelemetry(noop.NewMeterProvider())
	if err != nil {
		t.Fatal(err)
	}
	enc, err := protoenc.New(schema.MetricsTableSchema())
	if err != nil {
		t.Fatal(err)
	}

	// Configure fakeAppender:
	// Points 1 and 2 are passed to Append (2 rows).
	// Request for row 0 (Point 1) fails with retryable error.
	// Request for row 1 (Point 2) is acknowledged: AckedRanges = [][2]int{{1, 2}}, AcknowledgedRows = 1.
	tempErr := status.Error(codes.Unavailable, "request 0 temporary error")
	app := &fakeAppender{
		outcome: bqi.AppendOutcome{
			AcknowledgedRows: 1,
			AckedRanges:      [][2]int{{1, 2}},
			Verdict:          bqi.Classify(tempErr),
			Err:              tempErr,
		},
	}

	se := &signalExporter{
		cfg:    cfg,
		table:  cfg.Metrics.Table,
		logger: zap.NewNop(),
		tel:    tel,
		writer: app,
		enc:    enc,
		schema: schema.MetricsTableSchema(),
		opts:   transform.Options{Limits: cfg.Limits.toTransform()},
	}
	e := &metricsExporter{se}

	pushErr := e.pushMetricsData(context.Background(), md)
	if pushErr == nil || consumererror.IsPermanent(pushErr) {
		t.Fatalf("pushMetricsData returned %v, want retryable error", pushErr)
	}
	var mdErr consumererror.Metrics
	if !errors.As(pushErr, &mdErr) {
		t.Fatalf("error %T does not carry pmetric.Metrics", pushErr)
	}

	// On retry, the payload must include Point 0 so that Point 1 reproduces its original ordinal 1 and fingerprint!
	retryRows, _ := transform.MetricRows(mdErr.Data(), e.opts)
	if len(retryRows) != 3 {
		t.Fatalf("expected 3 retry rows (peer 0, point 1, point 2), got %d", len(retryRows))
	}
	if retryRows[0]["point_fingerprint"].(string) != fp0 {
		t.Errorf("retried point 0 fingerprint = %s, want %s", retryRows[0]["point_fingerprint"], fp0)
	}
	if retryRows[1]["point_fingerprint"].(string) != fp1 {
		t.Errorf("retried point 1 fingerprint = %s, want %s (original ordinal 1 preserved)",
			retryRows[1]["point_fingerprint"], fp1)
	}
	if retryRows[2]["point_fingerprint"].(string) != fp2 {
		t.Errorf("retried point 2 fingerprint = %s, want %s (original ordinal 2 preserved)",
			retryRows[2]["point_fingerprint"], fp2)
	}

	// When pushMetricsData is retried with mdErr.Data(), point 0 is dropped by encodeRows again,
	// and point 1 is sent with its original identity to BigQuery.
	var secondPushRows [][]byte
	app.appendFn = func(_ context.Context, rows [][]byte) bqi.AppendOutcome {
		secondPushRows = rows
		return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
	}
	if err := e.pushMetricsData(context.Background(), mdErr.Data()); err != nil {
		t.Fatalf("retry pushMetricsData failed: %v", err)
	}
	if len(secondPushRows) != 2 {
		t.Fatalf("second push sent %d rows, want 2 (points 1 and 2; point 0 dropped by encoder)", len(secondPushRows))
	}
}

func TestPushDeduplicatesDuplicateRowErrorIndicesForSameRecord(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
	tel, err := metadata.NewTelemetry(mp)
	if err != nil {
		t.Fatal(err)
	}

	e, _ := newTestTracesExporter(t, bqi.AppendOutcome{
		RowErrors: []bqi.RowError{
			{Index: 0, Code: "FIELDS_ERROR", Message: "field a invalid"},
			{Index: 0, Code: "FIELDS_ERROR", Message: "field b invalid"},
		},
	})
	e.tel = tel
	quarantined, qStream := withQuarantine(t, e.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 1})

	err = e.pushTraceData(context.Background(), newTestTraces(2))
	if err == nil || consumererror.IsPermanent(err) {
		t.Fatalf("pushTraceData error = %v, want retryable subset error for span 1", err)
	}
	if qStream.gotRows != 1 || len(quarantined.rows) != 1 {
		t.Fatalf("quarantined rows = %d (stream got %d), want 1 (duplicate RowError index 0 deduplicated)", len(quarantined.rows), qStream.gotRows)
	}
	if got := metricInt64SumOrZero(t, reader, "otelcol_exporter_bigquery_rejected_rows"); got != 1 {
		t.Errorf("rejected_rows = %d, want 1", got)
	}
}

func TestPushStreamRecreateVerdictReturnsRetryableWithoutQuarantining(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
	tel, err := metadata.NewTelemetry(mp)
	if err != nil {
		t.Fatal(err)
	}

	st, err := status.New(codes.InvalidArgument, "schema mismatch").WithDetails(&storagepb.StorageError{
		Code:   storagepb.StorageError_SCHEMA_MISMATCH_EXTRA_FIELDS,
		Entity: "projects/my-project/datasets/otel/tables/otel_spans/streams/_default",
	})
	if err != nil {
		t.Fatal(err)
	}
	recreateErr := st.Err()

	e, _ := newTestTracesExporter(t, bqi.AppendOutcome{
		Verdict: bqi.Classify(recreateErr),
		Err:     recreateErr,
	})
	e.tel = tel
	host := &fakeStatusHost{}
	e.host = host
	quarantined, qStream := withQuarantine(t, e.signalExporter, bqi.AppendOutcome{})

	pushErr := e.pushTraceData(context.Background(), newTestTraces(2))
	if pushErr == nil || consumererror.IsPermanent(pushErr) {
		t.Fatalf("pushTraceData error = %v, want retryable error when StreamRecreate is true", pushErr)
	}
	var traceErr consumererror.Traces
	if !errors.As(pushErr, &traceErr) || traceErr.Data().SpanCount() != 2 {
		t.Fatalf("retryable spans = %v, want consumererror.Traces carrying 2 spans", pushErr)
	}
	if qStream.appended != 0 || len(quarantined.rows) != 0 {
		t.Errorf("quarantined rows = %d, want 0 on stream recreation", len(quarantined.rows))
	}
	if got := metricInt64SumOrZero(t, reader, "otelcol_exporter_bigquery_retries"); got != 1 {
		t.Errorf("retries = %d, want 1", got)
	}
	if got := metricInt64SumOrZero(t, reader, "otelcol_exporter_bigquery_rejected_rows"); got != 0 {
		t.Errorf("rejected_rows = %d, want 0", got)
	}
	if len(host.events) != 1 || host.events[0].Status() != componentstatus.StatusRecoverableError {
		t.Errorf("reported statuses = %v, want [StatusRecoverableError]", host.events)
	}
}

func TestPushPermanentRequestLevelFailureQuarantinesAndRecordsRejected(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
	tel, err := metadata.NewTelemetry(mp)
	if err != nil {
		t.Fatal(err)
	}

	permErr := status.Error(codes.PermissionDenied, "iam permission denied on table")
	e, _ := newTestTracesExporter(t, bqi.AppendOutcome{
		Verdict: bqi.Classify(permErr),
		Err:     permErr,
	})
	e.tel = tel
	quarantined, qStream := withQuarantine(t, e.signalExporter, bqi.AppendOutcome{
		AcknowledgedRows: 2,
		AckedRanges:      [][2]int{{0, 2}},
	})

	pushErr := e.pushTraceData(context.Background(), newTestTraces(2))
	if !consumererror.IsPermanent(pushErr) {
		t.Fatalf("pushTraceData error = %v, want permanent error", pushErr)
	}
	if qStream.gotRows != 2 || len(quarantined.rows) != 2 {
		t.Fatalf("quarantined rows = %d (stream got %d), want 2", len(quarantined.rows), qStream.gotRows)
	}
	for i, row := range quarantined.rows {
		if row["error_code"] != "REQUEST_PERMANENT" {
			t.Errorf("quarantined.rows[%d][\"error_code\"] = %v, want REQUEST_PERMANENT", i, row["error_code"])
		}
		if msg, _ := row["error_message"].(string); !strings.Contains(msg, "request_permanent: permission_denied:") {
			t.Errorf("quarantined.rows[%d][\"error_message\"] = %q, want prefix \"request_permanent: permission_denied:\"", i, msg)
		}
	}
	if got := metricInt64ByAttr(t, reader, "otelcol_exporter_bigquery_rejected_rows", "reason")["request_permanent"]; got != 2 {
		t.Errorf("rejected_rows{reason=request_permanent} = %d, want 2", got)
	}
	if got := metricInt64ByAttr(t, reader, "otelcol_exporter_bigquery_quarantined_rows", "reason")["request_permanent"]; got != 2 {
		t.Errorf("quarantined_rows{reason=request_permanent} = %d, want 2", got)
	}
}

func TestNewSignalExporterWiresRedactorPerSignal(t *testing.T) {
	cfg := validConfig()
	cfg.Redaction.Enabled = true

	traces, err := newTracesExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	logs, err := newLogsExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	metrics, err := newMetricsExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	for name, e := range map[string]*signalExporter{"traces": traces.signalExporter, "logs": logs.signalExporter, "metrics": metrics.signalExporter} {
		if e.opts.Redactor == nil {
			t.Errorf("%s: Redactor not wired when redaction.enabled is set", name)
		}
		if e.startErr != nil {
			t.Errorf("%s: unexpected startErr %v", name, e.startErr)
		}
	}
	if got := signalForSchema(schema.SpansTableSchema()); got != schema.SignalSpans {
		t.Errorf("signalForSchema(spans) = %q", got)
	}
	if got := signalForSchema(schema.LogsTableSchema()); got != schema.SignalLogs {
		t.Errorf("signalForSchema(logs) = %q", got)
	}
	if got := signalForSchema(schema.MetricsTableSchema()); got != schema.SignalMetrics {
		t.Errorf("signalForSchema(metrics) = %q", got)
	}

	off := validConfig()
	e, err := newTracesExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()}, off)
	if err != nil {
		t.Fatal(err)
	}
	if e.opts.Redactor != nil {
		t.Fatal("Redactor must stay nil when redaction is disabled")
	}
}

// TestPushTracesRedactsBeforeOffloadEndToEnd runs the real offloader against
// an in-memory blob store: the stored object must be the redacted bytes, its
// key must be their digest, the appended row must carry no cleartext, and
// the redacted_values counter must reflect the batch.
func TestPushTracesRedactsBeforeOffloadEndToEnd(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

	cfg := validConfig()
	cfg.Offload.Enabled = true
	cfg.Offload.Bucket = "otel-offload-bucket"
	cfg.Offload.MinBytes = 1024
	cfg.Offload.MaxObjectBytes = 64 * 1024 * 1024
	cfg.Redaction.Enabled = true
	cfg.Redaction.BlockedValuePatterns = []string{`sk-live-[0-9a-f]+`}

	e, err := newTracesExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: mp}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	memStore := offload.NewMemoryBlobStore()
	e.offloader.SetStore(memStore)

	enc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	rec := &recordingEncoder{next: enc}
	app := &fakeAppender{outcome: bqi.AppendOutcome{AcknowledgedRows: 1}}
	e.enc = rec
	e.writer = app

	const secret = "sk-live-0123456789abcdef0123456789abcdef"
	prompt := strings.Repeat("context ", 200) + secret + strings.Repeat(" more", 100)
	td := newTestTraces(1)
	span := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0)
	span.Attributes().PutStr("gen_ai.prompt", prompt)
	span.Attributes().PutStr("authorization", "Bearer "+strings.Repeat("t", 2048)) // oversized, but key-redacted first
	before, _ := (&ptrace.JSONMarshaler{}).MarshalTraces(td)

	if err := e.pushTraceData(context.Background(), td); err != nil {
		t.Fatalf("pushTraceData: %v", err)
	}
	if after, _ := (&ptrace.JSONMarshaler{}).MarshalTraces(td); string(after) != string(before) {
		t.Fatal("pushTraceData mutated the caller's batch")
	}
	if app.gotRows != 1 || len(rec.rows) != 1 {
		t.Fatalf("appended %d rows (encoded %d), want 1", app.gotRows, len(rec.rows))
	}
	if memStore.Count() != 1 {
		t.Fatalf("blob store holds %d objects, want 1 (the authorization value must shrink below min_bytes)", memStore.Count())
	}

	wantData := strings.ReplaceAll(prompt, secret, "[REDACTED]")
	wantSum := sha256.Sum256([]byte(wantData))
	wantHex := hex.EncodeToString(wantSum[:])
	refs, _ := rec.rows[0]["object_refs"].([]transform.Row)
	if len(refs) != 1 {
		t.Fatalf("object_refs = %#v, want 1", rec.rows[0]["object_refs"])
	}
	uri, _ := refs[0]["uri"].(string)
	if !strings.Contains(uri, wantHex) {
		t.Fatalf("object uri %q does not carry the digest of the redacted bytes %s", uri, wantHex)
	}
	object := strings.TrimPrefix(uri, "gs://"+cfg.Offload.Bucket+"/")
	stored, ok := memStore.Get(cfg.Offload.Bucket, object)
	if !ok {
		t.Fatalf("object %q not found in the blob store", object)
	}
	if strings.Contains(string(stored.Data), secret) || !strings.Contains(string(stored.Data), "[REDACTED]") {
		t.Fatalf("stored object leaks the secret or lacks the mask")
	}
	attrs, _ := rec.rows[0]["attributes"].(string)
	if strings.Contains(attrs, secret) || strings.Contains(attrs, "Bearer") || !strings.Contains(attrs, `"authorization":"[REDACTED]"`) {
		t.Fatalf("attributes column leaks cleartext: %s", attrs)
	}

	keyCount := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_redacted_values", metadata.AttrMatchType, "key")
	valueCount := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_redacted_values", metadata.AttrMatchType, "value")
	if keyCount != 1 || valueCount != 1 {
		t.Fatalf("redacted_values key=%d value=%d, want 1 and 1", keyCount, valueCount)
	}
	if sig := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_redacted_values", metadata.AttrSignal, schema.SignalSpans); sig != 2 {
		t.Fatalf("redacted_values{signal=spans} = %d, want 2", sig)
	}
}

// TestPushTracesQuarantineRowsAreRedacted drives a rejected span through the
// exporter's quarantine path and checks the DLQ row content.
func TestPushTracesQuarantineRowsAreRedacted(t *testing.T) {
	cfg := validConfig()
	cfg.Redaction.Enabled = true
	e, err := newTracesExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	e.enc = enc
	e.writer = &fakeAppender{outcome: bqi.AppendOutcome{AcknowledgedRows: 1}}
	quarantined, _ := withQuarantine(t, e.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 1})

	td := newTestTraces(2)
	bad := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(1)
	bad.SetEndTimestamp(0)
	bad.Attributes().PutStr("password", "hunter2")
	bad.Attributes().PutStr("x-api-key", "AKIA-not-really")

	if err := e.pushTraceData(context.Background(), td); err != nil {
		t.Fatalf("pushTraceData: %v", err)
	}
	if len(quarantined.rows) != 1 {
		t.Fatalf("quarantine rows = %d, want 1", len(quarantined.rows))
	}
	row := quarantined.rows[0]
	payload, _ := row["raw_payload"].(string)
	attrs, _ := row["raw_attributes"].(string)
	for _, leak := range []string{"hunter2", "AKIA-not-really"} {
		if strings.Contains(payload, leak) || strings.Contains(attrs, leak) {
			t.Fatalf("quarantine row leaks %q: payload=%s attrs=%s", leak, payload, attrs)
		}
	}
	if !strings.Contains(payload, "[REDACTED]") || !strings.Contains(attrs, "[REDACTED]") {
		t.Fatalf("quarantine row is missing the mask: payload=%s attrs=%s", payload, attrs)
	}
}

func TestStartFailsClosedWhenRedactorCannotBeBuilt(t *testing.T) {
	cfg := validConfig()
	e := newSignalExporter(component.TelemetrySettings{Logger: zap.NewNop()}, cfg, cfg.Traces.Table, schema.SpansTableSchema())
	e.startErr = errors.New("building redactor: synthetic")
	err := e.start(context.Background(), componenttest.NewNopHost())
	if err == nil || !strings.Contains(err.Error(), "building redactor") {
		t.Fatalf("start error = %v, want the construction error", err)
	}
	if e.client != nil {
		t.Fatal("start must not open a client after a construction failure")
	}
}

// metricInt64SumWithAttr sums the data points of an int64 counter whose
// attribute key equals value.
func metricInt64SumWithAttr(t *testing.T, reader *sdkmetric.ManualReader, name, key, value string) int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	var total int64
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != name {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok {
				t.Fatalf("%s is %T, want Sum[int64]", name, m.Data)
			}
			for _, dp := range sum.DataPoints {
				if v, ok := dp.Attributes.Value(attribute.Key(key)); ok && v.AsString() == value {
					total += dp.Value
				}
			}
		}
	}
	return total
}

func TestPermanentOffloadErrorRoutesToQuarantineWithoutRetry(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))

	cfg := validConfig()
	cfg.Offload.Enabled = true
	cfg.Offload.Bucket = "offload-bucket"
	cfg.Offload.MinBytes = 64
	cfg.Offload.MaxConcurrency = 1
	cfg.Quarantine.Enabled = true

	e, err := newTracesExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: mp}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	var callNum atomic.Int32
	e.offloader.SetStore(&funcBlobStore{
		writeFn: func(_ context.Context, _, object, _ string, _ []byte) (string, error) {
			n := callNum.Add(1)
			// First span offload succeeds; second span offload fails permanently with
			// HTTP 403 on primary create, so quarantine skips the GCS upload and
			// writes the second span inline in raw_payload.
			if n == 1 && !strings.Contains(object, "quarantine/") {
				return "gen-1", nil
			}
			return "", &offload.GCSHTTPError{
				StatusCode: 403,
				Status:     "403 Forbidden",
				Body:       "storage.objects.create access denied",
			}
		},
	})
	enc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	e.enc = enc
	primary := &fakeAppender{outcome: bqi.AppendOutcome{AcknowledgedRows: 1}}
	e.writer = primary
	quarantined, _ := withQuarantine(t, e.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 1})

	td := newTestTraces(2)
	spans := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans()
	spans.At(0).Attributes().PutStr("large", strings.Repeat("A", 256))
	spans.At(1).Attributes().PutStr("large", strings.Repeat("B", 256))

	if err := e.pushTraceData(context.Background(), td); err != nil {
		t.Fatalf("pushTraceData returned %v, want nil (permanent offload error must quarantine rather than retry)", err)
	}
	if got := callNum.Load(); got != 2 {
		t.Fatalf("blob store WriteObject calls = %d, want 2 (denied primary create must skip quarantine upload)", got)
	}
	if primary.appended != 1 {
		t.Fatalf("primary appends = %d, want 1", primary.appended)
	}
	if len(quarantined.rows) != 1 {
		t.Fatalf("quarantine rows = %d, want 1", len(quarantined.rows))
	}
	if got := quarantined.rows[0]["error_code"]; got != "OFFLOAD_PERMANENT" {
		t.Errorf("quarantine error_code = %v, want OFFLOAD_PERMANENT", got)
	}
	if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_rejected_rows", "reason", "offload_permanent"); got != 1 {
		t.Errorf("rejected_rows{reason=offload_permanent} = %d, want 1", got)
	}
	if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_offload_errors", "class", "http_403"); got < 1 {
		t.Errorf("offload_errors{class=http_403} = %d, want >= 1", got)
	}
	if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_quarantined_rows", "reason", "offload_permanent"); got != 1 {
		t.Errorf("quarantined_rows{reason=offload_permanent} = %d, want 1", got)
	}
}

func TestContentTypeMismatchOffloadErrorRoutesToQuarantineWithoutRetry(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))

	cfg := validConfig()
	cfg.Offload.Enabled = true
	cfg.Offload.Bucket = "offload-bucket"
	cfg.Offload.MinBytes = 64
	cfg.Offload.MaxConcurrency = 1
	cfg.Quarantine.Enabled = true

	e, err := newTracesExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: mp}, cfg)
	if err != nil {
		t.Fatal(err)
	}

	strPayload := strings.Repeat("S", 256)
	rawPayload := []byte(strings.Repeat("B", 256))
	strSum := sha256.Sum256([]byte(strPayload))
	strHex := hex.EncodeToString(strSum[:])
	rawSum := sha256.Sum256(rawPayload)
	rawHex := hex.EncodeToString(rawSum[:])

	store := offload.NewMemoryBlobStore()
	now := time.Now().UTC()
	for _, offset := range []time.Duration{-24 * time.Hour, 0, 24 * time.Hour} {
		day := now.Add(offset).Format("2006-01-02")
		unsuffixed := "otel-offload/spans/" + day + "/" + strHex
		if _, err := store.WriteObject(context.Background(), cfg.Offload.Bucket, unsuffixed, "application/octet-stream", []byte(strPayload)); err != nil {
			t.Fatal(err)
		}
		if _, err := store.WriteObject(context.Background(), cfg.Offload.Bucket, unsuffixed+".txt", "image/png", []byte(strPayload)); err != nil {
			t.Fatal(err)
		}
		binObj := "otel-offload/spans/" + day + "/" + rawHex + ".bin"
		if _, err := store.WriteObject(context.Background(), cfg.Offload.Bucket, binObj, "text/plain", rawPayload); err != nil {
			t.Fatal(err)
		}
	}
	e.offloader.SetStore(store)

	enc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	e.enc = enc
	primary := &fakeAppender{}
	e.writer = primary
	quarantined, _ := withQuarantine(t, e.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 2})

	td := newTestTraces(2)
	spans := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans()
	spans.At(0).Attributes().PutStr("large_str", strPayload)
	spans.At(1).Attributes().PutEmptyBytes("large_bytes").FromRaw(rawPayload)

	if err := e.pushTraceData(context.Background(), td); err != nil {
		t.Fatalf("pushTraceData returned %v, want nil (content_type_mismatch must quarantine rather than retry)", err)
	}
	if primary.appended != 0 {
		t.Fatalf("primary appends = %d, want 0", primary.appended)
	}
	if len(quarantined.rows) != 2 {
		t.Fatalf("quarantine rows = %d, want 2", len(quarantined.rows))
	}
	for i, row := range quarantined.rows {
		if got := row["error_code"]; got != "OFFLOAD_PERMANENT" {
			t.Errorf("row %d error_code = %v, want OFFLOAD_PERMANENT", i, got)
		}
		msg, _ := row["error_message"].(string)
		if !strings.HasPrefix(msg, "offload_permanent: content_type_mismatch: ") {
			t.Errorf("row %d error_message = %q, want prefix \"offload_permanent: content_type_mismatch: \"", i, msg)
		}
	}
	if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_rejected_rows", "reason", "offload_permanent"); got != 2 {
		t.Errorf("rejected_rows{reason=offload_permanent} = %d, want 2", got)
	}
	if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_offload_errors", "class", "content_type_mismatch"); got != 2 {
		t.Errorf("offload_errors{class=content_type_mismatch} = %d, want 2", got)
	}
	if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_quarantined_rows", "reason", "offload_permanent"); got != 2 {
		t.Errorf("quarantined_rows{reason=offload_permanent} = %d, want 2", got)
	}
}

func TestQuarantineOversizedPayloadsOffloadConcurrently(t *testing.T) {
	cfg := validConfig()
	cfg.Offload.Enabled = true
	cfg.Offload.Bucket = "offload-bucket"
	cfg.Offload.MinBytes = 64
	cfg.Offload.MaxConcurrency = 4
	cfg.Quarantine.Enabled = true
	cfg.Quarantine.MaxRawPayloadBytes = 512

	e, err := newTracesExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()}, cfg)
	if err != nil {
		t.Fatal(err)
	}

	var inFlight, maxInFlight atomic.Int32
	twoInFlight := make(chan struct{})
	releaseBarrier := sync.OnceFunc(func() { close(twoInFlight) })
	t.Cleanup(releaseBarrier)
	e.offloader.SetStore(&funcBlobStore{
		writeFn: func(ctx context.Context, _, _, _ string, _ []byte) (string, error) {
			cur := inFlight.Add(1)
			defer inFlight.Add(-1)
			for {
				prev := maxInFlight.Load()
				if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
					break
				}
			}
			if cur >= 2 {
				releaseBarrier()
			} else {
				timer := time.NewTimer(2 * time.Second)
				defer timer.Stop()
				select {
				case <-twoInFlight:
				case <-ctx.Done():
				case <-timer.C:
					releaseBarrier()
				}
			}
			return "gen-q", nil
		},
	})
	enc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	e.enc = enc
	e.writer = &fakeAppender{}
	quarantined, _ := withQuarantine(t, e.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 4})

	td := newTestTraces(4)
	spans := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans()
	for i := range 4 {
		spans.At(i).SetEndTimestamp(0)
		spans.At(i).Attributes().PutStr("payload", strings.Repeat(string(rune('A'+i)), 1024))
	}

	if err := e.pushTraceData(context.Background(), td); err != nil {
		t.Fatalf("pushTraceData: %v", err)
	}
	if peak := maxInFlight.Load(); peak < 2 {
		t.Errorf("peak concurrent quarantine offload uploads = %d, want >= 2", peak)
	}
	if len(quarantined.rows) != 4 {
		t.Fatalf("quarantine rows = %d, want 4", len(quarantined.rows))
	}
	for i, row := range quarantined.rows {
		if row["payload_ref"] == nil {
			t.Errorf("quarantine row %d missing payload_ref", i)
		}
	}
}

func TestOffloadDedupHitsSelfTelemetry(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))

	cfg := validConfig()
	cfg.Offload.Enabled = true
	cfg.Offload.Bucket = "offload-bucket"
	cfg.Offload.MinBytes = 64
	cfg.Offload.CacheSize = 16

	e, err := newTracesExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: mp}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.offloader.SetStore(offload.NewMemoryBlobStore())
	enc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	e.enc = enc
	e.writer = &fakeAppender{outcome: bqi.AppendOutcome{AcknowledgedRows: 2}}

	sharedPayload := strings.Repeat("D", 512)
	td1 := newTestTraces(2)
	spans1 := td1.ResourceSpans().At(0).ScopeSpans().At(0).Spans()
	spans1.At(0).Attributes().PutStr("blob", sharedPayload)
	spans1.At(1).Attributes().PutStr("blob", sharedPayload)
	if err := e.pushTraceData(context.Background(), td1); err != nil {
		t.Fatal(err)
	}

	e.writer = &fakeAppender{outcome: bqi.AppendOutcome{AcknowledgedRows: 1}}
	td2 := newTestTraces(1)
	td2.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().PutStr("blob", sharedPayload)
	if err := e.pushTraceData(context.Background(), td2); err != nil {
		t.Fatal(err)
	}

	if got := metricInt64SumOrZero(t, reader, "otelcol_exporter_bigquery_offloaded_payloads"); got != 1 {
		t.Errorf("offloaded_payloads = %d, want 1", got)
	}
	if got := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_offload_dedup_hits", "signal", "spans"); got != 2 {
		t.Errorf("offload_dedup_hits{signal=spans} = %d, want 2 (1 intra-batch + 1 cross-batch)", got)
	}
}

func TestShutdownFlushWithReducedWindow(t *testing.T) {
	tests := []struct {
		name              string
		backpressure      bool
		maxInflight       int
		retriesEnabled    bool
		stepWindowToFloor bool
	}{
		{
			name:           "backpressure_off",
			backpressure:   false,
			maxInflight:    8,
			retriesEnabled: true,
		},
		{
			name:           "backpressure_off_static_window_1",
			backpressure:   false,
			maxInflight:    1,
			retriesEnabled: true,
		},
		{
			name:              "backpressure_on_window_reduced",
			backpressure:      true,
			maxInflight:       8,
			retriesEnabled:    true,
			stepWindowToFloor: true,
		},
		{
			name:              "backpressure_on_window_reduced_retries_disabled",
			backpressure:      true,
			maxInflight:       8,
			retriesEnabled:    false,
			stepWindowToFloor: true,
		},
	}

	makeOneSpanBatch := func(seq int) ptrace.Traces {
		now := time.Date(2026, 8, 12, 16, 0, 0, 0, time.UTC)
		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", "shutdown-flush-test")
		sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
		sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, byte(seq + 1)})
		sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, byte(seq + 1)})
		sp.SetName(fmt.Sprintf("span-%d", seq))
		sp.SetKind(ptrace.SpanKindInternal)
		sp.SetStartTimestamp(pcommon.NewTimestampFromTime(now))
		sp.SetEndTimestamp(pcommon.NewTimestampFromTime(now.Add(5 * time.Millisecond)))
		return td
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := bqfake.NewServer(t)
			ctx := context.Background()

			factory := NewFactory()
			cfg := factory.CreateDefaultConfig().(*Config)
			cfg.Project = "my-project"
			cfg.Dataset = "otel"
			cfg.Endpoint.URL = srv.Addr()
			cfg.Endpoint.Insecure = true
			cfg.Endpoint.WithoutAuthentication = true
			cfg.TimeoutSettings.Timeout = 5 * time.Second
			cfg.Write.MaxInflightRequests = tc.maxInflight
			cfg.QueueSettings.Get().NumConsumers = 8
			cfg.QueueSettings.Get().QueueSize = 1000
			cfg.BackOffConfig.Enabled = tc.retriesEnabled
			cfg.BackOffConfig.InitialInterval = 10 * time.Millisecond
			cfg.BackOffConfig.MaxInterval = 50 * time.Millisecond
			cfg.Write.Backpressure.Enabled = tc.backpressure
			cfg.Write.Backpressure.MinInflightRequests = 1
			cfg.Write.Backpressure.DecreaseFactor = 0.5
			cfg.Write.Backpressure.RecoveryInterval = time.Minute
			cfg.Write.Backpressure.LatencyThreshold = 2 * time.Second
			// backpressure_level reports the larger of the byte and in-flight
			// pressures. A byte floor below the 1 MiB threshold that three
			// step-downs reach keeps the byte pressure under 1, so the gauge
			// reads 1 exactly when EffectiveInflightRequests() is at its floor
			// of 1. The byte threshold itself is the same 1 MiB as with the
			// default floor.
			cfg.Write.Backpressure.MinRequestBytes = 256 * 1024

			if err := cfg.Validate(); err != nil {
				t.Fatalf("cfg.Validate: %v", err)
			}

			reader := sdkmetric.NewManualReader()
			set := exportertest.NewNopSettings(factory.Type())
			set.MeterProvider = sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			exp, err := factory.CreateTraces(ctx, set, cfg)
			if err != nil {
				t.Fatalf("CreateTraces: %v", err)
			}
			if err := exp.Start(ctx, componenttest.NewNopHost()); err != nil {
				t.Fatalf("Start: %v", err)
			}
			var shutDown bool
			t.Cleanup(func() {
				if shutDown {
					return
				}
				exporterTestComponentShutdownCleanup(t, exp)
			})

			if tc.stepWindowToFloor {
				// Step the adaptive window down 8 -> 4 -> 2 -> 1 using three
				// quota faults spaced past the 250ms throttle debounce.
				for step := range 3 {
					_, beforeReqs, _ := srv.Counts()
					srv.EnqueueFault(bqfake.Fault{
						Mode:  bqfake.FaultResourceExhausted,
						Table: "otel_spans",
					})
					_ = exp.ConsumeTraces(ctx, makeOneSpanBatch(100+step))
					exporterTestWaitCondition(t, 2*time.Second, 5*time.Millisecond, fmt.Sprintf("step %d: quota fault request", step), func() bool {
						_, reqs, _ := srv.Counts()
						return reqs > beforeReqs
					})
					if tc.retriesEnabled {
						// Wait for the retry of the step-down span to flush before next step.
						exporterTestWaitCondition(t, 2*time.Second, 5*time.Millisecond, fmt.Sprintf("step %d: retried span flush", step), func() bool {
							return srv.RowCount("otel_spans") >= step+1
						})
					}
					time.Sleep(275 * time.Millisecond)
				}
				srv.ResetRows()
			}

			const totalSpans = 48
			faults := make([]bqfake.Fault, totalSpans)
			for i := range faults {
				faults[i] = bqfake.Fault{
					Mode:  bqfake.FaultDelayedAck,
					Table: "otel_spans",
					Delay: 20 * time.Millisecond,
				}
			}
			srv.EnqueueFault(faults...)

			for i := range totalSpans {
				if err := exp.ConsumeTraces(ctx, makeOneSpanBatch(i)); err != nil {
					t.Fatalf("ConsumeTraces(%d): %v", i, err)
				}
			}

			if tc.stepWindowToFloor {
				// Recovery needs a clean acknowledgement a minute after the
				// last step-down, so the window is still at its floor while
				// the queue drains.
				if got := metricFloat64Gauge(t, reader, "otelcol_exporter_bigquery_backpressure_level"); got != 1 {
					t.Fatalf("backpressure_level before Shutdown = %v, want 1 (EffectiveInflightRequests() at its floor of 1)", got)
				}
			}

			// A generous budget: under CPU starvation 48 delayed acks through a
			// window of 1 take several times their nominal second.
			shutdownCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			shutDown = true
			if err := exp.Shutdown(shutdownCtx); err != nil {
				t.Fatalf("Shutdown: %v", err)
			}

			if got := srv.RowCount("otel_spans"); got != totalSpans {
				t.Fatalf("flushed spans at Shutdown = %d, want %d (all queued spans must drain without premature shedding)", got, totalSpans)
			}
		})
	}
}

func TestSlowAckThenFastServiceRowConservation(t *testing.T) {
	makeSpanBatch := func(startSeq, count int, padBytes int) ptrace.Traces {
		now := time.Date(2026, 8, 12, 16, 0, 0, 0, time.UTC)
		td := ptrace.NewTraces()
		rs := td.ResourceSpans().AppendEmpty()
		rs.Resource().Attributes().PutStr("service.name", "slow-ack-conservation-test")
		spans := rs.ScopeSpans().AppendEmpty().Spans()
		pad := ""
		if padBytes > 0 {
			pad = strings.Repeat("x", padBytes)
		}
		for i := range count {
			seq := startSeq + i
			sp := spans.AppendEmpty()
			sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, byte(seq >> 8), byte(seq + 1)})
			sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, byte(seq >> 8), byte(seq + 1)})
			sp.SetName(fmt.Sprintf("span-%d", seq))
			sp.SetKind(ptrace.SpanKindInternal)
			sp.SetStartTimestamp(pcommon.NewTimestampFromTime(now))
			sp.SetEndTimestamp(pcommon.NewTimestampFromTime(now.Add(5 * time.Millisecond)))
			if pad != "" {
				sp.Attributes().PutStr("payload.pad", pad)
			}
		}
		return td
	}

	waitForRows := func(t *testing.T, srv *bqfake.Server, want int, timeout time.Duration) {
		t.Helper()
		if srv.RowCount("otel_spans") >= want {
			return
		}
		timer := time.NewTimer(timeout)
		defer timer.Stop()
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				if srv.RowCount("otel_spans") >= want {
					return
				}
			case <-timer.C:
				got := srv.RowCount("otel_spans")
				if got >= want {
					return
				}
				t.Fatalf("timed out after %v waiting for %d rows in otel_spans; got %d", timeout, want, got)
			}
		}
	}

	// Tripwire for the removed early shed, which failed batches with
	// error_code=backpressure before their timeout expired. No code produces
	// that label any more, so it is matched as a literal.
	const removedShedLabel = "backpressure"
	assertZeroBackpressureLogs := func(t *testing.T, logs *observer.ObservedLogs) {
		t.Helper()
		var bpErrors int
		for _, entry := range logs.FilterMessage("append failed").All() {
			if entry.ContextMap()["error_code"] == removedShedLabel {
				bpErrors++
			}
		}
		if bpErrors != 0 {
			t.Fatalf("captured %d append failed log entries with error_code=%s, want 0", bpErrors, removedShedLabel)
		}
	}

	t.Run("slow_ack_warmup_48_spans_20ms", func(t *testing.T) {
		for _, retriesEnabled := range []bool{true, false} {
			name := "retries_enabled_shutdown"
			if !retriesEnabled {
				name = "retries_disabled_running_queue"
			}
			t.Run(name, func(t *testing.T) {
				srv := bqfake.NewServer(t)
				ctx := context.Background()
				factory := NewFactory()
				cfg := factory.CreateDefaultConfig().(*Config)
				cfg.Project = "my-project"
				cfg.Dataset = "otel"
				cfg.Endpoint.URL = srv.Addr()
				cfg.Endpoint.Insecure = true
				cfg.Endpoint.WithoutAuthentication = true
				cfg.TimeoutSettings.Timeout = 3 * time.Second
				cfg.Write.MaxInflightRequests = 2
				cfg.QueueSettings.Get().NumConsumers = 8
				cfg.QueueSettings.Get().QueueSize = 1000
				cfg.BackOffConfig.Enabled = retriesEnabled
				cfg.BackOffConfig.InitialInterval = 10 * time.Millisecond
				cfg.BackOffConfig.MaxInterval = 50 * time.Millisecond
				cfg.Write.Backpressure.Enabled = true
				cfg.Write.Backpressure.MinInflightRequests = 1
				cfg.Write.Backpressure.DecreaseFactor = 0.5
				cfg.Write.Backpressure.RecoveryInterval = time.Minute
				cfg.Write.Backpressure.LatencyThreshold = 500 * time.Millisecond

				if err := cfg.Validate(); err != nil {
					t.Fatalf("cfg.Validate: %v", err)
				}
				set := exportertest.NewNopSettings(factory.Type())
				core, logs := observer.New(zap.DebugLevel)
				set.Logger = zap.New(core)

				exp, err := factory.CreateTraces(ctx, set, cfg)
				if err != nil {
					t.Fatalf("CreateTraces: %v", err)
				}
				if err := exp.Start(ctx, componenttest.NewNopHost()); err != nil {
					t.Fatalf("Start: %v", err)
				}
				var shutDown bool
				t.Cleanup(func() {
					if shutDown {
						return
					}
					exporterTestComponentShutdownCleanup(t, exp)
				})

				// The 2.2s warmup ack exceeds the 500ms latency threshold and
				// steps the window down. The 48 spans that follow, acknowledged
				// in 20ms, must all be stored within the 3s attempt timeout.
				srv.EnqueueFault(bqfake.Fault{
					Mode:  bqfake.FaultDelayedAck,
					Table: "otel_spans",
					Delay: 2200 * time.Millisecond,
				})
				if err := exp.ConsumeTraces(ctx, makeSpanBatch(900, 1, 0)); err != nil {
					t.Fatalf("warmup ConsumeTraces: %v", err)
				}
				waitForRows(t, srv, 1, 5*time.Second)
				time.Sleep(20 * time.Millisecond)
				srv.ResetRows()

				const totalSpans = 48
				faults := make([]bqfake.Fault, totalSpans)
				for i := range faults {
					faults[i] = bqfake.Fault{
						Mode:  bqfake.FaultDelayedAck,
						Table: "otel_spans",
						Delay: 20 * time.Millisecond,
					}
				}
				srv.EnqueueFault(faults...)

				for i := range totalSpans {
					if err := exp.ConsumeTraces(ctx, makeSpanBatch(i, 1, 0)); err != nil {
						t.Fatalf("ConsumeTraces(%d): %v", i, err)
					}
				}

				if !retriesEnabled {
					waitForRows(t, srv, totalSpans, 5*time.Second)
				}

				shutdownCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				defer cancel()
				shutDown = true
				if err := exp.Shutdown(shutdownCtx); err != nil {
					t.Fatalf("Shutdown: %v", err)
				}

				if got := srv.RowCount("otel_spans"); got != totalSpans {
					t.Fatalf("stored spans = %d, want %d", got, totalSpans)
				}
				assertZeroBackpressureLogs(t, logs)
			})
		}
	})

	t.Run("slow_ack_3400ms_warmup_100_span_split_batch", func(t *testing.T) {
		for _, retriesEnabled := range []bool{false, true} {
			name := "retries_disabled"
			if retriesEnabled {
				name = "default_retries_shutdown"
			}
			t.Run(name, func(t *testing.T) {
				srv := bqfake.NewServer(t)
				ctx := context.Background()
				factory := NewFactory()
				cfg := factory.CreateDefaultConfig().(*Config)
				cfg.Project = "my-project"
				cfg.Dataset = "otel"
				cfg.Endpoint.URL = srv.Addr()
				cfg.Endpoint.Insecure = true
				cfg.Endpoint.WithoutAuthentication = true
				cfg.Write.MaxRequestBytes = 16 * 1024
				cfg.Write.MaxRowBytes = 8 * 1024
				cfg.BackOffConfig.Enabled = retriesEnabled
				cfg.Write.Backpressure.Enabled = true
				cfg.Write.Backpressure.MinRequestBytes = 4 * 1024

				if err := cfg.Validate(); err != nil {
					t.Fatalf("cfg.Validate: %v", err)
				}
				set := exportertest.NewNopSettings(factory.Type())
				core, logs := observer.New(zap.DebugLevel)
				set.Logger = zap.New(core)

				exp, err := factory.CreateTraces(ctx, set, cfg)
				if err != nil {
					t.Fatalf("CreateTraces: %v", err)
				}
				if err := exp.Start(ctx, componenttest.NewNopHost()); err != nil {
					t.Fatalf("Start: %v", err)
				}
				var shutDown bool
				t.Cleanup(func() {
					if shutDown {
						return
					}
					exporterTestComponentShutdownCleanup(t, exp)
				})

				srv.EnqueueFault(bqfake.Fault{
					Mode:  bqfake.FaultDelayedAck,
					Table: "otel_spans",
					Delay: 3400 * time.Millisecond,
				})
				if err := exp.ConsumeTraces(ctx, makeSpanBatch(0, 1, 0)); err != nil {
					t.Fatalf("warmup ConsumeTraces: %v", err)
				}
				waitForRows(t, srv, 1, 6*time.Second)

				if err := exp.ConsumeTraces(ctx, makeSpanBatch(1000, 100, 300)); err != nil {
					t.Fatalf("batch ConsumeTraces: %v", err)
				}

				if !retriesEnabled {
					waitForRows(t, srv, 101, 5*time.Second)
				}

				shutdownCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				defer cancel()
				shutDown = true
				if err := exp.Shutdown(shutdownCtx); err != nil {
					t.Fatalf("Shutdown: %v", err)
				}

				if got := srv.RowCount("otel_spans"); got != 101 {
					t.Fatalf("stored spans = %d, want 101", got)
				}
				assertZeroBackpressureLogs(t, logs)
			})
		}
	})

	t.Run("slow_ack_3400ms_warmup_eight_1_span_batches", func(t *testing.T) {
		for _, retriesEnabled := range []bool{false, true} {
			name := "retries_disabled"
			if retriesEnabled {
				name = "default_retries_shutdown"
			}
			t.Run(name, func(t *testing.T) {
				srv := bqfake.NewServer(t)
				ctx := context.Background()
				factory := NewFactory()
				cfg := factory.CreateDefaultConfig().(*Config)
				cfg.Project = "my-project"
				cfg.Dataset = "otel"
				cfg.Endpoint.URL = srv.Addr()
				cfg.Endpoint.Insecure = true
				cfg.Endpoint.WithoutAuthentication = true
				cfg.BackOffConfig.Enabled = retriesEnabled
				cfg.Write.Backpressure.Enabled = true

				if err := cfg.Validate(); err != nil {
					t.Fatalf("cfg.Validate: %v", err)
				}
				set := exportertest.NewNopSettings(factory.Type())
				core, logs := observer.New(zap.DebugLevel)
				set.Logger = zap.New(core)

				exp, err := factory.CreateTraces(ctx, set, cfg)
				if err != nil {
					t.Fatalf("CreateTraces: %v", err)
				}
				if err := exp.Start(ctx, componenttest.NewNopHost()); err != nil {
					t.Fatalf("Start: %v", err)
				}
				var shutDown bool
				t.Cleanup(func() {
					if shutDown {
						return
					}
					exporterTestComponentShutdownCleanup(t, exp)
				})

				srv.EnqueueFault(bqfake.Fault{
					Mode:  bqfake.FaultDelayedAck,
					Table: "otel_spans",
					Delay: 3400 * time.Millisecond,
				})
				if err := exp.ConsumeTraces(ctx, makeSpanBatch(0, 1, 0)); err != nil {
					t.Fatalf("warmup ConsumeTraces: %v", err)
				}
				waitForRows(t, srv, 1, 6*time.Second)

				for range 4 {
					srv.EnqueueFault(bqfake.Fault{
						Mode:  bqfake.FaultDelayedAck,
						Table: "otel_spans",
						Delay: 300 * time.Millisecond,
					})
				}
				for i := range 8 {
					if err := exp.ConsumeTraces(ctx, makeSpanBatch(100+i, 1, 0)); err != nil {
						t.Fatalf("ConsumeTraces(%d): %v", i, err)
					}
				}

				if !retriesEnabled {
					waitForRows(t, srv, 9, 5*time.Second)
				}

				shutdownCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				defer cancel()
				shutDown = true
				if err := exp.Shutdown(shutdownCtx); err != nil {
					t.Fatalf("Shutdown: %v", err)
				}

				if got := srv.RowCount("otel_spans"); got != 9 {
					t.Fatalf("stored spans = %d, want 9", got)
				}
				assertZeroBackpressureLogs(t, logs)
			})
		}
	})
}

func TestPushLogsPreservesRedactedOrdinalPeersWithoutDoubleRedaction(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

	cfg := validConfig()
	cfg.Logs.SynthesizeInsertID = true
	cfg.Redaction.Enabled = true
	cfg.Redaction.BlockedValuePatterns = []string{`sk-live-[0-9a-f]+`}

	le, err := newLogsExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: mp}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	tempErr := status.Error(codes.Unavailable, "slice 1 temporary error")
	app := &fakeAppender{
		outcome: bqi.AppendOutcome{
			AcknowledgedRows: 1,
			AckedRanges:      [][2]int{{0, 1}},
			Verdict:          bqi.Classify(tempErr),
			Err:              tempErr,
		},
	}
	le.enc = enc
	le.writer = app

	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "svc")
	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().SetName("scope")
	for _, tok := range []string{"sk-live-aaaa1111", "sk-live-bbbb2222"} {
		lr := sl.LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		lr.Body().SetStr("same body")
		lr.Attributes().PutStr("note", tok)
	}

	origRows, rejects := transform.LogRows(ld, transform.Options{Limits: cfg.Limits.toTransform(), Redactor: le.opts.Redactor, SynthesizeInsertID: true})
	if len(rejects) != 0 || len(origRows) != 2 {
		t.Fatalf("LogRows got %d rows, %d rejects; want 2, 0", len(origRows), len(rejects))
	}
	fp0 := origRows[0]["insert_id"].(string)
	fp1 := origRows[1]["insert_id"].(string)
	if fp0 == fp1 {
		t.Fatalf("expected distinct ordinal insert_ids after redaction, both = %s", fp0)
	}

	// Reset metric count by inspecting delta around pushLogData: baseline is 2 from origRows above.
	pushErr := le.pushLogData(context.Background(), ld)
	if pushErr == nil || consumererror.IsPermanent(pushErr) {
		t.Fatalf("pushLogData = %v, want retryable error", pushErr)
	}
	var ldErr consumererror.Logs
	if !errors.As(pushErr, &ldErr) {
		t.Fatalf("error %T does not wrap plog.Logs", pushErr)
	}
	if ldErr.Data().LogRecordCount() != 2 {
		t.Fatalf("retry payload LogRecordCount = %d, want 2 (ordinal peer 0 preserved)", ldErr.Data().LogRecordCount())
	}

	// Ensure retry subset was NOT mutated/redacted in place and telemetry only counted the single LogRows pass (+2, total 4).
	r0 := ldErr.Data().ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
	r1 := ldErr.Data().ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(1)
	if got0, _ := r0.Attributes().Get("note"); got0.Str() != "sk-live-aaaa1111" {
		t.Fatalf("retry peer 0 mutated: got %q, want unredacted original", got0.Str())
	}
	if got1, _ := r1.Attributes().Get("note"); got1.Str() != "sk-live-bbbb2222" {
		t.Fatalf("retry record 1 mutated: got %q, want unredacted original", got1.Str())
	}
	if valCount := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_redacted_values", metadata.AttrMatchType, "value"); valCount != 4 {
		t.Fatalf("redacted_values after first push = %d, want 4 (2 baseline + 2 push, no double-count)", valCount)
	}

	retryRows, _ := transform.LogRows(ldErr.Data(), le.opts)
	if len(retryRows) != 2 || retryRows[0]["insert_id"] != fp0 || retryRows[1]["insert_id"] != fp1 {
		t.Fatalf("retry insert_ids = [%v, %v], want [%s, %s]", retryRows[0]["insert_id"], retryRows[1]["insert_id"], fp0, fp1)
	}
	app.appendFn = func(_ context.Context, rows [][]byte) bqi.AppendOutcome {
		return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
	}
	if err := le.pushLogData(context.Background(), ldErr.Data()); err != nil {
		t.Fatalf("retry pushLogData failed: %v", err)
	}
}

func TestPushMetricsPreservesRedactedOrdinalPeersWithoutDoubleRedaction(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

	cfg := validConfig()
	cfg.Redaction.Enabled = true
	cfg.Redaction.BlockedValuePatterns = []string{`sk-live-[0-9a-f]+`}

	me, err := newMetricsExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: mp}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	enc, err := protoenc.New(schema.MetricsTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	tempErr := status.Error(codes.Unavailable, "slice 1 temporary error")
	app := &fakeAppender{
		outcome: bqi.AppendOutcome{
			AcknowledgedRows: 1,
			AckedRanges:      [][2]int{{0, 1}},
			Verdict:          bqi.Classify(tempErr),
			Err:              tempErr,
		},
	}
	me.enc = enc
	me.writer = app

	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	rm.Resource().Attributes().PutStr("service.name", "svc")
	sm := rm.ScopeMetrics().AppendEmpty()
	sm.Scope().SetName("scope")
	m := sm.Metrics().AppendEmpty()
	m.SetName("test.gauge")
	g := m.SetEmptyGauge()
	for _, tok := range []string{"sk-live-aaaa1111", "sk-live-bbbb2222"} {
		dp := g.DataPoints().AppendEmpty()
		dp.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		dp.SetIntValue(7)
		dp.Attributes().PutStr("note", tok)
	}

	origRows, rejects := transform.MetricRows(md, transform.Options{Limits: cfg.Limits.toTransform(), Redactor: me.opts.Redactor})
	if len(rejects) != 0 || len(origRows) != 2 {
		t.Fatalf("MetricRows got %d rows, %d rejects; want 2, 0", len(origRows), len(rejects))
	}
	fp0 := origRows[0]["point_fingerprint"].(string)
	fp1 := origRows[1]["point_fingerprint"].(string)
	if fp0 == fp1 {
		t.Fatalf("expected distinct ordinal point_fingerprints after redaction, both = %s", fp0)
	}

	pushErr := me.pushMetricsData(context.Background(), md)
	if pushErr == nil || consumererror.IsPermanent(pushErr) {
		t.Fatalf("pushMetricsData = %v, want retryable error", pushErr)
	}
	var mdErr consumererror.Metrics
	if !errors.As(pushErr, &mdErr) {
		t.Fatalf("error %T does not wrap pmetric.Metrics", pushErr)
	}
	if mdErr.Data().DataPointCount() != 2 {
		t.Fatalf("retry payload DataPointCount = %d, want 2 (ordinal peer 0 preserved)", mdErr.Data().DataPointCount())
	}

	dps := mdErr.Data().ResourceMetrics().At(0).ScopeMetrics().At(0).Metrics().At(0).Gauge().DataPoints()
	if got0, _ := dps.At(0).Attributes().Get("note"); got0.Str() != "sk-live-aaaa1111" {
		t.Fatalf("retry peer 0 mutated: got %q, want unredacted original", got0.Str())
	}
	if got1, _ := dps.At(1).Attributes().Get("note"); got1.Str() != "sk-live-bbbb2222" {
		t.Fatalf("retry point 1 mutated: got %q, want unredacted original", got1.Str())
	}
	if valCount := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_redacted_values", metadata.AttrMatchType, "value"); valCount != 4 {
		t.Fatalf("redacted_values after first push = %d, want 4 (2 baseline + 2 push, no double-count)", valCount)
	}

	retryRows, _ := transform.MetricRows(mdErr.Data(), me.opts)
	if len(retryRows) != 2 || retryRows[0]["point_fingerprint"] != fp0 || retryRows[1]["point_fingerprint"] != fp1 {
		t.Fatalf("retry point_fingerprints = [%v, %v], want [%s, %s]", retryRows[0]["point_fingerprint"], retryRows[1]["point_fingerprint"], fp0, fp1)
	}
	app.appendFn = func(_ context.Context, rows [][]byte) bqi.AppendOutcome {
		return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
	}
	if err := me.pushMetricsData(context.Background(), mdErr.Data()); err != nil {
		t.Fatalf("retry pushMetricsData failed: %v", err)
	}
}

func TestStartFailsClosedWhenOffloaderCannotBeBuilt(t *testing.T) {
	cfg := validConfig()
	cfg.Offload.Enabled = true
	cfg.Offload.Bucket = "" // invalid offload configuration

	e, err := newTracesExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()}, cfg)
	if err != nil {
		t.Fatalf("newTracesExporter failed unexpectedly: %v", err)
	}
	startErr := e.start(context.Background(), componenttest.NewNopHost())
	if startErr == nil {
		t.Fatal("expected start to fail closed when offloader cannot be constructed")
	}
	if !strings.Contains(startErr.Error(), "building offloader") {
		t.Fatalf("start error = %v, want context about building offloader", startErr)
	}
}

func TestStartFailsClosedWhenLimitsInvalid(t *testing.T) {
	cases := []struct {
		name string
		set  func(*LimitsConfig, int)
	}{
		{"max_attribute_count", func(l *LimitsConfig, v int) { l.MaxAttributeCount = v }},
		{"max_event_count", func(l *LimitsConfig, v int) { l.MaxEventCount = v }},
		{"max_link_count", func(l *LimitsConfig, v int) { l.MaxLinkCount = v }},
		{"max_nesting_depth", func(l *LimitsConfig, v int) { l.MaxNestingDepth = v }},
		{"max_collection_size", func(l *LimitsConfig, v int) { l.MaxCollectionSize = v }},
		{"max_attribute_key_bytes", func(l *LimitsConfig, v int) { l.MaxAttributeKeyBytes = v }},
		{"max_value_bytes", func(l *LimitsConfig, v int) { l.MaxValueBytes = v }},
	}
	tel := component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()}
	for _, tc := range cases {
		for _, badVal := range []int{0, -1} {
			cfg := validConfig()
			tc.set(&cfg.Limits, badVal)
			e, err := newTracesExporter(tel, cfg)
			if err != nil {
				t.Fatalf("%s=%d newTracesExporter failed unexpectedly: %v", tc.name, badVal, err)
			}
			startErr := e.start(context.Background(), componenttest.NewNopHost())
			if startErr == nil {
				t.Fatalf("%s=%d expected start to fail closed when Validate was skipped", tc.name, badVal)
			}
			if !strings.Contains(startErr.Error(), "validating limits") || !strings.Contains(startErr.Error(), tc.name) {
				t.Fatalf("%s=%d start error = %v, want validating limits and %s", tc.name, badVal, startErr, tc.name)
			}
		}
	}

	t.Run("invalid_limits_preserved_alongside_offloader_error", func(t *testing.T) {
		cfg := validConfig()
		cfg.Limits.MaxValueBytes = 0
		cfg.Offload.Enabled = true
		cfg.Offload.Bucket = ""
		e, err := newTracesExporter(tel, cfg)
		if err != nil {
			t.Fatalf("newTracesExporter failed unexpectedly: %v", err)
		}
		startErr := e.start(context.Background(), componenttest.NewNopHost())
		if startErr == nil {
			t.Fatal("expected start to fail closed when both limits and offload are invalid")
		}
		if !strings.Contains(startErr.Error(), "validating limits:") || !strings.Contains(startErr.Error(), "building offloader:") {
			t.Fatalf("start error = %v, want both validating limits: and building offloader:", startErr)
		}
	})
}

func TestStartLogsWarnWhenRetryOnFailureDisabled(t *testing.T) {
	srv := bqfake.NewServer(t)
	cfg := validConfig()
	cfg.Endpoint.URL = srv.Addr()
	cfg.Endpoint.Insecure = true
	cfg.Endpoint.WithoutAuthentication = true
	cfg.BackOffConfig.Enabled = false

	core, logs := observer.New(zap.WarnLevel)
	set := component.TelemetrySettings{
		Logger:        zap.New(core),
		MeterProvider: noop.NewMeterProvider(),
	}
	e, err := newTracesExporter(set, cfg)
	if err != nil {
		t.Fatalf("newTracesExporter failed: %v", err)
	}
	if err := e.start(context.Background(), componenttest.NewNopHost()); err != nil {
		t.Fatalf("start failed: %v", err)
	}
	t.Cleanup(func() {
		exporterTestShutdownChecked(t, e, false)
	})

	warnEntries := logs.FilterMessageSnippet("retry_on_failure").All()
	if len(warnEntries) == 0 {
		t.Fatalf("expected startup Warn log when retry_on_failure is disabled, got %v", logs.All())
	}
}

func TestNormalizeEndpointURL(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{in: "localhost:9050", want: "localhost:9050"},
		{in: "bigquery.googleapis.com:443/", want: "bigquery.googleapis.com:443"},
		{in: "http://localhost:9050", want: "localhost:9050"},
		{in: "HTTP://localhost:9090/", want: "localhost:9090"},
		{in: "https://localhost:9050/", want: "localhost:9050"},
		{in: "HTTP://127.0.0.1:9050/", want: "127.0.0.1:9050"},
		{in: "HTTPS://bigquerystorage.example.com:443/", want: "bigquerystorage.example.com:443"},
		{in: "  http://[::1]:9050/  ", want: "[::1]:9050"},
		{in: "dns:///localhost:9050", want: "dns:///localhost:9050"},
		{in: "passthrough:///localhost:9050", want: "passthrough:///localhost:9050"},
		{in: "http://", want: ""},
		{in: "https:///", want: ""},
		{in: "/", want: ""},
		{in: "   ", want: ""},
		{in: "http://   /", want: ""},
	}
	for _, tc := range cases {
		if got := normalizeEndpointURL(tc.in); got != tc.want {
			t.Errorf("normalizeEndpointURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestWriterClientOptionsRejectsEmptyNormalizedEndpointURL(t *testing.T) {
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filepath.Join(t.TempDir(), "missing-adc.json"))

	for _, rawURL := range []string{
		"http://",
		"https://",
		"HTTP://",
		"http:///",
		"https:///",
		"/",
		"///",
		"   ",
		"\t\n",
		"http://   /",
	} {
		for _, noAuth := range []bool{false, true} {
			cfg := validConfig()
			cfg.Endpoint.URL = rawURL
			cfg.Endpoint.WithoutAuthentication = noAuth
			e := newSignalExporter(component.TelemetrySettings{Logger: zap.NewNop()}, cfg, cfg.Traces.Table, schema.SpansTableSchema())
			if _, err := e.writerClientOptions(context.Background()); err == nil || !strings.Contains(err.Error(), "endpoint.url must specify a non-empty target") {
				t.Errorf("writerClientOptions() for endpoint.url=%q (without_auth=%v) = %v, want non-empty target error", rawURL, noAuth, err)
			}
		}

		cfg := validConfig()
		cfg.Endpoint.URL = rawURL
		cfg.Endpoint.Insecure = true
		cfg.Endpoint.WithoutAuthentication = true
		e := newSignalExporter(component.TelemetrySettings{Logger: zap.NewNop()}, cfg, cfg.Traces.Table, schema.SpansTableSchema())
		if err := e.start(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "endpoint.url must specify a non-empty target") {
			t.Errorf("start() for endpoint.url=%q = %v, want non-empty target error", rawURL, err)
		}
	}
}

func TestEndpointURLWithHTTPSchemeValidatesStartsAndDeliversSpans(t *testing.T) {
	for _, tc := range []struct {
		name   string
		prefix string
		suffix string
	}{
		{name: "http scheme", prefix: "http://"},
		{name: "https scheme with trailing slash", prefix: "https://", suffix: "/"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := bqfake.NewServer(t)
			ctx := context.Background()

			factory := NewFactory()
			cfg := factory.CreateDefaultConfig().(*Config)
			cfg.Project = "my-project"
			cfg.Dataset = "otel"
			cfg.Endpoint.URL = tc.prefix + srv.Addr() + tc.suffix
			cfg.Endpoint.Insecure = true
			cfg.Endpoint.WithoutAuthentication = true
			cfg.TimeoutSettings.Timeout = 5 * time.Second

			if err := cfg.Validate(); err != nil {
				t.Fatalf("cfg.Validate() = %v, want nil for %q", err, cfg.Endpoint.URL)
			}

			set := exportertest.NewNopSettings(factory.Type())
			exp, err := factory.CreateTraces(ctx, set, cfg)
			if err != nil {
				t.Fatalf("CreateTraces: %v", err)
			}
			if err := exp.Start(ctx, componenttest.NewNopHost()); err != nil {
				t.Fatalf("Start: %v", err)
			}

			td := ptrace.NewTraces()
			rs := td.ResourceSpans().AppendEmpty()
			rs.Resource().Attributes().PutStr("service.name", "http-endpoint-test")
			sp := rs.ScopeSpans().AppendEmpty().Spans().AppendEmpty()
			sp.SetTraceID(pcommon.TraceID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16})
			sp.SetSpanID(pcommon.SpanID{1, 2, 3, 4, 5, 6, 7, 8})
			sp.SetName("scheme-stripped-dial")
			now := time.Date(2026, 8, 12, 16, 0, 0, 0, time.UTC)
			sp.SetStartTimestamp(pcommon.NewTimestampFromTime(now))
			sp.SetEndTimestamp(pcommon.NewTimestampFromTime(now.Add(5 * time.Millisecond)))

			if err := exp.ConsumeTraces(ctx, td); err != nil {
				t.Fatalf("ConsumeTraces: %v", err)
			}

			shutdownCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			if err := exp.Shutdown(shutdownCtx); err != nil {
				t.Fatalf("Shutdown: %v", err)
			}

			if got := srv.RowCount("otel_spans"); got != 1 {
				t.Fatalf("srv.RowCount(otel_spans) = %d, want 1", got)
			}
		})
	}
}

func TestPushMidRunSchemaDriftIsRetryableWithoutQuarantining(t *testing.T) {
	driftErr := status.Error(codes.InvalidArgument, "Incompatible schema: missing required field foo")
	e, _ := newTestTracesExporter(t, bqi.AppendOutcome{
		Verdict: bqi.Classify(driftErr),
		Err:     driftErr,
	})
	host := &fakeStatusHost{}
	e.host = host
	quarantined, qStream := withQuarantine(t, e.signalExporter, bqi.AppendOutcome{})

	pushErr := e.pushTraceData(context.Background(), newTestTraces(2))
	if pushErr == nil || consumererror.IsPermanent(pushErr) {
		t.Fatalf("pushTraceData error = %v, want non-permanent retryable error on mid-run schema drift", pushErr)
	}
	if qStream.appended != 0 || len(quarantined.rows) != 0 {
		t.Fatalf("quarantined rows = %d, want 0 on mid-run schema drift", len(quarantined.rows))
	}
	if len(host.events) != 1 || host.events[0].Status() != componentstatus.StatusRecoverableError {
		t.Fatalf("reported statuses = %v, want [StatusRecoverableError]", host.events)
	}
}

// TestCollectorMultiSignalPartialStartFailure verifies NV-07: when one signal
// exporter (logs) fails Start inside a multi-signal Collector service while
// sibling signals (traces, metrics) succeed, service.Start aborts startup
// fail-closed and Shutdown cleans up already-started exporters without leaks.
func TestCollectorMultiSignalPartialStartFailure(t *testing.T) {
	originalAdmin := newDestinationAdmin
	originalWriter := newManagedWriterClient
	t.Cleanup(func() {
		newDestinationAdmin = originalAdmin
		newManagedWriterClient = originalWriter
	})

	runCase := func(t *testing.T, failLogs bool) {
		t.Helper()
		bqSrv := bqfake.NewServer(t)
		newManagedWriterClient = func(ctx context.Context, project string, _ ...option.ClientOption) (*managedwriter.Client, error) {
			return managedwriter.NewClient(ctx, project, bqSrv.WriteClientOptions()...)
		}

		var mu sync.Mutex
		var readTables []string
		newDestinationAdmin = func(context.Context, string, string, ...option.ClientOption) (destinationAdmin, error) {
			byID := map[string]fakeTableMetadataResponse{
				"otel_spans": {metadata: &bq.TableMetadata{
					Schema: testsupport.MustBigQuerySchema(t, schema.SpansTableSchema()),
				}},
				"otel_metrics": {metadata: &bq.TableMetadata{
					Schema: testsupport.MustBigQuerySchema(t, schema.MetricsTableSchema()),
				}},
			}
			if failLogs {
				byID["otel_logs"] = fakeTableMetadataResponse{
					err: &googleapi.Error{Code: stdhttp.StatusNotFound, Message: "Not found: Table my-project:otel.otel_logs"},
				}
			} else {
				byID["otel_logs"] = fakeTableMetadataResponse{metadata: &bq.TableMetadata{
					Schema: testsupport.MustBigQuerySchema(t, schema.LogsTableSchema()),
				}}
			}
			return &recordingFakeAdmin{
				inner: &fakeDestinationAdmin{
					datasetMetadata:   &bq.DatasetMetadata{},
					tableMetadataByID: byID,
				},
				onRead: func(id string) {
					mu.Lock()
					readTables = append(readTables, id)
					mu.Unlock()
				},
			}, nil
		}

		cfg := validConfig()
		cfg.Credentials.JSON = configopaque.String(`{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":"rtok"}`)
		cfg.AutoCreate.Tables = false

		nopType := component.MustNewType("nop")
		bqFactory := NewFactory()
		nopRecvFactory := receivertest.NewNopFactory()
		nopRecvID := component.NewID(nopType)
		bqExpID := component.NewID(bqFactory.Type())

		set := service.Settings{
			BuildInfo:          component.NewDefaultBuildInfo(),
			ReceiversConfigs:   map[component.ID]component.Config{nopRecvID: nopRecvFactory.CreateDefaultConfig()},
			ReceiversFactories: map[component.Type]receiver.Factory{nopType: nopRecvFactory},
			ExportersConfigs:   map[component.ID]component.Config{bqExpID: cfg},
			ExportersFactories: map[component.Type]exporter.Factory{bqFactory.Type(): bqFactory},
			TelemetryFactory: telemetry.NewFactory(
				func() component.Config { return nil },
				telemetrytest.WithLogger(zap.NewNop(), nil),
			),
		}
		svcCfg := service.Config{
			Pipelines: pipelines.Config{
				pipeline.NewID(pipeline.SignalTraces):  {Receivers: []component.ID{nopRecvID}, Exporters: []component.ID{bqExpID}},
				pipeline.NewID(pipeline.SignalLogs):    {Receivers: []component.ID{nopRecvID}, Exporters: []component.ID{bqExpID}},
				pipeline.NewID(pipeline.SignalMetrics): {Receivers: []component.ID{nopRecvID}, Exporters: []component.ID{bqExpID}},
			},
		}

		ctx := context.Background()
		srv, err := service.New(ctx, set, svcCfg)
		if err != nil {
			t.Fatalf("service.New: %v", err)
		}

		startErr := srv.Start(ctx)
		shutCtx, shutCancel := context.WithTimeout(ctx, exporterTestWaitTimeout)
		defer shutCancel()
		shutdownErr := srv.Shutdown(shutCtx)
		if shutdownErr == nil && shutCtx.Err() != nil {
			shutdownErr = shutCtx.Err()
		}
		if shutdownErr != nil {
			t.Fatalf("service.Shutdown: %v", shutdownErr)
		}

		if failLogs {
			if startErr == nil {
				t.Fatal("service.Start succeeded when logs exporter failed Start; want fail-closed startup abort")
			}
			if !strings.Contains(startErr.Error(), "otel_logs") {
				t.Fatalf("service.Start error = %v, want logs table failure detail", startErr)
			}
			if !slices.Contains(readTables, "otel_logs") {
				t.Fatalf("expected otel_logs metadata read during startup, got %v", readTables)
			}
		} else {
			if startErr != nil {
				t.Fatalf("service.Start failed when all signals valid: %v", startErr)
			}
			for _, wantTbl := range []string{"otel_spans", "otel_logs", "otel_metrics"} {
				if !slices.Contains(readTables, wantTbl) {
					t.Fatalf("expected %s metadata read during startup, got %v", wantTbl, readTables)
				}
			}
		}
	}

	t.Run("logs failure aborts multi-signal collector start and shuts down cleanly", func(t *testing.T) {
		runCase(t, true)
	})
	t.Run("all signals valid starts and shuts down cleanly", func(t *testing.T) {
		runCase(t, false)
	})
}

type recordingFakeAdmin struct {
	inner  destinationAdmin
	onRead func(string)
}

func (r *recordingFakeAdmin) DatasetMetadata(ctx context.Context) (*bq.DatasetMetadata, error) {
	return r.inner.DatasetMetadata(ctx)
}

func (r *recordingFakeAdmin) CreateDataset(ctx context.Context, md *bq.DatasetMetadata) error {
	return r.inner.CreateDataset(ctx, md)
}

func (r *recordingFakeAdmin) TableMetadata(ctx context.Context, id string) (*bq.TableMetadata, error) {
	if r.onRead != nil {
		r.onRead(id)
	}
	return r.inner.TableMetadata(ctx, id)
}

func (r *recordingFakeAdmin) CreateTable(ctx context.Context, id string, md *bq.TableMetadata) error {
	return r.inner.CreateTable(ctx, id, md)
}

func (r *recordingFakeAdmin) UpdateTable(ctx context.Context, id string, md bq.TableMetadataToUpdate, etag string) error {
	return r.inner.UpdateTable(ctx, id, md, etag)
}

func (r *recordingFakeAdmin) RoutineMetadata(ctx context.Context, id string) (*bq.RoutineMetadata, error) {
	return r.inner.RoutineMetadata(ctx, id)
}

func (r *recordingFakeAdmin) RunDDL(ctx context.Context, sql string) error {
	return r.inner.RunDDL(ctx, sql)
}

func (r *recordingFakeAdmin) Close() error {
	return r.inner.Close()
}

func TestPushLogsV1SkipsPreservePeersAndRedactionCopyWhenFastPath(t *testing.T) {
	run := func(t *testing.T, synthesizeInsertID bool, withExplicitIDOnRetried bool, wantRetryCount int, wantRedactions int64) {
		t.Helper()
		reader := sdkmetric.NewManualReader()
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })

		cfg := validConfig()
		cfg.Logs.SynthesizeInsertID = synthesizeInsertID
		cfg.Redaction.Enabled = true
		cfg.Redaction.BlockedValuePatterns = []string{`sk-live-[0-9a-z]+`}

		set := component.TelemetrySettings{
			Logger:        zap.NewNop(),
			MeterProvider: mp,
		}
		tel, err := metadata.NewTelemetry(mp)
		if err != nil {
			t.Fatal(err)
		}
		se := newSignalExporter(set, cfg, cfg.Logs.Table, schema.LogsTableSchema())
		if se.startErr != nil {
			t.Fatal(se.startErr)
		}
		se.tel = tel
		le := &logsExporter{se}

		enc, err := protoenc.New(schema.LogsTableSchema())
		if err != nil {
			t.Fatal(err)
		}
		tempErr := status.Error(codes.Unavailable, "slice 1 temporary error")
		app := &fakeAppender{
			outcome: bqi.AppendOutcome{
				AcknowledgedRows: 1,
				AckedRanges:      [][2]int{{0, 1}},
				Verdict:          bqi.Classify(tempErr),
				Err:              tempErr,
			},
		}
		le.enc = enc
		le.writer = app

		ld := plog.NewLogs()
		sl := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
		for i, tok := range []string{"sk-live-aaaa1111", "sk-live-bbbb2222"} {
			lr := sl.LogRecords().AppendEmpty()
			lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
			lr.Body().SetStr("identical body")
			lr.Attributes().PutStr("note", tok)
			if i == 1 && withExplicitIDOnRetried {
				lr.Attributes().PutStr("logging.googleapis.com/insertId", "upstream-1")
			}
		}

		pushErr := le.pushLogData(context.Background(), ld)
		if pushErr == nil || consumererror.IsPermanent(pushErr) {
			t.Fatalf("pushLogData = %v, want retryable error", pushErr)
		}
		var ldErr consumererror.Logs
		if !errors.As(pushErr, &ldErr) {
			t.Fatalf("error %T does not wrap plog.Logs", pushErr)
		}
		if got := ldErr.Data().LogRecordCount(); got != wantRetryCount {
			t.Fatalf("retry payload LogRecordCount = %d, want %d", got, wantRetryCount)
		}
		if valCount := metricInt64SumWithAttr(t, reader, "otelcol_exporter_bigquery_redacted_values", metadata.AttrMatchType, "value"); valCount != wantRedactions {
			t.Fatalf("redacted_values = %d, want %d", valCount, wantRedactions)
		}
	}

	t.Run("SynthesizeInsertID=false skips PreserveLogOrdinalPeers and Redactor copy", func(t *testing.T) {
		run(t, false, false, 1, 2)
	})
	t.Run("SynthesizeInsertID=true with explicit upstream insert_id on retried record skips PreserveLogOrdinalPeers and Redactor copy", func(t *testing.T) {
		run(t, true, true, 1, 2)
	})
	t.Run("SynthesizeInsertID=true without upstream insert_id preserves ordinal peer without double redaction", func(t *testing.T) {
		run(t, true, false, 2, 2)
	})
}

func TestPushLogsStreamingWireWithOffloadEnabled(t *testing.T) {
	cfg := validConfig()
	tel, err := metadata.NewTelemetry(noop.NewMeterProvider())
	if err != nil {
		t.Fatal(err)
	}
	se := newSignalExporter(component.TelemetrySettings{Logger: zap.NewNop()}, cfg, cfg.Logs.Table, schema.LogsTableSchema())
	if se.startErr != nil {
		t.Fatal(se.startErr)
	}
	se.tel = tel

	enc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	store := offload.NewMemoryBlobStore()
	off, err := offload.New(store, offload.Options{
		Bucket:         "test-offload-bucket",
		Prefix:         "otel",
		Authorizer:     "projects/p/locations/us/connections/bq-gcs",
		MinBytes:       128,
		MaxObjectBytes: 65536,
		Timeout:        5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	var capturedRows [][]byte
	app := &fakeAppender{
		appendFn: func(_ context.Context, rows [][]byte) bqi.AppendOutcome {
			for _, r := range rows {
				capturedRows = append(capturedRows, slices.Clone(r))
			}
			return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
		},
	}

	fixedNow := time.Unix(1_700_000_000, 0).UTC()
	se.enc = enc
	se.writer = app
	se.opts.PayloadOffloader = off
	se.opts.Now = func() time.Time { return fixedNow }
	le := &logsExporter{se}

	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "edge-proxy")
	rl.Resource().Attributes().PutStr("k8s.pod.name", "edge-proxy-0")
	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().SetName("access-log")

	// Two small records (<128 B) that must bypass offload mutation and double-encoding,
	// and one oversized record (>=128 B) whose body is offloaded cleanly.
	for i := range 3 {
		lr := sl.LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000 + int64(i)*1_000_000))
		if i == 2 {
			lr.Body().SetStr(strings.Repeat("payload-", 32))
		} else {
			lr.Body().SetStr(fmt.Sprintf("GET /healthz %d", i))
		}
		lr.Attributes().PutStr("http.request.method", "GET")
	}

	if err := le.pushLogData(context.Background(), ld); err != nil {
		t.Fatalf("pushLogData() error = %v", err)
	}
	if len(capturedRows) != 3 {
		t.Fatalf("capturedRows = %d, want 3", len(capturedRows))
	}
	if store.Count() != 1 {
		t.Fatalf("offloaded blob count = %d, want 1 (small records must not offload)", store.Count())
	}

	// Compare streaming wire output against fresh legacy LogRows + Encode parity.
	legacyRows, rejects := transform.LogRows(ld, se.opts)
	if len(rejects) != 0 || len(legacyRows) != 3 {
		t.Fatalf("LogRows = (%d, %+v)", len(legacyRows), rejects)
	}
	fd, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{
		Syntax:      proto.String("proto2"),
		Name:        proto.String("logs_row.proto"),
		MessageType: []*descriptorpb.DescriptorProto{enc.Descriptor()},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	md := fd.Messages().Get(0)
	for i, rowBytes := range capturedRows {
		wantBytes, err := enc.Encode(legacyRows[i])
		if err != nil {
			t.Fatalf("enc.Encode(%d) error = %v", i, err)
		}
		gotMsg := dynamicpb.NewMessage(md)
		if err := proto.Unmarshal(rowBytes, gotMsg); err != nil {
			t.Fatalf("unmarshal streamed row %d: %v", i, err)
		}
		wantMsg := dynamicpb.NewMessage(md)
		if err := proto.Unmarshal(wantBytes, wantMsg); err != nil {
			t.Fatalf("unmarshal legacy row %d: %v", i, err)
		}
		if !proto.Equal(gotMsg, wantMsg) {
			t.Errorf("row %d decoded protobuf mismatch between streaming and legacy paths:\ngot:  %v\nwant: %v", i, gotMsg, wantMsg)
		}
	}
}

type resScopeMutatingLogOffloader struct{}

func (resScopeMutatingLogOffloader) OffloadSpan(_ context.Context, _ ptrace.Span, _ pcommon.Resource, _ pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	return nil, nil
}

func (resScopeMutatingLogOffloader) OffloadLog(_ context.Context, lr plog.LogRecord, res pcommon.Resource, scope pcommon.InstrumentationScope) ([]transform.PayloadRef, error) {
	lr.Body().SetStr("<offloaded-body>")
	lr.Attributes().PutStr("custom.log_name", "mutated-log-name")
	lr.SetEventName("mutated.event")
	res.Attributes().PutStr("service.name", "mutated-svc")
	res.Attributes().PutStr("offload.res_tag", "r1")
	scope.Attributes().PutStr("offload.scope_tag", "s1")
	return []transform.PayloadRef{{
		AttributePath: "body",
		ObjectRef:     transform.ObjectRef{URI: "gs://bucket/obj-mutated"},
	}}, nil
}

// Regression test verifying that when SynthesizeInsertID is true and an
// offloader mutates log body, log attributes, resource attributes, or scope
// attributes, StreamLogRows matches legacy LogRows+Encode across insert_id,
// log_name, event_name, service_name, resource, and instrumentation_scope.
func TestPushLogsStreamingWireMutatedOffloadMatchesLegacyIdentityAndAttributes(t *testing.T) {
	enc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	fd, err := protodesc.NewFile(&descriptorpb.FileDescriptorProto{
		Syntax:      proto.String("proto2"),
		Name:        proto.String("logs_row.proto"),
		MessageType: []*descriptorpb.DescriptorProto{enc.Descriptor()},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	md := fd.Messages().Get(0)
	fixedNow := time.Unix(1_700_000_000, 0).UTC()

	store := offload.NewMemoryBlobStore()
	realOff, err := offload.New(store, offload.Options{
		Bucket:         "test-offload-bucket",
		Prefix:         "otel",
		Authorizer:     "projects/p/locations/us/connections/bq-gcs",
		MinBytes:       64,
		MaxObjectBytes: 65536,
		Timeout:        5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}

	buildLogs := func() plog.Logs {
		ld := plog.NewLogs()
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", "orig-svc")
		rl.Resource().Attributes().PutStr("k8s.pod.name", "orig-pod")
		sl := rl.ScopeLogs().AppendEmpty()
		sl.Scope().SetName("orig-scope")
		sl.Scope().Attributes().PutStr("scope.k", "orig")

		lr0 := sl.LogRecords().AppendEmpty()
		lr0.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		lr0.SetEventName("orig.event")
		lr0.Body().SetStr(strings.Repeat("B", 128))
		lr0.Attributes().PutStr("custom.log_name", "orig-log-name")
		lr0.Attributes().PutStr("large", strings.Repeat("A", 128))

		lr1 := sl.LogRecords().AppendEmpty()
		lr1.SetTimestamp(pcommon.Timestamp(1_700_000_000_001_000_000))
		lr1.SetEventName("small.event")
		lr1.Body().SetStr("small body")
		lr1.Attributes().PutStr("custom.log_name", "orig-log-name")
		return ld
	}

	for _, tc := range []struct {
		name     string
		off      transform.PayloadOffloader
		wantRows int
	}{
		{name: "real_offloader_body_and_attr_mutated", off: realOff, wantRows: 2},
		{name: "legacy_offloader_resource_and_scope_mutated", off: resScopeMutatingLogOffloader{}, wantRows: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validConfig()
			cfg.Logs.SynthesizeInsertID = true
			cfg.Logs.LogNameAttribute = "custom.log_name"
			tel, err := metadata.NewTelemetry(noop.NewMeterProvider())
			if err != nil {
				t.Fatal(err)
			}
			se := newSignalExporter(component.TelemetrySettings{Logger: zap.NewNop()}, cfg, cfg.Logs.Table, schema.LogsTableSchema())
			if se.startErr != nil {
				t.Fatal(se.startErr)
			}
			se.tel = tel

			var capturedRows [][]byte
			se.enc = enc
			se.writer = &fakeAppender{
				appendFn: func(_ context.Context, rows [][]byte) bqi.AppendOutcome {
					for _, r := range rows {
						capturedRows = append(capturedRows, slices.Clone(r))
					}
					return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
				},
			}
			se.opts.PayloadOffloader = tc.off
			se.opts.Now = func() time.Time { return fixedNow }
			le := &logsExporter{se}

			ld := buildLogs()
			if err := le.pushLogData(context.Background(), ld); err != nil {
				t.Fatalf("pushLogData() error = %v", err)
			}
			if len(capturedRows) != tc.wantRows {
				t.Fatalf("capturedRows = %d, want %d", len(capturedRows), tc.wantRows)
			}

			legacyRows, rejects := transform.LogRows(buildLogs(), se.opts)
			if len(rejects) != 0 || len(legacyRows) != tc.wantRows {
				t.Fatalf("LogRows = (%d, %+v)", len(legacyRows), rejects)
			}
			for i, rowBytes := range capturedRows {
				wantBytes, err := enc.Encode(legacyRows[i])
				if err != nil {
					t.Fatalf("enc.Encode(%d): %v", i, err)
				}
				gotMsg := dynamicpb.NewMessage(md)
				if err := proto.Unmarshal(rowBytes, gotMsg); err != nil {
					t.Fatalf("unmarshal streamed row %d: %v", i, err)
				}
				wantMsg := dynamicpb.NewMessage(md)
				if err := proto.Unmarshal(wantBytes, wantMsg); err != nil {
					t.Fatalf("unmarshal legacy row %d: %v", i, err)
				}
				if !proto.Equal(gotMsg, wantMsg) {
					t.Errorf("row %d decoded protobuf mismatch:\ngot:  %v\nwant: %v", i, gotMsg, wantMsg)
				}
			}
		})
	}
}

func TestSelfTelemetrySignalAndStreamRoleContract(t *testing.T) {
	srv := bqfake.NewServer(t)
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })

	cfg := validConfig()
	cfg.Endpoint.URL = srv.Addr()
	cfg.Endpoint.Insecure = true
	cfg.Endpoint.WithoutAuthentication = true
	cfg.Quarantine.Enabled = true
	cfg.Limits.MaxAttributeCount = 1

	set := component.TelemetrySettings{
		Logger:        zap.NewNop(),
		MeterProvider: provider,
	}
	ctx := context.Background()
	host := componenttest.NewNopHost()

	te, err := newTracesExporter(set, cfg)
	if err != nil {
		t.Fatalf("newTracesExporter: %v", err)
	}
	if err := te.start(ctx, host); err != nil {
		t.Fatalf("traces start: %v", err)
	}
	t.Cleanup(func() { exporterTestShutdownChecked(t, te, false) })

	le, err := newLogsExporter(set, cfg)
	if err != nil {
		t.Fatalf("newLogsExporter: %v", err)
	}
	if err := le.start(ctx, host); err != nil {
		t.Fatalf("logs start: %v", err)
	}
	t.Cleanup(func() { exporterTestShutdownChecked(t, le, false) })

	me, err := newMetricsExporter(set, cfg)
	if err != nil {
		t.Fatalf("newMetricsExporter: %v", err)
	}
	if err := me.start(ctx, host); err != nil {
		t.Fatalf("metrics start: %v", err)
	}
	t.Cleanup(func() { exporterTestShutdownChecked(t, me, false) })

	// Traces: 1 valid span + 1 over-limit span routed to quarantine, plus an
	// extra valid-only batch so primary and quarantine append counts differ.
	td := newTestTraces(2)
	badSpan := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(1)
	badSpan.Attributes().PutStr("k1", "v1")
	badSpan.Attributes().PutStr("k2", "v2")
	if err := te.pushTraceData(ctx, td); err != nil {
		t.Fatalf("pushTraceData: %v", err)
	}
	if err := te.pushTraceData(ctx, newTestTraces(1)); err != nil {
		t.Fatalf("pushTraceData extra valid-only: %v", err)
	}

	// Logs: 1 valid log + 1 over-limit log routed to quarantine.
	ld := plog.NewLogs()
	sl := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
	lrGood := sl.LogRecords().AppendEmpty()
	lrGood.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	lrGood.Body().SetStr("ok")
	lrBad := sl.LogRecords().AppendEmpty()
	lrBad.SetTimestamp(pcommon.Timestamp(1_700_000_000_001_000_000))
	lrBad.Body().SetStr("bad")
	lrBad.Attributes().PutStr("k1", "v1")
	lrBad.Attributes().PutStr("k2", "v2")
	if err := le.pushLogData(ctx, ld); err != nil {
		t.Fatalf("pushLogData: %v", err)
	}

	// Metrics: 1 valid point + 1 over-limit point routed to quarantine.
	md := pmetric.NewMetrics()
	sm := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty()
	m := sm.Metrics().AppendEmpty()
	m.SetName("demo.gauge")
	dps := m.SetEmptyGauge().DataPoints()
	dpGood := dps.AppendEmpty()
	dpGood.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	dpGood.SetIntValue(10)
	dpBad := dps.AppendEmpty()
	dpBad.SetTimestamp(pcommon.Timestamp(1_700_000_000_001_000_000))
	dpBad.SetIntValue(20)
	dpBad.Attributes().PutStr("k1", "v1")
	dpBad.Attributes().PutStr("k2", "v2")
	if err := me.pushMetricsData(ctx, md); err != nil {
		t.Fatalf("pushMetricsData: %v", err)
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &rm); err != nil {
		t.Fatalf("Collect: %v", err)
	}

	writerLifecycle := map[string]bool{
		"otelcol_exporter_bigquery_append_result_wait":      true,
		"otelcol_exporter_bigquery_inflight_requests":       true,
		"otelcol_exporter_bigquery_stream_retirements":      true,
		"otelcol_exporter_bigquery_timeouts_after_dispatch": true,
		"otelcol_exporter_bigquery_unresolved_results":      true,
	}
	validSignals := map[string]bool{
		schema.SignalLogs:    true,
		schema.SignalMetrics: true,
		schema.SignalSpans:   true,
	}
	validRoles := map[string]bool{
		"primary":    true,
		"quarantine": true,
	}

	type sigRole struct {
		signal string
		role   string
	}
	seenSignals := map[string]map[string]bool{}
	seenSigRoles := map[string]map[sigRole]bool{}
	waitCounts := map[sigRole]uint64{}

	checkAttrs := func(name string, attrs attribute.Set) {
		sig, ok := attrs.Value(metadata.AttrSignal)
		if !ok || !validSignals[sig.AsString()] {
			t.Errorf("%s point missing valid %s label: %v", name, metadata.AttrSignal, attrs.ToSlice())
		} else {
			if seenSignals[name] == nil {
				seenSignals[name] = map[string]bool{}
			}
			seenSignals[name][sig.AsString()] = true
		}

		role, hasRole := attrs.Value(metadata.AttrStreamRole)
		if writerLifecycle[name] {
			if !hasRole || !validRoles[role.AsString()] {
				t.Errorf("writer-lifecycle metric %s missing valid %s label: %v", name, metadata.AttrStreamRole, attrs.ToSlice())
			} else {
				if seenSigRoles[name] == nil {
					seenSigRoles[name] = map[sigRole]bool{}
				}
				seenSigRoles[name][sigRole{signal: sig.AsString(), role: role.AsString()}] = true
			}
		} else if hasRole {
			t.Errorf("non-writer-lifecycle metric %s emitted forbidden %s=%q label", name, metadata.AttrStreamRole, role.AsString())
		}
	}

	for _, scope := range rm.ScopeMetrics {
		for _, m := range scope.Metrics {
			switch d := m.Data.(type) {
			case metricdata.Sum[int64]:
				for _, dp := range d.DataPoints {
					checkAttrs(m.Name, dp.Attributes)
				}
			case metricdata.Histogram[float64]:
				for _, dp := range d.DataPoints {
					checkAttrs(m.Name, dp.Attributes)
					if m.Name == "otelcol_exporter_bigquery_append_result_wait" {
						sig, okSig := dp.Attributes.Value(metadata.AttrSignal)
						role, okRole := dp.Attributes.Value(metadata.AttrStreamRole)
						if okSig && okRole {
							waitCounts[sigRole{signal: sig.AsString(), role: role.AsString()}] += dp.Count
						}
					}
				}
			case metricdata.Gauge[int64]:
				for _, dp := range d.DataPoints {
					checkAttrs(m.Name, dp.Attributes)
				}
			case metricdata.Gauge[float64]:
				for _, dp := range d.DataPoints {
					checkAttrs(m.Name, dp.Attributes)
				}
			default:
				t.Errorf("metric %s has unhandled metricdata type %T", m.Name, m.Data)
			}
		}
	}

	for _, metricName := range []string{
		"otelcol_exporter_bigquery_acknowledged_rows",
		"otelcol_exporter_bigquery_append_bytes",
		"otelcol_exporter_bigquery_rejected_rows",
		"otelcol_exporter_bigquery_quarantined_rows",
	} {
		for _, sig := range []string{schema.SignalLogs, schema.SignalMetrics, schema.SignalSpans} {
			if !seenSignals[metricName][sig] {
				t.Errorf("%s missing %s=%q data point (seen: %v)", metricName, metadata.AttrSignal, sig, seenSignals[metricName])
			}
		}
	}

	for _, lifecycleMetric := range []string{
		"otelcol_exporter_bigquery_append_result_wait",
		"otelcol_exporter_bigquery_inflight_requests",
	} {
		for _, sig := range []string{schema.SignalLogs, schema.SignalMetrics, schema.SignalSpans} {
			for _, role := range []string{"primary", "quarantine"} {
				if !seenSigRoles[lifecycleMetric][sigRole{signal: sig, role: role}] {
					t.Errorf("%s missing {%s=%q, %s=%q} data point (seen: %v)",
						lifecycleMetric, metadata.AttrSignal, sig, metadata.AttrStreamRole, role, seenSigRoles[lifecycleMetric])
				}
			}
		}
	}

	wantWaitCounts := map[sigRole]uint64{
		{signal: schema.SignalSpans, role: "primary"}:      2,
		{signal: schema.SignalSpans, role: "quarantine"}:   1,
		{signal: schema.SignalLogs, role: "primary"}:       1,
		{signal: schema.SignalLogs, role: "quarantine"}:    1,
		{signal: schema.SignalMetrics, role: "primary"}:    1,
		{signal: schema.SignalMetrics, role: "quarantine"}: 1,
	}
	for sr, want := range wantWaitCounts {
		if got := waitCounts[sr]; got != want {
			t.Errorf("otelcol_exporter_bigquery_append_result_wait count for {%s=%q, %s=%q} = %d, want %d",
				metadata.AttrSignal, sr.signal, metadata.AttrStreamRole, sr.role, got, want)
		}
	}
}

type fakeCloser struct {
	closeFn func() error
	closed  atomic.Int32
}

func (f *fakeCloser) Close() error {
	f.closed.Add(1)
	if f.closeFn != nil {
		return f.closeFn()
	}
	return nil
}

func TestSignalExporterShutdownPropagatesContext(t *testing.T) {
	t.Run("stalled_primary_gives_quarantine_concurrent_flush_budget_and_cleans_up", func(t *testing.T) {
		te, primary := newTestTracesExporter(t, bqi.AppendOutcome{})
		se := te.signalExporter

		lifetimeCtx, lifetimeCancel := context.WithCancel(context.Background())
		se.lifetimeCtx = lifetimeCtx
		se.lifetimeCancel = lifetimeCancel

		var authCleaned bool
		se.authCleanup = []func(){func() { authCleaned = true }}

		primaryEntered := make(chan struct{})
		quarantineDone := make(chan struct{})
		var (
			primaryHadDeadline               bool
			quarantineHadDeadline            bool
			quarantineSawPrimaryEntered      bool
			quarantineSawLiveCtx             bool
			quarantineFinishedBeforeDeadline bool
		)
		primary.closeContextFn = func(ctx context.Context) error {
			_, primaryHadDeadline = ctx.Deadline()
			close(primaryEntered)
			<-ctx.Done()
			select {
			case <-quarantineDone:
				quarantineFinishedBeforeDeadline = true
			default:
			}
			return ctx.Err()
		}
		quarantine := &fakeAppender{
			closeContextFn: func(ctx context.Context) error {
				_, quarantineHadDeadline = ctx.Deadline()
				select {
				case <-primaryEntered:
					quarantineSawPrimaryEntered = true
				case <-ctx.Done():
					return ctx.Err()
				}
				quarantineSawLiveCtx = ctx.Err() == nil
				close(quarantineDone)
				return nil
			},
		}
		se.quarantine = quarantine

		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		start := time.Now()
		err := se.shutdown(ctx)
		elapsed := time.Since(start)

		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("shutdown(100ms) = %v, want context.DeadlineExceeded", err)
		}
		if elapsed > 2*time.Second {
			t.Fatalf("shutdown(100ms) took %v, expected prompt return near 100ms", elapsed)
		}
		if !primaryHadDeadline || !quarantineHadDeadline {
			t.Fatalf("shutdown did not propagate deadline context: primary=%v quarantine=%v",
				primaryHadDeadline, quarantineHadDeadline)
		}
		if primary.closed != 1 || quarantine.closed != 1 {
			t.Fatalf("closed counts = (primary=%d, quarantine=%d), want (1, 1)",
				primary.closed, quarantine.closed)
		}
		if !quarantineSawPrimaryEntered {
			t.Fatal("expected quarantine CloseContext to overlap with primary CloseContext (not run sequentially quarantine-first)")
		}
		if !quarantineSawLiveCtx {
			t.Fatal("expected quarantine CloseContext to start with a live shutdown context concurrently with primary")
		}
		if !quarantineFinishedBeforeDeadline {
			t.Fatal("expected quarantine CloseContext to finish before primary's shutdown deadline expired")
		}
		if lifetimeCtx.Err() == nil {
			t.Fatal("expected lifetimeCancel to be invoked during shutdown")
		}
		if !authCleaned {
			t.Fatal("expected authCleanup to run during shutdown")
		}
		if se.writer != nil || se.quarantine != nil {
			t.Fatal("expected writer and quarantine fields to be cleared after shutdown")
		}
	})

	t.Run("concurrent_primary_and_quarantine_errors_joined_in_fixed_order", func(t *testing.T) {
		te, primary := newTestTracesExporter(t, bqi.AppendOutcome{})
		se := te.signalExporter

		lifetimeCtx, lifetimeCancel := context.WithCancel(context.Background())
		se.lifetimeCtx = lifetimeCtx
		se.lifetimeCancel = lifetimeCancel

		errPrimary := errors.New("primary close failed")
		errQuarantine := errors.New("quarantine close failed")
		primaryEntered := make(chan struct{})
		quarantineEntered := make(chan struct{})
		quarantineFinished := make(chan struct{})
		var (
			primarySawLiveLifetime    bool
			quarantineSawLiveLifetime bool
		)
		// Symmetric rendezvous: both primary and quarantine must enter
		// CloseContext concurrently before quarantine finishes first and
		// unblocks primary, so neither sequential primary-first nor sequential
		// quarantine-first can pass, while joined errors keep fixed primary-
		// then-quarantine order.
		primary.closeContextFn = func(ctx context.Context) error {
			primarySawLiveLifetime = lifetimeCtx.Err() == nil
			close(primaryEntered)
			select {
			case <-quarantineEntered:
			case <-ctx.Done():
				return ctx.Err()
			}
			select {
			case <-quarantineFinished:
				return errPrimary
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		quarantine := &fakeAppender{
			closeContextFn: func(ctx context.Context) error {
				quarantineSawLiveLifetime = lifetimeCtx.Err() == nil
				close(quarantineEntered)
				select {
				case <-primaryEntered:
				case <-ctx.Done():
					return ctx.Err()
				}
				close(quarantineFinished)
				return errQuarantine
			},
		}
		se.quarantine = quarantine

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err := se.shutdown(ctx)
		if !errors.Is(err, errPrimary) || !errors.Is(err, errQuarantine) {
			t.Fatalf("shutdown() = %v, want both %v and %v", err, errPrimary, errQuarantine)
		}
		wantJoined := errors.Join(errPrimary, errQuarantine).Error()
		if err.Error() != wantJoined {
			t.Fatalf("shutdown() error order = %q, want %q", err.Error(), wantJoined)
		}
		if !primarySawLiveLifetime || !quarantineSawLiveLifetime {
			t.Fatalf("lifetime context canceled before writers finished: primary=%v quarantine=%v",
				primarySawLiveLifetime, quarantineSawLiveLifetime)
		}
		if lifetimeCtx.Err() == nil {
			t.Fatal("expected lifetimeCancel to be invoked after writers finished")
		}
	})

	for _, tc := range []struct {
		name      string
		makeCtx   func() (context.Context, context.CancelFunc)
		wantErr   error
		blockWait bool
	}{
		{
			name: "deadline_exceeded_cancels_lifetime_before_closing_clients",
			makeCtx: func() (context.Context, context.CancelFunc) {
				return context.WithTimeout(context.Background(), 100*time.Millisecond)
			},
			wantErr:   context.DeadlineExceeded,
			blockWait: true,
		},
		{
			name: "canceled_context_cancels_lifetime_before_closing_clients",
			makeCtx: func() (context.Context, context.CancelFunc) {
				ctx, cancel := context.WithCancel(context.Background())
				cancel()
				return ctx, cancel
			},
			wantErr: context.Canceled,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			te, primary := newTestTracesExporter(t, bqi.AppendOutcome{})
			se := te.signalExporter

			var (
				eventsMu sync.Mutex
				events   []string
			)
			record := func(ev string) {
				eventsMu.Lock()
				events = append(events, ev)
				eventsMu.Unlock()
			}

			lifetimeCtx, rawCancel := context.WithCancel(context.Background())
			se.lifetimeCtx = lifetimeCtx
			se.lifetimeCancel = func() {
				record("lifetimeCancel")
				rawCancel()
			}

			primary.closeContextFn = func(ctx context.Context) error {
				if tc.blockWait {
					<-ctx.Done()
				}
				return ctx.Err()
			}
			se.quarantine = &fakeAppender{
				closeContextFn: func(ctx context.Context) error {
					if tc.blockWait {
						<-ctx.Done()
					}
					return ctx.Err()
				},
			}

			errClientBlocked := errors.New("client Close blocked waiting for lifetime cancellation")
			var qClientSawCanceled, primaryClientSawCanceled bool
			qClient := &fakeCloser{
				closeFn: func() error {
					qClientSawCanceled = lifetimeCtx.Err() != nil
					timer := time.NewTimer(time.Second)
					defer timer.Stop()
					select {
					case <-lifetimeCtx.Done():
						record("quarantineClient.Close")
						return nil
					case <-timer.C:
						return errClientBlocked
					}
				},
			}
			primaryClient := &fakeCloser{
				closeFn: func() error {
					primaryClientSawCanceled = lifetimeCtx.Err() != nil
					timer := time.NewTimer(time.Second)
					defer timer.Stop()
					select {
					case <-lifetimeCtx.Done():
						record("client.Close")
						return nil
					case <-timer.C:
						return errClientBlocked
					}
				},
			}
			se.quarantineClient = qClient
			se.client = primaryClient
			se.authCleanup = []func(){func() { record("authCleanup") }}

			ctx, cancel := tc.makeCtx()
			defer cancel()
			start := time.Now()
			err := se.shutdown(ctx)
			elapsed := time.Since(start)

			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("shutdown() = %v, want %v", err, tc.wantErr)
			}
			if errors.Is(err, errClientBlocked) {
				t.Fatal("client Close() blocked because lifetimeCancel did not run first")
			}
			if elapsed > 2*time.Second {
				t.Fatalf("shutdown() took %v, expected prompt return", elapsed)
			}
			if !qClientSawCanceled || !primaryClientSawCanceled {
				t.Fatalf("lifetime context not canceled before client Close(): quarantineClient=%v client=%v",
					qClientSawCanceled, primaryClientSawCanceled)
			}
			wantEvents := []string{"lifetimeCancel", "quarantineClient.Close", "client.Close", "authCleanup"}
			if !slices.Equal(events, wantEvents) {
				t.Fatalf("cleanup order = %v, want %v", events, wantEvents)
			}
			if qClient.closed.Load() != 1 || primaryClient.closed.Load() != 1 {
				t.Fatalf("client close counts = (quarantine=%d, primary=%d), want (1, 1)",
					qClient.closed.Load(), primaryClient.closed.Load())
			}
			if se.quarantineClient != nil || se.client != nil {
				t.Fatal("expected client fields to be cleared after shutdown")
			}
		})
	}

	t.Run("quarantine_only_shutdown_propagates_error", func(t *testing.T) {
		wantErr := errors.New("quarantine-only close failed")
		q := &fakeAppender{closeErr: wantErr}
		se := &signalExporter{quarantine: q}
		if err := exporterTestShutdown(se); !errors.Is(err, wantErr) || errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("shutdown() = %v, want %v (without timeout)", err, wantErr)
		}
		if q.closed != 1 || se.quarantine != nil {
			t.Fatalf("quarantine closed=%d field=%v, want 1 and nil", q.closed, se.quarantine)
		}
	})

	t.Run("normal_shutdown_passes_context_and_succeeds", func(t *testing.T) {
		te, primary := newTestTracesExporter(t, bqi.AppendOutcome{})
		se := te.signalExporter

		type ctxKey struct{}
		wantVal := "shutdown-trace"
		var primaryGot, quarantineGot any
		primary.closeContextFn = func(ctx context.Context) error {
			primaryGot = ctx.Value(ctxKey{})
			return nil
		}
		quarantine := &fakeAppender{
			closeContextFn: func(ctx context.Context) error {
				quarantineGot = ctx.Value(ctxKey{})
				return nil
			},
		}
		se.quarantine = quarantine

		baseCtx, cancel := context.WithTimeout(context.Background(), exporterTestWaitTimeout)
		defer cancel()
		ctx := context.WithValue(baseCtx, ctxKey{}, wantVal)
		err := se.shutdown(ctx)
		if err == nil && baseCtx.Err() != nil {
			err = baseCtx.Err()
		}
		if err != nil {
			t.Fatalf("shutdown() = %v, want nil", err)
		}
		if primaryGot != wantVal || quarantineGot != wantVal {
			t.Fatalf("shutdown context value = (primary=%v, quarantine=%v), want %q",
				primaryGot, quarantineGot, wantVal)
		}
	})
}

// syncAppender is a concurrency-safe rowAppender double for race-tested
// concurrent push vs. shutdown scenarios.
type syncAppender struct {
	appendFn       func(context.Context, [][]byte) bqi.AppendOutcome
	closeContextFn func(context.Context) error
	appended       atomic.Int32
	closed         atomic.Int32
}

func (a *syncAppender) Append(ctx context.Context, rows [][]byte) bqi.AppendOutcome {
	a.appended.Add(1)
	if a.appendFn != nil {
		return a.appendFn(ctx, rows)
	}
	return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
}

func (a *syncAppender) Close() error {
	return a.CloseContext(context.Background())
}

func (a *syncAppender) CloseContext(ctx context.Context) error {
	a.closed.Add(1)
	if a.closeContextFn != nil {
		return a.closeContextFn(ctx)
	}
	return nil
}

func TestSignalExporterShutdownConcurrentPush(t *testing.T) {
	for _, tc := range []struct {
		name        string
		multiplexed bool
	}{
		{name: "multiplexed", multiplexed: true},
		{name: "simplex", multiplexed: false},
	} {
		t.Run("public_factory_concurrent_push_during_stalled_shutdown_returns_retryable_error/"+tc.name, func(t *testing.T) {
			originalAdmin := newDestinationAdmin
			originalWriter := newManagedWriterClient
			t.Cleanup(func() {
				newDestinationAdmin = originalAdmin
				newManagedWriterClient = originalWriter
			})

			bqSrv := bqfake.NewServer(t)
			bqSrv.SeedDataset("my-project", "otel", "US")
			if err := bqSrv.SeedTable("my-project", "otel", "otel_spans", schema.SpansTableSchema()); err != nil {
				t.Fatalf("SeedTable spans: %v", err)
			}
			if err := bqSrv.SeedTable("my-project", "otel", "otel_quarantine", schema.QuarantineTableSchema()); err != nil {
				t.Fatalf("SeedTable quarantine: %v", err)
			}

			firstSendEntered := make(chan struct{})
			releaseFirstSend := make(chan struct{})
			var firstSendOnce sync.Once
			releaseFirst := sync.OnceFunc(func() { close(releaseFirstSend) })
			defer releaseFirst()
			bqSrv.SetBeforeCommitHook(func(table string, serialized [][]byte) [][]byte {
				if strings.HasSuffix(table, "/otel_spans") || table == "otel_spans" {
					firstSendOnce.Do(func() {
						close(firstSendEntered)
						<-releaseFirstSend
					})
				}
				return serialized
			})

			newManagedWriterClient = func(ctx context.Context, project string, _ ...option.ClientOption) (*managedwriter.Client, error) {
				clientOpts := bqSrv.WriteClientOptions()
				if tc.multiplexed {
					clientOpts = append(clientOpts, managedwriter.WithMultiplexing())
				}
				return managedwriter.NewClient(ctx, project, clientOpts...)
			}
			newDestinationAdmin = func(context.Context, string, string, ...option.ClientOption) (destinationAdmin, error) {
				return &fakeDestinationAdmin{
					datasetMetadata: &bq.DatasetMetadata{},
					tableMetadataByID: map[string]fakeTableMetadataResponse{
						"otel_spans": {metadata: &bq.TableMetadata{
							Schema: testsupport.MustBigQuerySchema(t, schema.SpansTableSchema()),
						}},
						"otel_quarantine": {metadata: &bq.TableMetadata{
							Schema: testsupport.MustBigQuerySchema(t, schema.QuarantineTableSchema()),
						}},
					},
				}, nil
			}

			cfg := validConfig()
			cfg.Credentials.JSON = configopaque.String(`{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":"rtok"}`)
			cfg.AutoCreate.Tables = false
			cfg.Quarantine.Enabled = true
			cfg.Write.EnableMultiplexing = tc.multiplexed
			cfg.QueueSettings = configoptional.None[exporterhelper.QueueBatchConfig]()
			cfg.BackOffConfig.Enabled = false

			exp, err := NewFactory().CreateTraces(context.Background(), exportertest.NewNopSettings(metadata.Type), cfg)
			if err != nil {
				t.Fatalf("CreateTraces: %v", err)
			}
			if err := exp.Start(context.Background(), componenttest.NewNopHost()); err != nil {
				t.Fatalf("Start: %v", err)
			}

			firstDone := make(chan error, 1)
			firstExited := make(chan struct{})
			go func() {
				defer close(firstExited)
				firstDone <- exp.ConsumeTraces(context.Background(), newTestTraces(1))
			}()

			shutdownStarted := false
			defer func() {
				releaseFirst()
				if !shutdownStarted {
					exporterTestComponentShutdownCleanup(t, exp)
				}
				exporterTestWaitClosedNonFatal(t, firstExited, exporterTestWaitTimeout, "first ConsumeTraces goroutine")
			}()

			exporterTestWaitClosed(t, firstSendEntered, exporterTestWaitTimeout, "first send to reach BigQuery fake")

			shutdownDone := make(chan error, 1)
			shutdownExited := make(chan struct{})
			shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer shutdownCancel()
			shutdownStarted = true
			go func() {
				defer close(shutdownExited)
				shutdownDone <- exp.Shutdown(shutdownCtx)
			}()
			defer func() {
				releaseFirst()
				exporterTestWaitClosedNonFatal(t, shutdownExited, exporterTestWaitTimeout, "Shutdown goroutine")
			}()

			// Send concurrent batches while Shutdown is waiting on the stalled
			// first send. Once Shutdown detaches the writers, ConsumeTraces must
			// return a retryable error carrying the unacknowledged spans rather
			// than panicking on a nil writer.
			var secondErr error
			exporterTestWaitCondition(t, 3*time.Second, time.Millisecond, "concurrent ConsumeTraces to observe detached writer", func() bool {
				secondErr = exp.ConsumeTraces(context.Background(), newTestTraces(2))
				return secondErr != nil
			})

			releaseFirst()

			if err := exporterTestWaitRecv(t, firstDone, exporterTestWaitTimeout, "first ConsumeTraces result"); err != nil && consumererror.IsPermanent(err) {
				t.Fatalf("first ConsumeTraces returned permanent error during shutdown: %v", err)
			}
			if err := exporterTestWaitRecv(t, shutdownDone, exporterTestWaitTimeout, "Shutdown result"); err != nil {
				t.Fatalf("Shutdown unexpected error: %v", err)
			}
			assertRetryableTraces := func(label string, err error, wantSpans int) {
				t.Helper()
				if err == nil {
					t.Fatalf("%s: expected retryable error, got nil", label)
				}
				if consumererror.IsPermanent(err) {
					t.Fatalf("%s: error must be retryable, got permanent: %v", label, err)
				}
				var retryTraces consumererror.Traces
				if !errors.As(err, &retryTraces) {
					t.Fatalf("%s: expected consumererror.Traces for retryable unacknowledged spans, got %T: %v", label, err, err)
				}
				if got := retryTraces.Data().SpanCount(); got != wantSpans {
					t.Fatalf("%s: retryable span count = %d, want %d", label, got, wantSpans)
				}
			}
			assertRetryableTraces("concurrent ConsumeTraces during Shutdown", secondErr, 2)
			// Also exercise ConsumeTraces strictly after Shutdown detached
			// e.writer so the detached-writer path is guaranteed to execute
			// through the public factory even if the concurrent call entered
			// Writer.Append before detach.
			assertRetryableTraces("post-Shutdown ConsumeTraces on detached writer", exp.ConsumeTraces(context.Background(), newTestTraces(2)), 2)
		})
	}

	t.Run("traces_logs_metrics_detached_writer_returns_retryable_unacked_indices", func(t *testing.T) {
		qEnc, err := protoenc.New(schema.QuarantineTableSchema())
		if err != nil {
			t.Fatalf("protoenc.New(quarantine): %v", err)
		}

		t.Run("traces", func(t *testing.T) {
			te, _ := newTestTracesExporter(t, bqi.AppendOutcome{})
			se := te.signalExporter
			se.cfg.Quarantine.Enabled = true
			se.quarantineEnc = qEnc

			closeEntered := make(chan struct{})
			releaseClose := make(chan struct{})
			closeRelease := sync.OnceFunc(func() { close(releaseClose) })
			defer closeRelease()
			primary := &syncAppender{
				closeContextFn: func(context.Context) error {
					close(closeEntered)
					<-releaseClose
					return nil
				},
			}
			quarantine := &syncAppender{}
			se.writer = primary
			se.quarantine = quarantine

			shutdownDone := make(chan error, 1)
			shutdownExited := make(chan struct{})
			go func() {
				defer close(shutdownExited)
				shutdownDone <- exporterTestShutdown(se)
			}()
			defer func() {
				closeRelease()
				exporterTestWaitClosedNonFatal(t, shutdownExited, exporterTestWaitTimeout, "shutdown goroutine")
			}()
			exporterTestWaitClosed(t, closeEntered, exporterTestWaitTimeout, "primary Close entry")

			// Batch with 2 valid spans plus 1 invalid (empty trace ID) rejected row.
			td := newTestTraces(2)
			bad := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().AppendEmpty()
			bad.SetName("invalid-zero-trace")

			pushErr := te.pushTraceData(context.Background(), td)
			closeRelease()
			if err := exporterTestWaitRecv(t, shutdownDone, exporterTestWaitTimeout, "shutdown result"); err != nil {
				t.Fatalf("shutdown() = %v, want nil", err)
			}
			if pushErr == nil {
				t.Fatal("expected retryable error on detached writer, got nil")
			}
			if consumererror.IsPermanent(pushErr) {
				t.Fatalf("pushTraceData error must be retryable, got permanent: %v", pushErr)
			}
			var retry consumererror.Traces
			if !errors.As(pushErr, &retry) {
				t.Fatalf("expected consumererror.Traces, got %T: %v", pushErr, pushErr)
			}
			if got := retry.Data().SpanCount(); got != 2 {
				t.Fatalf("retryable span count = %d, want 2", got)
			}
			if primary.appended.Load() != 0 {
				t.Fatalf("detached primary should not be appended to, got %d", primary.appended.Load())
			}
		})

		t.Run("logs", func(t *testing.T) {
			le, _ := newTestLogsExporter(t, bqi.AppendOutcome{})
			se := le.signalExporter
			se.cfg.Quarantine.Enabled = true
			se.quarantineEnc = qEnc

			closeEntered := make(chan struct{})
			releaseClose := make(chan struct{})
			closeRelease := sync.OnceFunc(func() { close(releaseClose) })
			defer closeRelease()
			primary := &syncAppender{
				closeContextFn: func(context.Context) error {
					close(closeEntered)
					<-releaseClose
					return nil
				},
			}
			se.writer = primary
			se.quarantine = &syncAppender{}

			shutdownDone := make(chan error, 1)
			shutdownExited := make(chan struct{})
			go func() {
				defer close(shutdownExited)
				shutdownDone <- exporterTestShutdown(se)
			}()
			defer func() {
				closeRelease()
				exporterTestWaitClosedNonFatal(t, shutdownExited, exporterTestWaitTimeout, "shutdown goroutine")
			}()
			exporterTestWaitClosed(t, closeEntered, exporterTestWaitTimeout, "primary Close entry")

			ld := plog.NewLogs()
			sl := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
			for _, body := range []string{"one", "two"} {
				lr := sl.LogRecords().AppendEmpty()
				lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
				lr.Body().SetStr(body)
			}

			pushErr := le.pushLogData(context.Background(), ld)
			closeRelease()
			if err := exporterTestWaitRecv(t, shutdownDone, exporterTestWaitTimeout, "shutdown result"); err != nil {
				t.Fatalf("shutdown() = %v, want nil", err)
			}
			if pushErr == nil {
				t.Fatal("expected retryable error on detached writer, got nil")
			}
			if consumererror.IsPermanent(pushErr) {
				t.Fatalf("pushLogData error must be retryable, got permanent: %v", pushErr)
			}
			var retry consumererror.Logs
			if !errors.As(pushErr, &retry) {
				t.Fatalf("expected consumererror.Logs, got %T: %v", pushErr, pushErr)
			}
			if got := retry.Data().LogRecordCount(); got != 2 {
				t.Fatalf("retryable log count = %d, want 2", got)
			}
		})

		t.Run("metrics", func(t *testing.T) {
			me, _ := newTestMetricsExporter(t, bqi.AppendOutcome{})
			se := me.signalExporter
			se.cfg.Quarantine.Enabled = true
			se.quarantineEnc = qEnc

			closeEntered := make(chan struct{})
			releaseClose := make(chan struct{})
			closeRelease := sync.OnceFunc(func() { close(releaseClose) })
			defer closeRelease()
			primary := &syncAppender{
				closeContextFn: func(context.Context) error {
					close(closeEntered)
					<-releaseClose
					return nil
				},
			}
			se.writer = primary
			se.quarantine = &syncAppender{}

			shutdownDone := make(chan error, 1)
			shutdownExited := make(chan struct{})
			go func() {
				defer close(shutdownExited)
				shutdownDone <- exporterTestShutdown(se)
			}()
			defer func() {
				closeRelease()
				exporterTestWaitClosedNonFatal(t, shutdownExited, exporterTestWaitTimeout, "shutdown goroutine")
			}()
			exporterTestWaitClosed(t, closeEntered, exporterTestWaitTimeout, "primary Close entry")

			pushErr := me.pushMetricsData(context.Background(), newTestMetrics(2))
			closeRelease()
			if err := exporterTestWaitRecv(t, shutdownDone, exporterTestWaitTimeout, "shutdown result"); err != nil {
				t.Fatalf("shutdown() = %v, want nil", err)
			}
			if pushErr == nil {
				t.Fatal("expected retryable error on detached writer, got nil")
			}
			if consumererror.IsPermanent(pushErr) {
				t.Fatalf("pushMetricsData error must be retryable, got permanent: %v", pushErr)
			}
			var retry consumererror.Metrics
			if !errors.As(pushErr, &retry) {
				t.Fatalf("expected consumererror.Metrics, got %T: %v", pushErr, pushErr)
			}
			if got := retry.Data().DataPointCount(); got != 2 {
				t.Fatalf("retryable metric point count = %d, want 2", got)
			}
		})
	})

	t.Run("quarantine_concurrent_with_shutdown_detach_never_panics_or_races", func(t *testing.T) {
		reader := sdkmetric.NewManualReader()
		mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
		t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
		tel, err := metadata.NewTelemetry(mp)
		if err != nil {
			t.Fatal(err)
		}
		qEnc, err := protoenc.New(schema.QuarantineTableSchema())
		if err != nil {
			t.Fatal(err)
		}

		te, _ := newTestTracesExporter(t, bqi.AppendOutcome{})
		se := te.signalExporter
		se.tel = tel
		se.cfg.Quarantine.Enabled = true
		se.quarantineEnc = qEnc

		appendEntered := make(chan struct{})
		releaseAppend := make(chan struct{})
		appendRelease := sync.OnceFunc(func() { close(releaseAppend) })
		defer appendRelease()
		primary := &syncAppender{
			appendFn: func(context.Context, [][]byte) bqi.AppendOutcome {
				close(appendEntered)
				<-releaseAppend
				return bqi.AppendOutcome{
					RowErrors: []bqi.RowError{{Index: 0, Code: "INVALID_VALUE", Message: "bad row"}},
				}
			},
		}
		quarantine := &syncAppender{
			appendFn: func(context.Context, [][]byte) bqi.AppendOutcome {
				return bqi.AppendOutcome{
					Err:     errors.New("writer is closed"),
					Verdict: bqi.Verdict{Class: bqi.Retryable, Owner: bqi.OwnerExporterHelper, Label: bqi.LabelShutdown},
				}
			},
		}
		se.writer = primary
		se.quarantine = quarantine

		pushDone := make(chan error, 1)
		pushExited := make(chan struct{})
		go func() {
			defer close(pushExited)
			pushDone <- te.pushTraceData(context.Background(), newTestTraces(1))
		}()
		defer func() {
			appendRelease()
			exporterTestWaitClosedNonFatal(t, pushExited, exporterTestWaitTimeout, "pushTraceData goroutine")
		}()
		exporterTestWaitClosed(t, appendEntered, exporterTestWaitTimeout, "primary Append entry")

		// Shutdown detaches e.writer and e.quarantine while the in-flight push
		// is still inside primary.Append; once primary returns a RowError, the
		// push checks quarantine without racing or panicking.
		shutdownDone := make(chan error, 1)
		shutdownExited := make(chan struct{})
		go func() {
			defer close(shutdownExited)
			shutdownDone <- exporterTestShutdown(se)
		}()
		defer func() {
			appendRelease()
			exporterTestWaitClosedNonFatal(t, shutdownExited, exporterTestWaitTimeout, "shutdown goroutine")
		}()
		if err := exporterTestWaitRecv(t, shutdownDone, exporterTestWaitTimeout, "shutdown result"); err != nil {
			t.Fatalf("shutdown() = %v, want nil", err)
		}
		appendRelease()
		if err := exporterTestWaitRecv(t, pushDone, exporterTestWaitTimeout, "pushTraceData result"); err != nil {
			t.Fatalf("pushTraceData() = %v, want nil (all rows rejected as RowError)", err)
		}

		// Calling quarantineRows directly after detach (with a valid
		// QuarantineTableSchema row) must fail cleanly without panicking and
		// record quarantine_failed_rows with reason="row_error" (never
		// "serialization").
		validQuarantineRow := transform.Row{
			"ingest_time":   int64(1_700_000_000_000_000),
			"signal":        schema.SignalSpans,
			"error_code":    "ROW_ERROR",
			"error_message": "bad row",
			"raw_payload":   "{}",
		}
		se.quarantineRows(context.Background(), []transform.Row{validQuarantineRow}, "op-detached")

		// Also verify direct quarantineRows with nil quarantineEnc does not panic.
		se.quarantineEnc = nil
		se.quarantineRows(context.Background(), []transform.Row{validQuarantineRow}, "op-nil-enc")

		var rm metricdata.ResourceMetrics
		if err := reader.Collect(context.Background(), &rm); err != nil {
			t.Fatalf("Collect metrics: %v", err)
		}
		byReason := map[string]int64{}
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				if m.Name == "otelcol_exporter_bigquery_quarantine_failed_rows" {
					sum, ok := m.Data.(metricdata.Sum[int64])
					if !ok {
						t.Fatalf("unexpected metric data type %T", m.Data)
					}
					for _, dp := range sum.DataPoints {
						reasonVal, _ := dp.Attributes.Value(attribute.Key("reason"))
						byReason[reasonVal.AsString()] += dp.Value
					}
				}
			}
		}
		// Expect 3 row_error quarantine failures: 1 from the in-flight push whose
		// RowError resolved after shutdown detached quarantine, plus 2 from the
		// direct quarantineRows calls above.
		if byReason["row_error"] != 3 {
			t.Fatalf("quarantine_failed_rows[reason=row_error] = %d, want 3 (all reasons: %v)", byReason["row_error"], byReason)
		}
		if byReason["serialization"] != 0 {
			t.Fatalf("quarantine_failed_rows[reason=serialization] = %d, want 0 (all reasons: %v)", byReason["serialization"], byReason)
		}
	})

	t.Run("quarantine_snapshot_concurrent_with_shutdown_detach", func(t *testing.T) {
		qEnc, err := protoenc.New(schema.QuarantineTableSchema())
		if err != nil {
			t.Fatal(err)
		}

		runCase := func(t *testing.T, newExporter func(*testing.T) (*signalExporter, func(context.Context) error)) {
			t.Helper()
			se, push := newExporter(t)
			se.cfg.Quarantine.Enabled = true
			se.quarantineEnc = qEnc

			appendEntered := make(chan struct{})
			releaseAppend := make(chan struct{})
			appendRelease := sync.OnceFunc(func() { close(releaseAppend) })
			defer appendRelease()
			primary := &syncAppender{
				appendFn: func(context.Context, [][]byte) bqi.AppendOutcome {
					close(appendEntered)
					<-releaseAppend
					return bqi.AppendOutcome{
						RowErrors: []bqi.RowError{{Index: 0, Code: "INVALID_VALUE", Message: "bad row"}},
					}
				},
			}
			quarantine := &syncAppender{
				appendFn: func(context.Context, [][]byte) bqi.AppendOutcome {
					return bqi.AppendOutcome{
						Err:     errors.New("writer is closed"),
						Verdict: bqi.Verdict{Class: bqi.Retryable, Owner: bqi.OwnerExporterHelper, Label: bqi.LabelShutdown},
					}
				},
			}
			se.writer = primary
			se.quarantine = quarantine

			pushDone := make(chan error, 1)
			pushExited := make(chan struct{})
			go func() {
				defer close(pushExited)
				pushDone <- push(context.Background())
			}()
			defer func() {
				appendRelease()
				exporterTestWaitClosedNonFatal(t, pushExited, exporterTestWaitTimeout, "push goroutine")
			}()
			exporterTestWaitClosed(t, appendEntered, exporterTestWaitTimeout, "primary Append entry")

			// Release primary append and start shutdown concurrently without
			// waiting for either to finish first so activeQuarantine() races
			// directly against shutdown's writerMu-guarded detach.
			shutdownDone := make(chan error, 1)
			shutdownExited := make(chan struct{})
			go func() {
				defer close(shutdownExited)
				shutdownDone <- exporterTestShutdown(se)
			}()
			defer func() {
				appendRelease()
				exporterTestWaitClosedNonFatal(t, shutdownExited, exporterTestWaitTimeout, "shutdown goroutine")
			}()
			appendRelease()

			if err := exporterTestWaitRecv(t, shutdownDone, exporterTestWaitTimeout, "shutdown result"); err != nil {
				t.Fatalf("shutdown() = %v, want nil", err)
			}
			if err := exporterTestWaitRecv(t, pushDone, exporterTestWaitTimeout, "push result"); err != nil {
				t.Fatalf("push() = %v, want nil (all rows rejected as RowError)", err)
			}
			if got := quarantine.appended.Load(); got != 0 && got != 1 {
				t.Fatalf("quarantine.appended = %d, want 0 or 1", got)
			}
			if se.activeQuarantine() != nil {
				t.Fatal("expected quarantine writer to be detached after shutdown")
			}
		}

		t.Run("traces", func(t *testing.T) {
			runCase(t, func(t *testing.T) (*signalExporter, func(context.Context) error) {
				te, _ := newTestTracesExporter(t, bqi.AppendOutcome{})
				return te.signalExporter, func(ctx context.Context) error {
					return te.pushTraceData(ctx, newTestTraces(1))
				}
			})
		})
		t.Run("logs", func(t *testing.T) {
			runCase(t, func(t *testing.T) (*signalExporter, func(context.Context) error) {
				le, _ := newTestLogsExporter(t, bqi.AppendOutcome{})
				ld := plog.NewLogs()
				lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
				lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
				lr.Body().SetStr("bad-log")
				return le.signalExporter, func(ctx context.Context) error {
					return le.pushLogData(ctx, ld)
				}
			})
		})
		t.Run("metrics", func(t *testing.T) {
			runCase(t, func(t *testing.T) (*signalExporter, func(context.Context) error) {
				me, _ := newTestMetricsExporter(t, bqi.AppendOutcome{})
				return me.signalExporter, func(ctx context.Context) error {
					return me.pushMetricsData(ctx, newTestMetrics(1))
				}
			})
		})
	})

	t.Run("quarantine_detached_between_check_and_append_uses_stable_reference", func(t *testing.T) {
		qEnc, err := protoenc.New(schema.QuarantineTableSchema())
		if err != nil {
			t.Fatal(err)
		}
		encodeEntered := make(chan struct{})
		releaseEncode := make(chan struct{})
		encodeRelease := sync.OnceFunc(func() { close(releaseEncode) })
		defer encodeRelease()
		var encodeOnce sync.Once
		blockingEnc := funcRowEncoder(func(row transform.Row) ([]byte, error) {
			encodeOnce.Do(func() {
				close(encodeEntered)
				<-releaseEncode
			})
			return qEnc.Encode(row)
		})

		te, _ := newTestTracesExporter(t, bqi.AppendOutcome{})
		se := te.signalExporter
		se.cfg.Quarantine.Enabled = true
		se.quarantineEnc = blockingEnc

		se.writer = &syncAppender{
			appendFn: func(context.Context, [][]byte) bqi.AppendOutcome {
				return bqi.AppendOutcome{
					RowErrors: []bqi.RowError{{Index: 0, Code: "INVALID_VALUE", Message: "bad row"}},
				}
			},
		}
		quarantine := &syncAppender{
			appendFn: func(context.Context, [][]byte) bqi.AppendOutcome {
				return bqi.AppendOutcome{
					Err:     errors.New("writer is closed"),
					Verdict: bqi.Verdict{Class: bqi.Retryable, Owner: bqi.OwnerExporterHelper, Label: bqi.LabelShutdown},
				}
			},
		}
		se.quarantine = quarantine

		pushDone := make(chan error, 1)
		pushExited := make(chan struct{})
		go func() {
			defer close(pushExited)
			pushDone <- te.pushTraceData(context.Background(), newTestTraces(1))
		}()
		defer func() {
			encodeRelease()
			exporterTestWaitClosedNonFatal(t, pushExited, exporterTestWaitTimeout, "pushTraceData goroutine")
		}()
		exporterTestWaitClosed(t, encodeEntered, exporterTestWaitTimeout, "quarantine Encode entry")

		// Shutdown runs to completion and clears se.quarantine while
		// pushTraceData is paused inside quarantine encoding, between the
		// non-nil quarantine check and the quarantine Append call.
		shutdownDone := make(chan error, 1)
		shutdownExited := make(chan struct{})
		go func() {
			defer close(shutdownExited)
			shutdownDone <- exporterTestShutdown(se)
		}()
		defer func() {
			encodeRelease()
			exporterTestWaitClosedNonFatal(t, shutdownExited, exporterTestWaitTimeout, "shutdown goroutine")
		}()
		if err := exporterTestWaitRecv(t, shutdownDone, exporterTestWaitTimeout, "shutdown result"); err != nil {
			t.Fatalf("shutdown() = %v, want nil", err)
		}
		encodeRelease()
		if err := exporterTestWaitRecv(t, pushDone, exporterTestWaitTimeout, "pushTraceData result"); err != nil {
			t.Fatalf("pushTraceData() = %v, want nil", err)
		}
		if quarantine.appended.Load() != 1 {
			t.Fatalf("stable quarantine reference appended = %d, want 1", quarantine.appended.Load())
		}
	})
}

type detachedQuarantineResult struct {
	appendedRows       int
	quarantineOffloads int32
	quarantineEncodes  int32
	quarantineAppended int32
}

func newDetachedQuarantineExporter(
	t *testing.T, signal string, set component.TelemetrySettings,
) (*signalExporter, func(context.Context) error) {
	t.Helper()
	big := strings.Repeat("x", 8192)
	cfg := validConfig()
	cfg.Write.MaxRowBytes = 4096

	switch signal {
	case schema.SignalSpans:
		te, err := newTracesExporter(set, cfg)
		if err != nil {
			t.Fatal(err)
		}
		enc, err := protoenc.New(schema.SpansTableSchema())
		if err != nil {
			t.Fatal(err)
		}
		te.enc = enc

		td := newTestTraces(5)
		spans := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans()
		spans.At(1).SetEndTimestamp(0)
		spans.At(2).SetEndTimestamp(0)
		spans.At(3).SetTraceID(pcommon.TraceID{})
		spans.At(4).Attributes().PutStr("big", big)
		return te.signalExporter, func(ctx context.Context) error {
			return te.pushTraceData(ctx, td)
		}
	case schema.SignalLogs:
		cfg.Limits.MaxAttributeCount = 1
		le, err := newLogsExporter(set, cfg)
		if err != nil {
			t.Fatal(err)
		}
		enc, err := protoenc.New(schema.LogsTableSchema())
		if err != nil {
			t.Fatal(err)
		}
		le.enc = enc

		ld := plog.NewLogs()
		records := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords()
		for i := range 4 {
			r := records.AppendEmpty()
			r.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000 + uint64(i)*1_000_000))
			r.Body().SetStr(fmt.Sprintf("log-%d", i))
		}
		for _, i := range []int{1, 2} {
			records.At(i).Attributes().PutStr("k1", "v1")
			records.At(i).Attributes().PutStr("k2", "v2")
		}
		records.At(3).Body().SetStr(big)
		return le.signalExporter, func(ctx context.Context) error {
			return le.pushLogData(ctx, ld)
		}
	case schema.SignalMetrics:
		me, err := newMetricsExporter(set, cfg)
		if err != nil {
			t.Fatal(err)
		}
		enc, err := protoenc.New(schema.MetricsTableSchema())
		if err != nil {
			t.Fatal(err)
		}
		me.enc = enc

		md := newTestMetrics(4)
		dps := md.ResourceMetrics().At(0).ScopeMetrics().At(0).Metrics().At(0).Gauge().DataPoints()
		dps.At(1).SetTimestamp(0)
		dps.At(2).SetTimestamp(0)
		dps.At(3).Attributes().PutStr("big", big)
		return me.signalExporter, func(ctx context.Context) error {
			return me.pushMetricsData(ctx, md)
		}
	default:
		t.Fatalf("unexpected signal %q", signal)
		return nil, nil
	}
}

func runSignalCase(
	ctx context.Context,
	se *signalExporter,
	push func(context.Context) error,
	qEnc rowEncoder,
	quarantineEnabled bool,
) (detachedQuarantineResult, error) {
	var quarantineOffloads atomic.Int32
	var quarantineEncodes atomic.Int32
	var appendedRows atomic.Int32

	se.opts.MaxQuarantinePayloadBytes = 1
	se.opts.QuarantinePayloadOffloader = func(context.Context, string, []byte) transform.ObjectRef {
		quarantineOffloads.Add(1)
		return transform.ObjectRef{}
	}

	appendEntered := make(chan struct{})
	releaseAppend := make(chan struct{})
	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			close(releaseAppend)
		})
	}
	defer release()
	se.writer = &syncAppender{
		appendFn: func(_ context.Context, rows [][]byte) bqi.AppendOutcome {
			appendedRows.Store(int32(len(rows)))
			close(appendEntered)
			<-releaseAppend
			return bqi.AppendOutcome{
				RowErrors: []bqi.RowError{{Index: 0, Code: "INVALID_VALUE", Message: "bad row"}},
			}
		},
	}

	var quarantine *syncAppender
	if quarantineEnabled {
		se.cfg.Quarantine.Enabled = true
		se.quarantineEnc = funcRowEncoder(func(row transform.Row) ([]byte, error) {
			quarantineEncodes.Add(1)
			return qEnc.Encode(row)
		})
		quarantine = &syncAppender{}
		se.quarantine = quarantine
	}

	pushDone := make(chan error, 1)
	go func() {
		pushDone <- push(ctx)
	}()

	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case <-appendEntered:
	case <-timer.C:
		release()
		return detachedQuarantineResult{}, errors.New("primary.Append did not start within 5s")
	}

	shutdownDone := make(chan error, 1)
	go func() {
		shutdownDone <- se.shutdown(ctx)
	}()

	shutdownTimer := time.NewTimer(5 * time.Second)
	defer shutdownTimer.Stop()
	select {
	case shutdownErr := <-shutdownDone:
		release()
		if shutdownErr != nil {
			return detachedQuarantineResult{}, fmt.Errorf("shutdown(): %w", shutdownErr)
		}
	case <-shutdownTimer.C:
		release()
		drainCtx, cancelDrain := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancelDrain()
		var drainErrs []error
		select {
		case err := <-pushDone:
			if err != nil {
				drainErrs = append(drainErrs, fmt.Errorf("push drain: %w", err))
			}
		case <-drainCtx.Done():
		}
		select {
		case err := <-shutdownDone:
			if err != nil {
				drainErrs = append(drainErrs, fmt.Errorf("shutdown drain: %w", err))
			}
		case <-drainCtx.Done():
		}
		if len(drainErrs) > 0 {
			return detachedQuarantineResult{}, fmt.Errorf("shutdown() did not finish within 5s while primary.Append was blocked (drain errors: %w)", errors.Join(drainErrs...))
		}
		return detachedQuarantineResult{}, errors.New("shutdown() did not finish within 5s while primary.Append was blocked")
	}

	pushTimer := time.NewTimer(5 * time.Second)
	defer pushTimer.Stop()
	select {
	case err := <-pushDone:
		if err != nil {
			return detachedQuarantineResult{}, fmt.Errorf("push(): %w", err)
		}
	case <-pushTimer.C:
		return detachedQuarantineResult{}, errors.New("push() did not finish within 5s after releasing primary.Append")
	}

	var qAppended int32
	if quarantine != nil {
		qAppended = quarantine.appended.Load()
	}
	return detachedQuarantineResult{
		appendedRows:       int(appendedRows.Load()),
		quarantineOffloads: quarantineOffloads.Load(),
		quarantineEncodes:  quarantineEncodes.Load(),
		quarantineAppended: qAppended,
	}, nil
}

func TestSignalExporterQuarantineDetachedDuringPrimaryAppend(t *testing.T) {
	qEnc, err := protoenc.New(schema.QuarantineTableSchema())
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name        string
		signal      string
		wantReasons map[string]int64
		wantRows    int64
	}{
		{
			name:   "traces",
			signal: schema.SignalSpans,
			wantReasons: map[string]int64{
				string(transform.ReasonInvalidID):        1,
				string(transform.ReasonMissingTimestamp): 2,
				string(transform.ReasonRowBytes):         1,
				string(transform.ReasonRowError):         1,
			},
			wantRows: 5,
		},
		{
			name:   "logs",
			signal: schema.SignalLogs,
			wantReasons: map[string]int64{
				string(transform.ReasonAttributeCount): 2,
				string(transform.ReasonRowBytes):       1,
				string(transform.ReasonRowError):       1,
			},
			wantRows: 4,
		},
		{
			name:   "metrics",
			signal: schema.SignalMetrics,
			wantReasons: map[string]int64{
				string(transform.ReasonMissingTimestamp): 2,
				string(transform.ReasonRowBytes):         1,
				string(transform.ReasonRowError):         1,
			},
			wantRows: 4,
		},
	} {
		for _, quarantineEnabled := range []bool{true, false} {
			mode := "quarantine_disabled"
			if quarantineEnabled {
				mode = "quarantine_enabled"
			}
			t.Run(tc.name+"_"+mode, func(t *testing.T) {
				reader := sdkmetric.NewManualReader()
				mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
				t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
				core, logs := observer.New(zap.WarnLevel)
				set := component.TelemetrySettings{
					Logger:        zap.New(core),
					MeterProvider: mp,
				}

				se, push := newDetachedQuarantineExporter(t, tc.signal, set)
				res, err := runSignalCase(t.Context(), se, push, qEnc, quarantineEnabled)
				if err != nil {
					t.Fatal(err)
				}
				if res.appendedRows != 1 {
					t.Fatalf("primary appended rows = %d, want 1", res.appendedRows)
				}
				if res.quarantineOffloads != 0 {
					t.Fatalf("QuarantinePayloadOffloader calls = %d, want 0", res.quarantineOffloads)
				}
				if res.quarantineEncodes != 0 {
					t.Fatalf("quarantine encoder calls = %d, want 0", res.quarantineEncodes)
				}
				if res.quarantineAppended != 0 {
					t.Fatalf("quarantine.appended = %d, want 0", res.quarantineAppended)
				}

				gotRejected := metricInt64ByReasonForSignal(t, reader, "otelcol_exporter_bigquery_rejected_rows", tc.signal)
				if !maps.Equal(gotRejected, tc.wantReasons) {
					t.Fatalf("rejected_rows[signal=%s] = %v, want %v", tc.signal, gotRejected, tc.wantReasons)
				}
				if totalRejected := metricInt64SumOrZero(t, reader, "otelcol_exporter_bigquery_rejected_rows"); totalRejected != tc.wantRows {
					t.Fatalf("total rejected_rows = %d, want %d", totalRejected, tc.wantRows)
				}
				if got := metricInt64SumOrZero(t, reader, "otelcol_exporter_bigquery_quarantined_rows"); got != 0 {
					t.Fatalf("quarantined_rows = %d, want 0", got)
				}

				warned := logs.FilterMessage("quarantine append failed; unacknowledged quarantine rows are dropped").All()
				if !quarantineEnabled {
					if got := metricInt64SumOrZero(t, reader, "otelcol_exporter_bigquery_quarantine_failed_rows"); got != 0 {
						t.Fatalf("quarantine_failed_rows = %d, want 0 when quarantine disabled", got)
					}
					if len(warned) != 0 {
						t.Fatalf("quarantine failure warnings = %d, want 0 when quarantine disabled", len(warned))
					}
					return
				}

				gotFailed := metricInt64ByReasonForSignal(t, reader, "otelcol_exporter_bigquery_quarantine_failed_rows", tc.signal)
				if !maps.Equal(gotFailed, tc.wantReasons) {
					t.Fatalf("quarantine_failed_rows[signal=%s] = %v, want %v", tc.signal, gotFailed, tc.wantReasons)
				}
				if totalFailed := metricInt64SumOrZero(t, reader, "otelcol_exporter_bigquery_quarantine_failed_rows"); totalFailed != tc.wantRows {
					t.Fatalf("total quarantine_failed_rows = %d, want %d", totalFailed, tc.wantRows)
				}
				if len(warned) != 1 {
					t.Fatalf("quarantine failure warnings = %d, want 1", len(warned))
				}
				fields := warned[0].ContextMap()
				if fields["destination"] != quarantineTableID || fields["rows"] != tc.wantRows ||
					fields["acknowledged"] != int64(0) || fields["row_errors"] != int64(0) ||
					fields["error_code"] != bqi.LabelShutdown || fields["class"] != bqi.Retryable.String() {
					t.Fatalf("warning fields = %v, want destination=%s rows=%d acknowledged=0 row_errors=0 error_code=%s class=%s",
						fields, quarantineTableID, tc.wantRows, bqi.LabelShutdown, bqi.Retryable.String())
				}
				var gotReasons []string
				if rawReasons, ok := fields["reasons"].([]any); ok {
					for _, r := range rawReasons {
						s, _ := r.(string)
						gotReasons = append(gotReasons, s)
					}
				}
				if wantReasons := slices.Sorted(maps.Keys(tc.wantReasons)); !slices.Equal(gotReasons, wantReasons) {
					t.Fatalf("warning reasons = %v, want %v", gotReasons, wantReasons)
				}
			})
		}
	}
}

type funcRowEncoder func(transform.Row) ([]byte, error)

func (f funcRowEncoder) Encode(row transform.Row) ([]byte, error) { return f(row) }

func TestLogsExporterStartupWarnsOnRedactedFallbackIdentityAttrs(t *testing.T) {
	newSet := func() (component.TelemetrySettings, *observer.ObservedLogs) {
		core, logs := observer.New(zap.WarnLevel)
		return component.TelemetrySettings{
			Logger:        zap.New(core),
			MeterProvider: noop.NewMeterProvider(),
		}, logs
	}

	t.Run("warns on log.iostream with normalized key while Validate succeeds", func(t *testing.T) {
		set, logs := newSet()
		cfg := validConfig()
		cfg.Redaction.Enabled = true
		cfg.Redaction.BlockedKeys = []string{" LOG.IOSTREAM "}

		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate() unexpected error: %v", err)
		}
		if _, err := newLogsExporter(set, cfg); err != nil {
			t.Fatalf("newLogsExporter() unexpected error: %v", err)
		}

		warns := logs.FilterLevelExact(zap.WarnLevel).All()
		if len(warns) != 1 {
			t.Fatalf("warnings = %d, want 1 (%+v)", len(warns), warns)
		}
		ctxMap := warns[0].ContextMap()
		if ctxMap["column"] != "log_name" || ctxMap["config_field"] != "logs.log_name_attribute" {
			t.Fatalf("unexpected context fields: %+v", ctxMap)
		}
		if _, hasExplicit := ctxMap["explicit_attribute"]; hasExplicit {
			t.Fatalf("unexpected explicit_attribute on unset config: %+v", ctxMap)
		}
		if !strings.Contains(warns[0].Message, "while logs.log_name_attribute is unset") ||
			!strings.Contains(warns[0].Message, "may use a masked fallback for log_name") ||
			!strings.Contains(warns[0].Message, "with a non-empty string on every record") {
			t.Fatalf("unexpected unset warning wording: %q", warns[0].Message)
		}
		if gotAttrs, ok := ctxMap["matched_attributes"].([]any); !ok || len(gotAttrs) != 1 || gotAttrs[0] != "log.iostream" {
			t.Fatalf("matched_attributes = %#v, want [log.iostream]", ctxMap["matched_attributes"])
		}
	})

	t.Run("warns on glob colliding with both fallback lists", func(t *testing.T) {
		set, logs := newSet()
		cfg := validConfig()
		cfg.Redaction.Enabled = true
		cfg.Redaction.BlockedKeys = []string{"gcp.*"}

		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate() unexpected error: %v", err)
		}
		if _, err := newLogsExporter(set, cfg); err != nil {
			t.Fatalf("newLogsExporter() unexpected error: %v", err)
		}

		warns := logs.FilterLevelExact(zap.WarnLevel).All()
		if len(warns) != 2 {
			t.Fatalf("warnings = %d, want 2 (%+v)", len(warns), warns)
		}
		byCol := map[string]observer.LoggedEntry{}
		for _, w := range warns {
			col, _ := w.ContextMap()["column"].(string)
			byCol[col] = w
		}
		insertWarn, ok := byCol["insert_id"]
		if !ok {
			t.Fatalf("missing insert_id warning: %+v", warns)
		}
		if gotAttrs, ok := insertWarn.ContextMap()["matched_attributes"].([]any); !ok || len(gotAttrs) != 2 || gotAttrs[0] != "gcp.insert.id" || gotAttrs[1] != "gcp.insert_id" {
			t.Fatalf("insert_id matched_attributes = %#v, want [gcp.insert.id gcp.insert_id]", insertWarn.ContextMap()["matched_attributes"])
		}
		logNameWarn, ok := byCol["log_name"]
		if !ok {
			t.Fatalf("missing log_name warning: %+v", warns)
		}
		if gotAttrs, ok := logNameWarn.ContextMap()["matched_attributes"].([]any); !ok || len(gotAttrs) != 1 || gotAttrs[0] != "gcp.log_name" {
			t.Fatalf("log_name matched_attributes = %#v, want [gcp.log_name]", logNameWarn.ContextMap()["matched_attributes"])
		}
	})

	t.Run("covers every canonical fallback insert_id and log_name key", func(t *testing.T) {
		for _, key := range transform.DefaultInsertIDAttributes() {
			set, logs := newSet()
			cfg := validConfig()
			cfg.Redaction.Enabled = true
			cfg.Redaction.DisableDefaultKeys = true
			cfg.Redaction.BlockedKeys = []string{key}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate(%q): %v", key, err)
			}
			if _, err := newLogsExporter(set, cfg); err != nil {
				t.Fatalf("newLogsExporter(%q): %v", key, err)
			}
			if got := logs.FilterField(zap.String("column", "insert_id")).Len(); got != 1 {
				t.Fatalf("fallback insert_id key %q emitted %d warnings, want 1", key, got)
			}
		}
		for _, key := range transform.DefaultLogNameAttributes() {
			set, logs := newSet()
			cfg := validConfig()
			cfg.Redaction.Enabled = true
			cfg.Redaction.DisableDefaultKeys = true
			cfg.Redaction.BlockedKeys = []string{key}
			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate(%q): %v", key, err)
			}
			if _, err := newLogsExporter(set, cfg); err != nil {
				t.Fatalf("newLogsExporter(%q): %v", key, err)
			}
			if got := logs.FilterField(zap.String("column", "log_name")).Len(); got != 1 {
				t.Fatalf("fallback log_name key %q emitted %d warnings, want 1", key, got)
			}
		}
	})

	t.Run("warns with explicit-fallback wording when explicit attributes are set while fallback keys are blocked", func(t *testing.T) {
		set, logs := newSet()
		cfg := validConfig()
		cfg.Redaction.Enabled = true
		cfg.Redaction.BlockedKeys = []string{"log.iostream", "gcp.insert.id"}
		cfg.Logs.InsertIDAttribute = "custom.insert_id"
		cfg.Logs.LogNameAttribute = "custom.log_name"

		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate(): %v", err)
		}
		if _, err := newLogsExporter(set, cfg); err != nil {
			t.Fatalf("newLogsExporter(): %v", err)
		}
		warns := logs.FilterLevelExact(zap.WarnLevel).All()
		if len(warns) != 2 {
			t.Fatalf("warnings = %d, want 2 (%+v)", len(warns), warns)
		}
		byCol := map[string]observer.LoggedEntry{}
		for _, w := range warns {
			col, _ := w.ContextMap()["column"].(string)
			byCol[col] = w
		}
		insertWarn, ok := byCol["insert_id"]
		if !ok {
			t.Fatalf("missing insert_id warning: %+v", warns)
		}
		if !strings.Contains(insertWarn.Message, `records without a non-empty string in logs.insert_id_attribute ("custom.insert_id") may use a masked fallback for insert_id`) ||
			!strings.Contains(insertWarn.Message, "ensure every record sets logs.insert_id_attribute to a non-empty string") ||
			strings.Contains(insertWarn.Message, "is unset") {
			t.Fatalf("unexpected insert_id explicit warning wording: %q", insertWarn.Message)
		}
		if got := insertWarn.ContextMap()["explicit_attribute"]; got != "custom.insert_id" {
			t.Fatalf("insert_id explicit_attribute = %#v, want custom.insert_id", got)
		}
		if gotAttrs, ok := insertWarn.ContextMap()["matched_attributes"].([]any); !ok || len(gotAttrs) != 1 || gotAttrs[0] != "gcp.insert.id" {
			t.Fatalf("insert_id matched_attributes = %#v, want [gcp.insert.id]", insertWarn.ContextMap()["matched_attributes"])
		}
		logNameWarn, ok := byCol["log_name"]
		if !ok {
			t.Fatalf("missing log_name warning: %+v", warns)
		}
		if !strings.Contains(logNameWarn.Message, `records without a non-empty string in logs.log_name_attribute ("custom.log_name") may use a masked fallback for log_name`) ||
			!strings.Contains(logNameWarn.Message, "ensure every record sets logs.log_name_attribute to a non-empty string") ||
			strings.Contains(logNameWarn.Message, "is unset") {
			t.Fatalf("unexpected log_name explicit warning wording: %q", logNameWarn.Message)
		}
		if got := logNameWarn.ContextMap()["explicit_attribute"]; got != "custom.log_name" {
			t.Fatalf("log_name explicit_attribute = %#v, want custom.log_name", got)
		}
		if gotAttrs, ok := logNameWarn.ContextMap()["matched_attributes"].([]any); !ok || len(gotAttrs) != 1 || gotAttrs[0] != "log.iostream" {
			t.Fatalf("log_name matched_attributes = %#v, want [log.iostream]", logNameWarn.ContextMap()["matched_attributes"])
		}
	})

	t.Run("warns once per config across repeated logs exporters and shallow copies", func(t *testing.T) {
		set, logs := newSet()
		cfg := validConfig()
		cfg.Redaction.Enabled = true
		cfg.Redaction.BlockedKeys = []string{"log.iostream"}

		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate(): %v", err)
		}
		nilSet := component.TelemetrySettings{MeterProvider: noop.NewMeterProvider()}
		if _, err := newLogsExporter(nilSet, cfg); err != nil {
			t.Fatalf("newLogsExporter(nil logger): %v", err)
		}
		if _, err := newTracesExporter(set, cfg); err != nil {
			t.Fatalf("newTracesExporter(): %v", err)
		}
		if _, err := newMetricsExporter(set, cfg); err != nil {
			t.Fatalf("newMetricsExporter(): %v", err)
		}
		if _, err := newLogsExporter(set, cfg); err != nil {
			t.Fatalf("first newLogsExporter(): %v", err)
		}
		if _, err := newLogsExporter(set, cfg); err != nil {
			t.Fatalf("second newLogsExporter(): %v", err)
		}
		cfgCopy := *cfg
		if _, err := newLogsExporter(set, &cfgCopy); err != nil {
			t.Fatalf("shallow copy newLogsExporter(): %v", err)
		}
		if warns := logs.FilterLevelExact(zap.WarnLevel).All(); len(warns) != 1 {
			t.Fatalf("warnings = %d, want 1 across shared config (%+v)", len(warns), warns)
		}
	})

	t.Run("shallow copies warn again for distinct column, matched keys, or explicit attribute", func(t *testing.T) {
		set, logs := newSet()
		base := validConfig()
		base.Redaction.Enabled = true

		// Dataset A blocks a log_name fallback key.
		cfgA := *base
		cfgA.Dataset = "dataset_a"
		cfgA.Redaction.BlockedKeys = []string{"log.iostream"}
		if _, err := newLogsExporter(set, &cfgA); err != nil {
			t.Fatalf("cfgA newLogsExporter(): %v", err)
		}
		if got := logs.FilterLevelExact(zap.WarnLevel).Len(); got != 1 {
			t.Fatalf("after cfgA: warnings = %d, want 1", got)
		}

		// Dataset B (shallow copy sharing redactionFallbackWarn) blocks an insert_id fallback key.
		cfgB := *base
		cfgB.Dataset = "dataset_b"
		cfgB.Redaction.BlockedKeys = []string{"gcp.insert.id"}
		if _, err := newLogsExporter(set, &cfgB); err != nil {
			t.Fatalf("cfgB newLogsExporter(): %v", err)
		}
		if got := logs.FilterLevelExact(zap.WarnLevel).Len(); got != 2 {
			t.Fatalf("after cfgB (different column): warnings = %d, want 2", got)
		}

		// A copy combining already-seen collisions stays quiet.
		cfgDup := *base
		cfgDup.Redaction.BlockedKeys = []string{"log.iostream", "gcp.insert.id"}
		if _, err := newLogsExporter(set, &cfgDup); err != nil {
			t.Fatalf("cfgDup newLogsExporter(): %v", err)
		}
		if got := logs.FilterLevelExact(zap.WarnLevel).Len(); got != 2 {
			t.Fatalf("after cfgDup (identical collisions): warnings = %d, want 2", got)
		}

		// Same column with different matched fallback keys warns only for the new key set.
		cfgNewKey := *base
		cfgNewKey.Redaction.BlockedKeys = []string{"log.iostream", "log.record.uid"}
		if _, err := newLogsExporter(set, &cfgNewKey); err != nil {
			t.Fatalf("cfgNewKey newLogsExporter(): %v", err)
		}
		if got := logs.FilterLevelExact(zap.WarnLevel).Len(); got != 3 {
			t.Fatalf("after cfgNewKey (different matched key): warnings = %d, want 3", got)
		}
		last := logs.FilterLevelExact(zap.WarnLevel).All()[2]
		if last.ContextMap()["column"] != "insert_id" {
			t.Fatalf("cfgNewKey warning column = %v, want insert_id", last.ContextMap()["column"])
		}
		if gotAttrs, ok := last.ContextMap()["matched_attributes"].([]any); !ok || len(gotAttrs) != 1 || gotAttrs[0] != "log.record.uid" {
			t.Fatalf("cfgNewKey matched_attributes = %#v, want [log.record.uid]", last.ContextMap()["matched_attributes"])
		}

		// Superset matched-key set for insert_id and new log_name key both warn.
		cfgGlob := *base
		cfgGlob.Redaction.BlockedKeys = []string{"gcp.*"}
		if _, err := newLogsExporter(set, &cfgGlob); err != nil {
			t.Fatalf("cfgGlob newLogsExporter(): %v", err)
		}
		if got := logs.FilterLevelExact(zap.WarnLevel).Len(); got != 5 {
			t.Fatalf("after cfgGlob (new matched key sets): warnings = %d, want 5", got)
		}

		// Same column and matched key with an explicit attribute warns once per distinct explicit attribute.
		cfgExplicitA := *base
		cfgExplicitA.Redaction.BlockedKeys = []string{"gcp.insert.id"}
		cfgExplicitA.Logs.InsertIDAttribute = "custom.insert_id"
		if _, err := newLogsExporter(set, &cfgExplicitA); err != nil {
			t.Fatalf("cfgExplicitA newLogsExporter(): %v", err)
		}
		if got := logs.FilterLevelExact(zap.WarnLevel).Len(); got != 6 {
			t.Fatalf("after cfgExplicitA: warnings = %d, want 6", got)
		}

		cfgExplicitB := *base
		cfgExplicitB.Redaction.BlockedKeys = []string{"gcp.insert.id"}
		cfgExplicitB.Logs.InsertIDAttribute = "other.insert_id"
		if _, err := newLogsExporter(set, &cfgExplicitB); err != nil {
			t.Fatalf("cfgExplicitB newLogsExporter(): %v", err)
		}
		if got := logs.FilterLevelExact(zap.WarnLevel).Len(); got != 7 {
			t.Fatalf("after cfgExplicitB (different explicit attribute): warnings = %d, want 7", got)
		}

		// Repeating an identical explicit-attribute copy stays quiet.
		cfgExplicitADup := cfgExplicitA
		if _, err := newLogsExporter(set, &cfgExplicitADup); err != nil {
			t.Fatalf("cfgExplicitADup newLogsExporter(): %v", err)
		}
		if got := logs.FilterLevelExact(zap.WarnLevel).Len(); got != 7 {
			t.Fatalf("after cfgExplicitADup: warnings = %d, want 7", got)
		}
	})

	t.Run("concurrent logs exporters sharing config warn once per distinct collision", func(t *testing.T) {
		set, logs := newSet()
		cfg := validConfig()
		cfg.Redaction.Enabled = true
		cfg.Redaction.BlockedKeys = []string{"log.iostream", "gcp.insert.id"}

		const workers = 8
		var wg sync.WaitGroup
		errs := make(chan error, workers)
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				c := *cfg
				if _, err := newLogsExporter(set, &c); err != nil {
					errs <- err
				}
			}()
		}
		exporterTestWaitGroup(t, &wg, exporterTestWaitTimeout, "concurrent newLogsExporter workers")
		close(errs)
		for err := range errs {
			t.Fatalf("concurrent newLogsExporter(): %v", err)
		}
		if warns := logs.FilterLevelExact(zap.WarnLevel).All(); len(warns) != 2 {
			t.Fatalf("concurrent warnings = %d, want 2 (%+v)", len(warns), warns)
		}
	})

	t.Run("direct Config literal with nil dedupe state warns on every construction", func(t *testing.T) {
		set, logs := newSet()
		def := validConfig()
		literalCfg := &Config{
			TimeoutSettings: def.TimeoutSettings,
			QueueSettings:   def.QueueSettings,
			BackOffConfig:   def.BackOffConfig,
			Project:         def.Project,
			Dataset:         def.Dataset,
			Traces:          def.Traces,
			Logs:            def.Logs,
			Metrics:         def.Metrics,
			Write:           def.Write,
			Limits:          def.Limits,
			Quarantine:      def.Quarantine,
			Offload:         def.Offload,
			Redaction: RedactionConfig{
				Enabled:     true,
				BlockedKeys: []string{"log.iostream"},
			},
		}
		if literalCfg.redactionFallbackWarn != nil {
			t.Fatalf("expected nil redactionFallbackWarn on direct Config literal")
		}
		if err := literalCfg.Validate(); err != nil {
			t.Fatalf("Validate(): %v", err)
		}
		if _, err := newLogsExporter(set, literalCfg); err != nil {
			t.Fatalf("first newLogsExporter(): %v", err)
		}
		if _, err := newLogsExporter(set, literalCfg); err != nil {
			t.Fatalf("second newLogsExporter(): %v", err)
		}
		if warns := logs.FilterLevelExact(zap.WarnLevel).All(); len(warns) != 2 {
			t.Fatalf("direct literal warnings = %d, want 2 (%+v)", len(warns), warns)
		}
	})

	t.Run("Unmarshal allocates fresh warning deduplication state", func(t *testing.T) {
		set, logs := newSet()
		cfg := validConfig()
		cfg.Redaction.Enabled = true
		cfg.Redaction.BlockedKeys = []string{"log.iostream"}
		if _, err := newLogsExporter(set, cfg); err != nil {
			t.Fatalf("initial newLogsExporter(): %v", err)
		}
		if got := logs.FilterLevelExact(zap.WarnLevel).Len(); got != 1 {
			t.Fatalf("initial warnings = %d, want 1", got)
		}

		cfgCopy := *cfg
		conf := confmap.NewFromStringMap(map[string]any{
			"redaction": map[string]any{
				"enabled":      true,
				"blocked_keys": []any{"log.iostream"},
			},
		})
		if err := cfgCopy.Unmarshal(conf); err != nil {
			t.Fatalf("Unmarshal(): %v", err)
		}
		if _, err := newLogsExporter(set, &cfgCopy); err != nil {
			t.Fatalf("post-Unmarshal first newLogsExporter(): %v", err)
		}
		if _, err := newLogsExporter(set, &cfgCopy); err != nil {
			t.Fatalf("post-Unmarshal second newLogsExporter(): %v", err)
		}
		if got := logs.FilterLevelExact(zap.WarnLevel).Len(); got != 2 {
			t.Fatalf("warnings after Unmarshal + duplicate build = %d, want 2", got)
		}
	})

	t.Run("logs pseudonymized_attributes when pseudonymize_keys matches fallback keys", func(t *testing.T) {
		const hmacKey = "fallback-warning-hmac-key"
		set, logs := newSet()
		cfg := validConfig()
		cfg.Redaction.Enabled = true
		cfg.Redaction.HMACKey = hmacKey
		cfg.Redaction.BlockedKeys = []string{"gcp.insert.id"}
		cfg.Redaction.PseudonymizeKeys = []string{"log.iostream", "log.record.uid"}

		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate(): %v", err)
		}
		if _, err := newLogsExporter(set, cfg); err != nil {
			t.Fatalf("newLogsExporter(): %v", err)
		}
		warns := logs.FilterLevelExact(zap.WarnLevel).All()
		if len(warns) != 2 {
			t.Fatalf("warnings = %d, want 2 (%+v)", len(warns), warns)
		}
		byCol := map[string]observer.LoggedEntry{}
		for _, w := range warns {
			col, _ := w.ContextMap()["column"].(string)
			byCol[col] = w
			if strings.Contains(w.Message, hmacKey) || strings.Contains(fmt.Sprint(w.ContextMap()), hmacKey) {
				t.Fatalf("warning leaks redaction.hmac_key: %+v", w)
			}
		}
		wantAttrs := func(w observer.LoggedEntry, field string, want ...string) {
			t.Helper()
			got, ok := w.ContextMap()[field].([]any)
			if !ok || len(got) != len(want) {
				t.Fatalf("%s %s = %#v, want %v", w.ContextMap()["column"], field, w.ContextMap()[field], want)
			}
			for i := range want {
				if got[i] != want[i] {
					t.Fatalf("%s %s = %#v, want %v", w.ContextMap()["column"], field, got, want)
				}
			}
		}

		// Every log_name match is pseudonymized.
		logNameWarn, ok := byCol["log_name"]
		if !ok {
			t.Fatalf("missing log_name warning: %+v", warns)
		}
		if !strings.Contains(logNameWarn.Message, "redaction.pseudonymize_keys matches built-in fallback log_name attribute(s)") ||
			!strings.Contains(logNameWarn.Message, "may use a pseudonymized fallback for log_name") {
			t.Fatalf("unexpected log_name warning wording: %q", logNameWarn.Message)
		}
		wantAttrs(logNameWarn, "matched_attributes", "log.iostream")
		wantAttrs(logNameWarn, "pseudonymized_attributes", "log.iostream")

		// insert_id has one masked and one pseudonymized match.
		insertWarn, ok := byCol["insert_id"]
		if !ok {
			t.Fatalf("missing insert_id warning: %+v", warns)
		}
		if !strings.Contains(insertWarn.Message, "redaction.blocked_keys and redaction.pseudonymize_keys match built-in fallback insert_id attribute(s)") ||
			!strings.Contains(insertWarn.Message, "may use a masked or pseudonymized fallback for insert_id") {
			t.Fatalf("unexpected insert_id warning wording: %q", insertWarn.Message)
		}
		wantAttrs(insertWarn, "matched_attributes", "gcp.insert.id", "log.record.uid")
		wantAttrs(insertWarn, "pseudonymized_attributes", "log.record.uid")
	})

	t.Run("shallow copies warn again when a fallback key moves between masked and pseudonymized", func(t *testing.T) {
		set, logs := newSet()
		base := validConfig()
		base.Redaction.Enabled = true

		masked := *base
		masked.Redaction.BlockedKeys = []string{"log.iostream"}
		if _, err := newLogsExporter(set, &masked); err != nil {
			t.Fatalf("masked newLogsExporter(): %v", err)
		}
		warns := logs.FilterLevelExact(zap.WarnLevel).All()
		if len(warns) != 1 {
			t.Fatalf("after masked: warnings = %d, want 1", len(warns))
		}
		if got, has := warns[0].ContextMap()["pseudonymized_attributes"]; has {
			t.Fatalf("masked warning has pseudonymized_attributes = %#v, want none", got)
		}

		// Same column and matched key, but the warning names a different key
		// list, so it is not a duplicate.
		pseudonymized := *base
		pseudonymized.Redaction.HMACKey = "fallback-warning-hmac-key"
		pseudonymized.Redaction.PseudonymizeKeys = []string{"log.iostream"}
		if _, err := newLogsExporter(set, &pseudonymized); err != nil {
			t.Fatalf("pseudonymized newLogsExporter(): %v", err)
		}
		warns = logs.FilterLevelExact(zap.WarnLevel).All()
		if len(warns) != 2 {
			t.Fatalf("after pseudonymized: warnings = %d, want 2", len(warns))
		}
		if got, ok := warns[1].ContextMap()["pseudonymized_attributes"].([]any); !ok || len(got) != 1 || got[0] != "log.iostream" {
			t.Fatalf("pseudonymized_attributes = %#v, want [log.iostream]", warns[1].ContextMap()["pseudonymized_attributes"])
		}

		pseudonymizedDup := pseudonymized
		if _, err := newLogsExporter(set, &pseudonymizedDup); err != nil {
			t.Fatalf("pseudonymizedDup newLogsExporter(): %v", err)
		}
		if got := logs.FilterLevelExact(zap.WarnLevel).Len(); got != 2 {
			t.Fatalf("after pseudonymizedDup: warnings = %d, want 2", got)
		}
	})

	t.Run("does not warn when default redaction is enabled, unrelated key is blocked, redaction is off, or signal is not logs", func(t *testing.T) {
		cases := []struct {
			name   string
			mutate func(*Config)
			build  func(component.TelemetrySettings, *Config) error
		}{
			{
				name: "default redaction enabled",
				mutate: func(cfg *Config) {
					cfg.Redaction.Enabled = true
				},
				build: func(set component.TelemetrySettings, cfg *Config) error {
					_, err := newLogsExporter(set, cfg)
					return err
				},
			},
			{
				name: "unrelated custom blocked key",
				mutate: func(cfg *Config) {
					cfg.Redaction.Enabled = true
					cfg.Redaction.BlockedKeys = []string{"x-custom-secret"}
				},
				build: func(set component.TelemetrySettings, cfg *Config) error {
					_, err := newLogsExporter(set, cfg)
					return err
				},
			},
			{
				name: "redaction disabled",
				mutate: func(cfg *Config) {
					cfg.Redaction.Enabled = false
					cfg.Redaction.BlockedKeys = []string{"log.iostream", "gcp.insert.id"}
				},
				build: func(set component.TelemetrySettings, cfg *Config) error {
					_, err := newLogsExporter(set, cfg)
					return err
				},
			},
			{
				name: "traces and metrics exporters do not warn on logs fallback keys",
				mutate: func(cfg *Config) {
					cfg.Redaction.Enabled = true
					cfg.Redaction.BlockedKeys = []string{"log.iostream", "gcp.insert.id"}
				},
				build: func(set component.TelemetrySettings, cfg *Config) error {
					if _, err := newTracesExporter(set, cfg); err != nil {
						return err
					}
					_, err := newMetricsExporter(set, cfg)
					return err
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				set, logs := newSet()
				cfg := validConfig()
				tc.mutate(cfg)
				if err := cfg.Validate(); err != nil {
					t.Fatalf("Validate(): %v", err)
				}
				if err := tc.build(set, cfg); err != nil {
					t.Fatalf("build(): %v", err)
				}
				if warns := logs.FilterLevelExact(zap.WarnLevel).All(); len(warns) != 0 {
					t.Fatalf("unexpected warnings: %+v", warns)
				}
			})
		}
	})
}

func TestPushTracesAndLogsPermanentOffloadFailureSkipsQuarantineGCSUpload(t *testing.T) {
	t.Run("traces", func(t *testing.T) {
		cfg := validConfig()
		cfg.Quarantine.Enabled = true
		cfg.Offload.Enabled = true
		cfg.Offload.Bucket = "broken-offload-bucket"
		cfg.Offload.MinBytes = 512
		cfg.Offload.MaxObjectBytes = 64 * 1024 * 1024

		e, err := newTracesExporter(component.TelemetrySettings{
			Logger:        zap.NewNop(),
			MeterProvider: noop.NewMeterProvider(),
		}, cfg)
		if err != nil {
			t.Fatal(err)
		}
		var primaryUploads, quarantineUploads atomic.Int32
		e.offloader.SetStore(funcBlobStore{
			writeFn: func(_ context.Context, _, object, _ string, _ []byte) (string, error) {
				if strings.Contains(object, "/quarantine/") {
					quarantineUploads.Add(1)
				} else {
					primaryUploads.Add(1)
				}
				return "", &offload.GCSHTTPError{
					StatusCode: stdhttp.StatusForbidden,
					Status:     "403 Forbidden",
					Body:       "caller does not have storage.objects.create",
				}
			},
		})
		enc, err := protoenc.New(schema.SpansTableSchema())
		if err != nil {
			t.Fatal(err)
		}
		e.enc = enc
		e.writer = &fakeAppender{outcome: bqi.AppendOutcome{}}
		quarantined, qStream := withQuarantine(t, e.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 2})

		td := newTestTraces(2)
		spans := td.ResourceSpans().At(0).ScopeSpans().At(0).Spans()
		for i := range 2 {
			spans.At(i).Attributes().PutStr("large_attr", fmt.Sprintf("span-%d-%s", i, strings.Repeat("X", 2048)))
		}

		if err := e.pushTraceData(context.Background(), td); err != nil {
			t.Fatalf("pushTraceData returned %v, want nil", err)
		}
		if primaryUploads.Load() != 2 {
			t.Fatalf("primary GCS upload calls = %d, want 2", primaryUploads.Load())
		}
		if quarantineUploads.Load() != 0 {
			t.Fatalf("quarantine GCS upload calls = %d, want 0 on ReasonOffloadPermanent", quarantineUploads.Load())
		}
		if qStream.gotRows != 2 || len(quarantined.rows) != 2 {
			t.Fatalf("quarantined rows = %d (stream got %d), want 2", len(quarantined.rows), qStream.gotRows)
		}
		for i, row := range quarantined.rows {
			if row["error_code"] != "OFFLOAD_PERMANENT" {
				t.Errorf("row[%d] error_code = %v, want OFFLOAD_PERMANENT", i, row["error_code"])
			}
			if msg, _ := row["error_message"].(string); msg == "" {
				t.Errorf("row[%d] missing REQUIRED error_message", i)
			}
			if _, hasRef := row["payload_ref"]; hasRef {
				t.Errorf("row[%d] unexpectedly populated payload_ref", i)
			}
		}
	})

	t.Run("logs", func(t *testing.T) {
		cfg := validConfig()
		cfg.Quarantine.Enabled = true
		cfg.Offload.Enabled = true
		cfg.Offload.Bucket = "broken-offload-bucket"
		cfg.Offload.MinBytes = 512
		cfg.Offload.MaxObjectBytes = 64 * 1024 * 1024

		e, err := newLogsExporter(component.TelemetrySettings{
			Logger:        zap.NewNop(),
			MeterProvider: noop.NewMeterProvider(),
		}, cfg)
		if err != nil {
			t.Fatal(err)
		}
		var primaryUploads, quarantineUploads atomic.Int32
		e.offloader.SetStore(funcBlobStore{
			writeFn: func(_ context.Context, _, object, _ string, _ []byte) (string, error) {
				if strings.Contains(object, "/quarantine/") {
					quarantineUploads.Add(1)
				} else {
					primaryUploads.Add(1)
				}
				return "", &offload.GCSHTTPError{
					StatusCode: stdhttp.StatusForbidden,
					Status:     "403 Forbidden",
					Body:       "caller does not have storage.objects.create",
				}
			},
		})
		enc, err := protoenc.New(schema.LogsTableSchema())
		if err != nil {
			t.Fatal(err)
		}
		e.enc = enc
		e.writer = &fakeAppender{outcome: bqi.AppendOutcome{}}
		quarantined, qStream := withQuarantine(t, e.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 2})

		ld := plog.NewLogs()
		sl := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
		for i := range 2 {
			lr := sl.LogRecords().AppendEmpty()
			lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000 + int64(i)))
			lr.Body().SetStr(fmt.Sprintf("log-%d-%s", i, strings.Repeat("Y", 2048)))
		}

		if err := e.pushLogData(context.Background(), ld); err != nil {
			t.Fatalf("pushLogData returned %v, want nil", err)
		}
		if primaryUploads.Load() != 2 {
			t.Fatalf("primary GCS upload calls = %d, want 2", primaryUploads.Load())
		}
		if quarantineUploads.Load() != 0 {
			t.Fatalf("quarantine GCS upload calls = %d, want 0 on ReasonOffloadPermanent", quarantineUploads.Load())
		}
		if qStream.gotRows != 2 || len(quarantined.rows) != 2 {
			t.Fatalf("quarantined rows = %d (stream got %d), want 2", len(quarantined.rows), qStream.gotRows)
		}
		for i, row := range quarantined.rows {
			if row["error_code"] != "OFFLOAD_PERMANENT" {
				t.Errorf("row[%d] error_code = %v, want OFFLOAD_PERMANENT", i, row["error_code"])
			}
			if msg, _ := row["error_message"].(string); msg == "" {
				t.Errorf("row[%d] missing REQUIRED error_message", i)
			}
			if _, hasRef := row["payload_ref"]; hasRef {
				t.Errorf("row[%d] unexpectedly populated payload_ref", i)
			}
		}
	})

	t.Run("expired_context_quarantine_rows_encode_cleanly", func(t *testing.T) {
		qEnc, err := protoenc.New(schema.QuarantineTableSchema())
		if err != nil {
			t.Fatal(err)
		}
		calibrateExpiry := func(t *testing.T, run func(opts transform.Options) []transform.Row) context.Context {
			t.Helper()
			probe := &countingDeadlineCtx{Context: context.Background()}
			var atOffload atomic.Int32
			_ = run(transform.Options{
				Context: probe,
				Limits:  transform.DefaultLimits(),
				QuarantinePayloadOffloader: func(context.Context, string, []byte) transform.ObjectRef {
					atOffload.CompareAndSwap(0, probe.checks.Load())
					return transform.ObjectRef{URI: "gs://b/probe"}
				},
			})
			n := atOffload.Load()
			if n < 1 {
				t.Fatalf("calibration probe did not reach offload gate (checks=%d)", n)
			}
			return &stepDeadlineCtx{Context: context.Background(), remaining: n - 1}
		}

		td := newTestTraces(1)
		td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).SetEndTimestamp(0)

		ld := plog.NewLogs()
		lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
		lr.Body().SetStr("log body")

		md := pmetric.NewMetrics()
		m := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
		m.SetName("cpu.util")
		dp := m.SetEmptyGauge().DataPoints().AppendEmpty()
		dp.SetTimestamp(0)

		nopOffload := func(context.Context, string, []byte) transform.ObjectRef {
			t.Error("QuarantinePayloadOffloader must not be called after context deadline expires")
			return transform.ObjectRef{URI: "gs://b/k"}
		}

		spanRun := func(opts transform.Options) []transform.Row {
			return transform.SpanQuarantineRows(td, []transform.QuarantineEntry{{
				Rejection: transform.Rejection{Index: 0, Reason: transform.ReasonMissingTimestamp, FieldPath: "end_time"},
			}}, opts)
		}
		logRun := func(opts transform.Options) []transform.Row {
			return transform.LogQuarantineRows(ld, []transform.QuarantineEntry{{
				Rejection: transform.Rejection{Index: 0, Reason: transform.ReasonRowError},
				Detail:    "bad field",
			}}, opts)
		}
		metricRun := func(opts transform.Options) []transform.Row {
			return transform.MetricQuarantineRows(md, []transform.QuarantineEntry{{
				Rejection: transform.Rejection{Index: 0, Reason: transform.ReasonMissingTimestamp, FieldPath: "timestamp"},
			}}, opts)
		}

		for _, tc := range []struct {
			name string
			run  func(opts transform.Options) []transform.Row
		}{
			{name: "spans", run: spanRun},
			{name: "logs", run: logRun},
			{name: "metrics", run: metricRun},
		} {
			expiredCtx := calibrateExpiry(t, tc.run)
			rows := tc.run(transform.Options{
				Context:                    expiredCtx,
				Limits:                     transform.DefaultLimits(),
				QuarantinePayloadOffloader: nopOffload,
			})
			if len(rows) != 1 {
				t.Fatalf("%s: len(rows) = %d, want 1", tc.name, len(rows))
			}
			if _, err := qEnc.Encode(rows[0]); err != nil {
				t.Fatalf("%s: QuarantineTableSchema Encode failed (missing REQUIRED error_message?): %v", tc.name, err)
			}
			if _, hasRef := rows[0]["payload_ref"]; hasRef {
				t.Errorf("%s: unexpectedly populated payload_ref on expired context", tc.name)
			}
			if raw, _ := rows[0]["raw_payload"].(string); raw == "" {
				t.Errorf("%s: expected bounded inline raw_payload fallback on expired context", tc.name)
			}
		}
	})
}

type countingDeadlineCtx struct {
	context.Context
	checks atomic.Int32
}

func (c *countingDeadlineCtx) Deadline() (time.Time, bool) {
	c.checks.Add(1)
	return time.Now().Add(time.Hour), true
}

func (c *countingDeadlineCtx) Err() error { return nil }

func TestOversizedSpanPrimary412Metadata403OffloadsQuarantineForReplay(t *testing.T) {
	const bucket = "replay-conflict-bucket"
	var (
		mu              sync.Mutex
		quarantineBlobs = make(map[string][]byte)
		primaryPosts    atomic.Int32
		metaGets        atomic.Int32
		quarantinePosts atomic.Int32
	)
	gcsSrv := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == stdhttp.MethodPost && r.URL.Path == "/upload/storage/v1/b/"+bucket+"/o":
			name := r.URL.Query().Get("name")
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(name, "/quarantine/") {
				quarantinePosts.Add(1)
				mu.Lock()
				quarantineBlobs[name] = body
				mu.Unlock()
				_, _ = w.Write([]byte(`{"generation":"q-gen-99"}`))
				return
			}
			primaryPosts.Add(1)
			w.WriteHeader(stdhttp.StatusPreconditionFailed)
			_, _ = w.Write([]byte(`{"error":{"code":412,"message":"Precondition Failed"}}`))
		case r.Method == stdhttp.MethodGet && strings.HasPrefix(r.URL.Path, "/storage/v1/b/"+bucket+"/o/"):
			metaGets.Add(1)
			w.WriteHeader(stdhttp.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"code":403,"message":"storage.objects.get denied"}}`))
		default:
			w.WriteHeader(stdhttp.StatusNotFound)
		}
	}))
	defer gcsSrv.Close()

	store, err := offload.NewGCSBlobStore(
		context.Background(),
		option.WithEndpoint(gcsSrv.URL),
		option.WithoutAuthentication(),
	)
	if err != nil {
		t.Fatalf("NewGCSBlobStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	cfg := validConfig()
	cfg.Quarantine.Enabled = true
	cfg.Offload.Enabled = true
	cfg.Offload.Bucket = bucket
	// Keep default limits: MaxRowBytes=1 MiB, MaxRawPayloadBytes=8 MiB, Offload.MinBytes=256 KiB.
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate: %v", err)
	}

	e, err := newTracesExporter(component.TelemetrySettings{
		Logger:        zap.NewNop(),
		MeterProvider: noop.NewMeterProvider(),
	}, cfg)
	if err != nil {
		t.Fatalf("newTracesExporter: %v", err)
	}
	e.offloader.SetStore(store)
	enc, err := protoenc.New(schema.SpansTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	e.enc = enc
	e.writer = &fakeAppender{outcome: bqi.AppendOutcome{}}
	quarantined, qStream := withQuarantine(t, e.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 1})

	// 1 MiB span attribute produces an OTLP JSON envelope larger than default
	// MaxRowBytes (1 MiB), so inline storage would truncate the JSON.
	largeVal := strings.Repeat("R", 1024*1024)
	td := newTestTraces(1)
	td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().PutStr("large_attr", largeVal)

	if err := e.pushTraceData(context.Background(), td); err != nil {
		t.Fatalf("pushTraceData returned %v, want nil", err)
	}
	if primaryPosts.Load() != 1 || metaGets.Load() != 1 {
		t.Fatalf("primaryPosts=%d metaGets=%d, want 1/1", primaryPosts.Load(), metaGets.Load())
	}
	if quarantinePosts.Load() != 1 {
		t.Fatalf("quarantinePosts = %d, want 1 (oversized metadata-read failure must upload quarantine object)", quarantinePosts.Load())
	}
	if qStream.gotRows != 1 || len(quarantined.rows) != 1 {
		t.Fatalf("quarantined rows = %d (stream got %d), want 1", len(quarantined.rows), qStream.gotRows)
	}
	row := quarantined.rows[0]
	if row["error_code"] != "OFFLOAD_PERMANENT" {
		t.Errorf("error_code = %v, want OFFLOAD_PERMANENT", row["error_code"])
	}
	refRow, ok := row["payload_ref"].(transform.Row)
	if !ok {
		t.Fatalf("quarantine row missing payload_ref (raw_payload truncated=%v): %#v", row["raw_payload"] != nil, row["error_message"])
	}
	uri, _ := refRow["uri"].(string)
	objName, ok := strings.CutPrefix(uri, "gs://"+bucket+"/")
	if !ok || !strings.Contains(objName, "/quarantine/spans/") {
		t.Fatalf("payload_ref.uri = %q, want gs://%s/.../quarantine/spans/...", uri, bucket)
	}
	if _, hasRaw := row["raw_payload"]; hasRaw {
		t.Errorf("expected raw_payload omitted when offloaded via payload_ref")
	}

	mu.Lock()
	stored := quarantineBlobs[objName]
	mu.Unlock()
	if len(stored) == 0 {
		t.Fatalf("quarantine blob %q missing from store", objName)
	}
	unmarshaler := &ptrace.JSONUnmarshaler{}
	replayed, err := unmarshaler.UnmarshalTraces(stored)
	if err != nil {
		t.Fatalf("UnmarshalTraces on stored quarantine blob failed (unreplayable): %v", err)
	}
	if replayed.SpanCount() != 1 {
		t.Fatalf("replayed SpanCount = %d, want 1", replayed.SpanCount())
	}
	gotAttr, ok := replayed.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().Get("large_attr")
	if !ok || gotAttr.Str() != largeVal {
		t.Fatalf("replayed large_attr len = %d (ok=%v), want %d", len(gotAttr.Str()), ok, len(largeVal))
	}
}

func TestOversizedLogPrimary412Metadata403OffloadsQuarantineForReplay(t *testing.T) {
	const bucket = "replay-conflict-logs-bucket"
	var (
		mu              sync.Mutex
		quarantineBlobs = make(map[string][]byte)
		primaryPosts    atomic.Int32
		metaGets        atomic.Int32
		quarantinePosts atomic.Int32
	)
	gcsSrv := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == stdhttp.MethodPost && r.URL.Path == "/upload/storage/v1/b/"+bucket+"/o":
			name := r.URL.Query().Get("name")
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(name, "/quarantine/") {
				quarantinePosts.Add(1)
				mu.Lock()
				quarantineBlobs[name] = body
				mu.Unlock()
				_, _ = w.Write([]byte(`{"generation":"q-log-gen-99"}`))
				return
			}
			primaryPosts.Add(1)
			w.WriteHeader(stdhttp.StatusPreconditionFailed)
			_, _ = w.Write([]byte(`{"error":{"code":412,"message":"Precondition Failed"}}`))
		case r.Method == stdhttp.MethodGet && strings.HasPrefix(r.URL.Path, "/storage/v1/b/"+bucket+"/o/"):
			metaGets.Add(1)
			w.WriteHeader(stdhttp.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"code":403,"message":"storage.objects.get denied"}}`))
		default:
			w.WriteHeader(stdhttp.StatusNotFound)
		}
	}))
	defer gcsSrv.Close()

	store, err := offload.NewGCSBlobStore(
		context.Background(),
		option.WithEndpoint(gcsSrv.URL),
		option.WithoutAuthentication(),
	)
	if err != nil {
		t.Fatalf("NewGCSBlobStore: %v", err)
	}
	defer func() { _ = store.Close() }()

	cfg := validConfig()
	cfg.Quarantine.Enabled = true
	cfg.Offload.Enabled = true
	cfg.Offload.Bucket = bucket
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate: %v", err)
	}

	e, err := newLogsExporter(component.TelemetrySettings{
		Logger:        zap.NewNop(),
		MeterProvider: noop.NewMeterProvider(),
	}, cfg)
	if err != nil {
		t.Fatalf("newLogsExporter: %v", err)
	}
	e.offloader.SetStore(store)
	enc, err := protoenc.New(schema.LogsTableSchema())
	if err != nil {
		t.Fatal(err)
	}
	e.enc = enc
	e.writer = &fakeAppender{outcome: bqi.AppendOutcome{}}
	quarantined, qStream := withQuarantine(t, e.signalExporter, bqi.AppendOutcome{AcknowledgedRows: 1})

	largeBody := strings.Repeat("L", 1024*1024)
	ld := plog.NewLogs()
	lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	lr.SetTimestamp(pcommon.Timestamp(1_700_000_000_000_000_000))
	lr.Body().SetStr(largeBody)

	if err := e.pushLogData(context.Background(), ld); err != nil {
		t.Fatalf("pushLogData returned %v, want nil", err)
	}
	if primaryPosts.Load() != 1 || metaGets.Load() != 1 {
		t.Fatalf("primaryPosts=%d metaGets=%d, want 1/1", primaryPosts.Load(), metaGets.Load())
	}
	if quarantinePosts.Load() != 1 {
		t.Fatalf("quarantinePosts = %d, want 1", quarantinePosts.Load())
	}
	if qStream.gotRows != 1 || len(quarantined.rows) != 1 {
		t.Fatalf("quarantined rows = %d (stream got %d), want 1", len(quarantined.rows), qStream.gotRows)
	}
	row := quarantined.rows[0]
	if row["error_code"] != "OFFLOAD_PERMANENT" {
		t.Errorf("error_code = %v, want OFFLOAD_PERMANENT", row["error_code"])
	}
	refRow, ok := row["payload_ref"].(transform.Row)
	if !ok {
		t.Fatalf("quarantine log row missing payload_ref: %#v", row["error_message"])
	}
	uri, _ := refRow["uri"].(string)
	objName, ok := strings.CutPrefix(uri, "gs://"+bucket+"/")
	if !ok || !strings.Contains(objName, "/quarantine/logs/") {
		t.Fatalf("payload_ref.uri = %q, want gs://%s/.../quarantine/logs/...", uri, bucket)
	}
	if _, hasRaw := row["raw_payload"]; hasRaw {
		t.Errorf("expected raw_payload omitted when offloaded via payload_ref")
	}

	mu.Lock()
	stored := quarantineBlobs[objName]
	mu.Unlock()
	if len(stored) == 0 {
		t.Fatalf("quarantine log blob %q missing from store", objName)
	}
	replayed, err := (&plog.JSONUnmarshaler{}).UnmarshalLogs(stored)
	if err != nil {
		t.Fatalf("UnmarshalLogs on stored quarantine blob failed: %v", err)
	}
	if replayed.LogRecordCount() != 1 {
		t.Fatalf("replayed LogRecordCount = %d, want 1", replayed.LogRecordCount())
	}
	gotBody := replayed.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Body().Str()
	if gotBody != largeBody {
		t.Fatalf("replayed log body len = %d, want %d", len(gotBody), len(largeBody))
	}
}

type stepDeadlineCtx struct {
	context.Context
	remaining int32
}

func (c *stepDeadlineCtx) Deadline() (time.Time, bool) {
	if atomic.AddInt32(&c.remaining, -1) >= 0 {
		return time.Now().Add(time.Hour), true
	}
	return time.Now().Add(-time.Second), true
}

func (c *stepDeadlineCtx) Err() error { return nil }

// lastAPIOption returns the last option in opts whose type is the named
// google.golang.org/api/option type with the given kind, so a same-named type
// from another package or a changed representation is never misread.
func lastAPIOption(opts []option.ClientOption, name string, kind reflect.Kind) (reflect.Value, bool) {
	var (
		val   reflect.Value
		found bool
	)
	for _, opt := range opts {
		rt := reflect.TypeOf(opt)
		if rt == nil || rt.PkgPath() != "google.golang.org/api/option" || rt.Name() != name || rt.Kind() != kind {
			continue
		}
		val, found = reflect.ValueOf(opt), true
	}
	return val, found
}

func findEndpointOption(opts []option.ClientOption) (string, bool) {
	v, ok := lastAPIOption(opts, "withEndpoint", reflect.String)
	if !ok {
		return "", false
	}
	return v.String(), true
}

func findGRPCConnectionPoolOption(opts []option.ClientOption) (int, bool) {
	v, ok := lastAPIOption(opts, "withGRPCConnectionPool", reflect.Int)
	if !ok {
		return 0, false
	}
	return int(v.Int()), true
}

// unexportedBool reads the bool at path through the unexported struct fields
// of v, following pointers and interfaces. It fails the test, instead of
// panicking, when a dependency changes that layout.
func unexportedBool(t *testing.T, v any, path ...string) bool {
	t.Helper()
	field := strings.Join(path, ".")
	rv := reflect.ValueOf(v)
	for _, name := range path {
		for (rv.Kind() == reflect.Pointer || rv.Kind() == reflect.Interface) && !rv.IsNil() {
			rv = rv.Elem()
		}
		if rv.Kind() != reflect.Struct {
			t.Fatalf("reading %T.%s: no struct holds field %q", v, field, name)
		}
		if rv = rv.FieldByName(name); !rv.IsValid() {
			t.Fatalf("reading %T.%s: missing field %q", v, field, name)
		}
	}
	if rv.Kind() != reflect.Bool {
		t.Fatalf("reading %T.%s: kind %s, want bool", v, field, rv.Kind())
	}
	return rv.Bool()
}

func TestQuarantineClientPoolSizeOne(t *testing.T) {
	t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filepath.Join(t.TempDir(), "missing-adc.json"))

	for _, enableMultiplexing := range []bool{true, false} {
		t.Run(fmt.Sprintf("enable_multiplexing=%v", enableMultiplexing), func(t *testing.T) {
			origAdmin := newDestinationAdmin
			origWriter := newManagedWriterClient
			t.Cleanup(func() {
				newDestinationAdmin = origAdmin
				newManagedWriterClient = origWriter
			})
			newDestinationAdmin = func(
				context.Context, string, string, ...option.ClientOption,
			) (destinationAdmin, error) {
				t.Error("no-auth loopback mode must not construct a metadata client")
				return nil, errors.New("unexpected metadata client")
			}

			var capturedOpts [][]option.ClientOption
			newManagedWriterClient = func(
				ctx context.Context, project string, opts ...option.ClientOption,
			) (*managedwriter.Client, error) {
				copied := append([]option.ClientOption(nil), opts...)
				capturedOpts = append(capturedOpts, copied)
				return origWriter(ctx, project, opts...)
			}

			cfg := validConfig()
			cfg.Endpoint.URL = "localhost:19050"
			cfg.Endpoint.Insecure = true
			cfg.Endpoint.WithoutAuthentication = true
			cfg.Quarantine.Enabled = true
			cfg.Write.StreamPoolSize = 16
			cfg.Write.ConnectionPoolSize = 16
			cfg.Write.EnableMultiplexing = enableMultiplexing

			e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
			if err := e.start(context.Background(), nil); err != nil {
				t.Fatalf("start() failed: %v", err)
			}
			t.Cleanup(func() { exporterTestShutdownChecked(t, e, false) })

			if len(capturedOpts) != 2 {
				t.Fatalf("newManagedWriterClient calls = %d, want 2 (primary + quarantine)", len(capturedOpts))
			}

			primaryPool, ok := findGRPCConnectionPoolOption(capturedOpts[0])
			if !ok || primaryPool != 16 {
				t.Errorf("primary WithGRPCConnectionPool = (%d, %v), want (16, true)", primaryPool, ok)
			}
			quarantinePool, ok := findGRPCConnectionPoolOption(capturedOpts[1])
			if !ok || quarantinePool != 1 {
				t.Errorf("quarantine WithGRPCConnectionPool = (%d, %v), want (1, true)", quarantinePool, ok)
			}

			primaryClient, ok := e.client.(*managedwriter.Client)
			if !ok {
				t.Fatalf("primary client = %T, want *managedwriter.Client", e.client)
			}
			if unexportedBool(t, primaryClient, "cfg", "useMultiplex") {
				t.Errorf("primary managedwriter.Client useMultiplex = true with StreamPoolSize=16, want false")
			}

			quarantineClient, ok := e.quarantineClient.(*managedwriter.Client)
			if !ok {
				t.Fatalf("quarantine client = %T, want *managedwriter.Client", e.quarantineClient)
			}
			quarantineUseMux := unexportedBool(t, quarantineClient, "cfg", "useMultiplex")
			if quarantineUseMux != enableMultiplexing {
				t.Errorf("quarantine managedwriter.Client useMultiplex = %v, want %v", quarantineUseMux, enableMultiplexing)
			}

			primaryWriter, ok := e.writer.(*bqi.Writer)
			if !ok {
				t.Fatalf("primary writer = %T, want *bqi.Writer", e.writer)
			}
			if unexportedBool(t, primaryWriter, "multiplexed") {
				t.Errorf("primary Writer.multiplexed = true with StreamPoolSize=16, want false")
			}

			quarantineWriter, ok := e.quarantine.(*bqi.Writer)
			if !ok {
				t.Fatalf("quarantine writer = %T, want *bqi.Writer", e.quarantine)
			}
			quarantineWriterMux := unexportedBool(t, quarantineWriter, "multiplexed")
			if quarantineWriterMux != enableMultiplexing {
				t.Errorf("quarantine Writer.multiplexed = %v, want %v", quarantineWriterMux, enableMultiplexing)
			}
		})
	}
}

// Start renders the Storage Write identity once: the quarantine client shares
// the primary client's credentials and token pool, and sizes only its own
// connection pool.
func TestStartSharesWriterCredentialsWithQuarantineClient(t *testing.T) {
	origAdmin, origWriter := newDestinationAdmin, newManagedWriterClient
	t.Cleanup(func() { newDestinationAdmin, newManagedWriterClient = origAdmin, origWriter })
	newDestinationAdmin = func(context.Context, string, string, ...option.ClientOption) (destinationAdmin, error) {
		return &fakeDestinationAdmin{datasetMetadata: &bq.DatasetMetadata{}, tableMetadataErr: notFound()}, nil
	}
	var captured [][]option.ClientOption
	newManagedWriterClient = func(_ context.Context, _ string, opts ...option.ClientOption) (*managedwriter.Client, error) {
		captured = append(captured, slices.Clone(opts))
		return &managedwriter.Client{}, nil
	}

	cfg := validConfig()
	cfg.Credentials.JSON = configopaque.String(`{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":"rtok"}`)
	cfg.AutoCreate.Tables = true
	cfg.Quarantine.Enabled = true

	e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
	if err := e.start(context.Background(), nil); err != nil {
		t.Fatalf("start() = %v", err)
	}
	// The stub clients never connected and cannot be closed.
	e.client, e.quarantineClient = nil, nil
	t.Cleanup(func() { exporterTestShutdownStatusCleanup(t, e) })

	if len(captured) != 2 {
		t.Fatalf("newManagedWriterClient calls = %d, want 2 (primary + quarantine)", len(captured))
	}
	primaryCreds, quarantineCreds := findAuthCredentialsOption(captured[0]), findAuthCredentialsOption(captured[1])
	if primaryCreds == nil || primaryCreds != quarantineCreds {
		t.Errorf("quarantine credentials = %p, want the primary credentials %p", quarantineCreds, primaryCreds)
	}
	if got := len(e.authCleanup); got != 1 {
		t.Errorf("len(authCleanup) = %d after start(), want 1 (one shared writer token pool)", got)
	}
	if pool, ok := findGRPCConnectionPoolOption(captured[0]); !ok || pool != cfg.Write.ConnectionPoolSize {
		t.Errorf("primary WithGRPCConnectionPool = (%d, %v), want (%d, true)", pool, ok, cfg.Write.ConnectionPoolSize)
	}
	if pool, ok := findGRPCConnectionPoolOption(captured[1]); !ok || pool != 1 {
		t.Errorf("quarantine WithGRPCConnectionPool = (%d, %v), want (1, true)", pool, ok)
	}
}

func TestOffloadClientOptionsWithoutAuthUniverseDomain(t *testing.T) {
	t.Run("explicit_credentials_universe_domain", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		cfg := validConfig()
		cfg.Endpoint.URL = "localhost:19050"
		cfg.Endpoint.WithoutAuthentication = true
		cfg.Credentials.UniverseDomain = "apis-tpclp.goog"
		e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())

		opts, err := e.offloadClientOptions(context.Background())
		if err != nil {
			t.Fatalf("offloadClientOptions() error = %v", err)
		}
		if got, ok := findUniverseDomainOption(opts); !ok || got != "apis-tpclp.goog" {
			t.Fatalf("offloadClientOptions() universe_domain = (%q, %v), want (%q, true)", got, ok, "apis-tpclp.goog")
		}
		_, endpoint, cleanup, err := googlehttp.NewClient(
			context.Background(),
			[]string{scopeStorageReadWrite},
			append([]option.ClientOption{
				internaloption.WithDefaultEndpointTemplate("https://storage.UNIVERSE_DOMAIN"),
			}, opts...)...,
		)
		if err != nil {
			t.Fatalf("googlehttp.NewClient() error = %v", err)
		}
		defer cleanup()
		if endpoint != "https://storage.apis-tpclp.goog" {
			t.Fatalf("resolved GCS endpoint = %q, want %q", endpoint, "https://storage.apis-tpclp.goog")
		}
	})

	t.Run("env_google_cloud_universe_domain", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "env.universe.example")
		cfg := validConfig()
		cfg.Endpoint.URL = "localhost:19050"
		cfg.Endpoint.WithoutAuthentication = true
		e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())

		opts, err := e.offloadClientOptions(context.Background())
		if err != nil {
			t.Fatalf("offloadClientOptions() error = %v", err)
		}
		_, endpoint, cleanup, err := googlehttp.NewClient(
			context.Background(),
			[]string{scopeStorageReadWrite},
			append([]option.ClientOption{
				internaloption.WithDefaultEndpointTemplate("https://storage.UNIVERSE_DOMAIN"),
			}, opts...)...,
		)
		if err != nil {
			t.Fatalf("googlehttp.NewClient() error = %v", err)
		}
		defer cleanup()
		if endpoint != "https://storage.env.universe.example" {
			t.Fatalf("resolved GCS endpoint = %q, want %q", endpoint, "https://storage.env.universe.example")
		}
	})

	t.Run("invalid_env_universe_domain_rejected", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "https://bad.universe.example")
		cfg := validConfig()
		cfg.Endpoint.URL = "localhost:19050"
		cfg.Endpoint.WithoutAuthentication = true
		e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())

		if _, err := e.offloadClientOptions(context.Background()); err == nil {
			t.Fatal("offloadClientOptions() = nil, want validation error for invalid GOOGLE_CLOUD_UNIVERSE_DOMAIN")
		}
	})
}

func TestNormalizeStorageEndpointURL(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{in: "", want: ""},
		{in: "https://storage.example.com", want: "https://storage.example.com"},
		{in: "https://storage.example.com/", want: "https://storage.example.com"},
		{in: "https://storage.apis-tpclp.goog/storage/v1", want: "https://storage.apis-tpclp.goog"},
		{in: "https://storage.apis-tpclp.goog/storage/v1/", want: "https://storage.apis-tpclp.goog"},
		{in: "http://127.0.0.1:4443/upload/storage/v1", want: "http://127.0.0.1:4443"},
		{in: "http://127.0.0.1:4443/upload/storage/v1/", want: "http://127.0.0.1:4443"},
		{in: "https://storage.example.com/proxy/storage/v1/", want: "https://storage.example.com/proxy"},
		{in: "https://storage.example.com/proxy/upload/storage/v1/", want: "https://storage.example.com/proxy"},
		{in: "http://[::1]:4443/upload/storage/v1/", want: "http://[::1]:4443"},
		{in: " https://storage.example.com/storage/v1 ", want: "https://storage.example.com"},
		// Only a whole trailing API root is removed, once.
		{in: "https://storage.example.com/gcs//storage/v1//", want: "https://storage.example.com/gcs"},
		{in: "https://storage.example.com/upload/storage/v1/storage/v1", want: "https://storage.example.com/upload/storage/v1"},
		{in: "https://storage.example.com/mystorage/v1", want: "https://storage.example.com/mystorage/v1"},
		// An escaped slash belongs to its path segment and is preserved.
		{in: "https://storage.example.com/a%2Fb/storage/v1/", want: "https://storage.example.com/a%2Fb"},
		{in: "https://storage.example.com/storage%2Fv1", want: "https://storage.example.com/storage%2Fv1"},
		{in: "https://storage.example.com/a%2Fstorage/v1", want: "https://storage.example.com/a%2Fstorage/v1"},
		{in: "https://storage.example.com/a%2F/", want: "https://storage.example.com/a%2F"},
		// Validation rejects user info, queries, and fragments; normalization
		// never forwards them to the offload client either.
		{in: "https://storage.example.com/storage/v1/?alt=json", want: "https://storage.example.com"},
		{in: "https://storage.example.com/proxy/storage/v1/?alt=json", want: "https://storage.example.com/proxy"},
		{in: "https://user:pw@storage.example.com/storage/v1#frag", want: "https://storage.example.com"},
	}
	for _, tc := range cases {
		if got := normalizeStorageEndpointURL(tc.in); got != tc.want {
			t.Errorf("normalizeStorageEndpointURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestOffloadClientOptionsStorageURLAndUniverseDomain(t *testing.T) {
	t.Run("authenticated_custom_storage_url_uploads_without_googleapis_fallback", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

		var tokenHits atomic.Int32
		tokenSrv := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, _ *stdhttp.Request) {
			tokenHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"access_token":"storage-url-tok","token_type":"Bearer","expires_in":3600}`)
		}))
		t.Cleanup(tokenSrv.Close)

		const wantPath = "/upload/storage/v1/b/bkt/o"
		var (
			gcsHits atomic.Int32
			gotAuth atomic.Value
		)
		gcsSrv := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			if r.Method != stdhttp.MethodPost || r.URL.Path != wantPath {
				stdhttp.NotFound(w, r)
				return
			}
			gcsHits.Add(1)
			gotAuth.Store(r.Header.Get("Authorization"))
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"generation":"42","updated":"2026-12-16T00:00:00Z"}`)
		}))
		t.Cleanup(gcsSrv.Close)

		subject := filepath.Join(t.TempDir(), "subject-token")
		if err := os.WriteFile(subject, []byte("subject"), 0o600); err != nil {
			t.Fatal(err)
		}
		credJSON := fmt.Sprintf(
			`{"type":"external_account","audience":"aud","subject_token_type":"urn:ietf:params:oauth:token-type:jwt","token_url":%q,"credential_source":{"file":%q}}`,
			tokenSrv.URL, subject,
		)

		cfg := validConfig()
		cfg.Credentials.JSON = configopaque.String(credJSON)
		cfg.Endpoint.StorageURL = gcsSrv.URL
		if err := cfg.Validate(); err != nil {
			t.Fatalf("cfg.Validate() error = %v", err)
		}

		e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
		opts, err := e.offloadClientOptions(context.Background())
		if err != nil {
			t.Fatalf("offloadClientOptions() error = %v", err)
		}
		if gotEP, ok := findEndpointOption(opts); !ok || gotEP != gcsSrv.URL {
			t.Fatalf("offloadClientOptions() endpoint = (%q, %v), want (%q, true)", gotEP, ok, gcsSrv.URL)
		}

		store, err := offload.NewGCSBlobStore(context.Background(), opts...)
		if err != nil {
			t.Fatalf("NewGCSBlobStore() error = %v", err)
		}
		t.Cleanup(func() { _ = store.Close() })

		gen, err := store.WriteObject(context.Background(), "bkt", "obj", "text/plain", []byte("payload"))
		if err != nil {
			t.Fatalf("WriteObject() error = %v", err)
		}
		if gen != "42" {
			t.Fatalf("WriteObject() generation = %q, want %q", gen, "42")
		}
		if tokenHits.Load() != 1 || gcsHits.Load() != 1 {
			t.Fatalf("tokenHits=%d gcsHits=%d, want 1/1", tokenHits.Load(), gcsHits.Load())
		}
		if authHdr, _ := gotAuth.Load().(string); authHdr != "Bearer storage-url-tok" {
			t.Fatalf("GCS Authorization = %q, want %q", authHdr, "Bearer storage-url-tok")
		}
	})

	t.Run("without_authentication_custom_storage_url_uploads_to_configured_endpoint", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")

		cases := []struct {
			name         string
			suffix       string
			wantEPSuffix string
			wantPath     string
		}{
			{
				name:     "bare_host",
				suffix:   "",
				wantPath: "/upload/storage/v1/b/bkt/o",
			},
			{
				name:     "storage_v1_root",
				suffix:   "/storage/v1/",
				wantPath: "/upload/storage/v1/b/bkt/o",
			},
			{
				name:     "upload_storage_v1_root",
				suffix:   "/upload/storage/v1/",
				wantPath: "/upload/storage/v1/b/bkt/o",
			},
			{
				name:         "proxy_storage_v1_root",
				suffix:       "/proxy/storage/v1/",
				wantEPSuffix: "/proxy",
				wantPath:     "/proxy/upload/storage/v1/b/bkt/o",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var (
					gcsHits atomic.Int32
					gotAuth atomic.Value
				)
				gcsSrv := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
					if r.Method != stdhttp.MethodPost || r.URL.Path != tc.wantPath {
						stdhttp.NotFound(w, r)
						return
					}
					gcsHits.Add(1)
					gotAuth.Store(r.Header.Get("Authorization"))
					w.Header().Set("Content-Type", "application/json")
					_, _ = fmt.Fprint(w, `{"generation":"7","updated":"2026-12-16T00:00:00Z"}`)
				}))
				t.Cleanup(gcsSrv.Close)

				cfg := validConfig()
				cfg.Endpoint.URL = "127.0.0.1:9050"
				cfg.Endpoint.WithoutAuthentication = true
				cfg.Endpoint.StorageURL = gcsSrv.URL + tc.suffix
				if err := cfg.Validate(); err != nil {
					t.Fatalf("cfg.Validate() error = %v", err)
				}

				e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
				opts, err := e.offloadClientOptions(context.Background())
				if err != nil {
					t.Fatalf("offloadClientOptions() error = %v", err)
				}
				wantEP := gcsSrv.URL + tc.wantEPSuffix
				if gotEP, ok := findEndpointOption(opts); !ok || gotEP != wantEP {
					t.Fatalf("offloadClientOptions() endpoint = (%q, %v), want (%q, true)", gotEP, ok, wantEP)
				}

				store, err := offload.NewGCSBlobStore(context.Background(), opts...)
				if err != nil {
					t.Fatalf("NewGCSBlobStore() error = %v", err)
				}
				t.Cleanup(func() { _ = store.Close() })

				gen, err := store.WriteObject(context.Background(), "bkt", "obj", "text/plain", []byte("payload"))
				if err != nil {
					t.Fatalf("WriteObject() error = %v", err)
				}
				if gen != "7" || gcsHits.Load() != 1 {
					t.Fatalf("gen=%q gcsHits=%d, want 7 / 1", gen, gcsHits.Load())
				}
				if authHdr, _ := gotAuth.Load().(string); authHdr != "" {
					t.Fatalf("WithoutAuthentication Authorization = %q, want empty", authHdr)
				}
			})
		}
	})

	t.Run("authenticated_custom_universe_domain_routes_gcs_without_googleapis_fallback", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		cfg := validConfig()
		cfg.Credentials.UniverseDomain = "apis-tpclp.goog"
		cfg.Credentials.JSON = configopaque.String(`{"type":"authorized_user","client_id":"cid","client_secret":"csec","refresh_token":"rtok","universe_domain":"apis-tpclp.goog"}`)

		e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
		opts, err := e.offloadClientOptions(context.Background())
		if err != nil {
			t.Fatalf("offloadClientOptions() error = %v", err)
		}
		if gotUD, ok := findUniverseDomainOption(opts); !ok || gotUD != "apis-tpclp.goog" {
			t.Fatalf("offloadClientOptions() universe_domain = (%q, %v), want (%q, true)", gotUD, ok, "apis-tpclp.goog")
		}
		if _, hasEP := findEndpointOption(opts); hasEP {
			t.Fatal("offloadClientOptions() unexpectedly added WithEndpoint when storage_url is empty")
		}
		_, endpoint, cleanup, err := googlehttp.NewClient(
			context.Background(),
			[]string{scopeStorageReadWrite},
			append([]option.ClientOption{
				internaloption.WithDefaultEndpointTemplate("https://storage.UNIVERSE_DOMAIN"),
			}, opts...)...,
		)
		if err != nil {
			t.Fatalf("googlehttp.NewClient() error = %v", err)
		}
		defer cleanup()
		if endpoint != "https://storage.apis-tpclp.goog" {
			t.Fatalf("resolved GCS endpoint = %q, want %q", endpoint, "https://storage.apis-tpclp.goog")
		}
	})
}

func TestAuthenticationOptionsImpersonationNonLifetimeUniverseDomain(t *testing.T) {
	t.Run("propagates_universe_domain_when_configured", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		orig := newImpersonatedTokenSource
		t.Cleanup(func() { newImpersonatedTokenSource = orig })

		var (
			called  bool
			gotCfg  impersonate.CredentialsConfig
			gotOpts []option.ClientOption
		)
		newImpersonatedTokenSource = func(
			_ context.Context, cfg impersonate.CredentialsConfig, opts ...option.ClientOption,
		) (oauth2.TokenSource, error) {
			called = true
			gotCfg = cfg
			gotOpts = append([]option.ClientOption(nil), opts...)
			return oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "stub"}), nil
		}

		cfg := validConfig()
		cfg.Credentials.ImpersonateServiceAccount = "target@my-project.iam.gserviceaccount.com"
		cfg.Credentials.ImpersonateDelegates = []string{"delegate@my-project.iam.gserviceaccount.com"}
		cfg.Credentials.UniverseDomain = "custom.universe.example"

		e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
		if e.lifetimeCancel != nil {
			t.Fatal("precondition failed: expected e.lifetimeCancel == nil outside Start")
		}

		opts, err := e.authenticationOptions(context.Background(), []string{scopeStorageReadWrite})
		if err != nil {
			t.Fatalf("authenticationOptions() error = %v", err)
		}
		if !called {
			t.Fatal("expected newImpersonatedTokenSource to be called on non-lifetimeCancel path")
		}
		if gotCfg.TargetPrincipal != cfg.Credentials.ImpersonateServiceAccount {
			t.Errorf("TargetPrincipal = %q, want %q", gotCfg.TargetPrincipal, cfg.Credentials.ImpersonateServiceAccount)
		}
		if !slices.Equal(gotCfg.Delegates, cfg.Credentials.ImpersonateDelegates) {
			t.Errorf("Delegates = %v, want %v", gotCfg.Delegates, cfg.Credentials.ImpersonateDelegates)
		}
		if gotUD, ok := findUniverseDomainOption(gotOpts); !ok || gotUD != "custom.universe.example" {
			t.Fatalf("impersonate opts universe_domain = (%q, %v), want (%q, true)", gotUD, ok, "custom.universe.example")
		}
		if gotUD, ok := findUniverseDomainOption(opts); !ok || gotUD != "custom.universe.example" {
			t.Fatalf("returned opts universe_domain = (%q, %v), want (%q, true)", gotUD, ok, "custom.universe.example")
		}
	})

	t.Run("omits_universe_domain_when_unset", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		orig := newImpersonatedTokenSource
		t.Cleanup(func() { newImpersonatedTokenSource = orig })

		var gotOpts []option.ClientOption
		newImpersonatedTokenSource = func(
			_ context.Context, _ impersonate.CredentialsConfig, opts ...option.ClientOption,
		) (oauth2.TokenSource, error) {
			gotOpts = append([]option.ClientOption(nil), opts...)
			return oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "stub"}), nil
		}

		cfg := validConfig()
		cfg.Credentials.ImpersonateServiceAccount = "target@my-project.iam.gserviceaccount.com"
		e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())

		if _, err := e.authenticationOptions(context.Background(), []string{scopeStorageReadWrite}); err != nil {
			t.Fatalf("authenticationOptions() error = %v", err)
		}
		if gotUD, ok := findUniverseDomainOption(gotOpts); ok {
			t.Fatalf("impersonate opts unexpectedly contained WithUniverseDomain(%q)", gotUD)
		}
	})
}

// writeAmbientServiceAccountKey writes a service_account key that signs real
// self-signed JWTs, declaring universeDomain or omitting universe_domain when
// it is empty, and returns its path for GOOGLE_APPLICATION_CREDENTIALS or
// credentials.file.
func writeAmbientServiceAccountKey(t *testing.T, key *rsa.PrivateKey, universeDomain string) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatalf("x509.MarshalPKCS8PrivateKey() = %v", err)
	}
	file := map[string]string{
		"type":           "service_account",
		"project_id":     "my-project",
		"private_key_id": "ambient-key-id",
		"private_key":    string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		"client_email":   "ambient@my-project.iam.gserviceaccount.com",
		"client_id":      "1234567890",
		// Self-signed JWTs never contact the token endpoint.
		"token_uri": "http://127.0.0.1:1/token",
	}
	if universeDomain != "" {
		file["universe_domain"] = universeDomain
	}
	data, err := json.Marshal(file)
	if err != nil {
		t.Fatalf("json.Marshal(service account key) = %v", err)
	}
	return writeCredentialsFile(t, string(data))
}

// recordingAPIServer answers every request with body and records how many
// requests arrived and the latest Authorization header.
type recordingAPIServer struct {
	*httptest.Server
	requests      atomic.Int32
	authorization atomic.Value
}

func newRecordingAPIServer(t *testing.T, body string) *recordingAPIServer {
	t.Helper()
	s := &recordingAPIServer{}
	s.Server = httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
		s.requests.Add(1)
		s.authorization.Store(r.Header.Get("Authorization"))
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *recordingAPIServer) lastAuthorization() string {
	v, _ := s.authorization.Load().(string)
	return v
}

func getAndDrain(client *stdhttp.Client, target string) error {
	resp, err := client.Get(target)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.Body.Close()
}

// getThroughMetadataClient sends one GET to target through a client built from
// the exporter's BigQuery metadata options.
func getThroughMetadataClient(ctx context.Context, e *signalExporter, target string) error {
	opts, err := e.metadataClientOptions(ctx)
	if err != nil {
		return err
	}
	client, base, err := newBigQueryHTTPClient(ctx, opts...)
	if err != nil {
		return err
	}
	defer base.CloseIdleConnections()
	return getAndDrain(client, target)
}

// getThroughStorageWriteAuth sends one GET to target with the exporter's
// Storage Write identity. The Storage Write client is gRPC. An HTTP transport
// applies the same universe domain check to the same credential.
func getThroughStorageWriteAuth(ctx context.Context, e *signalExporter, target string) error {
	_, authOpts, err := e.writerConnection(ctx)
	if err != nil {
		return err
	}
	client, base, err := newBigQueryHTTPClient(ctx, append(authOpts, option.WithEndpoint(target))...)
	if err != nil {
		return err
	}
	defer base.CloseIdleConnections()
	return getAndDrain(client, target)
}

// getThroughOffloadClient sends one GET to target through a client built from
// the exporter's GCS offload options.
func getThroughOffloadClient(ctx context.Context, e *signalExporter, target string) error {
	opts, err := e.offloadClientOptions(ctx)
	if err != nil {
		return err
	}
	client, _, cleanup, err := googlehttp.NewClient(ctx, []string{scopeStorageReadWrite}, opts...)
	if err != nil {
		return err
	}
	defer cleanup()
	return getAndDrain(client, target)
}

// runningExporterClients lists the clients that a started exporter
// authenticates with its own credentials.
var runningExporterClients = []struct {
	name string
	get  func(context.Context, *signalExporter, string) error
}{
	{"metadata", getThroughMetadataClient},
	{"storage_write", getThroughStorageWriteAuth},
	{"offload", getThroughOffloadClient},
}

// TestRunningExporterAmbientADCKeepsCredentialUniverseDomain proves that a
// started exporter never lets credentials.universe_domain replace the universe
// domain that application default credentials declare. Ambient credentials
// from another universe must fail closed before any request, and so any bearer
// token, leaves the metadata, Storage Write, offload, or IAM Credentials client.
func TestRunningExporterAmbientADCKeepsCredentialUniverseDomain(t *testing.T) {
	const (
		configuredUniverse = "apis-tpclp.goog"
		universeMismatch   = "does not match the universe domain found in the credentials"
	)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey() = %v", err)
	}
	// runningExporter returns an exporter whose option builders take the path
	// that Start uses, with application default credentials from a key that
	// declares keyUniverse.
	runningExporter := func(t *testing.T, keyUniverse, configured string, mutate func(*Config)) (*signalExporter, context.Context) {
		t.Helper()
		t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", writeAmbientServiceAccountKey(t, key, keyUniverse))
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
		cfg := validConfig()
		cfg.Credentials.UniverseDomain = configured
		mutate(cfg)
		e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
		lifetime, cancel := context.WithCancel(context.Background())
		e.lifetimeCtx, e.lifetimeCancel = lifetime, cancel
		t.Cleanup(func() { exporterTestShutdownStatusCleanup(t, e) })
		return e, lifetime
	}

	for _, tc := range []struct {
		name         string
		keyUniverse  string // empty omits universe_domain, which means googleapis.com
		configured   string
		wantRejected bool
	}{
		{name: "default_universe_key_fails_closed", keyUniverse: "googleapis.com", configured: configuredUniverse, wantRejected: true},
		{name: "key_without_universe_fails_closed", configured: configuredUniverse, wantRejected: true},
		{name: "other_universe_key_fails_closed_in_default_universe", keyUniverse: configuredUniverse, configured: "googleapis.com", wantRejected: true},
		{name: "configured_universe_key_succeeds", keyUniverse: configuredUniverse, configured: configuredUniverse},
	} {
		for _, c := range runningExporterClients {
			t.Run(tc.name+"/"+c.name, func(t *testing.T) {
				api := newRecordingAPIServer(t, "{}")
				e, ctx := runningExporter(t, tc.keyUniverse, tc.configured, func(cfg *Config) {
					cfg.Endpoint.AdminURL = api.URL
					cfg.Endpoint.StorageURL = api.URL
				})

				err := c.get(ctx, e, api.URL)
				if tc.wantRejected {
					if n := api.requests.Load(); n != 0 {
						t.Fatalf("API server received %d request(s) with Authorization %.24q (error %v); want none",
							n, api.lastAuthorization(), err)
					}
					if err == nil || !strings.Contains(err.Error(), universeMismatch) {
						t.Fatalf("error = %v, want a universe domain mismatch", err)
					}
					return
				}
				if err != nil {
					t.Fatalf("error = %v, want nil", err)
				}
				if n := api.requests.Load(); n != 1 {
					t.Fatalf("API server received %d request(s), want 1", n)
				}
				// A service account key signs a self-signed JWT locally.
				if token, ok := strings.CutPrefix(api.lastAuthorization(), "Bearer "); !ok || strings.Count(token, ".") != 2 {
					t.Fatalf("Authorization = %.24q, want a self-signed JWT bearer token", api.lastAuthorization())
				}
			})
		}
	}

	for _, tc := range []struct {
		name         string
		keyUniverse  string
		wantRejected bool
	}{
		{name: "impersonation_source_from_default_universe_fails_closed", keyUniverse: "googleapis.com", wantRejected: true},
		{name: "impersonation_source_from_configured_universe_succeeds", keyUniverse: configuredUniverse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			iam := newRecordingAPIServer(t, fmt.Sprintf(`{"accessToken":"impersonated-token","expireTime":%q}`,
				time.Now().Add(time.Hour).UTC().Format(time.RFC3339)))
			iamEndpoint, err := url.Parse(iam.URL)
			if err != nil {
				t.Fatal(err)
			}
			orig := newBigQueryHTTPClient
			t.Cleanup(func() { newBigQueryHTTPClient = orig })
			newBigQueryHTTPClient = func(ctx context.Context, opts ...option.ClientOption) (*stdhttp.Client, *stdhttp.Transport, error) {
				client, base, err := orig(ctx, opts...)
				if err == nil {
					// Route the IAM Credentials request, once it is
					// authenticated, to the local server.
					client.Transport = impersonationLoopbackTransport{base: client.Transport, endpoint: iamEndpoint}
				}
				return client, base, err
			}
			api := newRecordingAPIServer(t, "{}")
			e, ctx := runningExporter(t, tc.keyUniverse, configuredUniverse, func(cfg *Config) {
				cfg.Credentials.ImpersonateServiceAccount = "target@my-project.iam.gserviceaccount.com"
				cfg.Endpoint.StorageURL = api.URL
			})

			err = getThroughOffloadClient(ctx, e, api.URL)
			if tc.wantRejected {
				if n := iam.requests.Load(); n != 0 {
					t.Fatalf("IAM Credentials server received %d request(s) with Authorization %.24q (error %v); want none",
						n, iam.lastAuthorization(), err)
				}
				if n := api.requests.Load(); n != 0 {
					t.Fatalf("API server received %d request(s) with Authorization %.24q; want none", n, api.lastAuthorization())
				}
				if err == nil || !strings.Contains(err.Error(), universeMismatch) {
					t.Fatalf("error = %v, want a universe domain mismatch", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("error = %v, want nil", err)
			}
			if iamN, apiN := iam.requests.Load(), api.requests.Load(); iamN != 1 || apiN != 1 {
				t.Fatalf("IAM Credentials requests = %d, API requests = %d, want 1 and 1", iamN, apiN)
			}
			if got := api.lastAuthorization(); got != "Bearer impersonated-token" {
				t.Fatalf("API Authorization = %.24q, want the impersonated token", got)
			}
		})
	}
}

// TestRunningExporterExplicitKeyKeepsCredentialUniverseDomain proves that a
// started exporter never lets credentials.universe_domain replace the universe
// domain of a credentials.file or credentials.json key. A key that omits
// universe_domain belongs to googleapis.com, so, as with application default
// credentials, another configured universe domain must fail closed before any
// request, and so any bearer token, leaves the metadata, Storage Write, or
// offload client.
func TestRunningExporterExplicitKeyKeepsCredentialUniverseDomain(t *testing.T) {
	const configuredUniverse = "apis-tpclp.goog"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey() = %v", err)
	}
	for _, tc := range []struct {
		name        string
		keyUniverse string // empty omits universe_domain, which means googleapis.com
		configured  string
		wantErr     string // empty when the request must succeed
	}{
		{
			name: "key_without_universe_fails_closed", configured: configuredUniverse,
			wantErr: "does not match the universe domain found in the credentials",
		},
		{
			name: "default_universe_key_fails_at_load", keyUniverse: "googleapis.com", configured: configuredUniverse,
			wantErr: "conflicts with embedded universe_domain",
		},
		{name: "configured_universe_key_succeeds", keyUniverse: configuredUniverse, configured: configuredUniverse},
		{name: "key_without_universe_succeeds_in_default_universe", configured: "googleapis.com"},
	} {
		for _, source := range []string{"credentials.file", "credentials.json"} {
			for _, c := range runningExporterClients {
				t.Run(tc.name+"/"+source+"/"+c.name, func(t *testing.T) {
					// The explicit key must be the only credential available.
					t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filepath.Join(t.TempDir(), "missing-adc.json"))
					t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
					t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
					api := newRecordingAPIServer(t, "{}")
					keyFile := writeAmbientServiceAccountKey(t, key, tc.keyUniverse)
					cfg := validConfig()
					cfg.Credentials.UniverseDomain = tc.configured
					cfg.Endpoint.AdminURL = api.URL
					cfg.Endpoint.StorageURL = api.URL
					if source == "credentials.file" {
						cfg.Credentials.File = keyFile
					} else {
						data, err := os.ReadFile(keyFile)
						if err != nil {
							t.Fatal(err)
						}
						cfg.Credentials.JSON = configopaque.String(data)
					}
					e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
					ctx, cancel := context.WithCancel(context.Background())
					e.lifetimeCtx, e.lifetimeCancel = ctx, cancel
					t.Cleanup(func() { exporterTestShutdownStatusCleanup(t, e) })

					err := c.get(ctx, e, api.URL)
					if tc.wantErr != "" {
						if n := api.requests.Load(); n != 0 {
							t.Fatalf("API server received %d request(s) with Authorization %.24q (error %v); want none",
								n, api.lastAuthorization(), err)
						}
						if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
							t.Fatalf("error = %v, want it to contain %q", err, tc.wantErr)
						}
						return
					}
					if err != nil {
						t.Fatalf("error = %v, want nil", err)
					}
					if n := api.requests.Load(); n != 1 {
						t.Fatalf("API server received %d request(s), want 1", n)
					}
					// A service account key signs a self-signed JWT locally.
					if token, ok := strings.CutPrefix(api.lastAuthorization(), "Bearer "); !ok || strings.Count(token, ".") != 2 {
						t.Fatalf("Authorization = %.24q, want a self-signed JWT bearer token", api.lastAuthorization())
					}
				})
			}
		}
	}
}

// TestRunningCredentialsCheckConfiguredUniverseDomain proves that the
// credentials a running exporter owns, for application default credentials
// and for the source of credentials.impersonate_service_account, check
// metadata server tokens against the client universe domain whenever a
// universe domain is configured, and add no metadata server request otherwise.
func TestRunningCredentialsCheckConfiguredUniverseDomain(t *testing.T) {
	const configuredUniverse = "apis-tpclp.goog"
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey() = %v", err)
	}
	for _, tc := range []struct {
		name        string
		configured  string // credentials.universe_domain
		env         string // GOOGLE_CLOUD_UNIVERSE_DOMAIN
		impersonate bool
		want        string // the client universe domain checked, or empty for none
	}{
		{name: "configured_universe", configured: configuredUniverse, want: configuredUniverse},
		{name: "environment_universe", env: configuredUniverse, want: configuredUniverse},
		{name: "configured_universe_over_environment", configured: configuredUniverse, env: "googleapis.com", want: configuredUniverse},
		{name: "configured_default_universe", configured: "GOOGLEAPIS.COM", want: "googleapis.com"},
		{name: "environment_default_universe", env: "GOOGLEAPIS.COM", want: "googleapis.com"},
		{name: "unconfigured_universe", want: ""},
		{name: "impersonation_source_configured_universe", configured: configuredUniverse, impersonate: true, want: configuredUniverse},
		{name: "impersonation_source_environment_universe", env: configuredUniverse, impersonate: true, want: configuredUniverse},
		{name: "impersonation_source_unconfigured_universe", impersonate: true, want: ""},
	} {
		for _, c := range []struct {
			name  string
			build func(context.Context, *signalExporter) error
		}{
			{"metadata", func(ctx context.Context, e *signalExporter) error {
				_, err := e.metadataClientOptions(ctx)
				return err
			}},
			{"storage_write", func(ctx context.Context, e *signalExporter) error {
				_, _, err := e.writerConnection(ctx)
				return err
			}},
			{"offload", func(ctx context.Context, e *signalExporter) error {
				_, err := e.offloadClientOptions(ctx)
				return err
			}},
		} {
			t.Run(tc.name+"/"+c.name, func(t *testing.T) {
				// Building the IAM Credentials client for impersonation loads
				// the source credentials, so they must come from the client
				// universe domain.
				t.Setenv("GOOGLE_APPLICATION_CREDENTIALS", writeAmbientServiceAccountKey(t, key, tc.want))
				t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", tc.env)
				t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
				var got []string
				orig := newRunningCredentials
				t.Cleanup(func() { newRunningCredentials = orig })
				newRunningCredentials = func(
					detect credentials.DetectOptions, data []byte, policy googlehttp.CredentialsPolicy, clientUniverse string,
				) (*auth.Credentials, func(), error) {
					got = append(got, clientUniverse)
					return orig(detect, data, policy, clientUniverse)
				}
				cfg := validConfig()
				cfg.Credentials.UniverseDomain = tc.configured
				if tc.impersonate {
					cfg.Credentials.ImpersonateServiceAccount = "target@my-project.iam.gserviceaccount.com"
				}
				e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
				ctx, cancel := context.WithCancel(context.Background())
				e.lifetimeCtx, e.lifetimeCancel = ctx, cancel
				t.Cleanup(func() { exporterTestShutdownStatusCleanup(t, e) })

				if err := c.build(ctx, e); err != nil {
					t.Fatalf("building %s client options: %v", c.name, err)
				}
				if want := []string{tc.want}; !slices.Equal(got, want) {
					t.Fatalf("running credentials check client universe domains %q, want %q", got, want)
				}
			})
		}
	}
}

// TestWriterOptionsDoNotShareIdentityBackingArray proves that building the
// quarantine writer options cannot overwrite the primary writer options, or
// the identity both share, even when that identity has spare capacity.
func TestWriterOptionsDoNotShareIdentityBackingArray(t *testing.T) {
	cfg := validConfig()
	cfg.Write.StreamPoolSize = 4
	cfg.Write.ConnectionPoolSize = 4
	// Without multiplexing both lists put their pool size at the same index.
	cfg.Write.EnableMultiplexing = false
	e := newTestSignalExporter(cfg, cfg.Traces.Table, schema.SpansTableSchema())
	authOpts := make([]option.ClientOption, 1, 64)
	authOpts[0] = option.WithQuotaProject("quota-project")

	primary := e.primaryWriterOptions("localhost:19050", authOpts)
	quarantine := e.quarantineWriterOptions("localhost:19050", authOpts)

	if pool, ok := findGRPCConnectionPoolOption(primary); !ok || pool != 4 {
		t.Errorf("primary WithGRPCConnectionPool = (%d, %v) after building the quarantine options, want (4, true)", pool, ok)
	}
	if pool, ok := findGRPCConnectionPoolOption(quarantine); !ok || pool != 1 {
		t.Errorf("quarantine WithGRPCConnectionPool = (%d, %v), want (1, true)", pool, ok)
	}
	if slices.ContainsFunc(authOpts[1:cap(authOpts)], func(opt option.ClientOption) bool { return opt != nil }) {
		t.Error("writer options were written into the spare capacity of the shared identity")
	}
}

func TestStartWiresOffloadKMSKeyNameEndToEnd(t *testing.T) {
	const wantKey = "projects/my-project/locations/us-central1/keyRings/otel/cryptoKeys/offload"

	t.Run("gcs_blob_store_sends_kms_key_name_on_upload", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")

		var (
			mu          sync.Mutex
			gotRawQuery string
			gotKey      string
			gotHits     int
		)
		gcsSrv := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			if r.Method != stdhttp.MethodPost || r.URL.Path != "/upload/storage/v1/b/cmek-offload-bucket/o" {
				stdhttp.NotFound(w, r)
				return
			}
			mu.Lock()
			gotHits++
			gotRawQuery = r.URL.RawQuery
			gotKey = r.URL.Query().Get("kmsKeyName")
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"generation":"55","updated":"2026-12-17T00:00:00Z"}`)
		}))
		t.Cleanup(gcsSrv.Close)

		origWriter := newManagedWriterClient
		t.Cleanup(func() { newManagedWriterClient = origWriter })
		newManagedWriterClient = func(context.Context, string, ...option.ClientOption) (*managedwriter.Client, error) {
			return &managedwriter.Client{}, nil
		}

		core, logs := observer.New(zap.DebugLevel)
		cfg := validConfig()
		cfg.Endpoint.URL = "localhost:19050"
		cfg.Endpoint.Insecure = true
		cfg.Endpoint.WithoutAuthentication = true
		cfg.Endpoint.StorageURL = gcsSrv.URL
		cfg.Offload.Enabled = true
		cfg.Offload.Bucket = "cmek-offload-bucket"
		cfg.Offload.KMSKeyName = wantKey
		cfg.Offload.MinBytes = 64
		cfg.Offload.MaxObjectBytes = 1024 * 1024
		if err := cfg.Validate(); err != nil {
			t.Fatalf("cfg.Validate() error = %v", err)
		}

		e, err := newTracesExporter(
			component.TelemetrySettings{Logger: zap.New(core), MeterProvider: noop.NewMeterProvider()},
			cfg,
		)
		if err != nil {
			t.Fatalf("newTracesExporter() error = %v", err)
		}
		if err := e.start(context.Background(), nil); err != nil {
			t.Fatalf("start() error = %v", err)
		}
		e.client = nil
		t.Cleanup(func() { exporterTestShutdownChecked(t, e, false) })

		// Startup logs must not emit raw KMS key resource paths.
		for _, entry := range logs.All() {
			if strings.Contains(entry.Message, wantKey) {
				t.Fatalf("startup log message leaked KMS key: %q", entry.Message)
			}
			for k, v := range entry.ContextMap() {
				if strings.Contains(fmt.Sprint(v), wantKey) {
					t.Fatalf("startup log field %q leaked KMS key: %v", k, v)
				}
			}
		}

		e.writer = &fakeAppender{outcome: bqi.AppendOutcome{AcknowledgedRows: 1}}
		td := newTestTraces(1)
		td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().PutStr("large.payload", strings.Repeat("x", 256))
		if err := e.pushTraceData(context.Background(), td); err != nil {
			t.Fatalf("pushTraceData() error = %v", err)
		}

		mu.Lock()
		defer mu.Unlock()
		if gotHits != 1 {
			t.Fatalf("GCS upload hits = %d, want 1", gotHits)
		}
		if gotKey != wantKey {
			t.Fatalf("GCS upload kmsKeyName = %q, want %q", gotKey, wantKey)
		}
		wantEscaped := "kmsKeyName=" + url.QueryEscape(wantKey)
		if !strings.Contains(gotRawQuery, wantEscaped) {
			t.Fatalf("GCS upload RawQuery = %q, want substring %q", gotRawQuery, wantEscaped)
		}
	})

	t.Run("gcs_blob_store_omits_kms_key_name_when_unset", func(t *testing.T) {
		t.Setenv("GOOGLE_CLOUD_UNIVERSE_DOMAIN", "")
		t.Setenv("GOOGLE_API_USE_CLIENT_CERTIFICATE", "false")
		t.Setenv("GOOGLE_API_USE_MTLS_ENDPOINT", "never")

		var (
			mu        sync.Mutex
			gotHasKMS bool
			gotHits   int
		)
		gcsSrv := httptest.NewServer(stdhttp.HandlerFunc(func(w stdhttp.ResponseWriter, r *stdhttp.Request) {
			if r.Method != stdhttp.MethodPost || r.URL.Path != "/upload/storage/v1/b/plain-offload-bucket/o" {
				stdhttp.NotFound(w, r)
				return
			}
			mu.Lock()
			gotHits++
			gotHasKMS = r.URL.Query().Has("kmsKeyName")
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprint(w, `{"generation":"56","updated":"2026-12-17T00:00:00Z"}`)
		}))
		t.Cleanup(gcsSrv.Close)

		origWriter := newManagedWriterClient
		t.Cleanup(func() { newManagedWriterClient = origWriter })
		newManagedWriterClient = func(context.Context, string, ...option.ClientOption) (*managedwriter.Client, error) {
			return &managedwriter.Client{}, nil
		}

		cfg := validConfig()
		// Top-level kms_key_name applies to BigQuery resources only and must not
		// be inherited into GCS payload offload uploads when offload.kms_key_name is unset.
		cfg.KMSKeyName = "projects/my-project/locations/us-central1/keyRings/otel/cryptoKeys/bq-only"
		cfg.Endpoint.URL = "localhost:19050"
		cfg.Endpoint.Insecure = true
		cfg.Endpoint.WithoutAuthentication = true
		cfg.Endpoint.StorageURL = gcsSrv.URL
		cfg.Offload.Enabled = true
		cfg.Offload.Bucket = "plain-offload-bucket"
		cfg.Offload.MinBytes = 64
		cfg.Offload.MaxObjectBytes = 1024 * 1024
		if err := cfg.Validate(); err != nil {
			t.Fatalf("cfg.Validate() error = %v", err)
		}

		e, err := newTracesExporter(
			component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()},
			cfg,
		)
		if err != nil {
			t.Fatalf("newTracesExporter() error = %v", err)
		}
		if err := e.start(context.Background(), nil); err != nil {
			t.Fatalf("start() error = %v", err)
		}
		e.client = nil
		t.Cleanup(func() { exporterTestShutdownChecked(t, e, false) })

		e.writer = &fakeAppender{outcome: bqi.AppendOutcome{AcknowledgedRows: 1}}
		td := newTestTraces(1)
		td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().PutStr("large.payload", strings.Repeat("y", 256))
		if err := e.pushTraceData(context.Background(), td); err != nil {
			t.Fatalf("pushTraceData() error = %v", err)
		}

		mu.Lock()
		defer mu.Unlock()
		if gotHits != 1 {
			t.Fatalf("GCS upload hits = %d, want 1", gotHits)
		}
		if gotHasKMS {
			t.Fatal("GCS upload unexpectedly carried kmsKeyName when offload.kms_key_name is unset")
		}
	})

	t.Run("memory_blob_store_records_kms_key_name_via_start", func(t *testing.T) {
		origWriter := newManagedWriterClient
		origBlob := newBlobStore
		t.Cleanup(func() {
			newManagedWriterClient = origWriter
			newBlobStore = origBlob
		})
		newManagedWriterClient = func(context.Context, string, ...option.ClientOption) (*managedwriter.Client, error) {
			return &managedwriter.Client{}, nil
		}
		memStore := offload.NewMemoryBlobStore()
		newBlobStore = func(context.Context, ...option.ClientOption) (offload.BlobStore, error) {
			return memStore, nil
		}

		cfg := validConfig()
		cfg.Endpoint.URL = "localhost:19050"
		cfg.Endpoint.Insecure = true
		cfg.Endpoint.WithoutAuthentication = true
		cfg.Offload.Enabled = true
		cfg.Offload.Bucket = "mem-offload-bucket"
		cfg.Offload.KMSKeyName = wantKey
		cfg.Offload.MinBytes = 64
		cfg.Offload.MaxObjectBytes = 1024 * 1024

		e, err := newTracesExporter(
			component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()},
			cfg,
		)
		if err != nil {
			t.Fatalf("newTracesExporter() error = %v", err)
		}
		if err := e.start(context.Background(), nil); err != nil {
			t.Fatalf("start() error = %v", err)
		}
		e.client = nil
		t.Cleanup(func() { exporterTestShutdownChecked(t, e, false) })

		if memStore.KMSKeyName() != wantKey {
			t.Fatalf("memStore.KMSKeyName() = %q, want %q", memStore.KMSKeyName(), wantKey)
		}
		e.writer = &fakeAppender{outcome: bqi.AppendOutcome{AcknowledgedRows: 1}}
		td := newTestTraces(1)
		td.ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0).Attributes().PutStr("large.payload", strings.Repeat("z", 256))
		if err := e.pushTraceData(context.Background(), td); err != nil {
			t.Fatalf("pushTraceData() error = %v", err)
		}
		if memStore.Count() != 1 {
			t.Fatalf("memStore.Count() = %d, want 1", memStore.Count())
		}
	})

	t.Run("fail_closed_when_blob_store_lacks_cmek_support", func(t *testing.T) {
		origWriter := newManagedWriterClient
		origBlob := newBlobStore
		t.Cleanup(func() {
			newManagedWriterClient = origWriter
			newBlobStore = origBlob
		})
		newManagedWriterClient = func(context.Context, string, ...option.ClientOption) (*managedwriter.Client, error) {
			return nil, nil
		}
		var closed atomic.Bool
		closingStore := &closingFuncBlobStore{
			closeFn: func() error {
				closed.Store(true)
				return nil
			},
		}
		newBlobStore = func(context.Context, ...option.ClientOption) (offload.BlobStore, error) {
			return closingStore, nil
		}

		cfg := validConfig()
		cfg.Endpoint.URL = "localhost:19050"
		cfg.Endpoint.Insecure = true
		cfg.Endpoint.WithoutAuthentication = true
		cfg.Offload.Enabled = true
		cfg.Offload.Bucket = "cmek-fail-closed-bucket"
		cfg.Offload.KMSKeyName = wantKey
		cfg.Offload.MinBytes = 64
		cfg.Offload.MaxObjectBytes = 1024 * 1024

		e, err := newTracesExporter(
			component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()},
			cfg,
		)
		if err != nil {
			t.Fatalf("newTracesExporter() error = %v", err)
		}
		err = e.start(context.Background(), nil)
		if err == nil {
			t.Fatal("start() = nil, want fail-closed error when blob store does not implement KMSKeySetter")
		}
		if !strings.Contains(err.Error(), "does not support CMEK") {
			t.Fatalf("start() error = %v, want substring %q", err, "does not support CMEK")
		}
		if strings.Contains(err.Error(), wantKey) {
			t.Fatalf("start() error leaked KMS key name: %v", err)
		}
		if !closed.Load() {
			t.Fatal("Close() was not called on io.Closer blob store after CMEK fail-closed error")
		}
		if e.offloader.Store() != nil {
			t.Fatal("e.offloader.Store() was attached despite CMEK fail-closed error")
		}
	})
}

type closingFuncBlobStore struct {
	funcBlobStore
	closeFn func() error
}

func (s *closingFuncBlobStore) Close() error {
	if s.closeFn != nil {
		return s.closeFn()
	}
	return nil
}
