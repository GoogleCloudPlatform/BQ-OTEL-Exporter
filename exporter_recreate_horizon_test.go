// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/bigquery/storage/apiv1/storagepb"
	"cloud.google.com/go/bigquery/storage/managedwriter"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componentstatus"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/config/configoptional"
	"go.opentelemetry.io/collector/config/configretry"
	"go.opentelemetry.io/collector/consumer/consumererror"
	"go.opentelemetry.io/collector/exporter/exporterhelper"
	"go.opentelemetry.io/collector/exporter/exportertest"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/otel/metric/noop"
	"go.uber.org/zap"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testfakes/bqfake"
)

// The writer's retry horizon must leave exporterhelper's retry sender room
// for the attempt that finds an outage past it. The sender gives up rather
// than wait past its budget, and a jittered wait can reach the longest
// backoff interval scaled by one plus the randomization factor, so the
// horizon keeps that wait and two attempt timeouts in hand. A budget too
// short for that margin still yields a horizon inside it.
func TestWriterRetryHorizonFromRetryConfig(t *testing.T) {
	retry := func(mutate func(*configretry.BackOffConfig)) configretry.BackOffConfig {
		cfg := configretry.NewDefaultBackOffConfig()
		cfg.MaxElapsedTime = 900 * time.Second
		if mutate != nil {
			mutate(&cfg)
		}
		return cfg
	}
	const attempt = 5 * time.Second
	tests := map[string]struct {
		retry   configretry.BackOffConfig
		timeout time.Duration
		want    time.Duration
	}{
		"default settings": {retry(nil), attempt, 845 * time.Second},
		"longer max interval": {
			retry(func(c *configretry.BackOffConfig) { c.MaxInterval = 120 * time.Second }), attempt, 710 * time.Second,
		},
		"initial interval above the max interval": {
			retry(func(c *configretry.BackOffConfig) { c.InitialInterval = 60 * time.Second }), attempt, 800 * time.Second,
		},
		"no jitter": {
			retry(func(c *configretry.BackOffConfig) { c.RandomizationFactor = 0 }), attempt, 860 * time.Second,
		},
		"longer attempt timeout":   {retry(nil), 30 * time.Second, 795 * time.Second},
		"negative attempt timeout": {retry(nil), -attempt, 855 * time.Second},
		"negative randomization factor": {
			retry(func(c *configretry.BackOffConfig) { c.RandomizationFactor = -0.5 }), attempt, 845 * time.Second,
		},
		"negative intervals": {
			retry(func(c *configretry.BackOffConfig) {
				c.InitialInterval = -time.Second
				c.MaxInterval = -time.Second
			}), attempt, 890 * time.Second,
		},
		"budget one second over the margin": {
			retry(func(c *configretry.BackOffConfig) { c.MaxElapsedTime = 56 * time.Second }), attempt, time.Second,
		},
		"budget equal to the margin": {
			retry(func(c *configretry.BackOffConfig) { c.MaxElapsedTime = 55 * time.Second }), attempt, time.Nanosecond,
		},
		"budget under the margin": {
			retry(func(c *configretry.BackOffConfig) { c.MaxElapsedTime = 30 * time.Second }), attempt, time.Nanosecond,
		},
		"retries disabled": {
			retry(func(c *configretry.BackOffConfig) { c.Enabled = false }), attempt, 0,
		},
		"unlimited budget": {
			retry(func(c *configretry.BackOffConfig) { c.MaxElapsedTime = 0 }), attempt, 0,
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got := writerRetryHorizon(tc.retry, tc.timeout)
			if got != tc.want {
				t.Fatalf("writerRetryHorizon(%+v, timeout=%v) = %v, want %v", tc.retry, tc.timeout, got, tc.want)
			}
			if tc.want > 0 && got >= tc.retry.MaxElapsedTime {
				t.Fatalf("horizon %v is not inside the %v retry budget", got, tc.retry.MaxElapsedTime)
			}
		})
	}
	// The default horizon still rides out a ten-minute outage.
	if got := writerRetryHorizon(retry(nil), attempt); got < 10*time.Minute {
		t.Fatalf("default horizon %v is shorter than ten minutes", got)
	}
}

// horizonClock is the virtual clock the exporter hands its writers in these
// tests, so a fifteen-minute outage runs in milliseconds.
type horizonClock struct {
	mu  sync.Mutex
	now time.Time
}

func newHorizonClock() *horizonClock {
	return &horizonClock{now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
}

func (c *horizonClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *horizonClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// horizonConfig is a fake-backed configuration with quarantine enabled.
func horizonConfig() *Config {
	cfg := validConfig()
	cfg.Location = "US"
	cfg.AutoCreate.Dataset = true
	cfg.AutoCreate.Tables = true
	cfg.Quarantine.Enabled = true
	return cfg
}

// startHorizonExporter starts a traces exporter whose writers run on clock.
func startHorizonExporter(t *testing.T, cfg *Config, clock *horizonClock) *tracesExporter {
	t.Helper()
	return startHorizonExporterOnHost(t, cfg, clock, nil)
}

// startHorizonExporterOnHost is startHorizonExporter with a host that
// receives the exporter's component status events.
func startHorizonExporterOnHost(t *testing.T, cfg *Config, clock *horizonClock, host component.Host) *tracesExporter {
	t.Helper()
	settings := component.TelemetrySettings{
		Logger:        zap.NewNop(),
		MeterProvider: noop.NewMeterProvider(),
		Resource:      pcommon.NewResource(),
	}
	exp, err := newTracesExporter(settings, cfg)
	if err != nil {
		t.Fatalf("newTracesExporter: %v", err)
	}
	exp.writerNow = clock.Now
	if err := exp.start(context.Background(), host); err != nil {
		t.Fatalf("tracesExporter.start: %v", err)
	}
	rootTestShutdownCleanup(t, "tracesExporter shutdown", exp.shutdown)
	return exp
}

// schemaMismatchFaults returns n in-band schema mismatches for the spans
// table, each of which needs a fresh stream.
func schemaMismatchFaults(n int) []bqfake.Fault {
	faults := make([]bqfake.Fault, n)
	for i := range faults {
		faults[i] = bqfake.Fault{Mode: bqfake.FaultInvalidArgument, Table: "otel_spans", Message: "schema mismatch: extra field"}
	}
	return faults
}

// End to end through the Collector's own retry sender: with a short retry
// budget, a stream outage that never ends must reach the quarantine table on
// an attempt the sender still makes, rather than the sender running out of
// budget and dropping the batch with nothing recorded.
func TestRetrySenderQuarantinesSustainedOutageBeforeBudgetRunsOut(t *testing.T) {
	srv := bqfake.NewServer(t)
	wireFakeHooks(t, srv)

	cfg := horizonConfig()
	cfg.QueueSettings = configoptional.None[exporterhelper.QueueBatchConfig]()
	cfg.TimeoutSettings.Timeout = time.Second
	cfg.BackOffConfig = configretry.BackOffConfig{
		Enabled:             true,
		InitialInterval:     100 * time.Millisecond,
		RandomizationFactor: 0,
		Multiplier:          1,
		MaxInterval:         100 * time.Millisecond,
		MaxElapsedTime:      3 * time.Second,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}

	ctx := context.Background()
	exp, err := CreateTracesExporter(ctx, exportertest.NewNopSettings(component.MustNewType("bigquery")), cfg)
	if err != nil {
		t.Fatalf("CreateTracesExporter: %v", err)
	}
	if err := exp.Start(ctx, componenttest.NewNopHost()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	rootTestShutdownCleanup(t, "traces exporter Shutdown", exp.Shutdown)
	srv.EnqueueFault(schemaMismatchFaults(40)...)

	const spans = 3
	start := time.Now()
	err = exp.ConsumeTraces(ctx, newTestTraces(spans))
	elapsed := time.Since(start)
	if !consumererror.IsPermanent(err) {
		t.Fatalf("ConsumeTraces after %v: error = %v, want the permanent error of a quarantined batch", elapsed, err)
	}
	if horizon := writerRetryHorizon(cfg.BackOffConfig, cfg.TimeoutSettings.Timeout); elapsed < horizon {
		t.Fatalf("batch failed permanently after %v, inside the %v horizon", elapsed, horizon)
	}
	if n := srv.RowCount("otel_quarantine"); n != spans {
		t.Fatalf("%d quarantine rows, want %d", n, spans)
	}
}

// A schema mismatch that outlives the retry horizon must not exhaust
// exporterhelper's retry budget and drop the batch unrecorded. Inside the
// horizon the batch goes back for retry with nothing quarantined; the first
// attempt at the horizon quarantines the rows and returns a permanent error.
func TestPushQuarantinesRowsWhenStreamOutageOutlivesRetryHorizon(t *testing.T) {
	srv := bqfake.NewServer(t)
	wireFakeHooks(t, srv)

	cfg := horizonConfig()
	horizon := writerRetryHorizon(cfg.BackOffConfig, cfg.TimeoutSettings.Timeout)
	if horizon <= 0 {
		t.Fatalf("default retry configuration derives horizon %v, want a finite horizon", horizon)
	}
	clock := newHorizonClock()
	tracesExp := startHorizonExporter(t, cfg, clock)
	ctx := context.Background()

	const spans = 3
	srv.EnqueueFault(schemaMismatchFaults(3)...)
	for _, step := range []struct {
		name    string
		advance time.Duration
	}{
		{"outage start", 0},
		{"one second inside the horizon", horizon - time.Second},
	} {
		clock.Advance(step.advance)
		err := tracesExp.pushTraceData(ctx, newTestTraces(spans))
		if err == nil || consumererror.IsPermanent(err) {
			t.Fatalf("%s: push error = %v, want a retryable error", step.name, err)
		}
		if n := srv.RowCount("otel_quarantine"); n != 0 {
			t.Fatalf("%s: %d quarantine rows, want none inside the retry horizon", step.name, n)
		}
	}

	clock.Advance(time.Second)
	err := tracesExp.pushTraceData(ctx, newTestTraces(spans))
	if !consumererror.IsPermanent(err) {
		t.Fatalf("at the horizon: push error = %v, want a permanent error", err)
	}
	if n := srv.RowCount("otel_quarantine"); n != spans {
		t.Fatalf("at the horizon: %d quarantine rows, want %d", n, spans)
	}
}

// What a stream outage does to a batch follows the retry policy. With
// retries disabled nothing would replay a retryable batch, so it is
// quarantined from the first failure. With no budget limit the retry sender
// never gives up, so the batch is never quarantined, however long the outage.
func TestPushStreamOutageFollowsRetryPolicy(t *testing.T) {
	const spans = 3

	t.Run("retries disabled", func(t *testing.T) {
		srv := bqfake.NewServer(t)
		wireFakeHooks(t, srv)
		cfg := horizonConfig()
		cfg.BackOffConfig = configretry.BackOffConfig{Enabled: false}
		tracesExp := startHorizonExporter(t, cfg, newHorizonClock())
		srv.EnqueueFault(schemaMismatchFaults(2)...)

		for i := range 2 {
			err := tracesExp.pushTraceData(context.Background(), newTestTraces(spans))
			if !consumererror.IsPermanent(err) {
				t.Fatalf("push %d: error = %v, want a permanent error", i+1, err)
			}
			if n, want := srv.RowCount("otel_quarantine"), spans*(i+1); n != want {
				t.Fatalf("push %d: %d quarantine rows, want %d", i+1, n, want)
			}
		}
	})

	t.Run("unlimited budget", func(t *testing.T) {
		srv := bqfake.NewServer(t)
		wireFakeHooks(t, srv)
		cfg := horizonConfig()
		cfg.BackOffConfig.MaxElapsedTime = 0
		clock := newHorizonClock()
		tracesExp := startHorizonExporter(t, cfg, clock)
		srv.EnqueueFault(schemaMismatchFaults(2)...)

		for i, advance := range []time.Duration{0, 2 * time.Hour} {
			clock.Advance(advance)
			err := tracesExp.pushTraceData(context.Background(), newTestTraces(spans))
			if err == nil || consumererror.IsPermanent(err) {
				t.Fatalf("push %d: error = %v, want a retryable error", i+1, err)
			}
		}
		if n := srv.RowCount("otel_quarantine"); n != 0 {
			t.Fatalf("%d quarantine rows, want none without a budget limit", n)
		}
	})
}

// Without quarantine a permanent failure would only drop the batch early, so
// the writer gets no retry horizon: however long a stream outage lasts, a
// fresh batch keeps its own retry budget. Stream recreation is still paced,
// so the batches a cooldown refuses never reach the table.
func TestPushStreamOutageStaysRetryableWithoutQuarantine(t *testing.T) {
	srv := bqfake.NewServer(t)
	wireFakeHooks(t, srv)

	cfg := horizonConfig()
	cfg.Quarantine.Enabled = false
	clock := newHorizonClock()
	tracesExp := startHorizonExporter(t, cfg, clock)
	ctx := context.Background()

	const spans = 3
	srv.EnqueueFault(schemaMismatchFaults(30)...)
	push := func(what string) {
		t.Helper()
		err := tracesExp.pushTraceData(ctx, newTestTraces(spans))
		if err == nil || consumererror.IsPermanent(err) {
			t.Fatalf("%s: push error = %v, want a retryable error", what, err)
		}
	}
	for i := range 3 {
		push(fmt.Sprintf("outage failure %d", i+1))
	}

	// At the horizon a quarantining exporter would derive, the first fresh
	// batch probes the table and the rest wait out the cooldown its failure
	// starts.
	clock.Advance(writerRetryHorizon(cfg.BackOffConfig, cfg.TimeoutSettings.Timeout))
	_, before, _ := srv.Counts()
	for i := range 20 {
		push(fmt.Sprintf("fresh batch %d at the horizon", i+1))
	}
	if _, after, _ := srv.Counts(); after-before != 1 {
		t.Fatalf("%d appends reached the table, want only the probe", after-before)
	}

	// The next cooldown lets one more probe through.
	clock.Advance(2 * time.Second)
	push("probe after the cooldown")
	if _, after, _ := srv.Counts(); after-before != 2 {
		t.Fatalf("%d appends reached the table, want the two probes", after-before)
	}
	if n := srv.RowCount("otel_quarantine"); n != 0 {
		t.Fatalf("%d quarantine rows, want none without quarantine", n)
	}
}

// With retries and quarantine both disabled nothing keeps a batch that fails
// permanently, and a permanent error would only tell the sender upstream not
// to retry it. A stream outage therefore stays recoverable from its first
// failure, while the writer still replaces the failed streams under the
// usual cooldown, and the first batch after the table heals goes through.
func TestPushStreamOutageStaysRecoverableWithRetriesAndQuarantineDisabled(t *testing.T) {
	srv := bqfake.NewServer(t)
	wireFakeHooks(t, srv)

	cfg := horizonConfig()
	cfg.Quarantine.Enabled = false
	cfg.BackOffConfig = configretry.BackOffConfig{Enabled: false}
	// Without multiplexing each write stream has a connection of its own, so
	// the server's connection count is the number of streams that appended.
	cfg.Write.EnableMultiplexing = false
	clock := newHorizonClock()
	host := &fakeStatusHost{}
	tracesExp := startHorizonExporterOnHost(t, cfg, clock, host)
	ctx := context.Background()

	const spans = 3
	srv.EnqueueFault(schemaMismatchFaults(3)...)
	started := len(host.events)
	push := func(what string) {
		t.Helper()
		err := tracesExp.pushTraceData(ctx, newTestTraces(spans))
		if err == nil || consumererror.IsPermanent(err) {
			t.Fatalf("%s: push error = %v, want a retryable error", what, err)
		}
	}
	for i := range 3 {
		push(fmt.Sprintf("outage failure %d", i+1))
	}
	// The third failure starts a one-second cooldown, which refuses the next
	// batch before it reaches the table.
	_, before, _ := srv.Counts()
	push("batch during the cooldown")
	if _, after, _ := srv.Counts(); after != before {
		t.Fatalf("%d appends reached the table during the cooldown, want none", after-before)
	}
	outage := host.events[started:]
	if len(outage) == 0 {
		t.Fatal("the outage reported no component status")
	}
	for i, ev := range outage {
		if ev.Status() != componentstatus.StatusRecoverableError {
			t.Fatalf("status %d reported during the outage = %v, want a recoverable error", i+1, ev.Status())
		}
	}

	clock.Advance(time.Second)
	if err := tracesExp.pushTraceData(ctx, newTestTraces(spans)); err != nil {
		t.Fatalf("push after the cooldown on a healed table: %v", err)
	}
	if connections, _, _ := srv.Counts(); connections != 4 {
		t.Fatalf("%d write streams appended, want the three that failed and their replacement", connections)
	}
	if n := srv.RowCount("otel_spans"); n != spans {
		t.Fatalf("%d span rows, want the %d of the batch after the table healed", n, spans)
	}
	if n := srv.RowCount("otel_quarantine"); n != 0 {
		t.Fatalf("%d quarantine rows, want none without quarantine", n)
	}
}

// failPreconditionOnAppends rewrites every acknowledgement on an AppendRows
// stream that writes to table into a bare FailedPrecondition, an in-band
// error that names no stream-scoped cause, for as long as failing is set.
func failPreconditionOnAppends(table string, failing *atomic.Bool) grpc.StreamClientInterceptor {
	marker := "/tables/" + table + "/"
	return func(
		ctx context.Context, desc *grpc.StreamDesc, cc *grpc.ClientConn, method string,
		streamer grpc.Streamer, opts ...grpc.CallOption,
	) (grpc.ClientStream, error) {
		cs, err := streamer(ctx, desc, cc, method, opts...)
		if err != nil || !strings.HasSuffix(method, "/AppendRows") {
			return cs, err
		}
		return &preconditionStream{ClientStream: cs, marker: marker, failing: failing}, nil
	}
}

// preconditionStream marks itself once a request names the target table,
// which only the first request on a connection has to, and from then on
// fails every response it receives while failing is set.
type preconditionStream struct {
	grpc.ClientStream
	marker  string
	failing *atomic.Bool
	hit     atomic.Bool
}

func (s *preconditionStream) SendMsg(m any) error {
	if req, ok := m.(*storagepb.AppendRowsRequest); ok && strings.Contains(req.GetWriteStream(), s.marker) {
		s.hit.Store(true)
	}
	return s.ClientStream.SendMsg(m)
}

func (s *preconditionStream) RecvMsg(m any) error {
	if err := s.ClientStream.RecvMsg(m); err != nil {
		return err
	}
	if resp, ok := m.(*storagepb.AppendRowsResponse); ok && s.hit.Load() && s.failing.Load() && resp.GetError() == nil {
		resp.Response = &storagepb.AppendRowsResponse_Error{
			Error: status.New(codes.FailedPrecondition, "precondition failed").Proto(),
		}
	}
	return nil
}

// wirePreconditionFailures makes every acknowledgement for the spans table a
// bare FailedPrecondition until the returned flag is cleared. It replaces the
// client constructor wireFakeHooks installed, which restores the real one
// when the test ends.
func wirePreconditionFailures(srv *bqfake.Server) *atomic.Bool {
	failing := new(atomic.Bool)
	failing.Store(true)
	interceptor := failPreconditionOnAppends("otel_spans", failing)
	newManagedWriterClient = func(ctx context.Context, projectID string, _ ...option.ClientOption) (*managedwriter.Client, error) {
		opts := append([]option.ClientOption(nil), srv.WriteClientOptions()...)
		opts = append(opts, option.WithGRPCDialOption(grpc.WithChainStreamInterceptor(interceptor)))
		return managedwriter.NewClient(ctx, projectID, opts...)
	}
	return failing
}

// A bare FailedPrecondition that the fresh stream hits too fails the batch
// permanently, so its rows reach the quarantine table at once instead of
// being retried against a precondition no new stream can satisfy.
func TestPushQuarantinesRowsWhenFreshStreamFailsPreconditionAgain(t *testing.T) {
	srv := bqfake.NewServer(t)
	wireFakeHooks(t, srv)
	wirePreconditionFailures(srv)
	tracesExp := startHorizonExporter(t, horizonConfig(), newHorizonClock())
	ctx := context.Background()

	const spans = 3
	err := tracesExp.pushTraceData(ctx, newTestTraces(spans))
	if err == nil || consumererror.IsPermanent(err) {
		t.Fatalf("first precondition failure: error = %v, want a retryable error", err)
	}
	if n := srv.RowCount("otel_quarantine"); n != 0 {
		t.Fatalf("first precondition failure: %d quarantine rows, want none", n)
	}
	for i := range 2 {
		err := tracesExp.pushTraceData(ctx, newTestTraces(spans))
		if !consumererror.IsPermanent(err) {
			t.Fatalf("precondition failure %d on the fresh stream: error = %v, want a permanent error", i+1, err)
		}
		if n, want := srv.RowCount("otel_quarantine"), spans*(i+1); n != want {
			t.Fatalf("precondition failure %d on the fresh stream: %d quarantine rows, want %d", i+1, n, want)
		}
	}
}

// Without quarantine a bare FailedPrecondition that the fresh stream hits
// too goes back for retry instead of being dropped, so a precondition that
// clears within the batch's retry budget loses no data. With retries
// disabled a permanent error would only tell the sender upstream not to
// retry the batch, so the failure stays recoverable there too. The writer
// still keeps the fresh stream rather than rebuilding streams for every
// attempt.
func TestPushKeepsPreconditionRetryableWithoutQuarantine(t *testing.T) {
	t.Run("retries enabled", func(t *testing.T) { testPreconditionRetryableWithoutQuarantine(t, true) })
	t.Run("retries disabled", func(t *testing.T) { testPreconditionRetryableWithoutQuarantine(t, false) })
}

func testPreconditionRetryableWithoutQuarantine(t *testing.T, retries bool) {
	srv := bqfake.NewServer(t)
	wireFakeHooks(t, srv)
	wirePreconditionFailures(srv)
	cfg := horizonConfig()
	cfg.Quarantine.Enabled = false
	if !retries {
		cfg.BackOffConfig = configretry.BackOffConfig{Enabled: false}
	}
	// Without multiplexing each write stream has a connection of its own, so
	// the server's connection count is the number of streams that appended.
	cfg.Write.EnableMultiplexing = false
	host := &fakeStatusHost{}
	tracesExp := startHorizonExporterOnHost(t, cfg, newHorizonClock(), host)
	ctx := context.Background()

	const spans = 3
	started := len(host.events)
	for i := range 3 {
		err := tracesExp.pushTraceData(ctx, newTestTraces(spans))
		if err == nil || consumererror.IsPermanent(err) {
			t.Fatalf("precondition failure %d: error = %v, want a retryable error", i+1, err)
		}
	}
	failures := host.events[started:]
	if len(failures) == 0 {
		t.Fatal("the precondition failures reported no component status")
	}
	for i, ev := range failures {
		if ev.Status() != componentstatus.StatusRecoverableError {
			t.Fatalf("status %d reported for the precondition failures = %v, want a recoverable error", i+1, ev.Status())
		}
	}
	if connections, _, _ := srv.Counts(); connections != 2 {
		t.Fatalf("%d write streams appended, want the original and exactly one fresh one", connections)
	}
	if n := srv.RowCount("otel_quarantine"); n != 0 {
		t.Fatalf("%d quarantine rows, want none without quarantine", n)
	}
}

// pipelinedOutageConfig is horizonConfig with retries disabled, so a stream
// outage fails a batch permanently from its first failure, and with requests
// so small that each span goes out in one of its own. Without multiplexing
// each write stream has a connection of its own, so the server's connection
// count is the number of streams that appended.
func pipelinedOutageConfig() *Config {
	cfg := horizonConfig()
	cfg.BackOffConfig = configretry.BackOffConfig{Enabled: false}
	cfg.Write.MaxRequestBytes = 384
	cfg.Write.MaxRowBytes = 384
	cfg.Write.EnableMultiplexing = false
	return cfg
}

// A batch split into several requests reaches the quarantine table whole
// when a stream outage fails it permanently. A request still in flight when
// another's failure dooms the stream is answered before the stream is
// retired, instead of being cut off: an uncertain request would send the
// batch back for a retry that never comes, and nothing would be quarantined.
func TestPushQuarantinesPipelinedBatchWhenRetriesDisabled(t *testing.T) {
	srv := bqfake.NewServer(t)
	wireFakeHooks(t, srv)
	tracesExp := startHorizonExporter(t, pipelinedOutageConfig(), newHorizonClock())

	const spans = 3
	mismatch := bqfake.Fault{Mode: bqfake.FaultInvalidArgument, Table: "otel_spans", Message: "schema mismatch: extra field"}
	// The second request is still unanswered when the first one's failure
	// arrives, and is acknowledged once its delay has passed.
	srv.EnqueueFault(mismatch, bqfake.Fault{Mode: bqfake.FaultDelayedAck, Table: "otel_spans", Delay: 300 * time.Millisecond}, mismatch)
	connectionsBefore, _, _ := srv.Counts()
	err := tracesExp.pushTraceData(context.Background(), newTestTraces(spans))
	if !consumererror.IsPermanent(err) {
		t.Fatalf("push error = %v, want the permanent error of a quarantined batch", err)
	}
	if n := srv.RowCount("otel_spans"); n != 1 {
		t.Fatalf("%d span rows, want the one the delayed request delivered", n)
	}
	if n := srv.RowCount("otel_quarantine"); n != spans-1 {
		t.Fatalf("%d quarantine rows, want the %d rows of the failed requests", n, spans-1)
	}
	if connections, _, _ := srv.Counts(); connections-connectionsBefore != 2 {
		t.Fatalf("%d write streams appended, want the spans stream and the quarantine stream",
			connections-connectionsBefore)
	}
}

// One request at a time, the first failure of a stream outage used to let
// the rest of a split batch go out, each request on a fresh stream. The
// batch now stops once its stream is retired: one spans stream fails, and
// every row of the batch reaches the quarantine table. Only the first
// request meets the outage, so any later request that went out would have
// been acknowledged.
func TestPushStopsSerialBatchAtStreamOutageWhenRetriesDisabled(t *testing.T) {
	srv := bqfake.NewServer(t)
	wireFakeHooks(t, srv)
	cfg := pipelinedOutageConfig()
	cfg.Write.MaxInflightRequests = 1
	tracesExp := startHorizonExporter(t, cfg, newHorizonClock())

	const spans = 3
	srv.EnqueueFault(schemaMismatchFaults(1)...)
	connectionsBefore, _, _ := srv.Counts()
	err := tracesExp.pushTraceData(context.Background(), newTestTraces(spans))
	if !consumererror.IsPermanent(err) {
		t.Fatalf("push error = %v, want the permanent error of a quarantined batch", err)
	}
	if n := srv.RowCount("otel_spans"); n != 0 {
		t.Fatalf("%d span rows, want none: the requests after the first must not be sent", n)
	}
	if n := srv.RowCount("otel_quarantine"); n != spans {
		t.Fatalf("%d quarantine rows, want all %d", n, spans)
	}
	if connections, _, _ := srv.Counts(); connections-connectionsBefore != 2 {
		t.Fatalf("%d write streams appended, want the spans stream that failed and the quarantine stream",
			connections-connectionsBefore)
	}
}

// keptStreamPoolConfig is horizonConfig with a pool of four dedicated write
// streams, each on a connection of its own.
func keptStreamPoolConfig() *Config {
	cfg := horizonConfig()
	cfg.Write.StreamPoolSize = 4
	cfg.Write.EnableMultiplexing = false
	return cfg
}

// While the writer refuses new streams after a bare FailedPrecondition
// failed the fresh stream too, a batch must go to the stream the writer
// kept, wherever its slot scan starts. A batch whose scan started at a slot
// without a stream used to be refused there and quarantined, although the
// kept stream would have delivered it.
func TestPushRoutesBatchToKeptStreamWhilePoolCreationIsRefused(t *testing.T) {
	srv := bqfake.NewServer(t)
	wireFakeHooks(t, srv)
	failing := wirePreconditionFailures(srv)
	tracesExp := startHorizonExporter(t, keptStreamPoolConfig(), newHorizonClock())
	ctx := context.Background()

	const spans = 3
	if err := tracesExp.pushTraceData(ctx, newTestTraces(spans)); err == nil || consumererror.IsPermanent(err) {
		t.Fatalf("first precondition failure: error = %v, want a retryable error", err)
	}
	if err := tracesExp.pushTraceData(ctx, newTestTraces(spans)); !consumererror.IsPermanent(err) {
		t.Fatalf("precondition failure on the fresh stream: error = %v, want a permanent error", err)
	}

	// The precondition clears inside the cooldown, and the next batch's scan
	// starts at a slot without a stream.
	failing.Store(false)
	quarantined, delivered := srv.RowCount("otel_quarantine"), srv.RowCount("otel_spans")
	connections, _, _ := srv.Counts()
	if err := tracesExp.pushTraceData(ctx, newTestTraces(spans)); err != nil {
		t.Fatalf("push during the cooldown: %v, want it delivered on the kept stream", err)
	}
	if n := srv.RowCount("otel_quarantine") - quarantined; n != 0 {
		t.Fatalf("%d rows quarantined during the cooldown, want none", n)
	}
	if n := srv.RowCount("otel_spans") - delivered; n != spans {
		t.Fatalf("%d span rows delivered during the cooldown, want %d", n, spans)
	}
	if after, _, _ := srv.Counts(); after != connections {
		t.Fatalf("%d write streams opened during the cooldown, want none", after-connections)
	}
}

// A batch split into several requests must not spill onto the pool's slots
// without a stream while the writer refuses new ones. Its first request
// went out on the kept stream, and a refusal for a later one used to
// quarantine the whole batch.
func TestPushKeepsSplitBatchOffRefusedPoolSlots(t *testing.T) {
	srv := bqfake.NewServer(t)
	wireFakeHooks(t, srv)
	failing := wirePreconditionFailures(srv)
	cfg := keptStreamPoolConfig()
	cfg.Write.MaxRequestBytes = 384
	cfg.Write.MaxRowBytes = 384
	tracesExp := startHorizonExporter(t, cfg, newHorizonClock())
	ctx := context.Background()

	// Single-span batches fail the first stream and then the fresh one, and
	// turn the slot rotation until the next scan starts at the kept stream.
	if err := tracesExp.pushTraceData(ctx, newTestTraces(1)); err == nil || consumererror.IsPermanent(err) {
		t.Fatalf("first precondition failure: error = %v, want a retryable error", err)
	}
	for i := range 4 {
		if err := tracesExp.pushTraceData(ctx, newTestTraces(1)); !consumererror.IsPermanent(err) {
			t.Fatalf("precondition failure %d after the fresh stream: error = %v, want a permanent error", i+1, err)
		}
	}

	failing.Store(false)
	const spans = 3
	quarantined, delivered := srv.RowCount("otel_quarantine"), srv.RowCount("otel_spans")
	if err := tracesExp.pushTraceData(ctx, newTestTraces(spans)); err != nil {
		t.Fatalf("split batch during the cooldown: %v, want every request delivered on the kept stream", err)
	}
	if n := srv.RowCount("otel_quarantine") - quarantined; n != 0 {
		t.Fatalf("%d rows quarantined during the cooldown, want none", n)
	}
	if n := srv.RowCount("otel_spans") - delivered; n != spans {
		t.Fatalf("%d span rows delivered during the cooldown, want %d", n, spans)
	}
}

func makeRoutedHorizonTraces(tenant string, n int) ptrace.Traces {
	td := newTestTraces(n)
	for i := range td.ResourceSpans().Len() {
		td.ResourceSpans().At(i).Resource().Attributes().PutStr("tenant.id", tenant)
	}
	return td
}

// Evicting a routed destination writer under capacity pressure
// (max_destinations=1 with competing healthy traffic) or short idle_ttl must
// NOT wipe the per-destination outage start, failure count, or single-recreate
// allowance needed to transition sustained outages to quarantine before the
// Collector's retry budget runs out.
func TestRoutedOutagePreservesGovernorAndQuarantinesAcrossEviction(t *testing.T) {
	t.Run("capacity_eviction_max_destinations_1_retry_horizon", func(t *testing.T) {
		srv := bqfake.NewServer(t)
		wireFakeHooks(t, srv)

		cfg := horizonConfig()
		cfg.Routing = RoutingConfig{
			FromResourceAttribute: "tenant.id",
			MaxDestinations:       1,
			IdleTTL:               10 * time.Minute,
			AllowedDestinations: []RoutingDestination{
				{Alias: "tenant-a", Project: "my-project", Dataset: "otel", TracesTable: "otel_spans_a"},
				{Alias: "tenant-b", Project: "my-project", Dataset: "otel", TracesTable: "otel_spans_b"},
			},
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}
		horizon := writerRetryHorizon(cfg.BackOffConfig, cfg.TimeoutSettings.Timeout)
		clock := newHorizonClock()
		tracesExp := startHorizonExporter(t, cfg, clock)
		ctx := context.Background()

		const spans = 3
		for range 10 {
			srv.EnqueueFault(bqfake.Fault{Mode: bqfake.FaultInvalidArgument, Table: "otel_spans_a", Message: "schema mismatch: extra field"})
		}

		// Outage starts on tenant-a at t=0 -> retryable, 0 quarantine rows.
		err := tracesExp.pushTraceData(ctx, makeRoutedHorizonTraces("tenant-a", spans))
		if err == nil || consumererror.IsPermanent(err) {
			t.Fatalf("t=0 tenant-a: err = %v, want retryable", err)
		}
		if n := srv.RowCount("otel_quarantine"); n != 0 {
			t.Fatalf("t=0: quarantine rows = %d, want 0", n)
		}

		// Healthy tenant-b pushes under max_destinations=1, evicting tenant-a's writer.
		if err := tracesExp.pushTraceData(ctx, makeRoutedHorizonTraces("tenant-b", spans)); err != nil {
			t.Fatalf("tenant-b healthy push 1 failed: %v", err)
		}
		if n := srv.RowCount("otel_spans_b"); n != spans {
			t.Fatalf("tenant-b rows = %d, want %d", n, spans)
		}

		// Advance inside the retry horizon -> tenant-a still retryable, then evicted again.
		clock.Advance(horizon - time.Second)
		err = tracesExp.pushTraceData(ctx, makeRoutedHorizonTraces("tenant-a", spans))
		if err == nil || consumererror.IsPermanent(err) {
			t.Fatalf("inside horizon tenant-a: err = %v, want retryable", err)
		}
		if err := tracesExp.pushTraceData(ctx, makeRoutedHorizonTraces("tenant-b", spans)); err != nil {
			t.Fatalf("tenant-b healthy push 2 failed: %v", err)
		}

		// Reach retry horizon -> tenant-a MUST fail permanently and quarantine its rows
		// despite repeated capacity evictions.
		clock.Advance(time.Second)
		err = tracesExp.pushTraceData(ctx, makeRoutedHorizonTraces("tenant-a", spans))
		if !consumererror.IsPermanent(err) {
			t.Fatalf("at horizon after capacity eviction: err = %v, want permanent", err)
		}
		if n := srv.RowCount("otel_quarantine"); n != spans {
			t.Fatalf("at horizon after capacity eviction: quarantine rows = %d, want %d", n, spans)
		}
	})

	t.Run("capacity_eviction_preserves_single_recreate_allowance", func(t *testing.T) {
		srv := bqfake.NewServer(t)
		wireFakeHooks(t, srv)
		wirePreconditionFailures(srv)

		cfg := horizonConfig()
		cfg.Routing = RoutingConfig{
			FromResourceAttribute: "tenant.id",
			MaxDestinations:       1,
			IdleTTL:               10 * time.Minute,
			AllowedDestinations: []RoutingDestination{
				{Alias: "tenant-a", Project: "my-project", Dataset: "otel", TracesTable: "otel_spans"},
				{Alias: "tenant-b", Project: "my-project", Dataset: "otel", TracesTable: "otel_spans_b"},
			},
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}
		tracesExp := startHorizonExporter(t, cfg, newHorizonClock())
		ctx := context.Background()

		const spans = 3
		// First FailedPrecondition spends tenant-a's single fresh stream allowance (retryable).
		err := tracesExp.pushTraceData(ctx, makeRoutedHorizonTraces("tenant-a", spans))
		if err == nil || consumererror.IsPermanent(err) {
			t.Fatalf("first precondition failure: err = %v, want retryable", err)
		}
		// Competing healthy tenant-b evicts tenant-a's writer.
		if err := tracesExp.pushTraceData(ctx, makeRoutedHorizonTraces("tenant-b", spans)); err != nil {
			t.Fatalf("tenant-b healthy push failed: %v", err)
		}
		// Second FailedPrecondition on fresh stream must see singleRecreateSpent and quarantine permanently.
		err = tracesExp.pushTraceData(ctx, makeRoutedHorizonTraces("tenant-a", spans))
		if !consumererror.IsPermanent(err) {
			t.Fatalf("second precondition failure after eviction: err = %v, want permanent", err)
		}
		if n := srv.RowCount("otel_quarantine"); n != spans {
			t.Fatalf("second precondition failure after eviction: quarantine rows = %d, want %d", n, spans)
		}
	})

	t.Run("idle_ttl_eviction_preserves_retry_horizon_and_resets_on_clean_ack", func(t *testing.T) {
		srv := bqfake.NewServer(t)
		wireFakeHooks(t, srv)

		cfg := horizonConfig()
		cfg.Routing = RoutingConfig{
			FromResourceAttribute: "tenant.id",
			MaxDestinations:       4,
			IdleTTL:               5 * time.Second,
			AllowedDestinations: []RoutingDestination{
				{Alias: "tenant-a", Project: "my-project", Dataset: "otel", TracesTable: "otel_spans_a"},
			},
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate: %v", err)
		}
		horizon := writerRetryHorizon(cfg.BackOffConfig, cfg.TimeoutSettings.Timeout)
		clock := newHorizonClock()
		tracesExp := startHorizonExporter(t, cfg, clock)
		ctx := context.Background()

		const spans = 3
		srv.EnqueueFault(
			bqfake.Fault{Mode: bqfake.FaultInvalidArgument, Table: "otel_spans_a", Message: "schema mismatch: extra field"},
			bqfake.Fault{Mode: bqfake.FaultInvalidArgument, Table: "otel_spans_a", Message: "schema mismatch: extra field"},
		)

		// Outage starts at t=0.
		err := tracesExp.pushTraceData(ctx, makeRoutedHorizonTraces("tenant-a", spans))
		if err == nil || consumererror.IsPermanent(err) {
			t.Fatalf("t=0 tenant-a: err = %v, want retryable", err)
		}

		// Advance past IdleTTL and sweep idle writers so tenant-a's writer is evicted & closed.
		clock.Advance(10 * time.Second)
		type idleSweeper interface{ SweepIdle(context.Context) }
		tracesExp.activeRouter().(idleSweeper).SweepIdle(ctx)

		// Advance to the retry horizon -> recreated writer must preserve outage start and quarantine.
		clock.Advance(horizon - 10*time.Second)
		err = tracesExp.pushTraceData(ctx, makeRoutedHorizonTraces("tenant-a", spans))
		if !consumererror.IsPermanent(err) {
			t.Fatalf("at horizon after idle_ttl eviction: err = %v, want permanent", err)
		}
		if n := srv.RowCount("otel_quarantine"); n != spans {
			t.Fatalf("at horizon after idle_ttl eviction: quarantine rows = %d, want %d", n, spans)
		}

		// Clean ack after cooldown clears resets the streak for future outages.
		clock.Advance(5 * time.Minute)
		if err := tracesExp.pushTraceData(ctx, makeRoutedHorizonTraces("tenant-a", spans)); err != nil {
			t.Fatalf("recovery push after fault clears: %v", err)
		}
		if n := srv.RowCount("otel_spans_a"); n != spans {
			t.Fatalf("recovered rows = %d, want %d", n, spans)
		}
		srv.EnqueueFault(bqfake.Fault{Mode: bqfake.FaultInvalidArgument, Table: "otel_spans_a", Message: "schema mismatch: new outage"})
		err = tracesExp.pushTraceData(ctx, makeRoutedHorizonTraces("tenant-a", spans))
		if err == nil || consumererror.IsPermanent(err) {
			t.Fatalf("fresh outage after recovery: err = %v, want retryable (streak must have reset)", err)
		}
	})
}

// End-to-end through the Collector's own retry sender with dynamic routing and
// max_destinations=1: competing healthy traffic to tenant-b repeatedly evicts
// tenant-a's writer, yet tenant-a's sustained outage still transitions to
// permanent and quarantines all rows before the Collector's retry budget runs out.
func TestRetrySenderRoutedOutageQuarantinesAcrossCapacityEviction(t *testing.T) {
	srv := bqfake.NewServer(t)
	wireFakeHooks(t, srv)

	cfg := horizonConfig()
	cfg.QueueSettings = configoptional.None[exporterhelper.QueueBatchConfig]()
	cfg.TimeoutSettings.Timeout = time.Second
	cfg.BackOffConfig = configretry.BackOffConfig{
		Enabled:             true,
		InitialInterval:     100 * time.Millisecond,
		RandomizationFactor: 0,
		Multiplier:          1,
		MaxInterval:         100 * time.Millisecond,
		MaxElapsedTime:      3 * time.Second,
	}
	cfg.Routing = RoutingConfig{
		FromResourceAttribute: "tenant.id",
		MaxDestinations:       1,
		IdleTTL:               10 * time.Minute,
		AllowedDestinations: []RoutingDestination{
			{Alias: "tenant-a", Project: "my-project", Dataset: "otel", TracesTable: "otel_spans_a"},
			{Alias: "tenant-b", Project: "my-project", Dataset: "otel", TracesTable: "otel_spans_b"},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}

	ctx := context.Background()
	exp, err := CreateTracesExporter(ctx, exportertest.NewNopSettings(component.MustNewType("bigquery")), cfg)
	if err != nil {
		t.Fatalf("CreateTracesExporter: %v", err)
	}
	if err := exp.Start(ctx, componenttest.NewNopHost()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	rootTestShutdownCleanup(t, "traces exporter Shutdown", exp.Shutdown)

	for range 60 {
		srv.EnqueueFault(bqfake.Fault{Mode: bqfake.FaultInvalidArgument, Table: "otel_spans_a", Message: "schema mismatch: extra field"})
	}

	// Background healthy tenant-b traffic forces continuous LRU eviction of tenant-a.
	stopWorker := startRoutedEvictionWorker(
		ctx,
		t,
		40*time.Millisecond,
		exporterTestWaitTimeout,
		"background tenant-b worker stop",
		func(workerCtx context.Context) {
			_ = exp.ConsumeTraces(workerCtx, makeRoutedHorizonTraces("tenant-b", 1))
		},
	)

	const spans = 3
	start := time.Now()
	err = exp.ConsumeTraces(ctx, makeRoutedHorizonTraces("tenant-a", spans))
	elapsed := time.Since(start)
	stopWorker()

	if !consumererror.IsPermanent(err) {
		t.Fatalf("ConsumeTraces after %v: error = %v, want permanent error of a quarantined routed batch", elapsed, err)
	}
	if n := srv.RowCount("otel_quarantine"); n != spans {
		t.Fatalf("quarantine rows = %d, want %d", n, spans)
	}
	if n := srv.RowCount("otel_spans_b"); n == 0 {
		t.Fatal("competing healthy tenant-b delivered 0 rows, want > 0 to prove eviction churn occurred")
	}
}

// startRoutedEvictionWorker runs fn periodically on a derived cancelable
// context and returns an idempotent stop function that cancels any in-flight
// call before waiting for the worker goroutine to exit.
func startRoutedEvictionWorker(
	parent context.Context,
	t *testing.T,
	interval time.Duration,
	waitTimeout time.Duration,
	desc string,
	fn func(context.Context),
) func() {
	t.Helper()
	workerCtx, cancelWorker := context.WithCancel(parent)
	done := make(chan struct{})
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			cancelWorker()
			exporterTestWaitClosed(t, done, waitTimeout, desc)
		})
	}
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-workerCtx.Done():
				return
			case <-ticker.C:
				if workerCtx.Err() != nil {
					return
				}
				fn(workerCtx)
			}
		}
	}()
	t.Cleanup(stop)
	return stop
}

func TestStartRoutedEvictionWorkerCancelsInFlightCallOnStop(t *testing.T) {
	t.Parallel()

	entered := make(chan struct{})
	unblock := make(chan struct{})
	var (
		enterOnce   sync.Once
		unblockOnce sync.Once
		mu          sync.Mutex
		seenErr     error
	)
	release := func() {
		unblockOnce.Do(func() { close(unblock) })
	}

	stop := startRoutedEvictionWorker(
		context.Background(),
		t,
		time.Millisecond,
		2*time.Second,
		"in-flight test worker stop",
		func(workerCtx context.Context) {
			enterOnce.Do(func() { close(entered) })
			select {
			case <-workerCtx.Done():
				mu.Lock()
				seenErr = workerCtx.Err()
				mu.Unlock()
			case <-unblock:
			}
		},
	)
	// Registered after startRoutedEvictionWorker so LIFO cleanup releases a
	// stuck callback if stop() fails before returning.
	t.Cleanup(release)

	exporterTestWaitClosed(t, entered, 2*time.Second, "in-flight worker callback start")
	stop()
	// Verify stop is idempotent across explicit call and t.Cleanup.
	stop()

	mu.Lock()
	gotErr := seenErr
	mu.Unlock()
	if !errors.Is(gotErr, context.Canceled) {
		t.Fatalf("in-flight callback ctx.Err() = %v, want context.Canceled", gotErr)
	}
}
