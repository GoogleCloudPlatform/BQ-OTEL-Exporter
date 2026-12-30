// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter

// These tests cover a push that ends in a partial retryable failure while
// redaction is enabled. The exporter then hands back the unacknowledged
// records together with every acknowledged record that is identical to one of
// them, so that fingerprinting the retry payload afresh gives each record the
// insert_id or point_fingerprint it had in the first attempt. Two records are
// identical when their redacted content is, because redacted content is what
// the first attempt fingerprinted.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer/consumererror"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	bqi "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/bigquery"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/metadata"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/protoenc"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/schema"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/transform"
)

func waitRetryPeersWaitGroup(wg *sync.WaitGroup, timeout time.Duration) bool {
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
		return true
	case <-timer.C:
		return false
	}
}

func awaitRetryPeersWaitGroup(t *testing.T, wg *sync.WaitGroup, timeout time.Duration, what string) {
	t.Helper()
	if !waitRetryPeersWaitGroup(wg, timeout) {
		t.Fatalf("timed out after %v waiting for %s", timeout, what)
	}
}

func drainRetryPeersWaitGroup(t *testing.T, wg *sync.WaitGroup, timeout time.Duration, what string) {
	t.Helper()
	if !waitRetryPeersWaitGroup(wg, timeout) {
		t.Errorf("cleanup: timed out after %v waiting for %s", timeout, what)
	}
}

const (
	// retryPeersTokenPattern is the one blocked value pattern these tests
	// configure. The built-in blocked keys stay enabled as well.
	retryPeersTokenPattern = `sk-live-[0-9a-z]+`

	retryPeersTime = pcommon.Timestamp(1_700_000_000_000_000_000)
)

// retryPeersRowPaths lists the two ways a push turns a batch into rows. Each
// runs its own transform, and the retry step has to work after either.
var retryPeersRowPaths = []struct {
	name      string
	streaming bool
}{
	{name: "streamed wire rows", streaming: true},
	{name: "row maps", streaming: false},
}

// rowMapEncoder hides the streaming methods of next, so a push builds row
// maps and encodes them one by one.
type rowMapEncoder struct {
	next rowEncoder
}

func (e rowMapEncoder) Encode(row transform.Row) ([]byte, error) {
	return e.next.Encode(row)
}

func retryPeersConfig() *Config {
	cfg := validConfig()
	cfg.Redaction.Enabled = true
	cfg.Redaction.BlockedValuePatterns = []string{retryPeersTokenPattern}
	return cfg
}

func retryPeersEncoder(tb testing.TB, signal string, streaming bool) rowEncoder {
	tb.Helper()
	tableSchema := schema.LogsTableSchema()
	if signal == schema.SignalMetrics {
		tableSchema = schema.MetricsTableSchema()
	}
	enc, err := protoenc.New(tableSchema)
	if err != nil {
		tb.Fatal(err)
	}
	if !streaming {
		return rowMapEncoder{next: enc}
	}
	if !enc.SupportsStreaming(signal) {
		tb.Fatalf("the %s encoder does not stream rows, so this case would test the row-map path twice", signal)
	}
	return enc
}

// newRetryPeersLogsExporter returns a logs exporter with redaction enabled
// whose appends go to the returned fake.
func newRetryPeersLogsExporter(tb testing.TB, mp metric.MeterProvider, streaming bool) (*logsExporter, *fakeAppender) {
	tb.Helper()
	le, err := newLogsExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: mp}, retryPeersConfig())
	if err != nil {
		tb.Fatal(err)
	}
	if le.startErr != nil {
		tb.Fatal(le.startErr)
	}
	app := &fakeAppender{}
	le.enc = retryPeersEncoder(tb, schema.SignalLogs, streaming)
	le.writer = app
	return le, app
}

// newRetryPeersMetricsExporter is newRetryPeersLogsExporter for metrics.
func newRetryPeersMetricsExporter(tb testing.TB, mp metric.MeterProvider, streaming bool) (*metricsExporter, *fakeAppender) {
	tb.Helper()
	me, err := newMetricsExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: mp}, retryPeersConfig())
	if err != nil {
		tb.Fatal(err)
	}
	if me.startErr != nil {
		tb.Fatal(me.startErr)
	}
	app := &fakeAppender{}
	me.enc = retryPeersEncoder(tb, schema.SignalMetrics, streaming)
	me.writer = app
	return me, app
}

// retryPeersOutcome acknowledges the rows in the half-open ranges acked and
// fails every other row with a retryable transport error.
func retryPeersOutcome(acked ...[2]int) bqi.AppendOutcome {
	err := status.Error(codes.Unavailable, "stream reset")
	rows := 0
	for _, r := range acked {
		rows += r[1] - r[0]
	}
	return bqi.AppendOutcome{
		AcknowledgedRows: rows,
		AckedRanges:      acked,
		Verdict:          bqi.Classify(err),
		Err:              err,
	}
}

// pushRetryPeersLogs pushes ld and returns the retry payload the push hands
// back to exporterhelper.
func pushRetryPeersLogs(tb testing.TB, le *logsExporter, ld plog.Logs) plog.Logs {
	tb.Helper()
	err := le.pushLogData(context.Background(), ld)
	if err == nil || consumererror.IsPermanent(err) {
		tb.Fatalf("pushLogData = %v, want a retryable error", err)
	}
	var retry consumererror.Logs
	if !errors.As(err, &retry) {
		tb.Fatalf("pushLogData error %T carries no retry payload", err)
	}
	return retry.Data()
}

// pushRetryPeersMetrics is pushRetryPeersLogs for metrics.
func pushRetryPeersMetrics(tb testing.TB, me *metricsExporter, md pmetric.Metrics) pmetric.Metrics {
	tb.Helper()
	err := me.pushMetricsData(context.Background(), md)
	if err == nil || consumererror.IsPermanent(err) {
		tb.Fatalf("pushMetricsData = %v, want a retryable error", err)
	}
	var retry consumererror.Metrics
	if !errors.As(err, &retry) {
		tb.Fatalf("pushMetricsData error %T carries no retry payload", err)
	}
	return retry.Data()
}

// addRetryPeersLog appends one log record. Records added to the same scope
// with equal arguments are identical.
func addRetryPeersLog(sl plog.ScopeLogs, tick int, user, note string) {
	lr := sl.LogRecords().AppendEmpty()
	lr.SetTimestamp(retryPeersTime + pcommon.Timestamp(tick))
	lr.SetSeverityNumber(plog.SeverityNumberInfo)
	lr.Body().SetStr("request handled")
	lr.Attributes().PutStr("user", user)
	if note != "" {
		lr.Attributes().PutStr("note", note)
	}
}

// addRetryPeersPoint appends one gauge data point. Points added to the same
// gauge with equal arguments are identical.
func addRetryPeersPoint(points pmetric.NumberDataPointSlice, value int64, user, note string) pmetric.NumberDataPoint {
	dp := points.AppendEmpty()
	dp.SetTimestamp(retryPeersTime)
	dp.SetIntValue(value)
	dp.Attributes().PutStr("user", user)
	if note != "" {
		dp.Attributes().PutStr("note", note)
	}
	return dp
}

// retryPeersAttr returns the attribute key of m as text, or "" when m has no
// such key.
func retryPeersAttr(m pcommon.Map, key string) string {
	if v, ok := m.Get(key); ok {
		return v.AsString()
	}
	return ""
}

// retryPeersLogLabels names every record of ld, in batch order, by the
// attributes that tell the test records apart. It reads the cleartext, so it
// also shows whether a payload still holds the original secrets.
func retryPeersLogLabels(ld plog.Logs) []string {
	var labels []string
	for _, rl := range ld.ResourceLogs().All() {
		resource := rl.Resource().Attributes()
		for _, sl := range rl.ScopeLogs().All() {
			scope := sl.Scope()
			for _, lr := range sl.LogRecords().All() {
				labels = append(labels, fmt.Sprintf("service=%s key=%s scope=%s session=%s user=%s note=%s",
					retryPeersAttr(resource, "service.name"), retryPeersAttr(resource, "api_key"),
					scope.Name(), retryPeersAttr(scope.Attributes(), "session"),
					retryPeersAttr(lr.Attributes(), "user"), retryPeersAttr(lr.Attributes(), "note")))
			}
		}
	}
	return labels
}

// retryPeersPointLabels is retryPeersLogLabels for gauge data points.
func retryPeersPointLabels(md pmetric.Metrics) []string {
	var labels []string
	for _, rm := range md.ResourceMetrics().All() {
		resource := rm.Resource().Attributes()
		for _, sm := range rm.ScopeMetrics().All() {
			scope := sm.Scope()
			for _, m := range sm.Metrics().All() {
				for _, dp := range m.Gauge().DataPoints().All() {
					exemplars := ""
					for _, ex := range dp.Exemplars().All() {
						exemplars += retryPeersAttr(ex.FilteredAttributes(), "note")
					}
					labels = append(labels, fmt.Sprintf("service=%s key=%s scope=%s session=%s unit=%s password=%s user=%s note=%s exemplars=%s",
						retryPeersAttr(resource, "service.name"), retryPeersAttr(resource, "api_key"),
						scope.Name(), retryPeersAttr(scope.Attributes(), "session"),
						m.Unit(), retryPeersAttr(m.Metadata(), "password"),
						retryPeersAttr(dp.Attributes(), "user"), retryPeersAttr(dp.Attributes(), "note"), exemplars))
				}
			}
		}
	}
	return labels
}

// retryPeersPick returns the elements of all at the given positions.
func retryPeersPick(all []string, positions []int) []string {
	out := make([]string, 0, len(positions))
	for _, p := range positions {
		out = append(out, all[p])
	}
	return out
}

// checkRetryPeersLogs checks that retry holds exactly the records of batch at
// the positions in want, in cleartext, and that fingerprinting retry afresh
// gives each of them the insert_id it had in batch.
func checkRetryPeersLogs(t *testing.T, opts transform.Options, batch, retry plog.Logs, want []int) {
	t.Helper()
	if got, wantLabels := retryPeersLogLabels(retry), retryPeersPick(retryPeersLogLabels(batch), want); !slices.Equal(got, wantLabels) {
		t.Fatalf("retry payload records:\n got %q\nwant %q (batch positions %v)", got, wantLabels, want)
	}
	first, rejects := transform.LogRows(batch, opts)
	if len(rejects) != 0 {
		t.Fatalf("LogRows rejected %d record(s) of the batch", len(rejects))
	}
	again, rejects := transform.LogRows(retry, opts)
	if len(rejects) != 0 || len(again) != len(want) {
		t.Fatalf("LogRows on the retry payload = %d row(s), %d rejection(s); want %d and 0", len(again), len(rejects), len(want))
	}
	if got, wantIDs := column(again, "insert_id"), retryPeersPick(column(first, "insert_id"), want); !slices.Equal(got, wantIDs) {
		t.Fatalf("insert_ids of the retried records:\n got %q\nwant %q, as in the first attempt", got, wantIDs)
	}
}

// checkRetryPeersMetrics is checkRetryPeersLogs for metrics and
// point_fingerprint.
func checkRetryPeersMetrics(t *testing.T, opts transform.Options, batch, retry pmetric.Metrics, want []int) {
	t.Helper()
	if got, wantLabels := retryPeersPointLabels(retry), retryPeersPick(retryPeersPointLabels(batch), want); !slices.Equal(got, wantLabels) {
		t.Fatalf("retry payload points:\n got %q\nwant %q (batch positions %v)", got, wantLabels, want)
	}
	first, rejects := transform.MetricRows(batch, opts)
	if len(rejects) != 0 {
		t.Fatalf("MetricRows rejected %d point(s) of the batch", len(rejects))
	}
	again, rejects := transform.MetricRows(retry, opts)
	if len(rejects) != 0 || len(again) != len(want) {
		t.Fatalf("MetricRows on the retry payload = %d row(s), %d rejection(s); want %d and 0", len(again), len(rejects), len(want))
	}
	if got, wantFPs := column(again, "point_fingerprint"), retryPeersPick(column(first, "point_fingerprint"), want); !slices.Equal(got, wantFPs) {
		t.Fatalf("point_fingerprints of the retried points:\n got %q\nwant %q, as in the first attempt", got, wantFPs)
	}
}

// retryPeersMixedCases describes partial failures of a batch of seven records
// that mixes redacted and untouched ones:
//
//	0  alice, note holds one secret
//	1  bob
//	2  alice, note holds another secret: equal to 0 once redacted
//	3  alice, note already masked upstream: equal to 0 and 2 once they are redacted
//	4  carol
//	5  carol: equal to 4
//	6  dave
//
// acked lists the rows the service acknowledged and want the records the
// retry payload must carry.
var retryPeersMixedCases = []struct {
	name  string
	acked [][2]int
	want  []int
}{
	{name: "a record without a twin travels alone", acked: [][2]int{{0, 6}}, want: []int{6}},
	{name: "twins that redaction left alone", acked: [][2]int{{0, 5}, {6, 7}}, want: []int{4, 5}},
	{name: "twins that differ only in a secret", acked: [][2]int{{0, 2}, {3, 7}}, want: []int{0, 2, 3}},
	{name: "a twin that arrived already masked", acked: [][2]int{{0, 3}, {4, 7}}, want: []int{0, 2, 3}},
	{name: "twins that follow the retried record", acked: [][2]int{{1, 7}}, want: []int{0, 2, 3}},
	{name: "two groups at once", acked: [][2]int{{0, 2}, {3, 5}, {6, 7}}, want: []int{0, 2, 3, 4, 5}},
}

func retryPeersMixedLogs() plog.Logs {
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "checkout")
	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().SetName("auth")
	addRetryPeersLog(sl, 0, "alice", "token sk-live-aaaa1111")
	addRetryPeersLog(sl, 1, "bob", "")
	addRetryPeersLog(sl, 0, "alice", "token sk-live-bbbb2222")
	addRetryPeersLog(sl, 0, "alice", "token [REDACTED]")
	addRetryPeersLog(sl, 2, "carol", "")
	addRetryPeersLog(sl, 2, "carol", "")
	addRetryPeersLog(sl, 3, "dave", "")
	return ld
}

func retryPeersMixedMetrics() pmetric.Metrics {
	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	rm.Resource().Attributes().PutStr("service.name", "checkout")
	sm := rm.ScopeMetrics().AppendEmpty()
	sm.Scope().SetName("auth")
	m := sm.Metrics().AppendEmpty()
	m.SetName("auth.requests")
	points := m.SetEmptyGauge().DataPoints()
	addRetryPeersPoint(points, 7, "alice", "token sk-live-aaaa1111")
	addRetryPeersPoint(points, 8, "bob", "")
	addRetryPeersPoint(points, 7, "alice", "token sk-live-bbbb2222")
	addRetryPeersPoint(points, 7, "alice", "token [REDACTED]")
	addRetryPeersPoint(points, 9, "carol", "")
	addRetryPeersPoint(points, 9, "carol", "")
	addRetryPeersPoint(points, 10, "dave", "")
	return md
}

func TestPartialRetryUnderRedactionWidensByRedactedContent(t *testing.T) {
	for _, path := range retryPeersRowPaths {
		for _, tc := range retryPeersMixedCases {
			t.Run("logs/"+path.name+"/"+tc.name, func(t *testing.T) {
				le, app := newRetryPeersLogsExporter(t, noop.NewMeterProvider(), path.streaming)
				app.outcome = retryPeersOutcome(tc.acked...)
				ld := retryPeersMixedLogs()
				checkRetryPeersLogs(t, le.opts, ld, pushRetryPeersLogs(t, le, ld), tc.want)
			})
			t.Run("metrics/"+path.name+"/"+tc.name, func(t *testing.T) {
				me, app := newRetryPeersMetricsExporter(t, noop.NewMeterProvider(), path.streaming)
				app.outcome = retryPeersOutcome(tc.acked...)
				md := retryPeersMixedMetrics()
				checkRetryPeersMetrics(t, me.opts, md, pushRetryPeersMetrics(t, me, md), tc.want)
			})
		}
	}
}

// TestPartialRetryUnderRedactionWithoutAMatch covers the batch that redaction
// passes through unchanged: twins are still found.
func TestPartialRetryUnderRedactionWithoutAMatch(t *testing.T) {
	for _, path := range retryPeersRowPaths {
		t.Run("logs/"+path.name, func(t *testing.T) {
			le, app := newRetryPeersLogsExporter(t, noop.NewMeterProvider(), path.streaming)
			app.outcome = retryPeersOutcome([2]int{0, 2})
			ld := plog.NewLogs()
			sl := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
			addRetryPeersLog(sl, 0, "carol", "")
			addRetryPeersLog(sl, 1, "erin", "")
			addRetryPeersLog(sl, 0, "carol", "")
			checkRetryPeersLogs(t, le.opts, ld, pushRetryPeersLogs(t, le, ld), []int{0, 2})
		})
		t.Run("metrics/"+path.name, func(t *testing.T) {
			me, app := newRetryPeersMetricsExporter(t, noop.NewMeterProvider(), path.streaming)
			app.outcome = retryPeersOutcome([2]int{0, 2})
			md := pmetric.NewMetrics()
			m := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
			m.SetName("auth.requests")
			points := m.SetEmptyGauge().DataPoints()
			addRetryPeersPoint(points, 9, "carol", "")
			addRetryPeersPoint(points, 4, "erin", "")
			addRetryPeersPoint(points, 9, "carol", "")
			checkRetryPeersMetrics(t, me.opts, md, pushRetryPeersMetrics(t, me, md), []int{0, 2})
		})
	}
}

// TestPartialRetryUnderRedactionMatchesSecretsOutsideTheRecord puts the only
// difference between two records in a secret that sits outside them: in the
// resource, the scope, the metric metadata, or an exemplar. Redaction makes
// the two equal, so when the service acknowledges the first and fails the
// second, both must be retried. A third record that differs in a value that
// is not a secret stays out.
func TestPartialRetryUnderRedactionMatchesSecretsOutsideTheRecord(t *testing.T) {
	const records = 3
	// plainDiffers reports whether record i is the one that differs in cleartext.
	plainDiffers := func(i int) bool { return i == records-1 }
	service := func(i int) string {
		if plainDiffers(i) {
			return "payments"
		}
		return "checkout"
	}

	logCases := []struct {
		name  string
		build func() plog.Logs
	}{
		{name: "resource attribute under a blocked key", build: func() plog.Logs {
			ld := plog.NewLogs()
			for i := range records {
				rl := ld.ResourceLogs().AppendEmpty()
				rl.Resource().Attributes().PutStr("service.name", service(i))
				rl.Resource().Attributes().PutStr("api_key", fmt.Sprintf("resource-key-%04d", i))
				addRetryPeersLog(rl.ScopeLogs().AppendEmpty(), 0, "alice", "")
			}
			return ld
		}},
		{name: "scope attribute holding a blocked value", build: func() plog.Logs {
			ld := plog.NewLogs()
			rl := ld.ResourceLogs().AppendEmpty()
			for i := range records {
				sl := rl.ScopeLogs().AppendEmpty()
				sl.Scope().SetName(service(i))
				sl.Scope().Attributes().PutStr("session", fmt.Sprintf("sk-live-scope%04d", i))
				addRetryPeersLog(sl, 0, "alice", "")
			}
			return ld
		}},
	}
	metricCases := []struct {
		name  string
		build func() pmetric.Metrics
	}{
		{name: "resource attribute under a blocked key", build: func() pmetric.Metrics {
			md := pmetric.NewMetrics()
			for i := range records {
				rm := md.ResourceMetrics().AppendEmpty()
				rm.Resource().Attributes().PutStr("service.name", service(i))
				rm.Resource().Attributes().PutStr("api_key", fmt.Sprintf("resource-key-%04d", i))
				m := rm.ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
				m.SetName("auth.requests")
				addRetryPeersPoint(m.SetEmptyGauge().DataPoints(), 7, "alice", "")
			}
			return md
		}},
		{name: "scope attribute holding a blocked value", build: func() pmetric.Metrics {
			md := pmetric.NewMetrics()
			rm := md.ResourceMetrics().AppendEmpty()
			for i := range records {
				sm := rm.ScopeMetrics().AppendEmpty()
				sm.Scope().SetName(service(i))
				sm.Scope().Attributes().PutStr("session", fmt.Sprintf("sk-live-scope%04d", i))
				m := sm.Metrics().AppendEmpty()
				m.SetName("auth.requests")
				addRetryPeersPoint(m.SetEmptyGauge().DataPoints(), 7, "alice", "")
			}
			return md
		}},
		{name: "metric metadata under a blocked key", build: func() pmetric.Metrics {
			md := pmetric.NewMetrics()
			sm := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty()
			for i := range records {
				m := sm.Metrics().AppendEmpty()
				m.SetName("auth.requests")
				m.SetUnit(service(i))
				m.Metadata().PutStr("password", fmt.Sprintf("metadata-secret-%04d", i))
				addRetryPeersPoint(m.SetEmptyGauge().DataPoints(), 7, "alice", "")
			}
			return md
		}},
		{name: "exemplar attribute holding a blocked value", build: func() pmetric.Metrics {
			md := pmetric.NewMetrics()
			m := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
			m.SetName("auth.requests")
			points := m.SetEmptyGauge().DataPoints()
			for i := range records {
				dp := addRetryPeersPoint(points, 7, service(i), "")
				ex := dp.Exemplars().AppendEmpty()
				ex.SetTimestamp(retryPeersTime)
				ex.SetIntValue(7)
				ex.FilteredAttributes().PutStr("note", fmt.Sprintf("sk-live-exemplar%04d", i))
			}
			return md
		}},
	}

	// The service acknowledges records 0 and 2 and fails record 1.
	outcome := retryPeersOutcome([2]int{0, 1}, [2]int{2, 3})
	want := []int{0, 1}

	for _, path := range retryPeersRowPaths {
		for _, tc := range logCases {
			t.Run("logs/"+path.name+"/"+tc.name, func(t *testing.T) {
				le, app := newRetryPeersLogsExporter(t, noop.NewMeterProvider(), path.streaming)
				app.outcome = outcome
				ld := tc.build()
				checkRetryPeersLogs(t, le.opts, ld, pushRetryPeersLogs(t, le, ld), want)
			})
		}
		for _, tc := range metricCases {
			t.Run("metrics/"+path.name+"/"+tc.name, func(t *testing.T) {
				me, app := newRetryPeersMetricsExporter(t, noop.NewMeterProvider(), path.streaming)
				app.outcome = outcome
				md := tc.build()
				checkRetryPeersMetrics(t, me.opts, md, pushRetryPeersMetrics(t, me, md), want)
			})
		}
	}
}

// The batches below carry four secrets each: one under a blocked resource
// key, one blocked value in a scope attribute, and one blocked value in each
// of two records that are equal once redacted. A third record has none.
var retryPeersSecrets = []string{"resource-key-0001", "sk-live-scope0001", "sk-live-aaaa1111", "sk-live-bbbb2222"}

const (
	retryPeersSecretKeys   = 1
	retryPeersSecretValues = 3
)

func retryPeersSecretLogs() plog.Logs {
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "checkout")
	rl.Resource().Attributes().PutStr("api_key", retryPeersSecrets[0])
	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().SetName("auth")
	sl.Scope().Attributes().PutStr("session", retryPeersSecrets[1])
	addRetryPeersLog(sl, 0, "alice", "token "+retryPeersSecrets[2])
	addRetryPeersLog(sl, 0, "alice", "token "+retryPeersSecrets[3])
	addRetryPeersLog(sl, 1, "bob", "")
	return ld
}

func retryPeersSecretMetrics() pmetric.Metrics {
	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	rm.Resource().Attributes().PutStr("service.name", "checkout")
	rm.Resource().Attributes().PutStr("api_key", retryPeersSecrets[0])
	sm := rm.ScopeMetrics().AppendEmpty()
	sm.Scope().SetName("auth")
	sm.Scope().Attributes().PutStr("session", retryPeersSecrets[1])
	m := sm.Metrics().AppendEmpty()
	m.SetName("auth.requests")
	points := m.SetEmptyGauge().DataPoints()
	addRetryPeersPoint(points, 7, "alice", "token "+retryPeersSecrets[2])
	addRetryPeersPoint(points, 7, "alice", "token "+retryPeersSecrets[3])
	addRetryPeersPoint(points, 8, "bob", "")
	return md
}

// recordSentRows makes app fail the second of three rows and keep a copy of
// every row it is sent.
func recordSentRows(app *fakeAppender) *[][]byte {
	sent := new([][]byte)
	app.appendFn = func(_ context.Context, rows [][]byte) bqi.AppendOutcome {
		for _, row := range rows {
			*sent = append(*sent, bytes.Clone(row))
		}
		return retryPeersOutcome([2]int{0, 1}, [2]int{2, 3})
	}
	return sent
}

// checkRetryPeersCleartext checks that redaction happened where it must and
// nowhere else: no secret reaches the service, and every secret is still in
// the payload handed back for the retry, which is redacted when it is pushed.
func checkRetryPeersCleartext(t *testing.T, sent [][]byte, retry []byte) {
	t.Helper()
	if len(sent) != 3 {
		t.Fatalf("rows sent = %d, want 3", len(sent))
	}
	for _, secret := range retryPeersSecrets {
		for i, row := range sent {
			if bytes.Contains(row, []byte(secret)) {
				t.Errorf("row %d sent to the service holds the secret %q", i, secret)
			}
		}
		if !bytes.Contains(retry, []byte(secret)) {
			t.Errorf("retry payload lost the secret %q, so the retry would fingerprint different content", secret)
		}
	}
}

// TestPartialRetryUnderRedactionLeavesTheBatchAsReceived checks that finding
// the twins of a retried record never writes to the caller's batch. The batch
// is marked read-only, so pdata panics on any write, and its serialized form
// is compared before and after.
func TestPartialRetryUnderRedactionLeavesTheBatchAsReceived(t *testing.T) {
	for _, path := range retryPeersRowPaths {
		t.Run("logs/"+path.name, func(t *testing.T) {
			le, app := newRetryPeersLogsExporter(t, noop.NewMeterProvider(), path.streaming)
			sent := recordSentRows(app)
			ld := retryPeersSecretLogs()
			marshal := func(ld plog.Logs) []byte {
				b, err := (&plog.ProtoMarshaler{}).MarshalLogs(ld)
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			before := marshal(ld)
			ld.MarkReadOnly()

			retry := pushRetryPeersLogs(t, le, ld)

			if !bytes.Equal(marshal(ld), before) {
				t.Error("the push changed the caller's batch")
			}
			checkRetryPeersCleartext(t, *sent, marshal(retry))
			checkRetryPeersLogs(t, le.opts, ld, retry, []int{0, 1})
		})
		t.Run("metrics/"+path.name, func(t *testing.T) {
			me, app := newRetryPeersMetricsExporter(t, noop.NewMeterProvider(), path.streaming)
			sent := recordSentRows(app)
			md := retryPeersSecretMetrics()
			marshal := func(md pmetric.Metrics) []byte {
				b, err := (&pmetric.ProtoMarshaler{}).MarshalMetrics(md)
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			before := marshal(md)
			md.MarkReadOnly()

			retry := pushRetryPeersMetrics(t, me, md)

			if !bytes.Equal(marshal(md), before) {
				t.Error("the push changed the caller's batch")
			}
			checkRetryPeersCleartext(t, *sent, marshal(retry))
			checkRetryPeersMetrics(t, me.opts, md, retry, []int{0, 1})
		})
	}
}

// TestPartialRetryUnderRedactionCountsEachRedactionOnce checks the
// redacted_values metric after one partial retry: it holds exactly the keys
// and values of the batch, however the twins were found.
func TestPartialRetryUnderRedactionCountsEachRedactionOnce(t *testing.T) {
	const redactedValues = "otelcol_exporter_bigquery_redacted_values"
	check := func(t *testing.T, reader *sdkmetric.ManualReader) {
		t.Helper()
		if got := metricInt64SumWithAttr(t, reader, redactedValues, metadata.AttrMatchType, "key"); got != retryPeersSecretKeys {
			t.Errorf("redacted_values{match_type=key} = %d, want %d", got, retryPeersSecretKeys)
		}
		if got := metricInt64SumWithAttr(t, reader, redactedValues, metadata.AttrMatchType, "value"); got != retryPeersSecretValues {
			t.Errorf("redacted_values{match_type=value} = %d, want %d", got, retryPeersSecretValues)
		}
	}
	// The service acknowledges the first and third record and fails the
	// second, whose twin is the first.
	outcome := retryPeersOutcome([2]int{0, 1}, [2]int{2, 3})

	for _, path := range retryPeersRowPaths {
		t.Run("logs/"+path.name, func(t *testing.T) {
			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			rootTestShutdownCleanup(t, "meter provider Shutdown", mp.Shutdown)
			le, app := newRetryPeersLogsExporter(t, mp, path.streaming)
			app.outcome = outcome

			retry := pushRetryPeersLogs(t, le, retryPeersSecretLogs())

			if got := retry.LogRecordCount(); got != 2 {
				t.Fatalf("retry payload holds %d record(s), want the failed record and its twin", got)
			}
			check(t, reader)
		})
		t.Run("metrics/"+path.name, func(t *testing.T) {
			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			rootTestShutdownCleanup(t, "meter provider Shutdown", mp.Shutdown)
			me, app := newRetryPeersMetricsExporter(t, mp, path.streaming)
			app.outcome = outcome

			retry := pushRetryPeersMetrics(t, me, retryPeersSecretMetrics())

			if got := retry.DataPointCount(); got != 2 {
				t.Fatalf("retry payload holds %d point(s), want the failed point and its twin", got)
			}
			check(t, reader)
		})
	}
}

// fixedAppender answers every append with one outcome. Unlike fakeAppender it
// counts nothing, so pushes may use it in parallel.
type fixedAppender struct {
	outcome bqi.AppendOutcome
}

func (a fixedAppender) Append(context.Context, [][]byte) bqi.AppendOutcome { return a.outcome }

func (fixedAppender) Close() error { return nil }

func (fixedAppender) CloseContext(context.Context) error { return nil }

// TestPartialRetryUnderRedactionKeepsNoBatchBetweenPushes runs partial
// retries in parallel on one exporter. Each push redacts with a Redactor of
// its own that remembers the batch it is working on, and that Redactor goes
// away with the push. The Redactor the exporter shares between pushes stays
// as it was built and holds no batch. Under the race detector the test also
// shows that pushes share no redaction state they write to.
func TestPartialRetryUnderRedactionKeepsNoBatchBetweenPushes(t *testing.T) {
	const (
		pushers = 8
		pushes  = 25
	)
	ctx := context.Background()
	// The service acknowledges the first and third record and fails the
	// second, whose twin once redacted is the first.
	appender := fixedAppender{outcome: retryPeersOutcome([2]int{0, 1}, [2]int{2, 3})}
	want := []int{0, 1}

	t.Run("logs", func(t *testing.T) {
		le, _ := newRetryPeersLogsExporter(t, noop.NewMeterProvider(), true)
		le.writer = appender
		batch := func(who string) plog.Logs {
			ld := plog.NewLogs()
			sl := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty()
			addRetryPeersLog(sl, 0, who, "token sk-live-aaaa1111")
			addRetryPeersLog(sl, 0, who, "token sk-live-bbbb2222")
			addRetryPeersLog(sl, 1, who, "")
			return ld
		}
		push := func(pushCtx context.Context, ld plog.Logs) error {
			err := le.pushLogData(pushCtx, ld)
			if err == nil {
				return errors.New("pushLogData = nil, want a retryable error")
			}
			var retry consumererror.Logs
			if !errors.As(err, &retry) {
				return fmt.Errorf("pushLogData error carries no retry payload: %w", err)
			}
			if got, wantLabels := retryPeersLogLabels(retry.Data()), retryPeersPick(retryPeersLogLabels(ld), want); !slices.Equal(got, wantLabels) {
				return fmt.Errorf("retry payload records:\n got %q\nwant %q", got, wantLabels)
			}
			return nil
		}

		pushCtx, cancelPush := context.WithCancel(ctx)
		defer cancelPush()

		errCh := make(chan error, pushers)
		var wg sync.WaitGroup
		workersDrained := false
		defer func() {
			cancelPush()
			if !workersDrained {
				drainRetryPeersWaitGroup(t, &wg, exporterTestWaitTimeout, "concurrent retry-peers log pushers")
			}
		}()
		for p := range pushers {
			wg.Go(func() {
				for i := range pushes {
					if pushCtx.Err() != nil {
						return
					}
					if err := push(pushCtx, batch(fmt.Sprintf("pusher-%d-%d", p, i))); err != nil {
						errCh <- err
						return
					}
				}
			})
		}
		awaitRetryPeersWaitGroup(t, &wg, exporterTestWaitTimeout, "concurrent retry-peers log pushers")
		workersDrained = true
		close(errCh)
		for err := range errCh {
			t.Error(err)
		}

		// A Redactor that remembered the last push would return the batch of
		// that push for both calls below.
		last := batch("last")
		if err := push(ctx, last); err != nil {
			t.Fatal(err)
		}
		shared := le.opts.Redactor
		if first, second := shared.CloneLogs(last), shared.CloneLogs(last); first == second || first == last {
			t.Fatal("the Redactor shared between pushes still holds the batch of a push that has returned")
		}
	})

	t.Run("metrics", func(t *testing.T) {
		me, _ := newRetryPeersMetricsExporter(t, noop.NewMeterProvider(), true)
		me.writer = appender
		batch := func(who string) pmetric.Metrics {
			md := pmetric.NewMetrics()
			m := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty()
			m.SetName("auth.requests")
			points := m.SetEmptyGauge().DataPoints()
			addRetryPeersPoint(points, 7, who, "token sk-live-aaaa1111")
			addRetryPeersPoint(points, 7, who, "token sk-live-bbbb2222")
			addRetryPeersPoint(points, 8, who, "")
			return md
		}
		push := func(pushCtx context.Context, md pmetric.Metrics) error {
			err := me.pushMetricsData(pushCtx, md)
			if err == nil {
				return errors.New("pushMetricsData = nil, want a retryable error")
			}
			var retry consumererror.Metrics
			if !errors.As(err, &retry) {
				return fmt.Errorf("pushMetricsData error carries no retry payload: %w", err)
			}
			if got, wantLabels := retryPeersPointLabels(retry.Data()), retryPeersPick(retryPeersPointLabels(md), want); !slices.Equal(got, wantLabels) {
				return fmt.Errorf("retry payload points:\n got %q\nwant %q", got, wantLabels)
			}
			return nil
		}

		pushCtx, cancelPush := context.WithCancel(ctx)
		defer cancelPush()

		errCh := make(chan error, pushers)
		var wg sync.WaitGroup
		workersDrained := false
		defer func() {
			cancelPush()
			if !workersDrained {
				drainRetryPeersWaitGroup(t, &wg, exporterTestWaitTimeout, "concurrent retry-peers metric pushers")
			}
		}()
		for p := range pushers {
			wg.Go(func() {
				for i := range pushes {
					if pushCtx.Err() != nil {
						return
					}
					if err := push(pushCtx, batch(fmt.Sprintf("pusher-%d-%d", p, i))); err != nil {
						errCh <- err
						return
					}
				}
			})
		}
		awaitRetryPeersWaitGroup(t, &wg, exporterTestWaitTimeout, "concurrent retry-peers metric pushers")
		workersDrained = true
		close(errCh)
		for err := range errCh {
			t.Error(err)
		}

		last := batch("last")
		if err := push(ctx, last); err != nil {
			t.Fatal(err)
		}
		shared := me.opts.Redactor
		if first, second := shared.CloneMetrics(last), shared.CloneMetrics(last); first == second || first == last {
			t.Fatal("the Redactor shared between pushes still holds the batch of a push that has returned")
		}
	})
}

// retryPeersBulkLogs builds n distinct access-log records of ten attributes
// each. One record in every secretEvery carries a credential under a blocked
// key and a token that matches the blocked value pattern; the others carry
// harmless values in their place. A secretEvery of 1 puts secrets in every
// record, and 0 in none.
func retryPeersBulkLogs(n, secretEvery int) plog.Logs {
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("service.name", "orders")
	rl.Resource().Attributes().PutStr("service.version", "1.4.2")
	sl := rl.ScopeLogs().AppendEmpty()
	sl.Scope().SetName("access-log")
	sl.LogRecords().EnsureCapacity(n)
	for i := range n {
		lr := sl.LogRecords().AppendEmpty()
		ts := retryPeersTime + pcommon.Timestamp(i)*1_000_000
		lr.SetTimestamp(ts)
		lr.SetObservedTimestamp(ts)
		lr.SetSeverityNumber(plog.SeverityNumberInfo)
		lr.SetSeverityText("INFO")
		lr.Body().SetStr("GET /api/v1/orders 200")
		attrs := lr.Attributes()
		attrs.PutStr("http.request.method", "GET")
		attrs.PutStr("http.route", "/api/v1/orders/{id}")
		attrs.PutStr("url.path", fmt.Sprintf("/api/v1/orders/%d", i))
		attrs.PutInt("http.response.status_code", 200)
		attrs.PutStr("user_agent.original", "Mozilla/5.0 (X11; Linux x86_64)")
		attrs.PutStr("client.address", fmt.Sprintf("10.0.%d.%d", i>>8&0xff, i&0xff))
		attrs.PutStr("server.address", "orders.internal")
		attrs.PutStr("network.protocol.version", "1.1")
		if secretEvery > 0 && i%secretEvery == secretEvery/2 {
			attrs.PutStr("http.request.header.authorization", fmt.Sprintf("Bearer %08d", i))
			attrs.PutStr("url.query", fmt.Sprintf("page=2&token=sk-live-%08d", i))
		} else {
			attrs.PutStr("http.request.header.accept", "application/json")
			attrs.PutStr("url.query", fmt.Sprintf("page=2&order=%08d", i))
		}
	}
	return ld
}

// retryPeersBulkMetrics builds n distinct gauge data points of one scrape,
// seven attributes each, with secrets placed as in retryPeersBulkLogs.
func retryPeersBulkMetrics(n, secretEvery int) pmetric.Metrics {
	md := pmetric.NewMetrics()
	rm := md.ResourceMetrics().AppendEmpty()
	rm.Resource().Attributes().PutStr("service.name", "orders")
	rm.Resource().Attributes().PutStr("service.version", "1.4.2")
	sm := rm.ScopeMetrics().AppendEmpty()
	sm.Scope().SetName("http-server")
	m := sm.Metrics().AppendEmpty()
	m.SetName("http.server.active_requests")
	m.SetUnit("{request}")
	points := m.SetEmptyGauge().DataPoints()
	points.EnsureCapacity(n)
	for i := range n {
		dp := points.AppendEmpty()
		dp.SetTimestamp(retryPeersTime)
		dp.SetIntValue(int64(i % 17))
		attrs := dp.Attributes()
		attrs.PutStr("http.request.method", "GET")
		attrs.PutStr("http.route", fmt.Sprintf("/api/v1/orders/%d", i))
		attrs.PutStr("server.address", "orders.internal")
		attrs.PutInt("server.port", 8443)
		attrs.PutStr("network.protocol.version", "1.1")
		if secretEvery > 0 && i%secretEvery == secretEvery/2 {
			attrs.PutStr("api_key", fmt.Sprintf("key-%08d", i))
			attrs.PutStr("db.query.text", fmt.Sprintf("SELECT 1 /* sk-live-%08d */", i))
		} else {
			attrs.PutStr("db.namespace", "orders")
			attrs.PutStr("db.query.text", fmt.Sprintf("SELECT 1 /* request %08d */", i))
		}
	}
	return md
}

// retryPeersRetryCost returns the allocations that a partial retry adds to a
// push: the cost of push when the service fails the last of rows rows, less
// its cost when the service acknowledges them all.
func retryPeersRetryCost(t *testing.T, app *fakeAppender, rows int, push func() error) float64 {
	t.Helper()
	measure := func(outcome bqi.AppendOutcome, wantErr bool) float64 {
		app.outcome = outcome
		if err := push(); (err != nil) != wantErr {
			t.Fatalf("push = %v; want an error: %t", err, wantErr)
		}
		return testing.AllocsPerRun(5, func() { _ = push() })
	}
	retried := measure(retryPeersOutcome([2]int{0, rows - 1}), true)
	acked := measure(bqi.AppendOutcome{AcknowledgedRows: rows}, false)
	return retried - acked
}

// TestPartialRetryUnderRedactionDoesNotRedactTheBatchAgain checks that the
// retry step does no redaction work of its own. The transform has redacted
// the batch by the time the service answers, and picking the ordinal peers of
// a failed record only reads that result. So what a partial retry adds to a
// push must not depend on whether the batch holds secrets.
//
// The test compares that added cost for two batches of the same shape, one
// with a secret in every record and one with none. Redacting the first batch
// a second time would copy it, at more than ten allocations for each record.
// The limit of four leaves room for the hash scratch buffers that sync.Pool
// hands out at random under the race detector.
func TestPartialRetryUnderRedactionDoesNotRedactTheBatchAgain(t *testing.T) {
	const (
		records = 64
		limit   = 4 * records
	)
	ctx := context.Background()

	for _, path := range retryPeersRowPaths {
		t.Run("logs/"+path.name, func(t *testing.T) {
			le, app := newRetryPeersLogsExporter(t, noop.NewMeterProvider(), path.streaming)
			secrets, plain := retryPeersBulkLogs(records, 1), retryPeersBulkLogs(records, 0)

			app.outcome = retryPeersOutcome([2]int{0, records - 1})
			if got := pushRetryPeersLogs(t, le, secrets).LogRecordCount(); got != 1 {
				t.Fatalf("retry payload holds %d record(s), want 1", got)
			}
			withSecrets := retryPeersRetryCost(t, app, records, func() error { return le.pushLogData(ctx, secrets) })
			without := retryPeersRetryCost(t, app, records, func() error { return le.pushLogData(ctx, plain) })

			t.Logf("allocations a partial retry adds to a push of %d records: %.0f with secrets, %.0f without", records, withSecrets, without)
			if extra := withSecrets - without; extra > limit {
				t.Fatalf("a partial retry adds %.0f allocations to a push of %d records that hold secrets and %.0f to one of records that hold none; the difference of %.0f is the cost of redacting the batch again, want at most %d",
					withSecrets, records, without, extra, limit)
			}
		})
		t.Run("metrics/"+path.name, func(t *testing.T) {
			me, app := newRetryPeersMetricsExporter(t, noop.NewMeterProvider(), path.streaming)
			secrets, plain := retryPeersBulkMetrics(records, 1), retryPeersBulkMetrics(records, 0)

			app.outcome = retryPeersOutcome([2]int{0, records - 1})
			if got := pushRetryPeersMetrics(t, me, secrets).DataPointCount(); got != 1 {
				t.Fatalf("retry payload holds %d point(s), want 1", got)
			}
			withSecrets := retryPeersRetryCost(t, app, records, func() error { return me.pushMetricsData(ctx, secrets) })
			without := retryPeersRetryCost(t, app, records, func() error { return me.pushMetricsData(ctx, plain) })

			t.Logf("allocations a partial retry adds to a push of %d points: %.0f with secrets, %.0f without", records, withSecrets, without)
			if extra := withSecrets - without; extra > limit {
				t.Fatalf("a partial retry adds %.0f allocations to a push of %d points that hold secrets and %.0f to one of points that hold none; the difference of %.0f is the cost of redacting the batch again, want at most %d",
					withSecrets, records, without, extra, limit)
			}
		})
	}
}

func sampleLiveHeapBytes() uint64 {
	runtime.GC()
	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return ms.HeapAlloc
}

// TestRedactionRememberingInFlightHeapReleasedAfterPush samples live HeapAlloc
// while a blocking appender is mid-Append across no-match, 1%-match, and
// 100%-match batches, and verifies that any step-0 redacted batch copy held by
// the per-attempt remembering Redactor during Append is promptly released once
// the push returns.
func TestRedactionRememberingInFlightHeapReleasedAfterPush(t *testing.T) {
	const batchSize = benchRetryBatchSize
	ctx := context.Background()

	cases := []struct {
		name        string
		secretEvery int
		hasMatch    bool
	}{
		{name: "no-match", secretEvery: 0, hasMatch: false},
		{name: "1pct-match", secretEvery: 100, hasMatch: true},
		{name: "100pct-match", secretEvery: 1, hasMatch: true},
	}

	type heapSample struct {
		inFlightDelta  int64
		afterPushDelta int64
		released       int64
	}

	measureSignal := func(
		t *testing.T,
		signal string,
		setup func(t *testing.T, secretEvery int) (app *fakeAppender, push func() error, pushTiny func() error, keepAlive func()),
	) {
		t.Helper()
		var (
			noMatchMeasured      bool
			noMatchInFlightDelta int64
		)

		runCase := func(t *testing.T, caseName string, secretEvery int) heapSample {
			t.Helper()
			app, push, pushTiny, keepAlive := setup(t, secretEvery)
			defer keepAlive()

			// Warm up one-time encoder/regex/pool state before sampling.
			app.outcome = bqi.AppendOutcome{AcknowledgedRows: batchSize}
			if err := push(); err != nil {
				t.Fatalf("warm-up push = %v, want nil", err)
			}
			// Push a tiny no-match batch right before sampling baseline so any
			// leak that retains the last push's redacted copy holds only this
			// 1-record batch at baseline time, preventing the measured push's
			// retained copy from canceling out in afterPushDelta.
			app.outcome = bqi.AppendOutcome{AcknowledgedRows: 1}
			if err := pushTiny(); err != nil {
				t.Fatalf("tiny warm-up push = %v, want nil", err)
			}

			entered := make(chan struct{})
			release := make(chan struct{})
			app.appendFn = func(_ context.Context, rows [][]byte) bqi.AppendOutcome {
				close(entered)
				<-release
				return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
			}

			baseline := sampleLiveHeapBytes()

			errCh := make(chan error, 1)
			go func() {
				errCh <- push()
			}()

			select {
			case <-entered:
			case err := <-errCh:
				t.Fatalf("push returned before Append: %v", err)
			}
			inFlight := sampleLiveHeapBytes()
			close(release)

			if err := <-errCh; err != nil {
				t.Fatalf("push = %v, want nil", err)
			}
			afterPush := sampleLiveHeapBytes()
			keepAlive()

			inFlightDelta := int64(inFlight) - int64(baseline)
			afterPushDelta := int64(afterPush) - int64(baseline)
			released := int64(inFlight) - int64(afterPush)

			t.Logf("%s %s (n=%d): baseline=%d B, in_flight=%d B (delta=%+d B), after_push=%d B (delta=%+d B, released=%d B)",
				signal, caseName, batchSize, baseline, inFlight, inFlightDelta, afterPush, afterPushDelta, released)

			return heapSample{
				inFlightDelta:  inFlightDelta,
				afterPushDelta: afterPushDelta,
				released:       released,
			}
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if !tc.hasMatch {
					noMatchInFlightDelta = runCase(t, tc.name, tc.secretEvery).inFlightDelta
					noMatchMeasured = true
					return
				}

				if !noMatchMeasured {
					noMatchInFlightDelta = runCase(t, "no-match", 0).inFlightDelta
					noMatchMeasured = true
				}
				sample := runCase(t, tc.name, tc.secretEvery)

				extraOverNoMatch := sample.inFlightDelta - noMatchInFlightDelta
				t.Logf("%s %s extra in-flight live heap over no-match: %+d B", signal, tc.name, extraOverNoMatch)
				if extraOverNoMatch <= 0 {
					t.Fatalf("%s %s: expected in-flight live heap delta (%d B) to exceed no-match (%d B) while remembering redacted copy (update this test and the Remembering docs if the retention was removed on purpose)",
						signal, tc.name, sample.inFlightDelta, noMatchInFlightDelta)
				}
				if maxResidual := extraOverNoMatch / 4; sample.afterPushDelta > maxResidual {
					t.Fatalf("%s %s: post-push live heap delta = %d B exceeds 25%% of retained redacted copy (%d B); redacted batch may still be retained after push return",
						signal, tc.name, sample.afterPushDelta, maxResidual)
				}
				if minReleased := extraOverNoMatch * 3 / 4; sample.released < minReleased {
					t.Fatalf("%s %s: released live heap after push = %d B, want at least %d B (75%% of %d B extra in-flight heap)",
						signal, tc.name, sample.released, minReleased, extraOverNoMatch)
				}
			})
		}
	}

	t.Run("logs", func(t *testing.T) {
		measureSignal(t, "logs", func(t *testing.T, secretEvery int) (*fakeAppender, func() error, func() error, func()) {
			t.Helper()
			le, app := newRetryPeersLogsExporter(t, noop.NewMeterProvider(), true)
			ld := retryPeersBulkLogs(batchSize, secretEvery)
			tiny := retryPeersBulkLogs(1, 0)
			return app,
				func() error { return le.pushLogData(ctx, ld) },
				func() error { return le.pushLogData(ctx, tiny) },
				func() {
					runtime.KeepAlive(le)
					runtime.KeepAlive(ld)
				}
		})
	})

	t.Run("metrics", func(t *testing.T) {
		measureSignal(t, "metrics", func(t *testing.T, secretEvery int) (*fakeAppender, func() error, func() error, func()) {
			t.Helper()
			me, app := newRetryPeersMetricsExporter(t, noop.NewMeterProvider(), true)
			md := retryPeersBulkMetrics(batchSize, secretEvery)
			tiny := retryPeersBulkMetrics(1, 0)
			return app,
				func() error { return me.pushMetricsData(ctx, md) },
				func() error { return me.pushMetricsData(ctx, tiny) },
				func() {
					runtime.KeepAlive(me)
					runtime.KeepAlive(md)
				}
		})
	})
}

// TestPartialRetryUnderRedactionTruncatedExplicitInsertIDPreservesPeers verifies
// that when redaction replaces an explicit insert_id with a multi-byte UTF-8
// mask that truncates to "" under limits.on_oversize="truncate" + small
// max_value_bytes, partial retry inspects the post-redaction batch before
// skipping ordinal-peer widening and preserves distinct synthesized insert_ids
// across both streaming wire rows and row maps.
func TestPartialRetryUnderRedactionTruncatedExplicitInsertIDPreservesPeers(t *testing.T) {
	for _, path := range retryPeersRowPaths {
		t.Run(path.name, func(t *testing.T) {
			cfg := retryPeersConfig()
			cfg.Redaction.MaskReplacement = "…" // 3-byte UTF-8 rune; truncates to "" at MaxValueBytes=2
			cfg.Limits.OnOversize = transform.OnOversizeTruncate
			cfg.Limits.MaxValueBytes = 2
			cfg.Logs.SynthesizeInsertID = true
			if err := cfg.Validate(); err != nil {
				t.Fatalf("cfg.Validate() = %v, want nil", err)
			}

			le, err := newLogsExporter(component.TelemetrySettings{Logger: zap.NewNop(), MeterProvider: noop.NewMeterProvider()}, cfg)
			if err != nil {
				t.Fatal(err)
			}
			if le.startErr != nil {
				t.Fatal(le.startErr)
			}
			// Use le.schema (ContractV1_1 with is_truncated) so row_maps encodes truncated rows cleanly.
			enc, err := protoenc.New(le.schema)
			if err != nil {
				t.Fatalf("protoenc.New(logs): %v", err)
			}
			logMD := testMessageDescriptorForSignal(t, "otel_logs_redacted_insertid_retry", enc.Descriptor())
			if path.streaming {
				le.enc = enc
			} else {
				le.enc = rowMapEncoder{next: enc}
			}

			var attemptIDs [][]string
			app := &fakeAppender{
				appendFn: func(_ context.Context, rows [][]byte) bqi.AppendOutcome {
					attemptIDs = append(attemptIDs, decodeWireStringField(t, logMD, rows, "insert_id"))
					if len(attemptIDs) == 1 {
						return retryPeersOutcome([2]int{0, 1})
					}
					return bqi.AppendOutcome{AcknowledgedRows: len(rows)}
				},
			}
			le.writer = app

			ld := plog.NewLogs()
			rl := ld.ResourceLogs().AppendEmpty()
			rl.Resource().Attributes().PutStr("service.name", "checkout")
			sl := rl.ScopeLogs().AppendEmpty()
			for _, rawID := range []string{"sk-live-aaaa1111", "sk-live-bbbb2222"} {
				lr := sl.LogRecords().AppendEmpty()
				lr.SetTimestamp(retryPeersTime)
				lr.SetSeverityNumber(plog.SeverityNumberInfo)
				lr.Body().SetStr("ok")
				// Pre-redaction truncation at 2 bytes yields "sk" (non-empty);
				// post-redaction "…" (3 bytes) truncates to "" so insert_id is synthesized.
				lr.Attributes().PutStr("logging.googleapis.com/insertId", rawID)
			}

			retry := pushRetryPeersLogs(t, le, ld)
			if retry.LogRecordCount() != 2 {
				t.Fatalf("retry LogRecordCount = %d, want 2 (redacted ordinal peer 0 must travel with record 1)", retry.LogRecordCount())
			}
			var retryRawIDs []string
			for _, rl := range retry.ResourceLogs().All() {
				for _, sl := range rl.ScopeLogs().All() {
					for _, lr := range sl.LogRecords().All() {
						retryRawIDs = append(retryRawIDs, retryPeersAttr(lr.Attributes(), "logging.googleapis.com/insertId"))
					}
				}
			}
			if !slices.Equal(retryRawIDs, []string{"sk-live-aaaa1111", "sk-live-bbbb2222"}) {
				t.Fatalf("retry cleartext insertId attrs = %q, want original unredacted values", retryRawIDs)
			}

			if err := le.pushLogData(context.Background(), retry); err != nil {
				t.Fatalf("retry pushLogData = %v, want nil", err)
			}
			if len(attemptIDs) != 2 {
				t.Fatalf("append attempts = %d, want 2", len(attemptIDs))
			}
			if len(attemptIDs[0]) != 2 || attemptIDs[0][0] == "" || attemptIDs[0][1] == "" {
				t.Fatalf("attempt 1 insert_ids = %q, want 2 non-empty synthesized IDs", attemptIDs[0])
			}
			if attemptIDs[0][0] == attemptIDs[0][1] {
				t.Fatalf("attempt 1 insert_ids collided: %q", attemptIDs[0])
			}
			if !slices.Equal(attemptIDs[1], attemptIDs[0]) {
				t.Fatalf("retry insert_ids = %q, want exact match with attempt 1 %q", attemptIDs[1], attemptIDs[0])
			}
		})
	}
}
