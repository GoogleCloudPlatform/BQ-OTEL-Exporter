// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package metadata

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"gopkg.in/yaml.v3"
)

func TestTelemetryRecordsEveryInstrument(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() {
		if err := provider.Shutdown(context.Background()); err != nil {
			t.Errorf("shutdown meter provider: %v", err)
		}
	})

	tel, err := NewTelemetry(provider)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tel.RecordAcknowledged(ctx, "spans", 5)
	tel.RecordRejected(ctx, "spans", "row_error", 2)
	tel.RecordRetry(ctx, "spans", "unavailable")
	tel.RecordUncertainAckReplay(ctx, "spans")
	tel.RecordInflightRequests(ctx, "spans", StreamRolePrimary, 3)
	tel.RecordInflightRequests(ctx, "spans", StreamRolePrimary, -1)
	tel.RecordUnresolvedResults(ctx, "spans", StreamRoleQuarantine, 2)
	tel.RecordUnresolvedResults(ctx, "spans", StreamRoleQuarantine, -1)
	tel.RecordAppendResultWait(ctx, "spans", StreamRolePrimary, 1500*time.Millisecond)
	tel.RecordTimeoutAfterDispatch(ctx, "logs", StreamRolePrimary)
	tel.RecordStreamRetirement(ctx, "metrics", StreamRoleQuarantine)
	tel.RecordQuarantined(ctx, "spans", "row_error", 3)
	tel.RecordQuarantineFailed(ctx, "logs", "serialization", 1)
	tel.RecordAppendBytes(ctx, "spans", 4096)
	tel.RecordOffloadedPayloads(ctx, "spans", 2)
	tel.RecordOffloadedBytes(ctx, "spans", 8192)
	tel.RecordOffloadDedupHit(ctx, "spans", 3)
	tel.RecordOffloadDedupHit(ctx, "spans", 0) // ignored
	tel.RecordOffloadError(ctx, "spans", "unavailable", 1)
	tel.RecordRedactedValues(ctx, "spans", "key", 4)
	tel.RecordRedactedValues(ctx, "spans", "value", 2)
	tel.RecordRedactedValues(ctx, "spans", "key", 0) // ignored
	tel.RecordBackpressureLevel(ctx, "spans", "otel_spans", 0.5)
	tel.RecordEffectiveRequestBytes(ctx, "spans", "otel_spans", 4194304)
	tel.RecordEffectiveRequestBytes(ctx, "spans", "otel_spans", 0) // ignored
	tel.RecordBackpressureEvent(ctx, "spans", "otel_spans", "throttle")

	var resourceMetrics metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &resourceMetrics); err != nil {
		t.Fatal(err)
	}
	metrics := metricsByName(resourceMetrics)
	if len(metrics) != 20 {
		t.Fatalf("collected %d metrics, want 20: %v", len(metrics), metricNames(metrics))
	}

	assertIntSum(t, metrics[nameAcknowledgedRows], 5, []attribute.KeyValue{
		attribute.String(AttrSignal, "spans"),
	})
	assertIntSum(t, metrics[nameRejectedRows], 2, []attribute.KeyValue{
		attribute.String(AttrSignal, "spans"),
		attribute.String(AttrReason, "row_error"),
	})
	assertIntSum(t, metrics[nameRetries], 1, []attribute.KeyValue{
		attribute.String(AttrSignal, "spans"),
		attribute.String(AttrClass, "unavailable"),
	})
	assertIntSum(t, metrics[nameUncertainAckReplays], 1, []attribute.KeyValue{
		attribute.String(AttrSignal, "spans"),
	})
	assertIntSum(t, metrics[nameInflightRequests], 2, []attribute.KeyValue{
		attribute.String(AttrSignal, "spans"),
		attribute.String(AttrStreamRole, StreamRolePrimary),
	})
	assertIntSum(t, metrics[nameUnresolvedResults], 1, []attribute.KeyValue{
		attribute.String(AttrSignal, "spans"),
		attribute.String(AttrStreamRole, StreamRoleQuarantine),
	})
	assertIntSum(t, metrics[nameTimeoutsAfterDispatch], 1, []attribute.KeyValue{
		attribute.String(AttrSignal, "logs"),
		attribute.String(AttrStreamRole, StreamRolePrimary),
	})
	assertIntSum(t, metrics[nameStreamRetirements], 1, []attribute.KeyValue{
		attribute.String(AttrSignal, "metrics"),
		attribute.String(AttrStreamRole, StreamRoleQuarantine),
	})
	assertIntSum(t, metrics[nameQuarantinedRows], 3, []attribute.KeyValue{
		attribute.String(AttrSignal, "spans"),
		attribute.String(AttrReason, "row_error"),
	})
	assertIntSum(t, metrics[nameQuarantineFailedRows], 1, []attribute.KeyValue{
		attribute.String(AttrSignal, "logs"),
		attribute.String(AttrReason, "serialization"),
	})
	assertIntSum(t, metrics[nameAppendBytes], 4096, []attribute.KeyValue{
		attribute.String(AttrSignal, "spans"),
	})
	assertIntSum(t, metrics[nameOffloadedPayloads], 2, []attribute.KeyValue{
		attribute.String(AttrSignal, "spans"),
	})
	assertIntSum(t, metrics[nameOffloadedBytes], 8192, []attribute.KeyValue{
		attribute.String(AttrSignal, "spans"),
	})
	assertIntSum(t, metrics[nameOffloadDedupHits], 3, []attribute.KeyValue{
		attribute.String(AttrSignal, "spans"),
	})
	assertIntSum(t, metrics[nameOffloadErrors], 1, []attribute.KeyValue{
		attribute.String(AttrSignal, "spans"),
		attribute.String(AttrClass, "unavailable"),
	})
	assertFloatGauge(t, metrics[nameBackpressureLevel], 0.5, []attribute.KeyValue{
		attribute.String(AttrSignal, "spans"),
		attribute.String(AttrTable, "otel_spans"),
	})
	assertIntGauge(t, metrics[nameEffectiveRequestBytes], 4194304, []attribute.KeyValue{
		attribute.String(AttrSignal, "spans"),
		attribute.String(AttrTable, "otel_spans"),
	})
	assertIntSum(t, metrics[nameBackpressureEvents], 1, []attribute.KeyValue{
		attribute.String(AttrSignal, "spans"),
		attribute.String(AttrTable, "otel_spans"),
		attribute.String(AttrTrigger, "throttle"),
	})
	redacted, ok := metrics[nameRedactedValues].Data.(metricdata.Sum[int64])
	if !ok || len(redacted.DataPoints) != 2 || !redacted.IsMonotonic {
		t.Fatalf("redacted_values data = %#v, want a monotonic sum with one point per match type", metrics[nameRedactedValues].Data)
	}
	for _, dp := range redacted.DataPoints {
		mt, _ := dp.Attributes.Value(AttrMatchType)
		sig, _ := dp.Attributes.Value(AttrSignal)
		if sig.AsString() != "spans" {
			t.Errorf("redacted_values signal = %q, want spans", sig.AsString())
		}
		switch mt.AsString() {
		case "key":
			if dp.Value != 4 {
				t.Errorf("redacted_values{match_type=key} = %d, want 4", dp.Value)
			}
		case "value":
			if dp.Value != 2 {
				t.Errorf("redacted_values{match_type=value} = %d, want 2", dp.Value)
			}
		default:
			t.Errorf("unexpected match_type %q", mt.AsString())
		}
	}

	histogram, ok := metrics[nameAppendResultWait].Data.(metricdata.Histogram[float64])
	if !ok || len(histogram.DataPoints) != 1 {
		t.Fatalf("append-result wait data = %#v, want one float64 histogram point", metrics[nameAppendResultWait].Data)
	}
	point := histogram.DataPoints[0]
	wantWaitAttrs := attribute.NewSet(
		attribute.String(AttrSignal, "spans"),
		attribute.String(AttrStreamRole, StreamRolePrimary),
	)
	if point.Count != 1 || point.Sum != 1.5 || !point.Attributes.Equals(&wantWaitAttrs) {
		t.Fatalf("append-result wait point = %#v, want count=1 sum=1.5 attrs=%v", point, wantWaitAttrs.ToSlice())
	}
	wantBounds := []float64{0.001, 0.01, 0.1, 1, 5, 30, 70, 120}
	if !reflect.DeepEqual(point.Bounds, wantBounds) {
		t.Fatalf("append-result wait bounds = %v, want %v", point.Bounds, wantBounds)
	}
}

// A nil Telemetry must be inert rather than panic: a metrics failure should
// never take down the export path.
func TestNilTelemetryIsSafe(_ *testing.T) {
	var tel *Telemetry
	ctx := context.Background()
	tel.RecordAcknowledged(ctx, "spans", 1)
	tel.RecordRejected(ctx, "spans", "x", 1)
	tel.RecordRetry(ctx, "spans", "y")
	tel.RecordUncertainAckReplay(ctx, "spans")
	tel.RecordInflightRequests(ctx, "spans", StreamRolePrimary, 1)
	tel.RecordUnresolvedResults(ctx, "spans", StreamRolePrimary, 1)
	tel.RecordAppendResultWait(ctx, "spans", StreamRolePrimary, time.Millisecond)
	tel.RecordTimeoutAfterDispatch(ctx, "spans", StreamRolePrimary)
	tel.RecordStreamRetirement(ctx, "spans", StreamRolePrimary)
	tel.RecordQuarantined(ctx, "spans", "x", 1)
	tel.RecordQuarantineFailed(ctx, "spans", "x", 1)
	tel.RecordAppendBytes(ctx, "spans", 1)
	tel.RecordOffloadedPayloads(ctx, "spans", 1)
	tel.RecordOffloadedBytes(ctx, "spans", 1)
	tel.RecordOffloadDedupHit(ctx, "spans", 1)
	tel.RecordOffloadError(ctx, "spans", "y", 1)
	tel.RecordRedactedValues(ctx, "spans", "key", 1)
	tel.RecordBackpressureLevel(ctx, "spans", "otel_spans", 0.5)
	tel.RecordEffectiveRequestBytes(ctx, "spans", "otel_spans", 1024)
	tel.RecordBackpressureEvent(ctx, "spans", "otel_spans", "throttle")
}

// The instrument names in code must match the ones metadata.yaml documents.
// A mismatch means an operator builds a dashboard on a metric that is never
// emitted, and nothing fails loudly.
//
// mdatagen names a metric by putting otelcol_ in front of its key under
// telemetry.metrics, in the code it generates and in documentation.md, so the
// keys of metadata.yaml omit the prefix that the emitted names carry. The
// lookup is exact: a key that kept the prefix would be documented as
// otelcol_otelcol_..., and an instrument without it would not be the metric
// that metadata.yaml declares.
func TestMetricNamesMatchMetadataYAML(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "metadata.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Telemetry struct {
			Metrics map[string]any `yaml:"metrics"`
		} `yaml:"telemetry"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse metadata.yaml: %v", err)
	}
	const mdatagenPrefix = "otelcol_"

	for _, name := range []string{
		nameAcknowledgedRows,
		nameRejectedRows,
		nameRetries,
		nameUncertainAckReplays,
		nameInflightRequests,
		nameUnresolvedResults,
		nameAppendResultWait,
		nameTimeoutsAfterDispatch,
		nameStreamRetirements,
		nameQuarantinedRows,
		nameQuarantineFailedRows,
		nameAppendBytes,
		nameOffloadedPayloads,
		nameOffloadedBytes,
		nameOffloadDedupHits,
		nameOffloadErrors,
		nameRedactedValues,
		nameBackpressureLevel,
		nameEffectiveRequestBytes,
		nameBackpressureEvents,
	} {
		key, ok := strings.CutPrefix(name, mdatagenPrefix)
		if !ok {
			t.Errorf("metric %q is emitted without the %s prefix that mdatagen gives every metric of metadata.yaml", name, mdatagenPrefix)
			continue
		}
		if _, declared := doc.Telemetry.Metrics[key]; !declared {
			t.Errorf("metric %q is emitted in code, but metadata.yaml does not declare %q under telemetry.metrics", name, key)
		}
	}
}

func TestNewDefaultSendingQueueConfig(t *testing.T) {
	cfg := NewDefaultSendingQueueConfig()
	if !cfg.HasValue() {
		t.Fatal("NewDefaultSendingQueueConfig().HasValue() = false, want true")
	}
	queueCfg := cfg.Get()
	if queueCfg == nil {
		t.Fatal("NewDefaultSendingQueueConfig().Get() = nil, want non-nil")
	}
	if queueCfg.NumConsumers != 8 {
		t.Errorf("NumConsumers = %d, want 8", queueCfg.NumConsumers)
	}
	if queueCfg.Batch.HasValue() {
		t.Error("Batch.HasValue() = true, want false (configoptional.Default)")
	}
	if queueCfg.Batch.GetOrInsertDefault() == nil {
		t.Fatal("Batch.GetOrInsertDefault() = nil, want non-nil")
	}
	if !queueCfg.Batch.HasValue() {
		t.Error("Batch.HasValue() after GetOrInsertDefault = false, want true")
	}
}

func TestNewTelemetryErrorPropagation(t *testing.T) {
	sentinel := errors.New("boom")
	instruments := []string{
		nameAcknowledgedRows,
		nameRejectedRows,
		nameRetries,
		nameUncertainAckReplays,
		nameInflightRequests,
		nameUnresolvedResults,
		nameAppendResultWait,
		nameTimeoutsAfterDispatch,
		nameStreamRetirements,
		nameQuarantinedRows,
		nameQuarantineFailedRows,
		nameAppendBytes,
		nameOffloadedPayloads,
		nameOffloadedBytes,
		nameOffloadDedupHits,
		nameOffloadErrors,
		nameRedactedValues,
		nameBackpressureLevel,
		nameEffectiveRequestBytes,
		nameBackpressureEvents,
	}

	for _, name := range instruments {
		t.Run(name, func(t *testing.T) {
			mp := &failingMeterProvider{
				MeterProvider: noop.NewMeterProvider(),
				failName:      name,
				err:           sentinel,
			}
			tel, err := NewTelemetry(mp)
			if err == nil {
				t.Fatalf("NewTelemetry() error = nil, want error for %s", name)
			}
			if tel != nil {
				t.Fatalf("NewTelemetry() telemetry = %#v, want nil on error", tel)
			}
			if !errors.Is(err, sentinel) {
				t.Errorf("NewTelemetry() error = %v, want wrapped %v", err, sentinel)
			}
			if !strings.Contains(err.Error(), name) {
				t.Errorf("NewTelemetry() error = %q, want substring %q", err.Error(), name)
			}
		})
	}
}

type failingMeterProvider struct {
	noop.MeterProvider
	failName string
	err      error
}

func (p *failingMeterProvider) Meter(name string, opts ...metric.MeterOption) metric.Meter {
	return &failingMeter{
		Meter:    p.MeterProvider.Meter(name, opts...),
		failName: p.failName,
		err:      p.err,
	}
}

type failingMeter struct {
	metric.Meter
	failName string
	err      error
}

func (m *failingMeter) Int64Counter(name string, opts ...metric.Int64CounterOption) (metric.Int64Counter, error) {
	if name == m.failName {
		return nil, m.err
	}
	return m.Meter.Int64Counter(name, opts...)
}

func (m *failingMeter) Int64UpDownCounter(name string, opts ...metric.Int64UpDownCounterOption) (metric.Int64UpDownCounter, error) {
	if name == m.failName {
		return nil, m.err
	}
	return m.Meter.Int64UpDownCounter(name, opts...)
}

func (m *failingMeter) Float64Histogram(name string, opts ...metric.Float64HistogramOption) (metric.Float64Histogram, error) {
	if name == m.failName {
		return nil, m.err
	}
	return m.Meter.Float64Histogram(name, opts...)
}

func (m *failingMeter) Float64Gauge(name string, opts ...metric.Float64GaugeOption) (metric.Float64Gauge, error) {
	if name == m.failName {
		return nil, m.err
	}
	return m.Meter.Float64Gauge(name, opts...)
}

func (m *failingMeter) Int64Gauge(name string, opts ...metric.Int64GaugeOption) (metric.Int64Gauge, error) {
	if name == m.failName {
		return nil, m.err
	}
	return m.Meter.Int64Gauge(name, opts...)
}

func metricsByName(resourceMetrics metricdata.ResourceMetrics) map[string]metricdata.Metrics {
	out := make(map[string]metricdata.Metrics)
	for _, scope := range resourceMetrics.ScopeMetrics {
		for _, metric := range scope.Metrics {
			out[metric.Name] = metric
		}
	}
	return out
}

func metricNames(metrics map[string]metricdata.Metrics) []string {
	names := make([]string, 0, len(metrics))
	for name := range metrics {
		names = append(names, name)
	}
	return names
}

func assertIntSum(t *testing.T, metric metricdata.Metrics, want int64, attrs []attribute.KeyValue) {
	t.Helper()
	sum, ok := metric.Data.(metricdata.Sum[int64])
	if !ok || len(sum.DataPoints) != 1 {
		t.Fatalf("%s data = %#v, want one int64 sum point", metric.Name, metric.Data)
	}
	point := sum.DataPoints[0]
	if point.Value != want {
		t.Errorf("%s value = %d, want %d", metric.Name, point.Value, want)
	}
	wantAttrs := attribute.NewSet(attrs...)
	if !point.Attributes.Equals(&wantAttrs) {
		t.Errorf("%s attributes = %v, want %v", metric.Name, point.Attributes.ToSlice(), attrs)
	}
}

func assertIntGauge(t *testing.T, metric metricdata.Metrics, want int64, attrs []attribute.KeyValue) {
	t.Helper()
	gauge, ok := metric.Data.(metricdata.Gauge[int64])
	if !ok || len(gauge.DataPoints) != 1 {
		t.Fatalf("%s data = %#v, want one int64 gauge point", metric.Name, metric.Data)
	}
	point := gauge.DataPoints[0]
	if point.Value != want {
		t.Errorf("%s value = %d, want %d", metric.Name, point.Value, want)
	}
	wantAttrs := attribute.NewSet(attrs...)
	if !point.Attributes.Equals(&wantAttrs) {
		t.Errorf("%s attributes = %v, want %v", metric.Name, point.Attributes.ToSlice(), attrs)
	}
}

func assertFloatGauge(t *testing.T, metric metricdata.Metrics, want float64, attrs []attribute.KeyValue) {
	t.Helper()
	gauge, ok := metric.Data.(metricdata.Gauge[float64])
	if !ok || len(gauge.DataPoints) != 1 {
		t.Fatalf("%s data = %#v, want one float64 gauge point", metric.Name, metric.Data)
	}
	point := gauge.DataPoints[0]
	if point.Value != want {
		t.Errorf("%s value = %v, want %v", metric.Name, point.Value, want)
	}
	wantAttrs := attribute.NewSet(attrs...)
	if !point.Attributes.Equals(&wantAttrs) {
		t.Errorf("%s attributes = %v, want %v", metric.Name, point.Attributes.ToSlice(), attrs)
	}
}
