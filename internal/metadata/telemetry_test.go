// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package metadata

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/collector/config/configtelemetry"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/metric/noop"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"gopkg.in/yaml.v3"
)

const metadataTestShutdownTimeout = 5 * time.Second

func shutdownWithTimeout(shutdown func(context.Context) error, timeout time.Duration) error {
	shutCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	err := shutdown(shutCtx)
	if ctxErr := shutCtx.Err(); ctxErr != nil {
		if err == nil {
			return ctxErr
		}
		if !errors.Is(err, ctxErr) {
			return fmt.Errorf("%w: %w", ctxErr, err)
		}
	}
	return err
}

func shutdownMeterProviderBounded(t *testing.T, shutdown func(context.Context) error) {
	t.Helper()
	if err := shutdownWithTimeout(shutdown, metadataTestShutdownTimeout); err != nil {
		t.Errorf("shutdown meter provider: %v", err)
	}
}

func TestTelemetryRecordsEveryInstrument(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { shutdownMeterProviderBounded(t, provider.Shutdown) })

	tel, err := NewTelemetry(provider)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tel.RecordAcknowledged(ctx, "spans", 5, RouteModeStatic)
	tel.RecordRejected(ctx, "spans", "row_error", 2, RouteModeStatic)
	tel.RecordRetry(ctx, "spans", "unavailable", RouteModeStatic)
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
	tel.RecordBackpressureLevel(ctx, "spans", "otel_spans", 0.5, RouteModeStatic)
	tel.RecordEffectiveRequestBytes(ctx, "spans", "otel_spans", 4194304, RouteModeStatic)
	tel.RecordEffectiveRequestBytes(ctx, "spans", "otel_spans", 0, RouteModeStatic) // ignored
	tel.RecordBackpressureEvent(ctx, "spans", "otel_spans", "throttle", RouteModeStatic)
	tel.RecordTransformDuration(ctx, "spans", 25*time.Millisecond)

	var resourceMetrics metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &resourceMetrics); err != nil {
		t.Fatal(err)
	}
	metrics := metricsByName(resourceMetrics)
	if len(metrics) != 21 {
		t.Fatalf("collected %d metrics, want 21: %v", len(metrics), metricNames(metrics))
	}

	assertIntSum(t, metrics[nameAcknowledgedRows], 5, []attribute.KeyValue{
		attribute.String(AttrSignal, "spans"),
		attribute.String(AttrRouteMode, RouteModeStatic),
	})
	assertIntSum(t, metrics[nameRejectedRows], 2, []attribute.KeyValue{
		attribute.String(AttrSignal, "spans"),
		attribute.String(AttrReason, "row_error"),
		attribute.String(AttrRouteMode, RouteModeStatic),
	})
	assertIntSum(t, metrics[nameRetries], 1, []attribute.KeyValue{
		attribute.String(AttrSignal, "spans"),
		attribute.String(AttrClass, "unavailable"),
		attribute.String(AttrRouteMode, RouteModeStatic),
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
		attribute.String(AttrRouteMode, RouteModeStatic),
	})
	assertIntGauge(t, metrics[nameEffectiveRequestBytes], 4194304, []attribute.KeyValue{
		attribute.String(AttrSignal, "spans"),
		attribute.String(AttrTable, "otel_spans"),
		attribute.String(AttrRouteMode, RouteModeStatic),
	})
	assertIntSum(t, metrics[nameBackpressureEvents], 1, []attribute.KeyValue{
		attribute.String(AttrSignal, "spans"),
		attribute.String(AttrTable, "otel_spans"),
		attribute.String(AttrTrigger, "throttle"),
		attribute.String(AttrRouteMode, RouteModeStatic),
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

	txHist, ok := metrics[nameTransformDuration].Data.(metricdata.Histogram[float64])
	if !ok || len(txHist.DataPoints) != 1 {
		t.Fatalf("transform duration data = %#v, want one float64 histogram point", metrics[nameTransformDuration].Data)
	}
	txPoint := txHist.DataPoints[0]
	wantTxAttrs := attribute.NewSet(attribute.String(AttrSignal, "spans"))
	if txPoint.Count != 1 || txPoint.Sum != 0.025 || !txPoint.Attributes.Equals(&wantTxAttrs) {
		t.Fatalf("transform duration point = %#v, want count=1 sum=0.025 attrs=%v", txPoint, wantTxAttrs.ToSlice())
	}
	wantTxBounds := []float64{0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1, 5, 30, 70, 120}
	if !reflect.DeepEqual(txPoint.Bounds, wantTxBounds) {
		t.Fatalf("transform duration bounds = %v, want %v", txPoint.Bounds, wantTxBounds)
	}
}

func TestTransformDurationUpperBucketsCaptureMultiSecondTransforms(t *testing.T) {
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { shutdownMeterProviderBounded(t, provider.Shutdown) })

	tel, err := NewTelemetry(provider)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tel.RecordTransformDuration(ctx, "spans", 12*time.Second)
	tel.RecordTransformDuration(ctx, "spans", 50*time.Second)
	tel.RecordTransformDuration(ctx, "spans", 100*time.Second)

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &rm); err != nil {
		t.Fatal(err)
	}
	txHist, ok := metricsByName(rm)[nameTransformDuration].Data.(metricdata.Histogram[float64])
	if !ok || len(txHist.DataPoints) != 1 {
		t.Fatalf("transform duration data = %#v, want one float64 histogram point", metricsByName(rm)[nameTransformDuration].Data)
	}
	dp := txHist.DataPoints[0]
	wantBounds := []float64{0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1, 5, 30, 70, 120}
	if !reflect.DeepEqual(dp.Bounds, wantBounds) {
		t.Fatalf("transform duration bounds = %v, want %v", dp.Bounds, wantBounds)
	}
	// BucketCounts has len(Bounds)+1 entries; the final entry is (+Inf).
	// 12s -> <=30s (index 10), 50s -> <=70s (index 11), 100s -> <=120s (index 12), +Inf (index 13) == 0.
	if got := dp.BucketCounts[len(dp.BucketCounts)-1]; got != 0 {
		t.Fatalf("+Inf bucket count = %d, want 0 (bounds=%v counts=%v)", got, dp.Bounds, dp.BucketCounts)
	}
	for _, wantIdx := range []int{10, 11, 12} {
		if dp.BucketCounts[wantIdx] != 1 {
			t.Errorf("bucket[%d] (<=%gs) count = %d, want 1 (counts=%v)", wantIdx, dp.Bounds[wantIdx], dp.BucketCounts[wantIdx], dp.BucketCounts)
		}
	}
}

// A nil Telemetry must be inert rather than panic: a metrics failure should
// never take down the export path.
func TestNilTelemetryIsSafe(_ *testing.T) {
	var tel *Telemetry
	ctx := context.Background()
	tel.RecordAcknowledged(ctx, "spans", 1, RouteModeStatic)
	tel.RecordRejected(ctx, "spans", "x", 1, RouteModeStatic)
	tel.RecordRetry(ctx, "spans", "y", RouteModeStatic)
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
	tel.RecordBackpressureLevel(ctx, "spans", "otel_spans", 0.5, RouteModeStatic)
	tel.RecordEffectiveRequestBytes(ctx, "spans", "otel_spans", 1024, RouteModeStatic)
	tel.RecordBackpressureEvent(ctx, "spans", "otel_spans", "throttle", RouteModeStatic)
	tel.RecordTransformDuration(ctx, "spans", time.Millisecond)
}

func recordAllInstruments(ctx context.Context, tel *Telemetry) {
	tel.RecordAcknowledged(ctx, "spans", 5, RouteModeStatic)
	tel.RecordRejected(ctx, "spans", "row_error", 2, RouteModeStatic)
	tel.RecordRetry(ctx, "spans", "unavailable", RouteModeStatic)
	tel.RecordUncertainAckReplay(ctx, "spans")
	tel.RecordInflightRequests(ctx, "spans", StreamRolePrimary, 1)
	tel.RecordUnresolvedResults(ctx, "spans", StreamRoleQuarantine, 1)
	tel.RecordAppendResultWait(ctx, "spans", StreamRolePrimary, 100*time.Millisecond)
	tel.RecordTimeoutAfterDispatch(ctx, "logs", StreamRolePrimary)
	tel.RecordStreamRetirement(ctx, "metrics", StreamRoleQuarantine)
	tel.RecordQuarantined(ctx, "spans", "row_error", 1)
	tel.RecordQuarantineFailed(ctx, "logs", "serialization", 1)
	tel.RecordAppendBytes(ctx, "spans", 1024)
	tel.RecordOffloadedPayloads(ctx, "spans", 1)
	tel.RecordOffloadedBytes(ctx, "spans", 2048)
	tel.RecordOffloadDedupHit(ctx, "spans", 1)
	tel.RecordOffloadError(ctx, "spans", "unavailable", 1)
	tel.RecordRedactedValues(ctx, "spans", "key", 1)
	tel.RecordBackpressureLevel(ctx, "spans", "otel_spans", 0.25, RouteModeStatic)
	tel.RecordEffectiveRequestBytes(ctx, "spans", "otel_spans", 4096, RouteModeStatic)
	tel.RecordBackpressureEvent(ctx, "spans", "otel_spans", "throttle", RouteModeStatic)
	tel.RecordTransformDuration(ctx, "spans", 5*time.Millisecond)
}

func expectedNamesAtLevel(level configtelemetry.Level) []string {
	if level == configtelemetry.LevelNone {
		return nil
	}
	levels := MetricLevels()
	var want []string
	for name, minLevel := range levels {
		if level >= minLevel {
			want = append(want, name)
		}
	}
	slices.Sort(want)
	return want
}

func TestTelemetryMetricsLevelGating(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name      string
		level     configtelemetry.Level
		wantCount int
		mustHave  []string
		mustDrop  []string
	}{
		{
			name:      "LevelNone emits no instruments",
			level:     configtelemetry.LevelNone,
			wantCount: 0,
			mustDrop:  []string{nameAcknowledgedRows, nameAppendResultWait, nameTransformDuration, nameOffloadDedupHits, nameEffectiveRequestBytes},
		},
		{
			name:      "LevelBasic emits core delivery SLIs only",
			level:     configtelemetry.LevelBasic,
			wantCount: 7,
			mustHave:  []string{nameAcknowledgedRows, nameRejectedRows, nameRetries, nameAppendResultWait, nameInflightRequests, nameUnresolvedResults, nameAppendBytes},
			mustDrop:  []string{nameQuarantinedRows, nameBackpressureLevel, nameOffloadDedupHits, nameEffectiveRequestBytes, nameTransformDuration},
		},
		{
			name:      "LevelNormal emits core and operational SLIs without detailed diagnostics",
			level:     configtelemetry.LevelNormal,
			wantCount: 18,
			mustHave:  []string{nameAcknowledgedRows, nameQuarantinedRows, nameBackpressureLevel, nameBackpressureEvents, nameOffloadedPayloads, nameRedactedValues},
			mustDrop:  []string{nameOffloadDedupHits, nameEffectiveRequestBytes, nameTransformDuration},
		},
		{
			name:      "LevelDetailed emits all 21 instruments including diagnostics",
			level:     configtelemetry.LevelDetailed,
			wantCount: 21,
			mustHave:  []string{nameAcknowledgedRows, nameOffloadDedupHits, nameEffectiveRequestBytes, nameTransformDuration},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reader := sdkmetric.NewManualReader()
			provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			t.Cleanup(func() { shutdownMeterProviderBounded(t, provider.Shutdown) })

			tel, err := NewTelemetryWithLevel(provider, tc.level)
			if err != nil {
				t.Fatalf("NewTelemetryWithLevel(%v): %v", tc.level, err)
			}
			recordAllInstruments(ctx, tel)

			var rm metricdata.ResourceMetrics
			if err := reader.Collect(ctx, &rm); err != nil {
				t.Fatal(err)
			}
			gotMap := metricsByName(rm)
			got := metricNames(gotMap)
			slices.Sort(got)
			want := expectedNamesAtLevel(tc.level)
			if len(got) != tc.wantCount {
				t.Fatalf("collected %d metrics, want %d: got=%v", len(got), tc.wantCount, got)
			}
			if !slices.Equal(got, want) {
				t.Fatalf("collected metrics = %v, want %v", got, want)
			}
			for _, name := range tc.mustHave {
				if _, ok := gotMap[name]; !ok {
					t.Errorf("expected metric %q to be emitted at %v", name, tc.level)
				}
			}
			for _, name := range tc.mustDrop {
				if _, ok := gotMap[name]; ok {
					t.Errorf("expected metric %q to be suppressed at %v", name, tc.level)
				}
			}
		})
	}
}

func TestTelemetryViewsMatchLevels(t *testing.T) {
	ctx := context.Background()
	for _, level := range []configtelemetry.Level{
		configtelemetry.LevelNone,
		configtelemetry.LevelBasic,
		configtelemetry.LevelNormal,
		configtelemetry.LevelDetailed,
	} {
		t.Run(level.String(), func(t *testing.T) {
			reader := sdkmetric.NewManualReader()
			provider := sdkmetric.NewMeterProvider(
				sdkmetric.WithReader(reader),
				sdkmetric.WithView(TelemetryViews(level)...),
			)
			t.Cleanup(func() { shutdownMeterProviderBounded(t, provider.Shutdown) })

			tel, err := NewTelemetry(provider)
			if err != nil {
				t.Fatalf("NewTelemetry: %v", err)
			}
			recordAllInstruments(ctx, tel)

			var rm metricdata.ResourceMetrics
			if err := reader.Collect(ctx, &rm); err != nil {
				t.Fatal(err)
			}
			got := metricNames(metricsByName(rm))
			slices.Sort(got)
			want := expectedNamesAtLevel(level)
			if !slices.Equal(got, want) {
				t.Fatalf("TelemetryViews(%v) emitted %v, want %v", level, got, want)
			}
		})
	}
}

var wantMetricUnits = map[string]string{
	nameAcknowledgedRows:      "{row}",
	nameAppendBytes:           "By",
	nameAppendResultWait:      "s",
	nameBackpressureEvents:    "{event}",
	nameBackpressureLevel:     "1",
	nameEffectiveRequestBytes: "By",
	nameInflightRequests:      "{request}",
	nameOffloadDedupHits:      "{hit}",
	nameOffloadErrors:         "{error}",
	nameOffloadedBytes:        "By",
	nameOffloadedPayloads:     "{payload}",
	nameQuarantineFailedRows:  "{row}",
	nameQuarantinedRows:       "{row}",
	nameRedactedValues:        "{value}",
	nameRejectedRows:          "{row}",
	nameRetries:               "{failure}",
	nameStreamRetirements:     "{retirement}",
	nameTimeoutsAfterDispatch: "{timeout}",
	nameTransformDuration:     "s",
	nameUncertainAckReplays:   "{replay}",
	nameUnresolvedResults:     "{result}",
}

func validateMetricUnit(name, unit string) string {
	wantUnit, declared := wantMetricUnits[name]
	if !declared {
		return "no expected UCUM unit configured"
	}
	if unit != wantUnit {
		return "unit mismatch"
	}
	return ""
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
func TestMetricNamesAndLevelsMatchMetadataYAML(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "metadata.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Status struct {
			Stability map[string][]string `yaml:"stability"`
		} `yaml:"status"`
		Telemetry struct {
			Metrics map[string]struct {
				Stability string `yaml:"stability"`
				Unit      string `yaml:"unit"`
				Histogram *struct {
					BucketBoundaries []float64 `yaml:"bucket_boundaries"`
				} `yaml:"histogram"`
			} `yaml:"metrics"`
		} `yaml:"telemetry"`
		Attributes map[string]struct {
			Description string `yaml:"description"`
		} `yaml:"attributes"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse metadata.yaml: %v", err)
	}
	if _, hasStable := doc.Status.Stability["stable"]; hasStable {
		t.Errorf("metadata.yaml status.stability unexpectedly declares stable before upstream component graduation: %v", doc.Status.Stability)
	}
	if got := doc.Status.Stability["development"]; !slices.Equal(got, []string{"traces", "logs", "metrics"}) {
		t.Errorf("metadata.yaml status.stability.development = %v, want [traces logs metrics]", got)
	}
	matchTypeDesc := doc.Attributes[AttrMatchType].Description
	for _, want := range []string{"blocked_keys", "pseudonymize_keys", "max_nesting_depth", "parse_json_strings"} {
		if !strings.Contains(matchTypeDesc, want) {
			t.Errorf("metadata.yaml attributes.%s.description = %q, want mention of %q", AttrMatchType, matchTypeDesc, want)
		}
	}
	wantTxBounds := []float64{0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1, 5, 30, 70, 120}
	if txMeta, ok := doc.Telemetry.Metrics["exporter_bigquery_transform_duration"]; !ok {
		t.Errorf("metadata.yaml does not declare exporter_bigquery_transform_duration")
	} else if txMeta.Histogram == nil {
		t.Errorf("metadata.yaml exporter_bigquery_transform_duration is not declared as a histogram")
	} else if !slices.Equal(txMeta.Histogram.BucketBoundaries, wantTxBounds) {
		t.Errorf("metadata.yaml exporter_bigquery_transform_duration bucket_boundaries = %v, want %v", txMeta.Histogram.BucketBoundaries, wantTxBounds)
	}
	const mdatagenPrefix = "otelcol_"

	levels := MetricLevels()
	if len(levels) != len(doc.Telemetry.Metrics) {
		t.Fatalf("MetricLevels() declares %d metrics, metadata.yaml declares %d", len(levels), len(doc.Telemetry.Metrics))
	}
	if len(wantMetricUnits) != len(levels) {
		t.Fatalf("wantMetricUnits declares %d metrics, MetricLevels() declares %d", len(wantMetricUnits), len(levels))
	}

	for name, lvl := range levels {
		key, ok := strings.CutPrefix(name, mdatagenPrefix)
		if !ok {
			t.Errorf("metric %q is emitted without the %s prefix that mdatagen gives every metric of metadata.yaml", name, mdatagenPrefix)
			continue
		}
		meta, declared := doc.Telemetry.Metrics[key]
		if !declared {
			t.Errorf("metric %q is in MetricLevels(), but metadata.yaml does not declare %q under telemetry.metrics", name, key)
			continue
		}
		switch lvl {
		case configtelemetry.LevelBasic, configtelemetry.LevelNormal, configtelemetry.LevelDetailed:
		default:
			t.Errorf("metric %q has unexpected minimum level %v", name, lvl)
		}
		if got := MetricLevel(name); got != lvl {
			t.Errorf("MetricLevel(%q) = %v, want %v", name, got, lvl)
		}
		wantStability := "stable"
		switch name {
		case nameBackpressureEvents,
			nameBackpressureLevel,
			nameEffectiveRequestBytes,
			nameOffloadDedupHits,
			nameTransformDuration:
			wantStability = "development"
		}
		if meta.Stability != wantStability {
			t.Errorf("metadata.yaml metric %q has stability %q, want %q", key, meta.Stability, wantStability)
		}
		if reason := validateMetricUnit(name, meta.Unit); reason != "" {
			t.Errorf("metadata.yaml metric %q invalid UCUM unit %q (%s, want %q)", key, meta.Unit, reason, wantMetricUnits[name])
		}
	}
	for key := range doc.Telemetry.Metrics {
		full := mdatagenPrefix + key
		if _, ok := levels[full]; !ok {
			t.Errorf("metadata.yaml declares %q, but MetricLevels() omits %q", key, full)
		}
	}

	// Verify emitted instruments in telemetry.go carry the exact same declared UCUM units.
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	t.Cleanup(func() { shutdownMeterProviderBounded(t, mp.Shutdown) })
	tel, err := NewTelemetry(mp)
	if err != nil {
		t.Fatalf("NewTelemetry: %v", err)
	}
	ctx := context.Background()
	recordAllInstruments(ctx, tel)

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &rm); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	collected := metricsByName(rm)
	if len(collected) != len(levels) {
		t.Fatalf("collected %d instruments, want %d", len(collected), len(levels))
	}
	for name, m := range collected {
		if reason := validateMetricUnit(name, m.Unit); reason != "" {
			t.Errorf("emitted instrument %q invalid UCUM unit %q (%s, want %q)", name, m.Unit, reason, wantMetricUnits[name])
		}
	}

	// Self-check fail-closed unit validation.
	for _, bad := range []struct {
		name string
		unit string
	}{
		{name: nameAcknowledgedRows, unit: ""},
		{name: nameAcknowledgedRows, unit: "rows"},
		{name: nameAppendBytes, unit: "bytes"},
		{name: "otelcol_exporter_bigquery_unknown_metric", unit: "{row}"},
	} {
		if validateMetricUnit(bad.name, bad.unit) == "" {
			t.Errorf("validateMetricUnit(%q, %q) unexpectedly accepted invalid unit", bad.name, bad.unit)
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
		nameTransformDuration,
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

	t.Run("suppressed detailed instrument ignores real meter error at LevelNormal", func(t *testing.T) {
		mp := &failingMeterProvider{
			MeterProvider: noop.NewMeterProvider(),
			failName:      nameTransformDuration,
			err:           sentinel,
		}
		tel, err := NewTelemetryWithLevel(mp, configtelemetry.LevelNormal)
		if err != nil {
			t.Fatalf("NewTelemetryWithLevel(LevelNormal) unexpectedly failed on suppressed instrument: %v", err)
		}
		if tel == nil {
			t.Fatal("NewTelemetryWithLevel(LevelNormal) returned nil telemetry")
		}
	})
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

func TestShutdownWithTimeout(t *testing.T) {
	t.Run("returns nil when shutdown completes within timeout", func(t *testing.T) {
		if err := shutdownWithTimeout(func(context.Context) error { return nil }, time.Second); err != nil {
			t.Fatalf("shutdownWithTimeout = %v, want nil", err)
		}
	})

	t.Run("normalizes nil return after deadline expiry", func(t *testing.T) {
		err := shutdownWithTimeout(func(ctx context.Context) error {
			<-ctx.Done()
			return nil
		}, 20*time.Millisecond)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("shutdownWithTimeout = %v, want context.DeadlineExceeded", err)
		}
	})

	t.Run("preserves deadline alongside non-timeout shutdown error", func(t *testing.T) {
		inner := errors.New("flush failed")
		err := shutdownWithTimeout(func(ctx context.Context) error {
			<-ctx.Done()
			return inner
		}, 20*time.Millisecond)
		if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, inner) {
			t.Fatalf("shutdownWithTimeout = %v, want both DeadlineExceeded and %v", err, inner)
		}
	})
}
