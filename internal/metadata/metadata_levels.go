// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package metadata // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/metadata"

import (
	"maps"
	"slices"

	"go.opentelemetry.io/collector/config/configtelemetry"
	"go.opentelemetry.io/otel/sdk/instrumentation"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
)

// metricLevels is the single source of truth mapping every exporter
// self-telemetry instrument to the minimum configtelemetry.Level at which it
// is enabled.
//
//   - LevelNone: no instruments are emitted.
//   - LevelBasic: core delivery, rejection, retry, latency, byte-volume, and
//     in-flight/unresolved-result SLIs.
//   - LevelNormal: adds operational SLIs for uncertain-ack replays, timeouts,
//     stream retirements, quarantine, payload offload, redaction, and adaptive
//     backpressure.
//   - LevelDetailed: adds diagnostic instruments for offload cache dedup hits,
//     effective per-request byte thresholds, and pre-append transform duration.
var metricLevels = map[string]configtelemetry.Level{
	// LevelBasic: core delivery & SLO instruments.
	nameAcknowledgedRows:  configtelemetry.LevelBasic,
	nameAppendBytes:       configtelemetry.LevelBasic,
	nameAppendResultWait:  configtelemetry.LevelBasic,
	nameInflightRequests:  configtelemetry.LevelBasic,
	nameRejectedRows:      configtelemetry.LevelBasic,
	nameRetries:           configtelemetry.LevelBasic,
	nameUnresolvedResults: configtelemetry.LevelBasic,

	// LevelNormal: operational & feature SLIs.
	nameBackpressureEvents:    configtelemetry.LevelNormal,
	nameBackpressureLevel:     configtelemetry.LevelNormal,
	nameOffloadErrors:         configtelemetry.LevelNormal,
	nameOffloadedBytes:        configtelemetry.LevelNormal,
	nameOffloadedPayloads:     configtelemetry.LevelNormal,
	nameQuarantineFailedRows:  configtelemetry.LevelNormal,
	nameQuarantinedRows:       configtelemetry.LevelNormal,
	nameRedactedValues:        configtelemetry.LevelNormal,
	nameStreamRetirements:     configtelemetry.LevelNormal,
	nameTimeoutsAfterDispatch: configtelemetry.LevelNormal,
	nameUncertainAckReplays:   configtelemetry.LevelNormal,

	// LevelDetailed: diagnostic instruments.
	nameEffectiveRequestBytes: configtelemetry.LevelDetailed,
	nameOffloadDedupHits:      configtelemetry.LevelDetailed,
	nameTransformDuration:     configtelemetry.LevelDetailed,
}

// MetricLevel returns the minimum configtelemetry.Level required for the named
// exporter metric. Unknown metric names default to LevelDetailed.
func MetricLevel(name string) configtelemetry.Level {
	if lvl, ok := metricLevels[name]; ok {
		return lvl
	}
	return configtelemetry.LevelDetailed
}

// MetricLevels returns a copy of the canonical metric-name to minimum
// configtelemetry.Level mapping.
func MetricLevels() map[string]configtelemetry.Level {
	return maps.Clone(metricLevels)
}

func shouldEmit(name string, level configtelemetry.Level) bool {
	return level >= MetricLevel(name)
}

// TelemetryViews returns OpenTelemetry Go SDK metric views that drop exporter
// instruments above level, scoped strictly to ScopeName so unrelated meters on
// the same MeterProvider are unaffected.
//
// In OpenTelemetry Collector v1.x, component.TelemetrySettings no longer
// carries a MetricsLevel field: service.telemetry.metrics.level: none replaces
// MeterProvider with a no-op provider (suppressing all exporter metrics), while
// basic, normal, and detailed emit all 21 exporter instruments unless views are
// configured. Callers embedding the exporter with an sdkmetric.MeterProvider
// can pass bigqueryexporter.TelemetryViews(level) to sdkmetric.WithView to
// enforce the exporter's tier classification.
func TelemetryViews(level configtelemetry.Level) []sdkmetric.View {
	names := slices.Sorted(maps.Keys(metricLevels))
	var views []sdkmetric.View
	for _, name := range names {
		if shouldEmit(name, level) {
			continue
		}
		views = append(views, sdkmetric.NewView(
			sdkmetric.Instrument{
				Name:  name,
				Scope: instrumentation.Scope{Name: ScopeName},
			},
			sdkmetric.Stream{Aggregation: sdkmetric.AggregationDrop{}},
		))
	}
	return views
}
