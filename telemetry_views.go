// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package bigqueryexporter // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"

import (
	"go.opentelemetry.io/collector/config/configtelemetry"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/metadata"
)

// TelemetryViews returns OpenTelemetry Go SDK metric views that drop BigQuery
// exporter self-telemetry instruments above level, scoped strictly to this
// exporter's instrumentation scope so unrelated meters on the same
// MeterProvider are unaffected.
//
// In OpenTelemetry Collector v1.x, service.telemetry.metrics.level: none
// replaces MeterProvider with a no-op provider (suppressing all exporter
// metrics), while basic, normal, and detailed emit all 21 exporter instruments
// unless filtered by views. Embedded Go callers can pass TelemetryViews(level)
// to sdkmetric.WithView when constructing their MeterProvider to enforce the
// exporter's Basic/Normal/Detailed tiers.
func TelemetryViews(level configtelemetry.Level) []sdkmetric.View {
	return metadata.TelemetryViews(level)
}
