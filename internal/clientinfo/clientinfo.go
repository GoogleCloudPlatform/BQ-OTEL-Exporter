// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

// Package clientinfo formats client attribution strings (User-Agent headers,
// BigQuery Storage Write API trace IDs, and BigQuery job labels) for the
// BigQuery OpenTelemetry exporter and its companion CLIs.
package clientinfo // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/clientinfo"

import (
	"runtime/debug"
	"strings"
	"sync"
)

const (
	// ModulePath is the Go module path used to look up the stamped module
	// version from Go build info when no explicit collector BuildInfo version
	// is supplied.
	ModulePath = "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"

	// ExporterToken identifies the BigQuery OpenTelemetry exporter in Storage
	// Write API trace_id values and HTTP/gRPC User-Agent headers.
	ExporterToken = "otel-bigqueryexporter"
	// BackfillToken identifies the GCS-to-BigQuery backfill CLI.
	BackfillToken = "otel-bigqueryexporter-backfill"
	// ValidateToken identifies the pre-flight validation CLI.
	ValidateToken = "otel-bigqueryexporter-validate"
	// ReplayToken identifies the quarantine replay CLI.
	ReplayToken = "otel-bigqueryexporter-replay"

	// JobLabelKey is the BigQuery job label key attached to DDL and CLI query
	// jobs so server-side job telemetry can attribute them to this project.
	JobLabelKey = "otel_bigquery_exporter"

	// JobLabelDDL labels BigQuery DDL jobs executed by the exporter (such as
	// search index creation).
	JobLabelDDL = "ddl"
	// JobLabelValidate labels BigQuery dry-run probe jobs executed by
	// bq-otel-validate.
	JobLabelValidate = "validate"
	// JobLabelReplay labels BigQuery query jobs executed by
	// bq-quarantine-replay.
	JobLabelReplay = "replay"
)

var (
	moduleVersionOnce sync.Once
	moduleVersionVal  string
)

// ModuleVersion returns the sanitized Go module version stamped into the
// binary, or "" for untagged / development builds.
func ModuleVersion() string {
	moduleVersionOnce.Do(func() {
		info, ok := debug.ReadBuildInfo()
		if !ok {
			return
		}
		moduleVersionVal = moduleVersionFromBuildInfo(info)
	})
	return moduleVersionVal
}

func moduleVersionFromBuildInfo(info *debug.BuildInfo) string {
	if info == nil {
		return ""
	}
	if info.Main.Path == ModulePath {
		return SanitizeVersion(info.Main.Version)
	}
	for _, dep := range info.Deps {
		if dep != nil && dep.Path == ModulePath {
			if dep.Replace != nil {
				return SanitizeVersion(dep.Replace.Version)
			}
			return SanitizeVersion(dep.Version)
		}
	}
	return ""
}

// SanitizeVersion validates and normalizes a version string for use in
// HTTP/gRPC User-Agent product tokens and BigQuery Storage Write API trace IDs.
// It trims whitespace, removes a single leading "v" before a digit, and rejects
// sentinel dev placeholders or strings containing characters outside
// [A-Za-z0-9._+-].
func SanitizeVersion(raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" || v == "(devel)" || strings.EqualFold(v, "unknown") {
		return ""
	}
	if len(v) > 1 && (v[0] == 'v' || v[0] == 'V') && v[1] >= '0' && v[1] <= '9' {
		v = v[1:]
	}
	if len(v) > 64 {
		return ""
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		isPunct := c == '.' || c == '_' || c == '-' || c == '+'
		if !isAlpha && !isDigit && !isPunct {
			return ""
		}
	}
	return v
}

// Agent returns "<token>/<version>" when a valid version is provided (or
// available from Go build info when version is empty), and bare "<token>"
// otherwise.
func Agent(token, version string) string {
	v := SanitizeVersion(version)
	if v == "" && strings.TrimSpace(version) == "" {
		v = ModuleVersion()
	}
	if v == "" {
		return token
	}
	return token + "/" + v
}

// JobLabels returns a fresh BigQuery job labels map tagging the given
// operation under JobLabelKey.
func JobLabels(operation string) map[string]string {
	return map[string]string{
		JobLabelKey: operation,
	}
}
