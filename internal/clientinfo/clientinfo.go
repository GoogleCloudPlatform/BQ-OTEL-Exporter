// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

// Package clientinfo formats client attribution strings (User-Agent headers,
// BigQuery Storage Write API trace IDs, and BigQuery job labels) for the
// BigQuery OpenTelemetry exporter and its companion CLIs.
package clientinfo // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/clientinfo"

import (
	"errors"
	"fmt"
	"runtime/debug"
	"strings"
	"sync"
)

const (
	// MaxUserAgentBytes caps the optional user_agent suffix length so
	// outbound HTTP/gRPC User-Agent headers and Storage Write API trace_id
	// values stay compact and bounded.
	MaxUserAgentBytes = 128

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

// AgentWithUserAgent returns Agent(token, version) with suffix appended as
// "<primary> <suffix>" when suffix is non-empty and valid per ValidateUserAgent.
// Primary attribution is always preserved first.
func AgentWithUserAgent(token, version, suffix string) string {
	base := Agent(token, version)
	if suffix == "" || ValidateUserAgent(suffix) != nil {
		return base
	}
	return base + " " + suffix
}

// ValidateUserAgent validates an optional User-Agent product/comment suffix.
//
// Empty strings are accepted (default unset). Non-empty values must be at most
// MaxUserAgentBytes (128) bytes of printable ASCII (0x20..0x7E, rejecting CR,
// LF, NUL, tabs, control bytes, DEL, and non-ASCII), have no leading or
// trailing whitespace, and conform to the RFC 9110 §10.1.5 / §5.6.5 suffix
// grammar restricted to single ASCII space separators:
//
//	suffix  = item *( SP item )
//	item    = product / comment
//	product = token [ "/" token ]
//	comment = "(" *( ctext / quoted-pair / comment ) ")"
//
// where token is 1*tchar (!#$%&'*+-.^_`|~ / DIGIT / ALPHA), ctext allows
// printable ASCII other than '(', ')', and '\', and quoted-pair allows '\'
// followed by printable ASCII (0x20..0x7E).
func ValidateUserAgent(raw string) error {
	if raw == "" {
		return nil
	}
	if len(raw) > MaxUserAgentBytes {
		return fmt.Errorf("must be at most %d bytes (got %d)", MaxUserAgentBytes, len(raw))
	}
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b < 0x20 || b >= 0x7f {
			return fmt.Errorf("contains non-printable or non-ASCII byte 0x%02x at offset %d", b, i)
		}
	}
	if raw[0] == ' ' || raw[len(raw)-1] == ' ' {
		return errors.New("must not have leading or trailing whitespace")
	}

	i := 0
	for i < len(raw) {
		var err error
		if raw[i] == '(' {
			i, err = scanUserAgentComment(raw, i)
		} else {
			i, err = scanUserAgentProduct(raw, i)
		}
		if err != nil {
			return err
		}
		if i == len(raw) {
			return nil
		}
		if raw[i] != ' ' {
			return fmt.Errorf("expected single space separator at offset %d, got %q", i, raw[i])
		}
		i++
		if i == len(raw) || raw[i] == ' ' {
			return fmt.Errorf("invalid consecutive or trailing space at offset %d", i-1)
		}
	}
	return nil
}

func scanUserAgentProduct(s string, start int) (int, error) {
	i := start
	for i < len(s) && isTChar(s[i]) {
		i++
	}
	if i == start {
		return 0, fmt.Errorf("expected RFC 9110 product token at offset %d", start)
	}
	if i < len(s) && s[i] == '/' {
		i++
		verStart := i
		for i < len(s) && isTChar(s[i]) {
			i++
		}
		if i == verStart {
			return 0, fmt.Errorf("expected product version token after '/' at offset %d", verStart)
		}
	}
	return i, nil
}

func scanUserAgentComment(s string, start int) (int, error) {
	depth := 0
	i := start
	for i < len(s) {
		b := s[i]
		switch b {
		case '(':
			depth++
			i++
		case ')':
			depth--
			i++
			if depth == 0 {
				return i, nil
			}
		case '\\':
			i++
			if i >= len(s) {
				return 0, fmt.Errorf("dangling escape inside comment at offset %d", i-1)
			}
			// Quoted-pair already verified in 0x20..0x7E by caller.
			i++
		default:
			// Printable ASCII verified by caller; '(', ')', '\' handled above.
			i++
		}
	}
	return 0, errors.New("unclosed RFC 9110 comment")
}

func isTChar(b byte) bool {
	if (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') {
		return true
	}
	switch b {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return false
}

// JobLabels returns a fresh BigQuery job labels map tagging the given
// operation under JobLabelKey.
func JobLabels(operation string) map[string]string {
	return map[string]string{
		JobLabelKey: operation,
	}
}
