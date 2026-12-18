// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

// Package diagredact provides bounded streaming and single-pass redaction of
// OpenTelemetry Collector diagnostic logs (stdout/stderr) for testbench runs.
package diagredact

import (
	bigqueryexporter "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter"
)

const (
	// MaxDiagBytes is the maximum retained diagnostic output size per buffer
	// and combined stdout/stderr report.
	MaxDiagBytes = 64 * 1024
	// MaxPendingDiagLineBytes is the maximum buffered single-line length before
	// switching into streaming overlong-line omission mode.
	MaxPendingDiagLineBytes = 256 * 1024

	// TruncatedMarker is emitted when retained diagnostics exceed MaxDiagBytes.
	TruncatedMarker = "[diagnostics truncated]"
	// OverlongOmittedMarker is emitted when a single line exceeds MaxPendingDiagLineBytes.
	OverlongOmittedMarker = "[overlong diagnostic line omitted]"
	// OverlongPEMOmittedMarker is emitted when an omitted overlong line contained PEM key material.
	OverlongPEMOmittedMarker = "[REDACTED_PRIVATE_KEY] [overlong diagnostic line omitted]"

	// InvalidExporterIDPlaceholder replaces syntactically invalid exporter IDs in diagnostics.
	InvalidExporterIDPlaceholder = "<invalid-exporter-id>"
	// InterpolatedExporterPlaceholder replaces env-interpolated exporter IDs in diagnostics.
	InterpolatedExporterPlaceholder = "<interpolated-exporter>"

	collectorMaxDiagBytes                 = MaxDiagBytes
	collectorMaxPendingDiagLineBytes      = MaxPendingDiagLineBytes
	collectorDiagTruncatedMarker          = TruncatedMarker
	collectorDiagOverlongOmittedMarker    = OverlongOmittedMarker
	collectorDiagOverlongPEMOmittedMarker = OverlongPEMOmittedMarker
	invalidExporterIDPlaceholder          = InvalidExporterIDPlaceholder
	interpolatedExporterPlaceholder       = InterpolatedExporterPlaceholder
)

// DiagSource reads the sanitized diagnostic text accumulated by a collector stream buffer.
type DiagSource interface {
	String() string
}

// ReadCollectorDiag returns the diagnostic text from diag, or "" if diag is nil.
func ReadCollectorDiag(diag DiagSource) string {
	if diag == nil {
		return ""
	}
	return diag.String()
}

// CombinedCollectorDiag merges stdout and stderr diagnostic buffers into a
// single bounded diagnostic string with cross-stream redaction state.
type CombinedCollectorDiag struct {
	Stdout *BoundedDiagBuffer
	Stderr *BoundedDiagBuffer
}

// String formats and sanitizes the combined stdout and stderr diagnostics.
func (c *CombinedCollectorDiag) String() string {
	if c == nil {
		return ""
	}
	return formatCombinedCollectorDiag(c.Stdout, c.Stderr)
}

// NewCollectorDiagBuffers constructs paired stdout and stderr diagnostic buffers.
func NewCollectorDiagBuffers() (stdoutDiag, stderrDiag *BoundedDiagBuffer) {
	return newCollectorDiagBuffers()
}

// FormatCombinedCollectorDiag renders paired stdout and stderr diagnostic
// buffers within MaxDiagBytes while propagating cross-stream redaction state.
func FormatCombinedCollectorDiag(stdoutDiag, stderrDiag *BoundedDiagBuffer) string {
	return formatCombinedCollectorDiag(stdoutDiag, stderrDiag)
}

// SanitizeCollectorDiagnostics redacts configured literal secrets, exporter IDs,
// and structural credentials from raw collector diagnostic output.
func SanitizeCollectorDiagnostics(raw string, secrets, redactedExporterForms []string) string {
	return sanitizeCollectorDiagnosticsWithExporterID(raw, secrets, redactedExporterForms)
}

// SanitizeCollectorDiagnosticsWithEntryState behaves like
// SanitizeCollectorDiagnostics with an explicit entry logfmt-quoted state.
func SanitizeCollectorDiagnosticsWithEntryState(raw string, secrets, redactedExporterForms []string, entryInLogfmtQuoted bool) string {
	return sanitizeCollectorDiagnosticsWithExporterIDAndEntryState(raw, secrets, redactedExporterForms, entryInLogfmtQuoted)
}

// CollectCollectorCredentialSecrets extracts literal credential strings to
// redact from exporter credential settings and extra secret inputs.
func CollectCollectorCredentialSecrets(creds bigqueryexporter.CredentialsConfig, extraSecrets ...string) []string {
	return collectCollectorCredentialSecrets(creds, extraSecrets...)
}

// CollectCollectorCredentialSecretsWithFiles behaves like
// CollectCollectorCredentialSecrets and also reads the listed credential files.
func CollectCollectorCredentialSecretsWithFiles(creds bigqueryexporter.CredentialsConfig, credentialFiles []string, extraSecrets ...string) []string {
	return collectCollectorCredentialSecretsWithFiles(creds, credentialFiles, extraSecrets...)
}

// CollectEndpointURLSecrets extracts raw URLs and credential/query components
// from exporter endpoint URLs for literal redaction.
func CollectEndpointURLSecrets(ep bigqueryexporter.EndpointConfig) []string {
	return collectEndpointURLSecrets(ep)
}

// BuildExporterIDRedactionForms builds the literal and encoded forms of rawID
// used to scrub interpolated or sensitive exporter identifiers from diagnostics.
func BuildExporterIDRedactionForms(rawID string) []string {
	return buildExporterIDRedactionForms(rawID)
}

// FindClosingDoubleQuote returns the index in s of the first unescaped '"'.
func FindClosingDoubleQuote(s string) int {
	return findClosingDoubleQuote(s)
}

var (
	// ErrNotRegularFile reports that a bounded file read targeted a non-regular file.
	ErrNotRegularFile = errCredentialNotRegularFile
	// ErrFileTooLarge reports that a bounded file read exceeded its byte limit.
	ErrFileTooLarge = errCredentialFileTooLarge
)

// ReadBoundedRegularFile reads path as a regular file whose size does not exceed maxBytes.
func ReadBoundedRegularFile(path string, maxBytes int64) ([]byte, error) {
	return readBoundedCredentialRegularFile(path, maxBytes)
}
