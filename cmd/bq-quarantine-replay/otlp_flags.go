// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/quarantinereplay"
)

// otlpHeaderFlag collects the values of the repeatable -otlp-header flag.
// A value is usually a credential, so neither method reveals one: Set never
// fails, because the flag package quotes a rejected value on stderr, and
// String reports only how many values were given. The values are checked
// after parsing instead.
type otlpHeaderFlag struct {
	specs []string
}

func (f *otlpHeaderFlag) String() string {
	if f == nil || len(f.specs) == 0 {
		return ""
	}
	return fmt.Sprintf("%d header(s) [REDACTED]", len(f.specs))
}

func (f *otlpHeaderFlag) Set(value string) error {
	f.specs = append(f.specs, value)
	return nil
}

// otlpFlagValues holds the flags that configure the -otlp-endpoint sink.
type otlpFlagValues struct {
	endpoint    string
	protocol    string
	headers     []string
	caFile      string
	insecure    bool
	compression string
}

// sinkOptions checks the OTLP flags against each other and turns them into
// sink options. set names the flags given on the command line. An error is
// a usage error; it never quotes a header value.
func (v otlpFlagValues) sinkOptions(set map[string]bool) (quarantinereplay.OTLPHTTPSinkOptions, error) {
	var opts quarantinereplay.OTLPHTTPSinkOptions
	if v.endpoint == "" {
		for _, name := range []string{"otlp-protocol", "otlp-header", "otlp-ca-file", "otlp-insecure", "otlp-compression"} {
			if set[name] {
				return opts, fmt.Errorf("-%s needs -otlp-endpoint", name)
			}
		}
		return opts, nil
	}
	protocol := v.protocol
	if protocol == "" && !set["otlp-protocol"] {
		protocol = quarantinereplay.OTLPProtocolHTTP
	}
	switch protocol {
	case quarantinereplay.OTLPProtocolHTTP, quarantinereplay.OTLPProtocolGRPC:
	default:
		return opts, fmt.Errorf("invalid -otlp-protocol %q: want %q or %q", v.protocol, quarantinereplay.OTLPProtocolHTTP, quarantinereplay.OTLPProtocolGRPC)
	}
	switch v.compression {
	case "", quarantinereplay.OTLPCompressionNone, quarantinereplay.OTLPCompressionGzip:
		opts.Compression = v.compression
	default:
		return opts, fmt.Errorf("invalid -otlp-compression %q: want gzip or none", v.compression)
	}
	switch {
	case v.insecure && set["otlp-ca-file"]:
		return opts, errors.New("-otlp-insecure cannot be combined with -otlp-ca-file")
	case set["otlp-ca-file"] && v.caFile == "":
		return opts, errors.New("invalid -otlp-ca-file: the path is empty")
	}
	headers, err := quarantinereplay.ParseOTLPHeaders(v.headers, os.LookupEnv)
	if err != nil {
		return opts, fmt.Errorf("invalid -otlp-header: %w", err)
	}
	if protocol == quarantinereplay.OTLPProtocolGRPC {
		if err := quarantinereplay.ValidateOTLPGRPCHeaders(headers); err != nil {
			return opts, fmt.Errorf("invalid -otlp-header: %w", err)
		}
	}
	opts.Headers = headers
	if v.caFile != "" {
		pool, err := quarantinereplay.LoadOTLPCAFile(v.caFile)
		if err != nil {
			return opts, fmt.Errorf("invalid -otlp-ca-file: %w", err)
		}
		opts.RootCAs = pool
	}
	opts.InsecureSkipVerify = v.insecure
	return opts, nil
}

// summaryJSON is the -format=json summary. Its counters carry the names the
// text summary uses.
type summaryJSON struct {
	TotalRead           int `json:"total_read"`
	Matched             int `json:"matched"`
	ReplayedSpans       int `json:"replayed_spans"`
	ReplayedLogs        int `json:"replayed_logs"`
	ReplayedMetrics     int `json:"replayed_metrics"`
	SkippedFiltered     int `json:"skipped_filtered"`
	SkippedNoPayload    int `json:"skipped_no_payload"`
	FailedUnmarshal     int `json:"failed_unmarshal"`
	FailedExport        int `json:"failed_export"`
	SkippedCheckpointed int `json:"skipped_checkpointed"`
	// Error is the reason a run exits with status 1. A clean run omits it.
	Error string `json:"error,omitempty"`
}

// writeSummaryJSON writes the summary as one line holding one JSON object.
func writeSummaryJSON(w io.Writer, sum quarantinereplay.Summary, runErr error) error {
	out := summaryJSON{
		TotalRead:           sum.TotalRead,
		Matched:             sum.Matched,
		ReplayedSpans:       sum.ReplayedSpans,
		ReplayedLogs:        sum.ReplayedLogs,
		ReplayedMetrics:     sum.ReplayedMetrics,
		SkippedFiltered:     sum.SkippedFiltered,
		SkippedNoPayload:    sum.SkippedNoPayload,
		FailedUnmarshal:     sum.FailedUnmarshal,
		FailedExport:        sum.FailedExport,
		SkippedCheckpointed: sum.SkippedCheckpointed,
	}
	if runErr != nil {
		out.Error = runErr.Error()
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(out)
}
