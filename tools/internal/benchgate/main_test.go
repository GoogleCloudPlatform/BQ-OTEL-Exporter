// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func writeTempCSV(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "benchstat.csv")
	require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
	return p
}

func runGate(t *testing.T, csvContent string, extraArgs ...string) (int, string, string) {
	t.Helper()
	input := writeTempCSV(t, csvContent)
	args := append([]string{"-input=" + input}, extraArgs...)
	var stdout, stderr bytes.Buffer
	code := run(args, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestBenchgatePassAndFailThresholds(t *testing.T) {
	const passingCSV = `goos: linux
goarch: amd64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
SingleDestinationRoutingDisabled/signal=logs-24,2.000e-05,0%,2.010e-05,0%,~,p=0.310 n=6
geomean,1.414e-05,,1.421e-05,,+0.50%,

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
SingleDestinationRoutingDisabled/signal=logs-24,0,0%,0,0%,~,p=1.000 n=6
geomean,,,0,,?,
`
	code, stdout, stderr := runGate(
		t,
		passingCSV,
		"-base-col=direct",
		"-cand-col=routing_disabled",
		"-min-samples=6",
		"-max-ns-pct=2.0",
		"-max-extra-allocs=0",
		"-min-benchmarks=2",
		"-require-prefix=SingleDestinationRoutingDisabled",
		"-require-signals=traces,logs",
	)
	assert.Equal(t, exitOK, code, "stderr=%s", stderr)
	assert.Contains(t, stdout, "benchgate: PASS: 2 timing rows (< 2.00% ns/op) and 2 alloc rows (<= 0.00 extra allocs/op)")
	assert.Empty(t, stderr)

	// Strictly below 2.00%: +1.99% passes, +2.00% and +5.00% fail.
	justBelowCSV := strings.Replace(passingCSV, "+0.50%", "+1.99%", 1)
	code, _, stderr = runGate(t, justBelowCSV, "-max-ns-pct=2.0", "-max-extra-allocs=0", "-min-benchmarks=2")
	assert.Equal(t, exitOK, code, "stderr=%s", stderr)

	// Real benchstat -col /mode -format csv output when n=1.
	const realBenchstatN1CSV = `goos: linux
goarch: amd64
pkg: example.com/p
cpu: TestCPU
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-8,1.0000000000000002e-06,∞,1.0050000000000001e-06,∞,~,p=1.000 n=1
geomean,1.0000000000000004e-06,,1.005e-06,,+0.50%,

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-8,10,∞,10,∞,~,p=1.000 n=1
geomean,10.000000000000002,,10.000000000000002,,+0.00%,
`

	// Real benchstat -col /mode -format csv output when n=3.
	const realBenchstatN3CSV = `goos: linux
goarch: amd64
pkg: example.com/p
cpu: TestCPU
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-8,1.0000000000000002e-06,∞,1.0050000000000001e-06,∞,~,p=0.100 n=3
geomean,1.0000000000000004e-06,,1.005e-06,,+0.50%,

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-8,10,∞,10,∞,~,p=1.000 n=3
geomean,10.000000000000002,,10.000000000000002,,+0.00%,
`

	// Real benchstat -col /mode -format csv output when base has n=3 and cand has n=6.
	const realBenchstatN3Plus6CSV = `goos: linux
goarch: amd64
pkg: example.com/p
cpu: TestCPU
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-8,1.0000000000000002e-06,∞,1.0050000000000001e-06,0%,+0.50%,p=0.024 n=3+6
geomean,1.0000000000000004e-06,,1.005e-06,,+0.50%,

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-8,10,∞,10,0%,~,p=1.000 n=3+6
geomean,10.000000000000002,,10.000000000000002,,+0.00%,
`

	// Real benchstat -col /mode -format csv output when routing_disabled appears first (inverted columns).
	const realBenchstatInvertedColsCSV = `goos: linux
goarch: amd64
pkg: example.com/p
cpu: TestCPU
,routing_disabled,,direct,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-8,1.0050000000000001e-06,0%,1.0000000000000002e-06,0%,-0.50%,p=0.002 n=6
geomean,1.005e-06,,1.0000000000000004e-06,,-0.50%,

,routing_disabled,,direct,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-8,10,0%,10,0%,~,p=1.000 n=6
geomean,10.000000000000002,,10.000000000000002,,+0.00%,
`

	cases := []struct {
		name     string
		csv      string
		args     []string
		wantErr  string
		wantErrs []string
	}{
		{
			name:    "rejects_5pct_ns_regression",
			csv:     strings.Replace(passingCSV, "+0.50%", "+5.00%", 1),
			args:    []string{"-max-ns-pct=2.0", "-max-extra-allocs=0", "-min-benchmarks=2"},
			wantErr: "sec/op regression +5.00% >= 2.00% limit",
		},
		{
			name:    "rejects_exact_2pct_boundary",
			csv:     strings.Replace(passingCSV, "+0.50%", "+2.00%", 1),
			args:    []string{"-max-ns-pct=2.0", "-max-extra-allocs=0", "-min-benchmarks=2"},
			wantErr: "sec/op regression +2.00% >= 2.00% limit",
		},
		{
			name: "rejects_plus_1_alloc_from_nonzero_base",
			csv: strings.Replace(
				passingCSV,
				"SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6",
				"SingleDestinationRoutingDisabled/signal=traces-24,44,0%,45,0%,+2.27%,p=0.002 n=6",
				1,
			),
			args:    []string{"-max-ns-pct=2.0", "-max-extra-allocs=0", "-min-benchmarks=2"},
			wantErr: "allocs/op regression: base=44 cand=45 (+1 > 0 allowed",
		},
		{
			name: "rejects_plus_1_alloc_from_zero_base_question_mark",
			csv: strings.Replace(
				passingCSV,
				"SingleDestinationRoutingDisabled/signal=logs-24,0,0%,0,0%,~,p=1.000 n=6",
				"SingleDestinationRoutingDisabled/signal=logs-24,0,0%,1,0%,?,p=0.002 n=6",
				1,
			),
			args:    []string{"-max-ns-pct=2.0", "-max-extra-allocs=0", "-min-benchmarks=2"},
			wantErr: "allocs/op regression: base=0 cand=1 (+1 > 0 allowed",
		},
		{
			name: "rejects_unverifiable_timing_question_mark",
			csv: strings.Replace(
				passingCSV,
				"+0.50%,p=0.004 n=6",
				"?,p=0.004 n=6",
				1,
			),
			args:    []string{"-max-ns-pct=2.0", "-max-extra-allocs=0", "-min-benchmarks=2"},
			wantErr: "unverifiable sec/op delta",
		},
		{
			name:    "rejects_real_benchstat_n1_samples",
			csv:     realBenchstatN1CSV,
			args:    []string{"-min-samples=6", "-min-benchmarks=1"},
			wantErr: "insufficient benchmark samples: base n=1, cand n=1, want >= 6",
		},
		{
			name:    "rejects_real_benchstat_n3_samples",
			csv:     realBenchstatN3CSV,
			args:    []string{"-min-samples=6", "-min-benchmarks=1"},
			wantErr: "insufficient benchmark samples: base n=3, cand n=3, want >= 6",
		},
		{
			name:    "rejects_real_benchstat_n3_plus_6_unequal_samples",
			csv:     realBenchstatN3Plus6CSV,
			args:    []string{"-min-samples=6", "-min-benchmarks=1"},
			wantErr: "insufficient benchmark samples: base n=3, cand n=6, want >= 6",
		},
		{
			name: "rejects_missing_sample_count_in_p",
			csv: strings.Replace(
				passingCSV,
				"~,p=0.310 n=6",
				"~,p=0.310",
				1,
			),
			args:    []string{"-min-samples=6", "-min-benchmarks=2"},
			wantErr: "missing or invalid sample count",
		},
		{
			name:    "rejects_inverted_columns_routing_disabled_first",
			csv:     realBenchstatInvertedColsCSV,
			args:    []string{"-base-col=direct", "-cand-col=routing_disabled", "-min-samples=6", "-min-benchmarks=1"},
			wantErr: `column mismatch: got base="routing_disabled" cand="direct", want base="direct" cand="routing_disabled"`,
		},
		{
			name:    "rejects_mismatched_column_names",
			csv:     strings.ReplaceAll(passingCSV, ",direct,,routing_disabled,,,", ",foo,,bar,,,"),
			args:    []string{"-base-col=direct", "-cand-col=routing_disabled", "-min-samples=6", "-min-benchmarks=2"},
			wantErr: `column mismatch: got base="foo" cand="bar", want base="direct" cand="routing_disabled"`,
		},
		{
			name: "rejects_missing_allocs_table",
			csv: `goos: linux
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
`,
			args:    []string{"-max-ns-pct=2.0", "-max-extra-allocs=0", "-min-benchmarks=1"},
			wantErr: "evaluated 0 allocs/op benchmarks, want >= 1",
		},
		{
			name:    "rejects_zero_matching_prefix",
			csv:     passingCSV,
			args:    []string{"-require-prefix=NoSuchBenchmark"},
			wantErr: "evaluated 0 sec/op benchmarks, want >= 1",
		},
		{
			name: "rejects_missing_candidate_column_value",
			csv: strings.Replace(
				passingCSV,
				"SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6",
				"SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,,,?,",
				1,
			),
			args:    []string{"-max-ns-pct=2.0", "-max-extra-allocs=0", "-min-benchmarks=2"},
			wantErr: "missing or invalid candidate value",
		},
		{
			name: "rejects_missing_signal_masked_by_extra_row_of_another_signal",
			csv: `goos: linux
goarch: amd64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces/batch=10-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
SingleDestinationRoutingDisabled/signal=traces/batch=20-24,1.500e-05,0%,1.505e-05,0%,+0.33%,p=0.004 n=6
SingleDestinationRoutingDisabled/signal=logs-24,2.000e-05,0%,2.010e-05,0%,~,p=0.310 n=6

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces/batch=10-24,44,0%,44,0%,~,p=1.000 n=6
SingleDestinationRoutingDisabled/signal=traces/batch=20-24,44,0%,44,0%,~,p=1.000 n=6
SingleDestinationRoutingDisabled/signal=logs-24,709,0%,709,0%,~,p=1.000 n=6
`,
			args: []string{
				"-max-ns-pct=2.0",
				"-max-extra-allocs=0",
				"-min-benchmarks=3",
				"-require-prefix=SingleDestinationRoutingDisabled",
				"-require-signals=traces,logs,metrics",
			},
			wantErr: `missing required signal "metrics"`,
		},
		{
			name: "rejects_mismatched_identities_with_equal_row_counts",
			csv: `goos: linux
goarch: amd64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
SingleDestinationRoutingDisabled/signal=logs-24,2.000e-05,0%,2.010e-05,0%,~,p=0.310 n=6

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
SingleDestinationRoutingDisabled/signal=metrics-24,965,0%,965,0%,~,p=1.000 n=6
`,
			args: []string{"-max-ns-pct=2.0", "-max-extra-allocs=0", "-min-benchmarks=2"},
			wantErrs: []string{
				"missing matching allocs/op row",
				"missing matching sec/op row",
			},
		},
		{
			name: "rejects_extra_allocs_row_missing_matching_sec_op",
			csv: `goos: linux
goarch: amd64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
SingleDestinationRoutingDisabled/signal=metrics-24,965,0%,965,0%,~,p=1.000 n=6
`,
			args:    []string{"-max-ns-pct=2.0", "-max-extra-allocs=0", "-min-benchmarks=1"},
			wantErr: "missing matching sec/op row",
		},
		{
			name: "rejects_duplicate_benchmark_identity",
			csv: `goos: linux
goarch: amd64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`,
			args:    []string{"-max-ns-pct=2.0", "-max-extra-allocs=0", "-min-benchmarks=1"},
			wantErr: "duplicate sec/op row",
		},
		{
			name: "rejects_duplicate_allocs_benchmark_identity",
			csv: `goos: linux
goarch: amd64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`,
			args:    []string{"-max-ns-pct=2.0", "-max-extra-allocs=0", "-min-benchmarks=1"},
			wantErr: "duplicate allocs/op row",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.True(t, tc.wantErr != "" || len(tc.wantErrs) > 0, "test case %s must set wantErr or wantErrs", tc.name)
			for i, want := range tc.wantErrs {
				require.NotEmpty(t, want, "test case %s has empty wantErrs[%d]", tc.name, i)
			}
			code, _, stderr := runGate(t, tc.csv, tc.args...)
			assert.Equal(t, exitFail, code, "expected exitFail for %s; stderr=%s", tc.name, stderr)
			if tc.wantErr != "" {
				assert.Contains(t, stderr, tc.wantErr)
			}
			for _, want := range tc.wantErrs {
				assert.Contains(t, stderr, want)
			}
		})
	}
}

func TestBenchgateSpeedupAndFewerAllocsPass(t *testing.T) {
	const speedupCSV = `pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,5.000e-05,0%,4.800e-05,0%,-4.00%,p=0.002 n=6

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,10,0%,9,0%,-10.00%,p=0.002 n=6
`
	summaryPath := filepath.Join(t.TempDir(), "summary.md")
	code, stdout, stderr := runGate(t, speedupCSV, "-summary="+summaryPath)
	assert.Equal(t, exitOK, code, "stderr=%s", stderr)
	assert.Contains(t, stdout, "benchgate: PASS:")

	summaryBytes, err := os.ReadFile(summaryPath)
	require.NoError(t, err)
	assert.Contains(t, string(summaryBytes), "Routing fast-path gate: PASS")
	assert.Contains(t, string(summaryBytes), "SingleDestinationRoutingDisabled/signal=traces-24")
}

func TestBenchgateTimingWarnOnlyKeepsAllocsAndStructureBlocking(t *testing.T) {
	const slowTimingCSV = `goos: linux
goarch: amd64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.050e-05,0%,+5.00%,p=0.002 n=6
SingleDestinationRoutingDisabled/signal=logs-24,2.000e-05,0%,2.010e-05,0%,~,p=0.310 n=6
SingleDestinationRoutingDisabled/signal=metrics-24,3.000e-05,0%,3.010e-05,0%,~,p=0.400 n=6

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
SingleDestinationRoutingDisabled/signal=logs-24,709,0%,709,0%,~,p=1.000 n=6
SingleDestinationRoutingDisabled/signal=metrics-24,965,0%,965,0%,~,p=1.000 n=6
`
	summaryPath := filepath.Join(t.TempDir(), "summary.md")
	code, stdout, stderr := runGate(
		t,
		slowTimingCSV,
		"-base-col=direct",
		"-cand-col=routing_disabled",
		"-min-samples=6",
		"-max-ns-pct=2.0",
		"-timing-warn-only=true",
		"-max-extra-allocs=0",
		"-min-benchmarks=3",
		"-require-prefix=SingleDestinationRoutingDisabled",
		"-require-signals=traces,logs,metrics",
		"-summary="+summaryPath,
	)
	assert.Equal(t, exitOK, code, "stderr=%s", stderr)
	assert.Contains(t, stdout, "benchgate: PASS (1 timing warning(s))")
	assert.Contains(t, stderr, "::warning::benchgate:")
	assert.Contains(t, stderr, "sec/op regression +5.00% >= 2.00% limit")

	summaryBytes, err := os.ReadFile(summaryPath)
	require.NoError(t, err)
	assert.Contains(t, string(summaryBytes), "PASS (with 1 timing warning(s))")
	assert.Contains(t, string(summaryBytes), "**Warnings (non-blocking):**")

	// Structural, pairing, signal, sample-count, column-order, and unverifiable
	// timing failures MUST remain strictly blocking when -timing-warn-only=true.
	blockingCases := []struct {
		name     string
		csv      string
		args     []string
		wantErr  string
		wantErrs []string
	}{
		{
			name: "extra_alloc_still_blocks",
			csv: strings.Replace(
				slowTimingCSV,
				"SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6",
				"SingleDestinationRoutingDisabled/signal=traces-24,44,0%,45,0%,+2.27%,p=0.002 n=6",
				1,
			),
			args:    []string{"-max-extra-allocs=0", "-min-benchmarks=3", "-require-signals=traces,logs,metrics"},
			wantErr: "allocs/op regression: base=44 cand=45",
		},
		{
			name:    "unverifiable_timing_question_mark_still_blocks",
			csv:     strings.Replace(slowTimingCSV, "+5.00%,p=0.002 n=6", "?,p=0.002 n=6", 1),
			args:    []string{"-min-samples=6", "-min-benchmarks=3", "-require-signals=traces,logs,metrics"},
			wantErr: "unverifiable sec/op delta",
		},
		{
			name:    "low_samples_still_blocks",
			csv:     strings.Replace(slowTimingCSV, "p=0.002 n=6", "p=0.002 n=3", 1),
			args:    []string{"-min-samples=6", "-min-benchmarks=3", "-require-signals=traces,logs,metrics"},
			wantErr: "insufficient benchmark samples: base n=3, cand n=3, want >= 6",
		},
		{
			name:    "missing_sample_count_in_p_still_blocks",
			csv:     strings.Replace(slowTimingCSV, "~,p=0.310 n=6", "~,p=0.310", 1),
			args:    []string{"-min-samples=6", "-min-benchmarks=3", "-require-signals=traces,logs,metrics"},
			wantErr: "missing or invalid sample count",
		},
		{
			name:    "inverted_columns_still_blocks",
			csv:     strings.ReplaceAll(slowTimingCSV, ",direct,,routing_disabled,,,", ",routing_disabled,,direct,,,"),
			args:    []string{"-base-col=direct", "-cand-col=routing_disabled", "-min-samples=6", "-min-benchmarks=3"},
			wantErr: `column mismatch: got base="routing_disabled" cand="direct", want base="direct" cand="routing_disabled"`,
		},
		{
			name: "missing_signal_masked_by_extra_row_still_blocks",
			csv: `goos: linux
goarch: amd64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces/batch=10-24,1.000e-05,0%,1.050e-05,0%,+5.00%,p=0.002 n=6
SingleDestinationRoutingDisabled/signal=traces/batch=20-24,1.500e-05,0%,1.505e-05,0%,+0.33%,p=0.004 n=6
SingleDestinationRoutingDisabled/signal=logs-24,2.000e-05,0%,2.010e-05,0%,~,p=0.310 n=6

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces/batch=10-24,44,0%,44,0%,~,p=1.000 n=6
SingleDestinationRoutingDisabled/signal=traces/batch=20-24,44,0%,44,0%,~,p=1.000 n=6
SingleDestinationRoutingDisabled/signal=logs-24,709,0%,709,0%,~,p=1.000 n=6
`,
			args:    []string{"-min-samples=6", "-min-benchmarks=3", "-require-signals=traces,logs,metrics"},
			wantErr: `missing required signal "metrics"`,
		},
		{
			name: "mismatched_identities_with_equal_row_counts_still_blocks",
			csv: `goos: linux
goarch: amd64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.050e-05,0%,+5.00%,p=0.002 n=6
SingleDestinationRoutingDisabled/signal=logs-24,2.000e-05,0%,2.010e-05,0%,~,p=0.310 n=6

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
SingleDestinationRoutingDisabled/signal=metrics-24,965,0%,965,0%,~,p=1.000 n=6
`,
			args: []string{"-min-samples=6", "-min-benchmarks=2"},
			wantErrs: []string{
				"missing matching allocs/op row",
				"missing matching sec/op row",
			},
		},
		{
			name: "extra_allocs_row_missing_matching_sec_op_still_blocks",
			csv: `goos: linux
goarch: amd64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.050e-05,0%,+5.00%,p=0.002 n=6

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
SingleDestinationRoutingDisabled/signal=metrics-24,965,0%,965,0%,~,p=1.000 n=6
`,
			args:    []string{"-min-samples=6", "-min-benchmarks=1"},
			wantErr: "missing matching sec/op row",
		},
		{
			name: "duplicate_benchmark_identity_still_blocks",
			csv: `goos: linux
goarch: amd64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.050e-05,0%,+5.00%,p=0.002 n=6
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.050e-05,0%,+5.00%,p=0.002 n=6

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`,
			args:    []string{"-min-samples=6", "-min-benchmarks=1"},
			wantErr: "duplicate sec/op row",
		},
		{
			name: "duplicate_allocs_benchmark_identity_still_blocks",
			csv: `goos: linux
goarch: amd64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.050e-05,0%,+5.00%,p=0.002 n=6

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`,
			args:    []string{"-min-samples=6", "-min-benchmarks=1"},
			wantErr: "duplicate allocs/op row",
		},
		{
			name: "missing_candidate_column_value_still_blocks",
			csv: strings.Replace(
				slowTimingCSV,
				"SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.050e-05,0%,+5.00%,p=0.002 n=6",
				"SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,,,?,",
				1,
			),
			args:    []string{"-min-samples=6", "-min-benchmarks=3", "-require-signals=traces,logs,metrics"},
			wantErr: "missing or invalid candidate value",
		},
		{
			name: "missing_allocs_table_still_blocks",
			csv: `goos: linux
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.050e-05,0%,+5.00%,p=0.002 n=6
`,
			args:    []string{"-min-samples=6", "-min-benchmarks=1"},
			wantErr: "evaluated 0 allocs/op benchmarks, want >= 1",
		},
	}

	for _, tc := range blockingCases {
		t.Run(tc.name, func(t *testing.T) {
			require.True(t, tc.wantErr != "" || len(tc.wantErrs) > 0, "test case %s must set wantErr or wantErrs", tc.name)
			for i, want := range tc.wantErrs {
				require.NotEmpty(t, want, "test case %s has empty wantErrs[%d]", tc.name, i)
			}
			args := append([]string{"-timing-warn-only=true"}, tc.args...)
			code, _, stderr := runGate(t, tc.csv, args...)
			assert.Equal(t, exitFail, code, "expected exitFail for %s; stderr=%s", tc.name, stderr)
			if tc.wantErr != "" {
				assert.Contains(t, stderr, tc.wantErr)
			}
			for _, want := range tc.wantErrs {
				assert.Contains(t, stderr, want)
			}
		})
	}
}

func TestBenchgateFlagErrors(t *testing.T) {
	cases := []struct {
		args    []string
		wantErr string
	}{
		{nil, "-input is required"},
		{[]string{"-input=x", "-max-ns-pct=0"}, "-max-ns-pct must be a finite number > 0"},
		{[]string{"-input=x", "-max-extra-allocs=-1"}, "-max-extra-allocs must be a finite number >= 0"},
		{[]string{"-input=x", "-min-benchmarks=0"}, "-min-benchmarks must be >= 1"},
		{[]string{"-input=x", "-min-samples=0"}, "-min-samples must be >= 1"},
		{[]string{"-input=x", "-base-col="}, "-base-col is required"},
		{[]string{"-input=x", "-cand-col="}, "-cand-col is required"},
		{[]string{"-input=x", "-base-col=same", "-cand-col=same"}, "-base-col and -cand-col must differ"},
		{[]string{"-input=x", "-require-signals=traces,,logs"}, "-require-signals contains an empty entry"},
		{[]string{"-input=x", "-require-signals=traces,logs,traces"}, "duplicate signal"},
	}
	for _, tc := range cases {
		require.NotEmpty(t, tc.wantErr, "args=%v must set wantErr", tc.args)
		var stdout, stderr bytes.Buffer
		assert.Equal(t, exitErr, run(tc.args, &stdout, &stderr), "args=%v", tc.args)
		assert.Contains(t, stderr.String(), tc.wantErr)
	}
}

type fakeSummaryWriter struct {
	buf      bytes.Buffer
	writeErr error
	closeErr error
	writes   int
	closes   int
}

func (w *fakeSummaryWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.writeErr != nil {
		return 0, w.writeErr
	}
	return w.buf.Write(p)
}

func (w *fakeSummaryWriter) Close() error {
	w.closes++
	return w.closeErr
}

func TestAppendSummaryCloseErrorHandling(t *testing.T) {
	t.Parallel()

	sampleEval := evalResult{
		timingRows: []benchRow{
			{
				name:    "SingleDestinationRoutingDisabled/signal=traces-24",
				unit:    "sec/op",
				baseVal: 1e-5,
				candVal: 1.005e-5,
				vsBase:  "+0.50%",
				pText:   "p=0.004 n=6",
			},
		},
		allocRows: []benchRow{
			{
				name:    "SingleDestinationRoutingDisabled/signal=traces-24",
				unit:    "allocs/op",
				baseVal: 44,
				candVal: 44,
				vsBase:  "~",
				pText:   "p=1.000 n=6",
			},
		},
	}
	sampleOpts := options{
		baseCol:        "direct",
		candCol:        "routing_disabled",
		minSamples:     6,
		maxNsPct:       2.0,
		maxExtraAllocs: 0,
	}

	t.Run("real_temp_file_creates_and_appends", func(t *testing.T) {
		t.Parallel()

		summaryPath := filepath.Join(t.TempDir(), "summary.md")
		require.NoError(t, appendSummary(summaryPath, sampleEval, sampleOpts))
		require.NoError(t, appendSummary(summaryPath, sampleEval, sampleOpts))

		got, err := os.ReadFile(summaryPath)
		require.NoError(t, err)
		text := string(got)
		assert.Equal(t, 2, strings.Count(text, "#### Routing fast-path gate: PASS"))
		assert.Contains(t, text, "SingleDestinationRoutingDisabled/signal=traces-24")
	})

	t.Run("real_open_error_returned", func(t *testing.T) {
		t.Parallel()

		missingPath := filepath.Join(t.TempDir(), "nonexistent", "summary.md")
		err := appendSummary(missingPath, sampleEval, sampleOpts)
		require.Error(t, err)
		assert.ErrorIs(t, err, os.ErrNotExist)
	})

	t.Run("write_and_close_succeed", func(t *testing.T) {
		t.Parallel()

		fw := &fakeSummaryWriter{}
		var openedPath string
		err := appendSummaryWithOpener("summary.md", sampleEval, sampleOpts, func(p string) (io.WriteCloser, error) {
			openedPath = p
			return fw, nil
		})
		require.NoError(t, err)
		assert.Equal(t, "summary.md", openedPath)
		assert.Equal(t, 1, fw.writes)
		assert.Equal(t, 1, fw.closes)
		assert.Contains(t, fw.buf.String(), "#### Routing fast-path gate: PASS")
	})

	t.Run("close_error_returned_after_write_succeeds", func(t *testing.T) {
		t.Parallel()

		closeErr := errors.New("flush failed on close")
		fw := &fakeSummaryWriter{closeErr: closeErr}
		err := appendSummaryWithOpener("summary.md", sampleEval, sampleOpts, func(string) (io.WriteCloser, error) {
			return fw, nil
		})
		require.Error(t, err)
		assert.ErrorIs(t, err, closeErr)
		assert.Equal(t, 1, fw.writes)
		assert.Equal(t, 1, fw.closes)
		assert.Contains(t, fw.buf.String(), "#### Routing fast-path gate: PASS")
	})

	t.Run("write_error_returned_when_close_succeeds", func(t *testing.T) {
		t.Parallel()

		writeErr := errors.New("disk full on write")
		fw := &fakeSummaryWriter{writeErr: writeErr}
		err := appendSummaryWithOpener("summary.md", sampleEval, sampleOpts, func(string) (io.WriteCloser, error) {
			return fw, nil
		})
		require.Error(t, err)
		assert.ErrorIs(t, err, writeErr)
		assert.Equal(t, 1, fw.writes)
		assert.Equal(t, 1, fw.closes)
	})

	t.Run("primary_write_error_takes_precedence_over_close_error", func(t *testing.T) {
		t.Parallel()

		writeErr := errors.New("disk full on write")
		closeErr := errors.New("delayed flush failure on close")
		fw := &fakeSummaryWriter{writeErr: writeErr, closeErr: closeErr}
		err := appendSummaryWithOpener("summary.md", sampleEval, sampleOpts, func(string) (io.WriteCloser, error) {
			return fw, nil
		})
		require.Error(t, err)
		assert.ErrorIs(t, err, writeErr)
		assert.NotErrorIs(t, err, closeErr)
		assert.Equal(t, 1, fw.writes)
		assert.Equal(t, 1, fw.closes)
	})
}

func TestBenchgateSummaryWriteFailureExitsErr(t *testing.T) {
	t.Parallel()

	const passingCSV = `goos: linux
goarch: amd64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
geomean,1.000e-05,,1.005e-05,,+0.50%,

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
geomean,44,,44,,+0.00%,
`

	failingCSV := strings.Replace(passingCSV, "+0.50%", "+5.00%", 1)
	require.NotEqual(t, passingCSV, failingCSV, "failingCSV fixture must differ from passingCSV")

	cases := []struct {
		name             string
		csv              string
		wantBaselineCode int
	}{
		{name: "passing_gate", csv: passingCSV, wantBaselineCode: 0},
		{name: "failing_gate", csv: failingCSV, wantBaselineCode: 1},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			// Confirm the fixture actually produces the expected pass/fail gate
			// outcome before injecting a summary write failure.
			baseCode, baseStdout, baseStderr := runGate(
				t,
				tc.csv,
				"-min-samples=6",
				"-max-ns-pct=2.0",
				"-max-extra-allocs=0",
				"-min-benchmarks=1",
			)
			require.Equal(t, tc.wantBaselineCode, baseCode, "stdout=%s stderr=%s", baseStdout, baseStderr)
			if tc.wantBaselineCode == 0 {
				require.Contains(t, baseStdout, "benchgate: PASS:")
			} else {
				require.Contains(t, baseStderr, "benchgate: FAIL:")
			}

			missingSummary := filepath.Join(t.TempDir(), "nonexistent", "summary.md")
			code, stdout, stderr := runGate(
				t,
				tc.csv,
				"-min-samples=6",
				"-max-ns-pct=2.0",
				"-max-extra-allocs=0",
				"-min-benchmarks=1",
				"-summary="+missingSummary,
			)
			assert.Equal(t, 2, code, "stderr=%s", stderr)
			assert.Contains(t, stderr, "benchgate: writing summary:")
			assert.Contains(t, stdout, "limits:")
			assert.NotContains(t, stdout, "benchgate: PASS:")
			assert.NotContains(t, stderr, "benchgate: FAIL:")
		})
	}
}

func TestBenchgateBoundedRegularFileReads(t *testing.T) {
	t.Parallel()

	assert.Equal(t, int64(32<<20), maxBenchstatCSVBytes)

	t.Run("run_rejects_directory_input", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		var stdout, stderr bytes.Buffer
		code := run([]string{"-input=" + dir}, &stdout, &stderr)
		assert.Equal(t, exitErr, code)
		assert.Empty(t, stdout.String())
		assert.Contains(t, stderr.String(), "benchgate: reading "+dir+": path is a directory")
	})

	t.Run("run_rejects_oversized_input_file", func(t *testing.T) {
		t.Parallel()
		bigPath := filepath.Join(t.TempDir(), "oversized.csv")
		f, err := os.Create(bigPath)
		require.NoError(t, err)
		require.NoError(t, f.Truncate(maxBenchstatCSVBytes+1))
		require.NoError(t, f.Close())

		var stdout, stderr bytes.Buffer
		code := run([]string{"-input=" + bigPath}, &stdout, &stderr)
		assert.Equal(t, exitErr, code)
		assert.Empty(t, stdout.String())
		assert.Contains(t, stderr.String(), "benchgate: reading "+bigPath+":")
		assert.Contains(t, stderr.String(), "exceeds maximum size")
	})

	t.Run("helper_accepts_exact_limit_and_rejects_limit_plus_one", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		exactPath := filepath.Join(dir, "exact.csv")
		payload := bytes.Repeat([]byte("a"), 64)
		require.NoError(t, os.WriteFile(exactPath, payload, 0o600))

		got, err := readBoundedRegularFile(exactPath, 64)
		require.NoError(t, err)
		assert.Equal(t, payload, got)

		overPath := filepath.Join(dir, "over.csv")
		require.NoError(t, os.WriteFile(overPath, append(payload, 'b'), 0o600))
		openCalls := 0
		_, err = readBoundedRegularFileWithHooks(overPath, 64, func(name string) (*os.File, error) {
			openCalls++
			return os.Open(name)
		}, nil)
		require.Error(t, err)
		assert.Zero(t, openCalls, "oversized file must be rejected before open")
		assert.Contains(t, err.Error(), "file size 65 exceeds maximum size of 64 bytes")
	})

	t.Run("helper_rejects_invalid_limit", func(t *testing.T) {
		t.Parallel()
		p := writeTempCSV(t, "ok")
		for _, limit := range []int64{0, -1, math.MaxInt64} {
			_, err := readBoundedRegularFile(p, limit)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "invalid maximum file size")
		}
	})

	t.Run("helper_rejects_file_replaced_between_stat_and_open", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		p := filepath.Join(dir, "swap.csv")
		require.NoError(t, os.WriteFile(p, []byte("initial"), 0o600))

		_, err := readBoundedRegularFileWithHooks(p, 64, func(name string) (*os.File, error) {
			repl := filepath.Join(dir, "replacement.csv")
			if werr := os.WriteFile(repl, []byte("replaced"), 0o600); werr != nil {
				return nil, werr
			}
			if rerr := os.Rename(repl, name); rerr != nil {
				return nil, rerr
			}
			return os.Open(name)
		}, nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "file changed or is not a regular file")
	})

	t.Run("helper_primes_lazy_sameFile_identity_before_open", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		p := filepath.Join(dir, "lazy-swap.csv")
		require.NoError(t, os.WriteFile(p, []byte("initial"), 0o600))

		var captured os.FileInfo
		lazySameFile := func(a, b os.FileInfo) bool {
			if captured == nil {
				st, serr := os.Stat(p)
				if serr != nil {
					return false
				}
				captured = st
			}
			if a == b {
				return os.SameFile(captured, captured)
			}
			return os.SameFile(captured, b)
		}

		_, err := readBoundedRegularFileWithHooks(p, 64, func(name string) (*os.File, error) {
			repl := filepath.Join(dir, "replacement.csv")
			if werr := os.WriteFile(repl, []byte("replaced"), 0o600); werr != nil {
				return nil, werr
			}
			if rerr := os.Rename(repl, name); rerr != nil {
				return nil, rerr
			}
			return os.Open(name)
		}, lazySameFile)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "file changed or is not a regular file")
	})

	t.Run("helper_rejects_same_inode_growth_between_stat_and_open", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		p := filepath.Join(dir, "grow.csv")
		require.NoError(t, os.WriteFile(p, []byte("small"), 0o600))

		_, err := readBoundedRegularFileWithHooks(p, 16, func(name string) (*os.File, error) {
			af, oerr := os.OpenFile(name, os.O_WRONLY|os.O_APPEND, 0o600)
			if oerr != nil {
				return nil, oerr
			}
			_, werr := af.Write(bytes.Repeat([]byte("x"), 32))
			cerr := af.Close()
			if werr != nil {
				return nil, werr
			}
			if cerr != nil {
				return nil, cerr
			}
			return os.Open(name)
		}, nil)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "file size 37 exceeds maximum size of 16 bytes")
	})

	t.Run("helper_rejects_same_inode_growth_after_fstat", func(t *testing.T) {
		t.Parallel()
		p := filepath.Join(t.TempDir(), "late-grow.csv")
		require.NoError(t, os.WriteFile(p, []byte("small"), 0o600))

		calls := 0
		got, err := readBoundedRegularFileWithHooks(p, 16, nil, func(a, b os.FileInfo) bool {
			calls++
			if calls == 2 { // After f.Stat observed size 5, before io.ReadAll.
				af, oerr := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0o600)
				if !assert.NoError(t, oerr) {
					return false
				}
				_, werr := af.Write(bytes.Repeat([]byte("x"), 32))
				assert.NoError(t, werr)
				assert.NoError(t, af.Close())
			}
			return os.SameFile(a, b)
		})
		require.Error(t, err)
		assert.Nil(t, got)
		assert.Contains(t, err.Error(), "content exceeds maximum size of 16 bytes")
	})

	t.Run("helper_rejects_non_regular_opened_descriptor", func(t *testing.T) {
		t.Parallel()
		p := filepath.Join(t.TempDir(), "pipe-swap.csv")
		require.NoError(t, os.WriteFile(p, []byte("small"), 0o600))

		pr, pw, err := os.Pipe()
		require.NoError(t, err)
		// Close write end up front so a broken guard returns EOF immediately
		// rather than blocking on io.ReadAll.
		require.NoError(t, pw.Close())
		t.Cleanup(func() { _ = pr.Close() })

		got, err := readBoundedRegularFileWithHooks(
			p,
			16,
			func(string) (*os.File, error) { return pr, nil },
			func(os.FileInfo, os.FileInfo) bool { return true },
		)
		require.Error(t, err)
		assert.Nil(t, got)
		assert.Contains(t, err.Error(), "file changed or is not a regular file")
	})

	t.Run("helper_stops_before_open_when_identity_lookup_fails", func(t *testing.T) {
		t.Parallel()
		p := filepath.Join(t.TempDir(), "no-id.csv")
		require.NoError(t, os.WriteFile(p, []byte("small"), 0o600))

		opened := false
		_, err := readBoundedRegularFileWithHooks(p, 16, func(name string) (*os.File, error) {
			opened = true
			return os.Open(name)
		}, func(a, b os.FileInfo) bool { return a != b })
		require.Error(t, err)
		assert.Contains(t, err.Error(), "file changed or is not a regular file")
		assert.False(t, opened)
	})
}
