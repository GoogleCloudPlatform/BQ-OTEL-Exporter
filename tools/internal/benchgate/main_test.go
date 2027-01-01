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

	t.Run("run_missing_input_does_not_duplicate_path", func(t *testing.T) {
		t.Parallel()
		absent := filepath.Join(t.TempDir(), "absent.csv")
		var stdout, stderr bytes.Buffer
		code := run([]string{"-input=" + absent}, &stdout, &stderr)
		assert.Equal(t, exitErr, code)
		assert.Empty(t, stdout.String())
		assert.Contains(t, stderr.String(), "benchgate: ")
		assert.NotContains(t, stderr.String(), "benchgate: reading ")
		assert.NotContains(t, stderr.String(), "benchgate: "+absent+":")
		assert.Equal(t, 1, strings.Count(stderr.String(), absent), "stderr=%s", stderr.String())
	})

	t.Run("help_documents_regular_file_and_stdin_rejection", func(t *testing.T) {
		t.Parallel()
		var stdout, stderr bytes.Buffer
		code := run([]string{"-h"}, &stdout, &stderr)
		assert.Equal(t, exitOK, code)
		assert.Empty(t, stderr.String())
		assert.Contains(t, stdout.String(), "usage: benchgate")
		assert.Contains(t, stdout.String(), "/dev/stdin")
		assert.Contains(t, stdout.String(), "pipes, and FIFOs")
	})
}

func TestBenchgateStrictCSVParserRejectsMalformedTables(t *testing.T) {
	t.Parallel()

	const validPrefix = `goos: linux
goarch: amd64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`

	cases := []struct {
		name    string
		csv     string
		wantErr string
	}{
		{
			name: "unrecognized_unit_header_after_valid_tables",
			csv: validPrefix + `
,direct,,routing_disabled,,,
,sec/op,+-CI,sec/op,+-CI,vs base,P
SingleDestinationRoutingDisabled/signal=logs-24,1.000e-05,0%,6.000e-05,0%,+500.00%,p=0.002 n=6
`,
			wantErr: "unrecognized benchstat unit header",
		},
		{
			name: "unrecognized_vs_base_column_in_unit_header",
			csv: validPrefix + `
,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,delta,P
SingleDestinationRoutingDisabled/signal=logs-24,10,0%,60,0%,+500.00%,p=0.002 n=6
`,
			wantErr: "unrecognized benchstat unit header",
		},
		{
			name: "non_empty_rec4_on_column_header",
			csv: `goos: linux
goarch: amd64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,GARBAGE,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`,
			wantErr: "unexpected or malformed benchstat CSV header",
		},
		{
			name: "non_empty_rec2_on_column_header",
			csv: `goos: linux
,direct,GARBAGE,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
`,
			wantErr: "unexpected or malformed benchstat CSV header",
		},
		{
			name: "non_empty_rec5_on_column_header",
			csv: `goos: linux
,direct,,routing_disabled,,GARBAGE,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
`,
			wantErr: "unexpected or malformed benchstat CSV header",
		},
		{
			name: "non_empty_rec6_on_column_header",
			csv: `goos: linux
,direct,,routing_disabled,,,GARBAGE
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
`,
			wantErr: "unexpected or malformed benchstat CSV header",
		},
		{
			name: "mismatched_unit_headers_base_vs_cand",
			csv: `goos: linux
,direct,,routing_disabled,,,
,sec/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
`,
			wantErr: "mismatched CSV unit headers",
		},
		{
			name: "empty_unit_headers_in_both_columns",
			csv: `goos: linux
,direct,,routing_disabled,,,
,,CI,,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
`,
			wantErr: "mismatched CSV unit headers",
		},
		{
			name: "non_7_column_multiway_3col_comparison_table",
			csv: validPrefix + `
,direct,,routing_disabled,,third,,,,
,sec/op,CI,sec/op,CI,vs base,P,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=logs-24,1.000e-05,0%,6.000e-05,0%,+500.00%,p=0.002 n=6,1.000e-05,0%,~,p=1.000 n=6
`,
			wantErr: "unexpected or malformed benchstat CSV header",
		},
		{
			name: "non_7_column_single_comparison_table",
			csv: `goos: linux
,direct,
,sec/op,CI
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%
`,
			wantErr: "unexpected or malformed benchstat CSV header",
		},
		{
			name: "dangling_column_header_before_blank_line",
			csv: `goos: linux
,direct,,routing_disabled,,,

` + validPrefix,
			wantErr: "column header not followed by benchstat unit header",
		},
		{
			name: "dangling_column_header_separated_from_unit_header_by_blank_line",
			csv: `goos: linux
,direct,,routing_disabled,,,

,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
`,
			wantErr: "column header not followed by benchstat unit header",
		},
		{
			name: "dangling_column_header_before_metadata",
			csv: `,direct,,routing_disabled,,,
` + validPrefix,
			wantErr: "column header not followed by benchstat unit header",
		},
		{
			name: "dangling_column_header_at_eof",
			csv: validPrefix + `
,direct,,routing_disabled,,,
`,
			wantErr: "column header not followed by benchstat unit header",
		},
		{
			name: "unit_header_without_preceding_column_header",
			csv: `goos: linux
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
`,
			wantErr: "unexpected or malformed benchstat CSV header",
		},
		{
			name: "unheaded_data_row_without_headers",
			csv: `goos: linux
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
`,
			wantErr: "unexpected or malformed benchstat CSV header",
		},
		{
			name: "unheaded_data_row_after_blank_line_following_valid_table",
			csv: validPrefix + `
SingleDestinationRoutingDisabled/signal=logs-24,44,0%,44,0%,~,p=1.000 n=6
`,
			wantErr: "unexpected or malformed benchstat CSV header",
		},
		{
			name: "malformed_header_between_back_to_back_tables",
			csv: `goos: linux
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
,direct,,routing_disabled,EXTRA,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`,
			wantErr: "unexpected or malformed benchstat CSV",
		},
		{
			name: "truncated_data_row_inside_table",
			csv: `goos: linux
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%
`,
			wantErr: "expected 7 CSV columns",
		},
		{
			name: "truncated_geomean_row_inside_table",
			csv: `goos: linux
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
geomean,1.000e-05,,1.005e-05
`,
			wantErr: "expected 7 CSV columns",
		},
		{
			name: "non_empty_rec0_on_column_header",
			csv: `goos: linux
BENCH,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
`,
			wantErr: "unexpected or malformed benchstat CSV header",
		},
		{
			name: "whitespace_rec0_on_column_header",
			csv: "goos: linux\n" +
				" ,direct,,routing_disabled,,,\n" +
				",sec/op,CI,sec/op,CI,vs base,P\n" +
				"SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6\n",
			wantErr: "unexpected or malformed benchstat CSV header",
		},
		{
			name: "whitespace_rec0_on_back_to_back_column_header",
			csv: "goos: linux\n" +
				",direct,,routing_disabled,,,\n" +
				",sec/op,CI,sec/op,CI,vs base,P\n" +
				"SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6\n" +
				" ,direct,,routing_disabled,,,\n" +
				",allocs/op,CI,allocs/op,CI,vs base,P\n" +
				"SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6\n",
			wantErr: "unexpected or malformed benchstat CSV header",
		},
		{
			name: "empty_rec1_on_column_header",
			csv: `goos: linux
,,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
`,
			wantErr: "unexpected or malformed benchstat CSV header",
		},
		{
			name: "whitespace_rec1_on_column_header",
			csv: "goos: linux\n" +
				",  ,,routing_disabled,,,\n" +
				",sec/op,CI,sec/op,CI,vs base,P\n" +
				"SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6\n",
			wantErr: "unexpected or malformed benchstat CSV header",
		},
		{
			name: "empty_rec3_on_column_header",
			csv: `goos: linux
,direct,,,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
`,
			wantErr: "unexpected or malformed benchstat CSV header",
		},
		{
			name: "whitespace_rec3_on_column_header",
			csv: "goos: linux\n" +
				",direct,,  ,,,\n" +
				",sec/op,CI,sec/op,CI,vs base,P\n" +
				"SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6\n",
			wantErr: "unexpected or malformed benchstat CSV header",
		},
		{
			name: "non_empty_rec0_on_unit_header",
			csv: `goos: linux
,direct,,routing_disabled,,,
name,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
`,
			wantErr: "unrecognized benchstat unit header",
		},
		{
			name: "whitespace_rec0_on_unit_header",
			csv: "goos: linux\n" +
				",direct,,routing_disabled,,,\n" +
				" ,sec/op,CI,sec/op,CI,vs base,P\n" +
				"SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6\n",
			wantErr: "unrecognized benchstat unit header",
		},
		{
			name: "bad_rec2_only_on_unit_header",
			csv: `goos: linux
,direct,,routing_disabled,,,
,sec/op,+-CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
`,
			wantErr: "unrecognized benchstat unit header",
		},
		{
			name: "bad_rec4_only_on_unit_header",
			csv: `goos: linux
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,+-CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
`,
			wantErr: "unrecognized benchstat unit header",
		},
		{
			name: "bad_rec6_on_unit_header",
			csv: `goos: linux
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,p-value
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
`,
			wantErr: "unrecognized benchstat unit header",
		},
		{
			name: "non_7_column_unit_header",
			csv: `goos: linux
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
`,
			wantErr: "unrecognized benchstat unit header",
		},
		{
			name: "whitespace_only_unit_headers",
			csv: "goos: linux\n" +
				",direct,,routing_disabled,,,\n" +
				",  ,CI,  ,CI,vs base,P\n" +
				"SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6\n",
			wantErr: "mismatched CSV unit headers",
		},
		{
			name: "dangling_column_header_before_whitespace_only_separator",
			csv: "goos: linux\n" +
				",direct,,routing_disabled,,,\n" +
				"   \n" +
				validPrefix,
			wantErr: "column header not followed by benchstat unit header",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rows, err := parseBenchstatCSV(strings.NewReader(tc.csv))
			require.Error(t, err, "expected parse error for %s, got rows=%+v", tc.name, rows)
			assert.Contains(t, err.Error(), tc.wantErr)

			for _, warnOnly := range []bool{false, true} {
				args := []string{"-min-samples=6", "-min-benchmarks=1"}
				if warnOnly {
					args = append(args, "-timing-warn-only=true")
				}
				code, _, stderr := runGate(t, tc.csv, args...)
				assert.Equal(t, exitErr, code, "warnOnly=%v stderr=%s", warnOnly, stderr)
				assert.Contains(t, stderr, tc.wantErr)
			}
		})
	}
}

func TestBenchgateMetadataPackageReset(t *testing.T) {
	t.Parallel()

	t.Run("new_metadata_block_without_pkg_clears_stale_pkg", func(t *testing.T) {
		t.Parallel()
		const csvContent = `goos: linux
goarch: amd64
pkg: example.com/pkgA
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6

goos: linux
goarch: amd64
,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`
		rows, err := parseBenchstatCSV(strings.NewReader(csvContent))
		require.NoError(t, err)
		require.Len(t, rows, 2)
		assert.Equal(t, "example.com/pkgA", rows[0].pkg)
		assert.Empty(t, rows[1].pkg)

		code, _, stderr := runGate(t, csvContent, "-min-samples=6", "-min-benchmarks=1")
		assert.Equal(t, exitFail, code, "stderr=%s", stderr)
		assert.Contains(t, stderr, "missing matching allocs/op row")
		assert.Contains(t, stderr, "missing matching sec/op row")
	})

	t.Run("new_metadata_block_without_blank_line_clears_stale_pkg", func(t *testing.T) {
		t.Parallel()
		const csvContent = `goos: linux
pkg: example.com/pkgA
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
goos: linux
,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`
		rows, err := parseBenchstatCSV(strings.NewReader(csvContent))
		require.NoError(t, err)
		require.Len(t, rows, 2)
		assert.Equal(t, "example.com/pkgA", rows[0].pkg)
		assert.Empty(t, rows[1].pkg)
	})

	t.Run("metadata_blocks_separated_by_blank_line_without_table_clears_stale_pkg", func(t *testing.T) {
		t.Parallel()
		const csvContent = `goos: linux
pkg: example.com/pkgA

goos: linux
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
`
		rows, err := parseBenchstatCSV(strings.NewReader(csvContent))
		require.NoError(t, err)
		require.Len(t, rows, 1)
		assert.Empty(t, rows[0].pkg)
	})

	t.Run("same_metadata_block_preserves_pkg_across_cpu_and_multi_unit_tables", func(t *testing.T) {
		t.Parallel()
		const csvContent = `goos: linux
goarch: amd64
pkg: example.com/pkgA
cpu: TestCPU
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
geomean,1.000e-05,,1.005e-05,,+0.50%,

,direct,,routing_disabled,,,
,B/op,CI,B/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,0,0%,0,0%,~,p=1.000 n=6
geomean,,,0,,?,

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,0,0%,0,0%,~,p=1.000 n=6
geomean,,,0,,?,
`
		rows, err := parseBenchstatCSV(strings.NewReader(csvContent))
		require.NoError(t, err)
		require.Len(t, rows, 3)
		for _, r := range rows {
			assert.Equal(t, "example.com/pkgA", r.pkg)
		}

		code, stdout, stderr := runGate(t, csvContent, "-min-samples=6", "-min-benchmarks=1")
		assert.Equal(t, exitOK, code, "stderr=%s", stderr)
		assert.Contains(t, stdout, "benchgate: PASS:")
		assert.Empty(t, stderr)
	})

	t.Run("distinct_packages_in_separate_metadata_blocks_pair_independently", func(t *testing.T) {
		t.Parallel()
		const csvContent = `goos: linux
goarch: amd64
pkg: example.com/pkgA
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6

goos: linux
goarch: amd64
pkg: example.com/pkgB
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,2.000e-05,0%,2.010e-05,0%,~,p=0.310 n=6

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,88,0%,88,0%,~,p=1.000 n=6
`
		code, stdout, stderr := runGate(t, csvContent, "-min-samples=6", "-min-benchmarks=2")
		assert.Equal(t, exitOK, code, "stderr=%s", stderr)
		assert.Contains(t, stdout, "benchgate: PASS: 2 timing rows")
		assert.Empty(t, stderr)
	})
}

func TestBenchgateRejectsNegativeZeroAndNonFiniteMedians(t *testing.T) {
	t.Parallel()

	const baseCSV = `goos: linux
goarch: amd64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6

,direct,,routing_disabled,,,
,B/op,CI,B/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,128,0%,128,0%,~,p=1.000 n=6

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`

	cases := []struct {
		name    string
		csv     string
		wantErr string
	}{
		{
			name:    "negative_sec_op_base",
			csv:     strings.Replace(baseCSV, "1.000e-05,0%,1.005e-05", "-1.000e-05,0%,1.005e-05", 1),
			wantErr: "non-positive sec/op base median",
		},
		{
			name:    "negative_sec_op_cand",
			csv:     strings.Replace(baseCSV, "1.000e-05,0%,1.005e-05", "1.000e-05,0%,-5.000e-05", 1),
			wantErr: "non-positive sec/op candidate median",
		},
		{
			name:    "zero_sec_op_base",
			csv:     strings.Replace(baseCSV, "1.000e-05,0%,1.005e-05", "0,0%,1.005e-05", 1),
			wantErr: "non-positive sec/op base median",
		},
		{
			name:    "zero_sec_op_cand",
			csv:     strings.Replace(baseCSV, "1.000e-05,0%,1.005e-05", "1.000e-05,0%,0.0", 1),
			wantErr: "non-positive sec/op candidate median",
		},
		{
			name:    "negative_allocs_op_base",
			csv:     strings.Replace(baseCSV, "44,0%,44", "-1,0%,44", 1),
			wantErr: "negative allocs/op base median",
		},
		{
			name:    "negative_allocs_op_cand",
			csv:     strings.Replace(baseCSV, "44,0%,44", "44,0%,-5", 1),
			wantErr: "negative allocs/op candidate median",
		},
		{
			name:    "negative_zero_allocs_op_cand",
			csv:     strings.Replace(baseCSV, "44,0%,44", "44,0%,-0", 1),
			wantErr: "negative allocs/op candidate median",
		},
		{
			name:    "negative_bytes_op_cand",
			csv:     strings.Replace(baseCSV, "128,0%,128", "128,0%,-16", 1),
			wantErr: "negative B/op candidate median",
		},
		{
			name:    "nan_sec_op_cand",
			csv:     strings.Replace(baseCSV, "1.000e-05,0%,1.005e-05", "1.000e-05,0%,NaN", 1),
			wantErr: "non-finite sec/op candidate median",
		},
		{
			name:    "pos_inf_sec_op_base",
			csv:     strings.Replace(baseCSV, "1.000e-05,0%,1.005e-05", "+Inf,0%,1.005e-05", 1),
			wantErr: "non-finite sec/op base median",
		},
		{
			name:    "neg_inf_allocs_op_cand",
			csv:     strings.Replace(baseCSV, "44,0%,44", "44,0%,-Inf", 1),
			wantErr: "non-finite allocs/op candidate median",
		},
		{
			name:    "negative_cand_even_when_base_missing",
			csv:     strings.Replace(baseCSV, "44,0%,44", ",0%,-5", 1),
			wantErr: "negative allocs/op candidate median",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rows, err := parseBenchstatCSV(strings.NewReader(tc.csv))
			require.Error(t, err, "expected parse error for %s, got rows=%+v", tc.name, rows)
			assert.Contains(t, err.Error(), tc.wantErr)

			for _, warnOnly := range []bool{false, true} {
				args := []string{"-min-samples=6", "-min-benchmarks=1"}
				if warnOnly {
					args = append(args, "-timing-warn-only=true")
				}
				code, _, stderr := runGate(t, tc.csv, args...)
				assert.Equal(t, exitErr, code, "warnOnly=%v stderr=%s", warnOnly, stderr)
				assert.Contains(t, stderr, tc.wantErr)
			}
		})
	}

	t.Run("evaluateRows_defense_in_depth_on_direct_rows", func(t *testing.T) {
		t.Parallel()

		opts := options{
			baseCol:        "direct",
			candCol:        "routing_disabled",
			minSamples:     6,
			maxNsPct:       2.0,
			timingWarnOnly: true,
			maxExtraAllocs: 0,
			minBenchmarks:  1,
		}
		validTiming := benchRow{
			name:    "SingleDestinationRoutingDisabled/signal=traces-24",
			unit:    "sec/op",
			baseCol: "direct",
			candCol: "routing_disabled",
			baseVal: 1e-5,
			candVal: 1e-5,
			vsBase:  "~",
			pText:   "p=1.000 n=6",
		}
		validAlloc := benchRow{
			name:    "SingleDestinationRoutingDisabled/signal=traces-24",
			unit:    "allocs/op",
			baseCol: "direct",
			candCol: "routing_disabled",
			baseVal: 10,
			candVal: 10,
			vsBase:  "~",
			pText:   "p=1.000 n=6",
		}

		badCases := []struct {
			name    string
			rows    []benchRow
			wantErr string
		}{
			{
				name: "timing_negative_cand",
				rows: []benchRow{
					func() benchRow { r := validTiming; r.candVal = -1e-5; return r }(),
					validAlloc,
				},
				wantErr: "non-positive or non-finite sec/op candidate median",
			},
			{
				name: "timing_zero_base",
				rows: []benchRow{
					func() benchRow { r := validTiming; r.baseVal = 0; return r }(),
					validAlloc,
				},
				wantErr: "non-positive or non-finite sec/op base median",
			},
			{
				name: "timing_nan_cand",
				rows: []benchRow{
					func() benchRow { r := validTiming; r.candVal = math.NaN(); return r }(),
					validAlloc,
				},
				wantErr: "non-positive or non-finite sec/op candidate median",
			},
			{
				name: "timing_nan_base",
				rows: []benchRow{
					func() benchRow { r := validTiming; r.baseVal = math.NaN(); return r }(),
					validAlloc,
				},
				wantErr: "non-positive or non-finite sec/op base median",
			},
			{
				name: "timing_pos_inf_base",
				rows: []benchRow{
					func() benchRow { r := validTiming; r.baseVal = math.Inf(1); return r }(),
					validAlloc,
				},
				wantErr: "non-positive or non-finite sec/op base median",
			},
			{
				name: "timing_neg_inf_base",
				rows: []benchRow{
					func() benchRow { r := validTiming; r.baseVal = math.Inf(-1); return r }(),
					validAlloc,
				},
				wantErr: "non-positive or non-finite sec/op base median",
			},
			{
				name: "timing_pos_inf_cand",
				rows: []benchRow{
					func() benchRow { r := validTiming; r.candVal = math.Inf(1); return r }(),
					validAlloc,
				},
				wantErr: "non-positive or non-finite sec/op candidate median",
			},
			{
				name: "timing_neg_inf_cand",
				rows: []benchRow{
					func() benchRow { r := validTiming; r.candVal = math.Inf(-1); return r }(),
					validAlloc,
				},
				wantErr: "non-positive or non-finite sec/op candidate median",
			},
			{
				name: "timing_negative_base",
				rows: []benchRow{
					func() benchRow { r := validTiming; r.baseVal = -1e-5; return r }(),
					validAlloc,
				},
				wantErr: "non-positive or non-finite sec/op base median",
			},
			{
				name: "timing_zero_cand",
				rows: []benchRow{
					func() benchRow { r := validTiming; r.candVal = 0; return r }(),
					validAlloc,
				},
				wantErr: "non-positive or non-finite sec/op candidate median",
			},
			{
				name: "timing_neg_zero_base",
				rows: []benchRow{
					func() benchRow { r := validTiming; r.baseVal = math.Copysign(0, -1); return r }(),
					validAlloc,
				},
				wantErr: "non-positive or non-finite sec/op base median",
			},
			{
				name: "timing_neg_zero_cand",
				rows: []benchRow{
					func() benchRow { r := validTiming; r.candVal = math.Copysign(0, -1); return r }(),
					validAlloc,
				},
				wantErr: "non-positive or non-finite sec/op candidate median",
			},
			{
				name: "alloc_negative_cand",
				rows: []benchRow{
					validTiming,
					func() benchRow { r := validAlloc; r.candVal = -1; return r }(),
				},
				wantErr: "negative or non-finite allocs/op candidate median",
			},
			{
				name: "alloc_neg_inf_base",
				rows: []benchRow{
					validTiming,
					func() benchRow { r := validAlloc; r.baseVal = math.Inf(-1); return r }(),
				},
				wantErr: "negative or non-finite allocs/op base median",
			},
			{
				name: "alloc_nan_base",
				rows: []benchRow{
					validTiming,
					func() benchRow { r := validAlloc; r.baseVal = math.NaN(); return r }(),
				},
				wantErr: "negative or non-finite allocs/op base median",
			},
			{
				name: "alloc_nan_cand",
				rows: []benchRow{
					validTiming,
					func() benchRow { r := validAlloc; r.candVal = math.NaN(); return r }(),
				},
				wantErr: "negative or non-finite allocs/op candidate median",
			},
			{
				name: "alloc_pos_inf_base",
				rows: []benchRow{
					validTiming,
					func() benchRow { r := validAlloc; r.baseVal = math.Inf(1); return r }(),
				},
				wantErr: "negative or non-finite allocs/op base median",
			},
			{
				name: "alloc_pos_inf_cand",
				rows: []benchRow{
					validTiming,
					func() benchRow { r := validAlloc; r.candVal = math.Inf(1); return r }(),
				},
				wantErr: "negative or non-finite allocs/op candidate median",
			},
			{
				name: "alloc_neg_zero_base",
				rows: []benchRow{
					validTiming,
					func() benchRow { r := validAlloc; r.baseVal = math.Copysign(0, -1); return r }(),
				},
				wantErr: "negative or non-finite allocs/op base median",
			},
			{
				name: "alloc_neg_zero_cand",
				rows: []benchRow{
					validTiming,
					func() benchRow { r := validAlloc; r.candVal = math.Copysign(0, -1); return r }(),
				},
				wantErr: "negative or non-finite allocs/op candidate median",
			},
		}

		for _, bc := range badCases {
			t.Run(bc.name, func(t *testing.T) {
				t.Parallel()
				eval := evaluateRows(bc.rows, opts)
				require.NotEmpty(t, eval.violations, "expected blocking violation for %s", bc.name)
				var reasons []string
				for _, v := range eval.violations {
					reasons = append(reasons, v.reason)
				}
				assert.Contains(t, strings.Join(reasons, "; "), bc.wantErr)
			})
		}
	})
}

func TestBenchgateRealBenchstatUnpairedRows(t *testing.T) {
	t.Parallel()

	t.Run("non_prefixed_unpaired_3col_and_5col_rows_pass_with_require_prefix", func(t *testing.T) {
		t.Parallel()

		const csvContent = `goos: linux
goarch: amd64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
cpu: TestCPU
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
BaseOnly-8,5.000000000000001e-07,∞
CandOnly-8,,,6.000000000000001e-07,∞
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
geomean,7.071e-06,,7.765e-06,,+0.50%,

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
BaseOnly-8,2,∞
CandOnly-8,,,3,∞
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
geomean,9.381,,11.49,,+0.00%,
`
		summaryPath := filepath.Join(t.TempDir(), "summary.md")
		code, stdout, stderr := runGate(
			t,
			csvContent,
			"-min-samples=6",
			"-min-benchmarks=1",
			"-require-prefix=SingleDestinationRoutingDisabled",
			"-summary="+summaryPath,
		)
		assert.Equal(t, exitOK, code, "stdout=%s stderr=%s", stdout, stderr)
		assert.Contains(t, stdout, "benchgate: PASS: 1 timing rows")
		assert.Empty(t, stderr)

		summaryBytes, err := os.ReadFile(summaryPath)
		require.NoError(t, err)
		assert.Contains(t, string(summaryBytes), "Routing fast-path gate: PASS")
	})

	t.Run("required_unpaired_3col_base_only_row_exits_fail_and_writes_summary", func(t *testing.T) {
		t.Parallel()

		const csvContent = `goos: linux
goarch: amd64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
cpu: TestCPU
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
SingleDestinationRoutingDisabled/signal=logs-24,2.000e-05,∞
geomean,1.414e-05,,1.005e-05,,+0.50%,

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
SingleDestinationRoutingDisabled/signal=logs-24,12,∞
geomean,22.98,,44,,+0.00%,
`
		for _, warnOnly := range []bool{false, true} {
			summaryPath := filepath.Join(t.TempDir(), "summary.md")
			args := []string{
				"-min-samples=6",
				"-min-benchmarks=2",
				"-require-prefix=SingleDestinationRoutingDisabled",
				"-summary=" + summaryPath,
			}
			if warnOnly {
				args = append(args, "-timing-warn-only=true")
			}
			code, stdout, stderr := runGate(t, csvContent, args...)
			assert.Equal(t, exitFail, code, "warnOnly=%v stdout=%s stderr=%s", warnOnly, stdout, stderr)
			assert.Contains(t, stderr, `missing or invalid candidate value ""`)
			assert.Contains(t, stdout, "2e-05")

			summaryBytes, err := os.ReadFile(summaryPath)
			require.NoError(t, err, "warnOnly=%v must write summary on exitFail", warnOnly)
			assert.Contains(t, string(summaryBytes), "Routing fast-path gate: FAIL")
			assert.Contains(t, string(summaryBytes), `missing or invalid candidate value ""`)
		}
	})

	t.Run("required_unpaired_5col_candidate_only_row_exits_fail_and_writes_summary", func(t *testing.T) {
		t.Parallel()

		const csvContent = `goos: linux
goarch: amd64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
cpu: TestCPU
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
SingleDestinationRoutingDisabled/signal=logs-24,,,3.000e-05,∞
geomean,1.000e-05,,1.736e-05,,+0.50%,

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
SingleDestinationRoutingDisabled/signal=logs-24,,,15,∞
geomean,44,,25.69,,+0.00%,
`
		for _, warnOnly := range []bool{false, true} {
			summaryPath := filepath.Join(t.TempDir(), "summary.md")
			args := []string{
				"-min-samples=6",
				"-min-benchmarks=2",
				"-require-prefix=SingleDestinationRoutingDisabled",
				"-summary=" + summaryPath,
			}
			if warnOnly {
				args = append(args, "-timing-warn-only=true")
			}
			code, stdout, stderr := runGate(t, csvContent, args...)
			assert.Equal(t, exitFail, code, "warnOnly=%v stdout=%s stderr=%s", warnOnly, stdout, stderr)
			assert.Contains(t, stderr, `missing or invalid base value ""`)
			assert.Contains(t, stdout, "3e-05")

			summaryBytes, err := os.ReadFile(summaryPath)
			require.NoError(t, err, "warnOnly=%v must write summary on exitFail", warnOnly)
			assert.Contains(t, string(summaryBytes), "Routing fast-path gate: FAIL")
			assert.Contains(t, string(summaryBytes), `missing or invalid base value ""`)
		}
	})

	t.Run("corrupted_non_empty_float_and_malformed_unpaired_rows_exit_err", func(t *testing.T) {
		t.Parallel()

		const validPrefix = `goos: linux
goarch: amd64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`

		cases := []struct {
			name    string
			csv     string
			wantErr string
		}{
			{
				name: "non_numeric_7col_base_median_in_bytes_op",
				csv: validPrefix + `
,direct,,routing_disabled,,,
,B/op,CI,B/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,corrupted,0%,128,0%,~,p=1.000 n=6
`,
				wantErr: "invalid B/op base median",
			},
			{
				name: "non_numeric_7col_cand_median_in_unprefixed_row",
				csv: `goos: linux
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
OtherBench-24,1.000e-05,0%,not-a-float,0%,~,p=1.000 n=6
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`,
				wantErr: "invalid sec/op candidate median",
			},
			{
				name: "non_numeric_3col_base_median",
				csv: validPrefix + `
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
OtherBench-8,not-a-float,∞
`,
				wantErr: "invalid sec/op base median",
			},
			{
				name: "empty_3col_base_median",
				csv: validPrefix + `
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
OtherBench-8,,∞
`,
				wantErr: "invalid sec/op base median",
			},
			{
				name: "negative_3col_base_median",
				csv: validPrefix + `
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
OtherBench-8,-1.0e-05,∞
`,
				wantErr: "non-positive sec/op base median",
			},
			{
				name: "non_numeric_5col_cand_median",
				csv: validPrefix + `
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
OtherBench-8,,,not-a-float,∞
`,
				wantErr: "invalid sec/op candidate median",
			},
			{
				name: "empty_5col_cand_median",
				csv: validPrefix + `
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
OtherBench-8,,,,∞
`,
				wantErr: "invalid sec/op candidate median",
			},
			{
				name: "negative_5col_cand_median",
				csv: validPrefix + `
,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
OtherBench-8,,,-1,∞
`,
				wantErr: "negative allocs/op candidate median",
			},
			{
				name: "five_col_row_with_non_empty_base_ci_rejected",
				csv: validPrefix + `
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
OtherBench-8,,0%,1.000e-05,0%
`,
				wantErr: "expected 7 CSV columns",
			},
			{
				name: "five_col_row_with_non_empty_base_median_and_empty_ci_rejected",
				csv: validPrefix + `
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
OtherBench-8,1.000e-05,,1.005e-05,0%
`,
				wantErr: "expected 7 CSV columns",
			},
			{
				name: "seven_col_row_both_medians_empty_in_excluded_prefix_rejected",
				csv: `goos: linux
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
OtherBench-24,,,,,,
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`,
				wantErr: "missing both sec/op base and candidate medians",
			},
			{
				name: "seven_col_row_both_medians_empty_in_bytes_op_table_rejected",
				csv: validPrefix + `
,direct,,routing_disabled,,,
,B/op,CI,B/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,,0%,,0%,?,
`,
				wantErr: "missing both B/op base and candidate medians",
			},
			{
				name: "three_col_geomean_rejected",
				csv: `goos: linux
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
geomean,1.000e-05,
`,
				wantErr: "expected 7 CSV columns",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				rows, err := parseBenchstatCSV(strings.NewReader(tc.csv))
				require.Error(t, err, "expected parse error for %s, got rows=%+v", tc.name, rows)
				assert.Contains(t, err.Error(), tc.wantErr)

				code, _, stderr := runGate(
					t,
					tc.csv,
					"-min-samples=6",
					"-min-benchmarks=1",
					"-require-prefix=SingleDestinationRoutingDisabled",
				)
				assert.Equal(t, exitErr, code, "stderr=%s", stderr)
				assert.Contains(t, stderr, tc.wantErr)
			})
		}
	})

	t.Run("seven_col_single_side_missing_preserves_exit_fail", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name    string
			csv     string
			wantErr string
		}{
			{
				name: "missing_base_only",
				csv: `goos: linux
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,,0%,1.005e-05,0%,?,

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`,
				wantErr: `missing or invalid base value ""`,
			},
			{
				name: "missing_candidate_only",
				csv: `goos: linux
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,,,?,

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`,
				wantErr: `missing or invalid candidate value ""`,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				rows, err := parseBenchstatCSV(strings.NewReader(tc.csv))
				require.NoError(t, err)
				require.Len(t, rows, 2)
				assert.Contains(t, rows[0].parseErr, tc.wantErr)

				code, _, stderr := runGate(t, tc.csv, "-min-samples=6", "-min-benchmarks=1")
				assert.Equal(t, exitFail, code, "stderr=%s", stderr)
				assert.Contains(t, stderr, tc.wantErr)
			})
		}
	})
}

func TestBenchgateRejectsNonMetadataSingleColumnRecords(t *testing.T) {
	t.Parallel()

	const validPrefix = `goos: linux
goarch: amd64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`

	badCases := []struct {
		name string
		csv  string
	}{
		{
			name: "appended_plain_text_benchstat_with_regressions",
			csv: validPrefix + `
goos: linux
goarch: amd64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
                                                 │   direct    │          routing_disabled          │
                                                 │   sec/op    │    sec/op     vs base              │
SingleDestinationRoutingDisabled/signal=logs-24   10.00µ ± 0%   90.00µ ± 0%  +800.00% (p=0.002 n=6)
geomean                                           10.00µ        90.00µ       +800.00%

                                                 │   direct    │          routing_disabled          │
                                                 │  allocs/op  │  allocs/op   vs base               │
SingleDestinationRoutingDisabled/signal=logs-24   10.00 ± 0%    60.00 ± 0%  +500.00% (p=0.002 n=6)
geomean                                           10.00         60.00       +500.00%
`,
		},
		{
			name: "single_column_truncated_row_inside_table",
			csv: validPrefix + `SingleDestinationRoutingDisabled/signal=logs-24
`,
		},
		{
			name: "metadata_uppercase_initial_key",
			csv:  "Goos: linux\n" + validPrefix,
		},
		{
			name: "metadata_uppercase_mid_key",
			csv:  "goOs: linux\n" + validPrefix,
		},
		{
			name: "metadata_space_in_key",
			csv:  "bad key: linux\n" + validPrefix,
		},
		{
			name: "metadata_missing_space_after_colon",
			csv:  "pkg:example.com/nospace\n" + validPrefix,
		},
		{
			name: "metadata_empty_key",
			csv:  ": linux\n" + validPrefix,
		},
		{
			name: "metadata_digit_initial_key",
			csv:  "123: value\n" + validPrefix,
		},
		{
			name: "metadata_leading_whitespace",
			csv:  "  pkg: example.com/indented\n" + validPrefix,
		},
		{
			name: "metadata_nul_control_rune_in_key",
			csv:  "go\x00os: linux\n" + validPrefix,
		},
		{
			name: "metadata_del_control_rune_in_key",
			csv:  "go\x7fos: linux\n" + validPrefix,
		},
		{
			name: "metadata_nul_control_rune_in_value",
			csv:  "pkg: example.com/\x00pkgA\n" + validPrefix,
		},
		{
			name: "metadata_esc_control_rune_in_value",
			csv:  "pkg: example.com/pkgA\x1b[31m\n" + validPrefix,
		},
		{
			name: "metadata_del_control_rune_in_value",
			csv:  "pkg: example.com/pkgA\x7f\n" + validPrefix,
		},
		{
			name: "metadata_c1_control_rune_in_value",
			csv:  "pkg: example.com/pkgA\u0085\n" + validPrefix,
		},
		{
			name: "metadata_vtab_control_rune_in_value",
			csv:  "pkg: example.com/pkgA\v\n" + validPrefix,
		},
		{
			name: "metadata_formfeed_control_rune_in_value",
			csv:  "pkg: example.com/pkgA\f\n" + validPrefix,
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rows, err := parseBenchstatCSV(strings.NewReader(tc.csv))
			require.Error(t, err, "expected parse error for %s, got rows=%+v", tc.name, rows)
			assert.Contains(t, err.Error(), "unexpected 1-column CSV record")

			for _, warnOnly := range []bool{false, true} {
				args := []string{"-min-samples=6", "-min-benchmarks=1"}
				if warnOnly {
					args = append(args, "-timing-warn-only=true")
				}
				code, _, stderr := runGate(t, tc.csv, args...)
				assert.Equal(t, exitErr, code, "warnOnly=%v stderr=%s", warnOnly, stderr)
				assert.Contains(t, stderr, "unexpected 1-column CSV record")
			}
		})
	}

	t.Run("valid_benchfmt_metadata_lines_accepted", func(t *testing.T) {
		t.Parallel()

		const csvContent = "goos: linux\n" +
			"goarch: amd64\n" +
			"go-version: go1.27.5\n" +
			"pkg:\n" +
			"pkg:\tgithub.com/GoogleCloudPlatform/BQ-OTEL-Exporter\n" +
			"\"cpu: Apple M1 Pro, 10-core\"\n" +
			",direct,,routing_disabled,,,\n" +
			",sec/op,CI,sec/op,CI,vs base,P\n" +
			"SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6\n" +
			"\n" +
			",direct,,routing_disabled,,,\n" +
			",allocs/op,CI,allocs/op,CI,vs base,P\n" +
			"SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6\n"

		rows, err := parseBenchstatCSV(strings.NewReader(csvContent))
		require.NoError(t, err)
		require.Len(t, rows, 2)
		assert.Equal(t, "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter", rows[0].pkg)

		code, stdout, stderr := runGate(t, csvContent, "-min-samples=6", "-min-benchmarks=1")
		assert.Equal(t, exitOK, code, "stdout=%s stderr=%s", stdout, stderr)
		assert.Contains(t, stdout, "benchgate: PASS:")
		assert.Empty(t, stderr)
	})
}

func TestBenchgateRejectsEmptyTablesWithNoDataRows(t *testing.T) {
	t.Parallel()

	const validPrefix = `goos: linux
goarch: amd64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`

	cases := []struct {
		name string
		csv  string
	}{
		{
			name: "empty_table_at_eof",
			csv: validPrefix + `
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
`,
		},
		{
			name: "empty_table_before_blank_line",
			csv: `goos: linux
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,B/op,CI,B/op,CI,vs base,P

` + validPrefix,
		},
		{
			name: "empty_table_before_metadata_line",
			csv: validPrefix + `
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
cpu: Xeon2
,direct,,routing_disabled,,,
,B/op,CI,B/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,128,0%,128,0%,~,p=1.000 n=6
`,
		},
		{
			name: "empty_table_before_back_to_back_column_header",
			csv: `goos: linux
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,B/op,CI,B/op,CI,vs base,P
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`,
		},
		{
			name: "geomean_only_table_rejected",
			csv: validPrefix + `
,direct,,routing_disabled,,,
,B/op,CI,B/op,CI,vs base,P
geomean,,,0,,?,
`,
		},
		{
			name: "empty_table_before_whitespace_only_separator",
			csv: "goos: linux\n" +
				"pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter\n" +
				",direct,,routing_disabled,,,\n" +
				",B/op,CI,B/op,CI,vs base,P\n" +
				"   \n" +
				validPrefix,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rows, err := parseBenchstatCSV(strings.NewReader(tc.csv))
			require.Error(t, err, "expected parse error for %s, got rows=%+v", tc.name, rows)
			assert.Contains(t, err.Error(), "contains no benchmark rows")

			for _, warnOnly := range []bool{false, true} {
				args := []string{"-min-samples=6", "-min-benchmarks=1"}
				if warnOnly {
					args = append(args, "-timing-warn-only=true")
				}
				code, _, stderr := runGate(t, tc.csv, args...)
				assert.Equal(t, exitErr, code, "warnOnly=%v stderr=%s", warnOnly, stderr)
				assert.Contains(t, stderr, "contains no benchmark rows")
			}
		})
	}
}

func TestBenchgateDeltaConfigMetadataPreservesPackage(t *testing.T) {
	t.Parallel()

	t.Run("cpu_delta_preserves_pkg_and_catches_duplicate_benchmark", func(t *testing.T) {
		t.Parallel()

		const csvContent = `goos: linux
goarch: amd64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
cpu: Xeon1
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
geomean,1.000e-05,,1.005e-05,,+0.50%,

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
geomean,44,,44,,+0.00%,

cpu: Xeon2
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
geomean,1.000e-05,,1.005e-05,,+0.50%,

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
geomean,44,,44,,+0.00%,
`
		rows, err := parseBenchstatCSV(strings.NewReader(csvContent))
		require.NoError(t, err)
		require.Len(t, rows, 4)
		for i, r := range rows {
			assert.Equal(t, "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter", r.pkg, "row[%d] lost pkg", i)
		}

		code, _, stderr := runGate(t, csvContent, "-min-samples=6", "-min-benchmarks=2")
		assert.Equal(t, exitFail, code, "stderr=%s", stderr)
		assert.Contains(t, stderr, "duplicate sec/op row")
		assert.Contains(t, stderr, "duplicate allocs/op row")
	})

	t.Run("goarch_delta_preserves_pkg_and_catches_duplicate_benchmark", func(t *testing.T) {
		t.Parallel()

		const csvContent = `goos: linux
goarch: amd64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
cpu: Xeon1
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
geomean,1.000e-05,,1.005e-05,,+0.50%,

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
geomean,44,,44,,+0.00%,

goarch: arm64
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.200e-05,0%,1.205e-05,0%,+0.42%,p=0.004 n=6
geomean,1.200e-05,,1.205e-05,,+0.42%,

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
geomean,44,,44,,+0.00%,
`
		rows, err := parseBenchstatCSV(strings.NewReader(csvContent))
		require.NoError(t, err)
		require.Len(t, rows, 4)
		for i, r := range rows {
			assert.Equal(t, "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter", r.pkg, "row[%d] lost pkg", i)
		}

		code, _, stderr := runGate(t, csvContent, "-min-samples=6", "-min-benchmarks=2")
		assert.Equal(t, exitFail, code, "stderr=%s", stderr)
		assert.Contains(t, stderr, "duplicate sec/op row")
		assert.Contains(t, stderr, "duplicate allocs/op row")
		assert.Contains(t, stderr, "paired 1 unique benchmarks across sec/op and allocs/op, want >= 2")
	})

	t.Run("goos_delta_preserves_pkg_and_catches_duplicate_benchmark", func(t *testing.T) {
		t.Parallel()

		const csvContent = `goos: darwin
goarch: arm64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
cpu: Apple M1
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
geomean,1.000e-05,,1.005e-05,,+0.50%,

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
geomean,44,,44,,+0.00%,

goos: linux
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.100e-05,0%,1.105e-05,0%,+0.45%,p=0.004 n=6
geomean,1.100e-05,,1.105e-05,,+0.45%,

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
geomean,44,,44,,+0.00%,
`
		rows, err := parseBenchstatCSV(strings.NewReader(csvContent))
		require.NoError(t, err)
		require.Len(t, rows, 4)
		for i, r := range rows {
			assert.Equal(t, "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter", r.pkg, "row[%d] lost pkg", i)
		}

		code, _, stderr := runGate(t, csvContent, "-min-samples=6", "-min-benchmarks=2")
		assert.Equal(t, exitFail, code, "stderr=%s", stderr)
		assert.Contains(t, stderr, "duplicate sec/op row")
		assert.Contains(t, stderr, "duplicate allocs/op row")
		assert.Contains(t, stderr, "paired 1 unique benchmarks across sec/op and allocs/op, want >= 2")
	})

	t.Run("goos_and_goarch_delta_preserves_pkg_and_catches_duplicate_benchmark", func(t *testing.T) {
		t.Parallel()

		const csvContent = `goos: darwin
goarch: arm64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
cpu: Apple M2
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
geomean,1.000e-05,,1.005e-05,,+0.50%,

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
geomean,44,,44,,+0.00%,

goos: linux
goarch: amd64
cpu: Intel Xeon
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.100e-05,0%,1.105e-05,0%,+0.45%,p=0.004 n=6
geomean,1.100e-05,,1.105e-05,,+0.45%,

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
geomean,44,,44,,+0.00%,
`
		rows, err := parseBenchstatCSV(strings.NewReader(csvContent))
		require.NoError(t, err)
		require.Len(t, rows, 4)
		for i, r := range rows {
			assert.Equal(t, "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter", r.pkg, "row[%d] lost pkg", i)
		}

		code, _, stderr := runGate(t, csvContent, "-min-samples=6", "-min-benchmarks=2")
		assert.Equal(t, exitFail, code, "stderr=%s", stderr)
		assert.Contains(t, stderr, "duplicate sec/op row")
		assert.Contains(t, stderr, "duplicate allocs/op row")
	})

	t.Run("empty_preamble_key_filled_by_later_delta_preserves_pkg", func(t *testing.T) {
		t.Parallel()

		// Real benchstat emits empty values for config keys absent in the first
		// table so subsequent delta blocks only update already-known keys.
		const csvContent = "pkg: example.com/pkgA\n" +
			"goos: \n" +
			"goarch: \n" +
			`,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
geomean,1.000e-05,,1.005e-05,,+0.50%,

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
geomean,44,,44,,+0.00%,

goos: darwin
goarch: arm64
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=logs-24,2.000e-05,0%,2.010e-05,0%,~,p=0.310 n=6
geomean,2.000e-05,,2.010e-05,,+0.50%,

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=logs-24,88,0%,88,0%,~,p=1.000 n=6
geomean,88,,88,,+0.00%,
`
		rows, err := parseBenchstatCSV(strings.NewReader(csvContent))
		require.NoError(t, err)
		require.Len(t, rows, 4)
		for i, r := range rows {
			assert.Equal(t, "example.com/pkgA", r.pkg, "row[%d] lost pkg", i)
		}

		code, stdout, stderr := runGate(t, csvContent, "-min-samples=6", "-min-benchmarks=2")
		assert.Equal(t, exitOK, code, "stdout=%s stderr=%s", stdout, stderr)
		assert.Contains(t, stdout, "benchgate: PASS: 2 timing rows")
		assert.Empty(t, stderr)
	})

	t.Run("concatenated_report_with_repeated_goos_and_changed_goarch_clears_stale_pkg", func(t *testing.T) {
		t.Parallel()

		const csvContent = `goos: linux
goarch: amd64
pkg: example.com/pkgA
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6

goos: linux
goarch: arm64
,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`
		rows, err := parseBenchstatCSV(strings.NewReader(csvContent))
		require.NoError(t, err)
		require.Len(t, rows, 2)
		assert.Equal(t, "example.com/pkgA", rows[0].pkg)
		assert.Empty(t, rows[1].pkg)
	})

	t.Run("explicit_pkg_with_unknown_key_resets_prior_config_keys", func(t *testing.T) {
		t.Parallel()

		// Report 2 introduces an unknown key with explicit pkg:, resetting
		// activeConfig so Report 1's goos does not leak into Report 2.
		const csvContent = `goos: linux
pkg: example.com/pkgA
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6

goarch: arm64
pkg: example.com/pkgB
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=logs-24,2.000e-05,0%,2.010e-05,0%,~,p=0.310 n=6

goos: darwin
,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=logs-24,44,0%,44,0%,~,p=1.000 n=6
`
		rows, err := parseBenchstatCSV(strings.NewReader(csvContent))
		require.Error(t, err, "expected ambiguous metadata error, got rows=%+v", rows)
		assert.Contains(t, err.Error(), `ambiguous metadata block introduces unknown key "goos"`)
	})

	t.Run("ambiguous_metadata_boundaries_fail_closed", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			name    string
			csv     string
			wantErr string
		}{
			{
				name: "unknown_goarch_key_without_pkg_while_pkg_active",
				csv: `goos: linux
pkg: example.com/pkgA
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6

goarch: arm64
,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`,
				wantErr: `ambiguous metadata block introduces unknown key "goarch" while package "example.com/pkgA" is active`,
			},
			{
				name: "disjoint_concatenated_keys_without_pkg_while_pkg_active",
				csv: `cpu: Xeon1
pkg: example.com/pkgA
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6

goos: linux
goarch: amd64
,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`,
				wantErr: `ambiguous metadata block introduces unknown key "goarch" while package "example.com/pkgA" is active`,
			},
			{
				name: "consecutive_delta_blocks_without_intervening_table_while_pkg_active",
				csv: `goos: linux
goarch: amd64
pkg: example.com/pkgA

goarch: arm64
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
`,
				wantErr: `ambiguous metadata block without intervening table while package "example.com/pkgA" is active`,
			},
			{
				name: "trailing_ambiguous_metadata_block_at_eof",
				csv: `goos: linux
pkg: example.com/pkgA
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6

goarch: arm64
`,
				wantErr: `ambiguous metadata block introduces unknown key "goarch" while package "example.com/pkgA" is active`,
			},
			{
				name: "trailing_metadata_block_at_eof_after_valid_tables",
				csv: `goos: linux
goarch: amd64
pkg: example.com/pkgA
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6

goos: linux
goarch: amd64
pkg: example.com/other
`,
				wantErr: "trailing metadata block not followed by a benchstat table",
			},
			{
				name: "trailing_metadata_block_followed_by_blank_lines_at_eof",
				csv: `goos: linux
goarch: amd64
pkg: example.com/pkgA
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6

goos: linux
goarch: amd64
pkg: example.com/other

`,
				wantErr: "trailing metadata block not followed by a benchstat table",
			},
			{
				name: "standalone_metadata_block_without_table_at_eof",
				csv: `goos: linux
goarch: amd64
pkg: example.com/pkgA
`,
				wantErr: "trailing metadata block not followed by a benchstat table",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()

				rows, err := parseBenchstatCSV(strings.NewReader(tc.csv))
				require.Error(t, err, "expected parse error for %s, got rows=%+v", tc.name, rows)
				assert.Contains(t, err.Error(), tc.wantErr)

				for _, warnOnly := range []bool{false, true} {
					args := []string{"-min-samples=6", "-min-benchmarks=1"}
					if warnOnly {
						args = append(args, "-timing-warn-only=true")
					}
					code, _, stderr := runGate(t, tc.csv, args...)
					assert.Equal(t, exitErr, code, "warnOnly=%v stderr=%s", warnOnly, stderr)
					assert.Contains(t, stderr, tc.wantErr)
				}
			})
		}
	})

	t.Run("explicit_empty_pkg_line_clears_pkg", func(t *testing.T) {
		t.Parallel()

		const csvContent = `goos: linux
goarch: amd64
pkg: example.com/pkgA
cpu: Xeon1
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6

pkg: 
,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`
		rows, err := parseBenchstatCSV(strings.NewReader(csvContent))
		require.NoError(t, err)
		require.Len(t, rows, 2)
		assert.Equal(t, "example.com/pkgA", rows[0].pkg)
		assert.Empty(t, rows[1].pkg)
	})

	t.Run("repeated_identical_non_os_key_without_pkg_clears_stale_pkg", func(t *testing.T) {
		t.Parallel()

		const csvContent = `cpu: Xeon1
pkg: example.com/pkgA
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6

cpu: Xeon1
,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`
		rows, err := parseBenchstatCSV(strings.NewReader(csvContent))
		require.NoError(t, err)
		require.Len(t, rows, 2)
		assert.Equal(t, "example.com/pkgA", rows[0].pkg)
		assert.Empty(t, rows[1].pkg)
	})

	t.Run("contiguous_repeated_key_without_blank_line_clears_stale_pkg", func(t *testing.T) {
		t.Parallel()

		const csvContent = `goos: linux
pkg: example.com/pkgA
goos: linux
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
`
		rows, err := parseBenchstatCSV(strings.NewReader(csvContent))
		require.NoError(t, err)
		require.Len(t, rows, 1)
		assert.Empty(t, rows[0].pkg)
	})
}

func TestBenchgateRejectsEmbeddedNewlinesInCSVFields(t *testing.T) {
	t.Parallel()

	const validBody = `,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6

,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`

	badCases := []struct {
		name string
		csv  string
	}{
		{
			name: "quoted_metadata_embedded_lf",
			csv:  "\"pkg: example.com/pkgA\nfake: line\"\n" + validBody,
		},
		{
			name: "quoted_metadata_embedded_cr",
			csv:  "\"pkg: example.com/pkgA\rfake: line\"\n" + validBody,
		},
		{
			name: "quoted_metadata_embedded_crlf",
			csv:  "\"pkg: example.com/pkgA\r\nfake: line\"\n" + validBody,
		},
		{
			name: "quoted_whitespace_only_embedded_lf",
			csv:  "goos: linux\n\" \n \"\n" + validBody,
		},
		{
			name: "quoted_benchmark_name_embedded_lf",
			csv: "goos: linux\n" +
				"pkg: example.com/pkgA\n" +
				",direct,,routing_disabled,,,\n" +
				",sec/op,CI,sec/op,CI,vs base,P\n" +
				"\"SingleDestinationRoutingDisabled/signal=traces-24\nInjected\",1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6\n",
		},
		{
			name: "quoted_benchmark_name_embedded_cr",
			csv: "goos: linux\n" +
				"pkg: example.com/pkgA\n" +
				",direct,,routing_disabled,,,\n" +
				",sec/op,CI,sec/op,CI,vs base,P\n" +
				"\"SingleDestinationRoutingDisabled/signal=traces-24\rInjected\",1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6\n",
		},
		{
			name: "quoted_column_header_embedded_lf",
			csv: "goos: linux\n" +
				",\"direct\n\",,routing_disabled,,,\n" +
				",sec/op,CI,sec/op,CI,vs base,P\n" +
				"SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6\n",
		},
		{
			name: "quoted_unit_header_embedded_lf",
			csv: "goos: linux\n" +
				",direct,,routing_disabled,,,\n" +
				",\"sec/op\n\",CI,sec/op,CI,vs base,P\n" +
				"SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6\n",
		},
		{
			name: "quoted_ci_cell_embedded_cr",
			csv: "goos: linux\n" +
				",direct,,routing_disabled,,,\n" +
				",sec/op,CI,sec/op,CI,vs base,P\n" +
				"SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,\"0%\r\",1.005e-05,0%,+0.50%,p=0.004 n=6\n",
		},
		{
			name: "quoted_p_cell_embedded_lf",
			csv: "goos: linux\n" +
				",direct,,routing_disabled,,,\n" +
				",sec/op,CI,sec/op,CI,vs base,P\n" +
				"SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,\"p=0.004\nn=6\"\n",
		},
		{
			name: "quoted_geomean_cell_embedded_lf",
			csv: "goos: linux\n" +
				",direct,,routing_disabled,,,\n" +
				",sec/op,CI,sec/op,CI,vs base,P\n" +
				"SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6\n" +
				"geomean,1.000e-05,,\"1.005e-05\n\",,+0.50%,\n",
		},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rows, err := parseBenchstatCSV(strings.NewReader(tc.csv))
			require.Error(t, err, "expected parse error for %s, got rows=%+v", tc.name, rows)
			assert.Contains(t, err.Error(), "embedded newline")

			for _, warnOnly := range []bool{false, true} {
				args := []string{"-min-samples=6", "-min-benchmarks=1"}
				if warnOnly {
					args = append(args, "-timing-warn-only=true")
				}
				code, _, stderr := runGate(t, tc.csv, args...)
				assert.Equal(t, exitErr, code, "warnOnly=%v stderr=%s", warnOnly, stderr)
				assert.Contains(t, stderr, "embedded newline")
			}
		})
	}

	t.Run("crlf_line_endings_still_pass", func(t *testing.T) {
		t.Parallel()

		crlfCSV := strings.ReplaceAll("goos: linux\npkg: example.com/pkgA\n"+validBody, "\n", "\r\n")
		rows, err := parseBenchstatCSV(strings.NewReader(crlfCSV))
		require.NoError(t, err)
		require.Len(t, rows, 2)
		assert.Equal(t, "example.com/pkgA", rows[0].pkg)
		assert.Equal(t, "example.com/pkgA", rows[1].pkg)

		code, stdout, stderr := runGate(t, crlfCSV, "-min-samples=6", "-min-benchmarks=1")
		assert.Equal(t, exitOK, code, "stdout=%s stderr=%s", stdout, stderr)
		assert.Contains(t, stdout, "benchgate: PASS:")
		assert.Empty(t, stderr)
	})
}

func TestParseMetadataLinePreservesTrailingWhitespaceAndRejectsControls(t *testing.T) {
	t.Parallel()

	t.Run("direct_parseMetadataLine_cases", func(t *testing.T) {
		t.Parallel()

		validCases := []struct {
			raw     string
			wantKey string
			wantVal string
		}{
			{raw: "pkg:", wantKey: "pkg", wantVal: ""},
			{raw: "pkg: ", wantKey: "pkg", wantVal: ""},
			{raw: "pkg:\t\t ", wantKey: "pkg", wantVal: ""},
			{raw: "pkg: example.com/pkgA", wantKey: "pkg", wantVal: "example.com/pkgA"},
			{raw: "pkg: example.com/pkgA ", wantKey: "pkg", wantVal: "example.com/pkgA "},
			{raw: "pkg: \t example.com/pkgA  ", wantKey: "pkg", wantVal: "example.com/pkgA  "},
			{raw: "cpu: Xeon1\t", wantKey: "cpu", wantVal: "Xeon1\t"},
			{raw: "cpu:\tIntel\tXeon ", wantKey: "cpu", wantVal: "Intel\tXeon "},
		}
		for _, tc := range validCases {
			key, val, ok := parseMetadataLine(tc.raw)
			require.True(t, ok, "raw=%q should parse as metadata", tc.raw)
			assert.Equal(t, tc.wantKey, key, "raw=%q", tc.raw)
			assert.Equal(t, tc.wantVal, val, "raw=%q", tc.raw)
		}

		invalidCases := []string{
			"go\x00os: linux",
			"go\x1bos: linux",
			"go\x7fos: linux",
			"pkg: example.com/\x00pkgA",
			"pkg: example.com/pkgA\x07",
			"pkg: example.com/pkgA\v",
			"pkg: example.com/pkgA\f",
			"pkg: example.com/pkgA\r",
			"pkg: example.com/pkgA\n",
			"pkg: example.com/pkgA\x1b",
			"pkg: example.com/pkgA\x7f",
			"pkg: example.com/pkgA\u0085",
		}
		for _, raw := range invalidCases {
			_, _, ok := parseMetadataLine(raw)
			assert.False(t, ok, "raw=%q must be rejected", raw)
		}
	})

	t.Run("trailing_space_delta_preserves_pkg_without_false_repeat_reset", func(t *testing.T) {
		t.Parallel()

		// In benchfmt, trailing spaces are significant: "Xeon1 " differs from
		// "Xeon1", so a subsequent `cpu: Xeon1 ` line is a real delta rather
		// than a repeated preamble key and must preserve curPkg.
		const csvContent = "goos: linux\n" +
			"goarch: amd64\n" +
			"pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter\n" +
			"cpu: Xeon1\n" +
			",direct,,routing_disabled,,,\n" +
			",sec/op,CI,sec/op,CI,vs base,P\n" +
			"SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6\n" +
			"\n" +
			",direct,,routing_disabled,,,\n" +
			",allocs/op,CI,allocs/op,CI,vs base,P\n" +
			"SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6\n" +
			"\n" +
			"cpu: Xeon1 \n" +
			",direct,,routing_disabled,,,\n" +
			",sec/op,CI,sec/op,CI,vs base,P\n" +
			"SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6\n" +
			"\n" +
			",direct,,routing_disabled,,,\n" +
			",allocs/op,CI,allocs/op,CI,vs base,P\n" +
			"SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6\n"

		rows, err := parseBenchstatCSV(strings.NewReader(csvContent))
		require.NoError(t, err)
		require.Len(t, rows, 4)
		for i, r := range rows {
			assert.Equal(t, "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter", r.pkg, "row[%d] lost pkg", i)
		}

		code, _, stderr := runGate(t, csvContent, "-min-samples=6", "-min-benchmarks=2")
		assert.Equal(t, exitFail, code, "stderr=%s", stderr)
		assert.Contains(t, stderr, "duplicate sec/op row")
		assert.Contains(t, stderr, "duplicate allocs/op row")
	})

	t.Run("distinct_trailing_space_pkg_values_do_not_collide", func(t *testing.T) {
		t.Parallel()

		const csvContent = "goos: linux\n" +
			"pkg: example.com/pkgA\n" +
			",direct,,routing_disabled,,,\n" +
			",sec/op,CI,sec/op,CI,vs base,P\n" +
			"SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6\n" +
			"\n" +
			"pkg: example.com/pkgA \n" +
			",direct,,routing_disabled,,,\n" +
			",allocs/op,CI,allocs/op,CI,vs base,P\n" +
			"SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6\n"

		rows, err := parseBenchstatCSV(strings.NewReader(csvContent))
		require.NoError(t, err)
		require.Len(t, rows, 2)
		assert.Equal(t, "example.com/pkgA", rows[0].pkg)
		assert.Equal(t, "example.com/pkgA ", rows[1].pkg)
	})
}

func TestBenchgateMetadataBoundariesAndOrphanedPreambles(t *testing.T) {
	t.Parallel()

	t.Run("blank_line_orphaned_preamble_does_not_leak_keys_into_pkg_block_with_unknown_key", func(t *testing.T) {
		t.Parallel()

		const csvContent = `goos: linux
pkg: example.com/pkgA

goarch: arm64
pkg: example.com/pkgB
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6

goos: darwin
,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`
		rows, err := parseBenchstatCSV(strings.NewReader(csvContent))
		require.Error(t, err, "orphaned goos must not leak into pkgB activeConfig; got rows=%+v", rows)
		assert.Contains(t, err.Error(), `ambiguous metadata block introduces unknown key "goos"`)
	})

	t.Run("blank_line_orphaned_preamble_does_not_leak_keys_into_pkg_only_block", func(t *testing.T) {
		t.Parallel()

		const csvContent = `goos: linux
pkg: example.com/pkgA

pkg: example.com/pkgB
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6

goos: darwin
,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`
		rows, err := parseBenchstatCSV(strings.NewReader(csvContent))
		require.Error(t, err, "orphaned goos must not leak into pkgB-only block; got rows=%+v", rows)
		assert.Contains(t, err.Error(), `ambiguous metadata block introduces unknown key "goos"`)
	})

	t.Run("whitespace_separator_orphaned_preamble_does_not_leak_keys_into_pkg_block", func(t *testing.T) {
		t.Parallel()

		const csvContent = "goos: linux\n" +
			"pkg: example.com/pkgA\n" +
			"   \n" +
			"goarch: arm64\n" +
			"pkg: example.com/pkgB\n" +
			",direct,,routing_disabled,,,\n" +
			",sec/op,CI,sec/op,CI,vs base,P\n" +
			"SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6\n" +
			"\n" +
			"goos: darwin\n" +
			",direct,,routing_disabled,,,\n" +
			",allocs/op,CI,allocs/op,CI,vs base,P\n" +
			"SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6\n"

		rows, err := parseBenchstatCSV(strings.NewReader(csvContent))
		require.Error(t, err, "whitespace-separated orphaned goos must not leak; got rows=%+v", rows)
		assert.Contains(t, err.Error(), `ambiguous metadata block introduces unknown key "goos"`)
	})

	t.Run("blank_line_orphaned_empty_pkg_preamble_does_not_leak_into_no_pkg_block", func(t *testing.T) {
		t.Parallel()

		const csvContent = "goos: linux\n" +
			"pkg: \n" +
			"\n" +
			"cpu: Xeon1\n" +
			",direct,,routing_disabled,,,\n" +
			",sec/op,CI,sec/op,CI,vs base,P\n" +
			"SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6\n" +
			"\n" +
			"pkg: example.com/pkgB\n" +
			",direct,,routing_disabled,,,\n" +
			",sec/op,CI,sec/op,CI,vs base,P\n" +
			"SingleDestinationRoutingDisabled/signal=logs-24,2.000e-05,0%,2.010e-05,0%,~,p=0.310 n=6\n" +
			"\n" +
			"goos: darwin\n" +
			",direct,,routing_disabled,,,\n" +
			",allocs/op,CI,allocs/op,CI,vs base,P\n" +
			"SingleDestinationRoutingDisabled/signal=logs-24,88,0%,88,0%,~,p=1.000 n=6\n"

		rows, err := parseBenchstatCSV(strings.NewReader(csvContent))
		require.Error(t, err, "orphaned empty-pkg preamble must not leak goos/pkg; got rows=%+v", rows)
		assert.Contains(t, err.Error(), `ambiguous metadata block introduces unknown key "goos"`)
	})

	t.Run("orphaned_preamble_before_contiguous_pkg_overwrite_preserves_only_second_block_keys", func(t *testing.T) {
		t.Parallel()

		const validSecondBlockDelta = "goos: linux\n" +
			"pkg: example.com/pkgA\n" +
			"\n" +
			"goarch: amd64\n" +
			"pkg:\n" +
			"pkg: example.com/pkgB\n" +
			"cpu: Xeon1\n" +
			",direct,,routing_disabled,,,\n" +
			",sec/op,CI,sec/op,CI,vs base,P\n" +
			"SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6\n" +
			"\n" +
			"goarch: arm64\n" +
			",direct,,routing_disabled,,,\n" +
			",allocs/op,CI,allocs/op,CI,vs base,P\n" +
			"SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6\n"

		rows, err := parseBenchstatCSV(strings.NewReader(validSecondBlockDelta))
		require.NoError(t, err)
		require.Len(t, rows, 2)
		assert.Equal(t, "example.com/pkgB", rows[0].pkg)
		assert.Equal(t, "example.com/pkgB", rows[1].pkg)

		leakedOrphanDelta := validSecondBlockDelta + "\n" +
			"goos: darwin\n" +
			",direct,,routing_disabled,,,\n" +
			",B/op,CI,B/op,CI,vs base,P\n" +
			"SingleDestinationRoutingDisabled/signal=traces-24,128,0%,128,0%,~,p=1.000 n=6\n"
		rows, err = parseBenchstatCSV(strings.NewReader(leakedOrphanDelta))
		require.Error(t, err, "orphaned goos from block 1 must not leak; got rows=%+v", rows)
		assert.Contains(t, err.Error(), `ambiguous metadata block introduces unknown key "goos"`)
	})

	t.Run("contiguous_preamble_pkg_overwrite_allows_post_preamble_os_arch_delta", func(t *testing.T) {
		t.Parallel()

		const csvContent = "goos: linux\n" +
			"goarch: amd64\n" +
			"pkg:\n" +
			"pkg:\tgithub.com/GoogleCloudPlatform/BQ-OTEL-Exporter\n" +
			"cpu: Xeon1\n" +
			",direct,,routing_disabled,,,\n" +
			",sec/op,CI,sec/op,CI,vs base,P\n" +
			"SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6\n" +
			"\n" +
			"goos: darwin\n" +
			"goarch: arm64\n" +
			",direct,,routing_disabled,,,\n" +
			",allocs/op,CI,allocs/op,CI,vs base,P\n" +
			"SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6\n"

		rows, err := parseBenchstatCSV(strings.NewReader(csvContent))
		require.NoError(t, err)
		require.Len(t, rows, 2)
		assert.Equal(t, "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter", rows[0].pkg)
		assert.Equal(t, "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter", rows[1].pkg)

		code, stdout, stderr := runGate(t, csvContent, "-min-samples=6", "-min-benchmarks=1")
		assert.Equal(t, exitOK, code, "stdout=%s stderr=%s", stdout, stderr)
		assert.Contains(t, stdout, "benchgate: PASS:")
		assert.Empty(t, stderr)
	})

	t.Run("post_table_consecutive_delta_blocks_without_intervening_table_fail_closed", func(t *testing.T) {
		t.Parallel()

		const csvContent = `goos: linux
goarch: amd64
pkg: example.com/pkgA
cpu: Xeon1
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6

cpu: Xeon2

goarch: arm64
,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`
		rows, err := parseBenchstatCSV(strings.NewReader(csvContent))
		require.Error(t, err, "consecutive post-table metadata blocks without table must fail; got rows=%+v", rows)
		assert.Contains(t, err.Error(), `ambiguous metadata block without intervening table while package "example.com/pkgA" is active`)
	})

	t.Run("no_pkg_disjoint_unknown_key_after_table_resets_prior_keys", func(t *testing.T) {
		t.Parallel()

		const csvContent = "goos: linux\n" +
			"pkg: \n" +
			",direct,,routing_disabled,,,\n" +
			",sec/op,CI,sec/op,CI,vs base,P\n" +
			"SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6\n" +
			"\n" +
			"goarch: arm64\n" +
			",direct,,routing_disabled,,,\n" +
			",allocs/op,CI,allocs/op,CI,vs base,P\n" +
			"SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6\n" +
			"\n" +
			"pkg: example.com/pkgB\n" +
			",direct,,routing_disabled,,,\n" +
			",sec/op,CI,sec/op,CI,vs base,P\n" +
			"SingleDestinationRoutingDisabled/signal=logs-24,2.000e-05,0%,2.010e-05,0%,~,p=0.310 n=6\n" +
			"\n" +
			"goos: darwin\n" +
			",direct,,routing_disabled,,,\n" +
			",allocs/op,CI,allocs/op,CI,vs base,P\n" +
			"SingleDestinationRoutingDisabled/signal=logs-24,88,0%,88,0%,~,p=1.000 n=6\n"

		rows, err := parseBenchstatCSV(strings.NewReader(csvContent))
		require.Error(t, err, "disjoint no-pkg block must clear prior goos/pkg keys; got rows=%+v", rows)
		assert.Contains(t, err.Error(), `ambiguous metadata block introduces unknown key "goos"`)
	})
}

func TestBenchgateValidBackToBackTablesAndWhitespaceSeparators(t *testing.T) {
	t.Parallel()

	t.Run("valid_back_to_back_tables_without_blank_line_pass", func(t *testing.T) {
		t.Parallel()

		const csvContent = `goos: linux
goarch: amd64
pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter
,direct,,routing_disabled,,,
,sec/op,CI,sec/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6
,direct,,routing_disabled,,,
,allocs/op,CI,allocs/op,CI,vs base,P
SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6
`
		rows, err := parseBenchstatCSV(strings.NewReader(csvContent))
		require.NoError(t, err)
		require.Len(t, rows, 2)
		assert.Equal(t, "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter", rows[0].pkg)
		assert.Equal(t, "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter", rows[1].pkg)
		assert.Equal(t, "sec/op", rows[0].unit)
		assert.Equal(t, "allocs/op", rows[1].unit)

		code, stdout, stderr := runGate(t, csvContent, "-min-samples=6", "-min-benchmarks=1")
		assert.Equal(t, exitOK, code, "stdout=%s stderr=%s", stdout, stderr)
		assert.Contains(t, stdout, "benchgate: PASS:")
		assert.Empty(t, stderr)
	})

	t.Run("whitespace_only_one_column_separators_pass", func(t *testing.T) {
		t.Parallel()

		const csvContent = "   \n" +
			"goos: linux\n" +
			"goarch: amd64\n" +
			"pkg: github.com/GoogleCloudPlatform/BQ-OTEL-Exporter\n" +
			",direct,,routing_disabled,,,\n" +
			",sec/op,CI,sec/op,CI,vs base,P\n" +
			"SingleDestinationRoutingDisabled/signal=traces-24,1.000e-05,0%,1.005e-05,0%,+0.50%,p=0.004 n=6\n" +
			"   \n" +
			",direct,,routing_disabled,,,\n" +
			",allocs/op,CI,allocs/op,CI,vs base,P\n" +
			"SingleDestinationRoutingDisabled/signal=traces-24,44,0%,44,0%,~,p=1.000 n=6\n" +
			"\t\n"

		rows, err := parseBenchstatCSV(strings.NewReader(csvContent))
		require.NoError(t, err)
		require.Len(t, rows, 2)
		assert.Equal(t, "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter", rows[0].pkg)
		assert.Equal(t, "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter", rows[1].pkg)

		code, stdout, stderr := runGate(t, csvContent, "-min-samples=6", "-min-benchmarks=1")
		assert.Equal(t, exitOK, code, "stdout=%s stderr=%s", stdout, stderr)
		assert.Contains(t, stdout, "benchgate: PASS:")
		assert.Empty(t, stderr)
	})
}
