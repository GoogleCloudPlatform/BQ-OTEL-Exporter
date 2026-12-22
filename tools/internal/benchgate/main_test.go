// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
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
