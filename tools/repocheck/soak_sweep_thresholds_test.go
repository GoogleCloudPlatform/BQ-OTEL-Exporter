// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

func TestCheckSoakThresholdsStreamPoolSweepReconciliation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX bash and python3 required")
	}
	requirePOSIXTool(t, "bash")
	requirePOSIXTool(t, "python3")

	repoRoot := testsupport.RepoRoot(t)
	thresholdScript := filepath.Join(repoRoot, filepath.FromSlash(soakThresholdRelPath))

	runCheck := func(t *testing.T, report map[string]any, extraEnv map[string]string) (string, string, error) {
		t.Helper()
		raw, err := json.Marshal(report)
		if err != nil {
			t.Fatalf("json.Marshal(report): %v", err)
		}
		reportPath := filepath.Join(t.TempDir(), "sweep-report.json")
		if err := os.WriteFile(reportPath, raw, 0o600); err != nil {
			t.Fatalf("WriteFile(%s): %v", reportPath, err)
		}
		env := append([]string{}, cleanBashEnv()...)
		for k, v := range extraEnv {
			env = append(env, k+"="+v)
		}
		return runBoundedSoakBash(t, env, thresholdScript, reportPath)
	}

	makeSweepStepResult := func(sig string, submitted int64, live bool) map[string]any {
		res := map[string]any{
			"signal":                  sig,
			"elapsed_seconds":         65.0,
			"batches_failed":          0,
			"records_submitted":       submitted,
			"delivered_rows":          submitted,
			"missing_rows":            0,
			"unexpected_rows":         0,
			"unexplained_replay_rows": 0,
			"incomplete_drain":        false,
			"drain_warning":           "",
			"batch_size":              500,
			"workers":                 4,
			"memory": map[string]any{
				"peak_rss_mb":         120.0,
				"sys_mb":              118.0,
				"rss_slope_mb_per_hr": 0.5,
				"rss_drift_pct":       0.4,
				"goroutine_delta":     0,
				"fd_delta":            0,
			},
			"telemetry": map[string]any{
				"acknowledged_rows":  submitted,
				"rejected_rows":      0,
				"quarantined_rows":   0,
				"retries":            0,
				"replayed_rows":      0,
				"unresolved_results": 0,
			},
		}
		if !live {
			res["reconciled"] = true
			res["unique_delivery_verified"] = true
			res["matched_rows"] = submitted
		}
		return res
	}

	makeDedupTable := func(sig, table string, expected, observed int64) map[string]any {
		return map[string]any{
			"signal":            sig,
			"table":             table,
			"expected_rows":     expected,
			"observed_rows":     observed,
			"sampled_checksums": 32,
			"matched_checksums": 32,
			"passed":            true,
		}
	}

	makeSweepReport := func(live bool, results []any, tables []any, expAdmitted, obsDedup int64) map[string]any {
		cfg := map[string]any{
			"mode":         "collector",
			"soak":         true,
			"duration":     int64(65_000_000_000),
			"signals":      []string{"logs"},
			"reconcile_bq": true,
		}
		if live {
			cfg["collector_allow_live"] = true
		}
		return map[string]any{
			"config":  cfg,
			"results": results,
			"bq_reconciliation": map[string]any{
				"enabled":                   true,
				"passed":                    true,
				"source":                    "bigquery",
				"expected_admitted_rows":    expAdmitted,
				"observed_dedup_rows":       obsDedup,
				"expected_quarantined_rows": 0,
				"observed_quarantined_rows": 0,
				"sampled_checksum_count":    len(tables) * 32,
				"matched_checksum_count":    len(tables) * 32,
				"unresolved_results":        0,
				"tables":                    tables,
			},
		}
	}

	bqfakeEnv := map[string]string{
		"SOAK_TARGET":                    "bqfake",
		"SOAK_EXPECTED_SIGNALS":          "logs",
		"SOAK_REQUIRE_EXTENDED_METRICS":  "1",
		"SOAK_REQUIRE_BQ_RECONCILIATION": "1",
	}
	liveEnv := map[string]string{
		"SOAK_TARGET":                    "live",
		"SOAK_EXPECTED_SIGNALS":          "logs",
		"SOAK_REQUIRE_EXTENDED_METRICS":  "1",
		"SOAK_REQUIRE_BQ_RECONCILIATION": "1",
	}

	t.Run("valid_two_step_sweep_passes", func(t *testing.T) {
		report := makeSweepReport(
			false,
			[]any{
				makeSweepStepResult("logs", 50000, false),
				makeSweepStepResult("logs", 60000, false),
			},
			[]any{
				makeDedupTable("logs", "otel_logs_dedup", 50000, 50000),
				makeDedupTable("logs", "otel_logs_dedup", 60000, 60000),
			},
			110000,
			110000,
		)
		stdout, stderr, err := runCheck(t, report, bqfakeEnv)
		if err != nil {
			t.Fatalf("valid two-step sweep failed: err=%v stdout=%q stderr=%q", err, stdout, stderr)
		}
	})

	t.Run("step_zero_row_mismatch_fails", func(t *testing.T) {
		report := makeSweepReport(
			false,
			[]any{
				makeSweepStepResult("logs", 50000, false),
				makeSweepStepResult("logs", 60000, false),
			},
			[]any{
				makeDedupTable("logs", "otel_logs_dedup", 1, 1),
				makeDedupTable("logs", "otel_logs_dedup", 60000, 60000),
			},
			60001,
			60001,
		)
		stdout, stderr, err := runCheck(t, report, bqfakeEnv)
		assertExitCode(t, "step_zero_row_mismatch", err, 1, stdout, stderr)
		if !strings.Contains(stderr, "step 0") || !strings.Contains(stderr, "*_dedup rows mismatch") {
			t.Fatalf("stderr = %q, want step 0 *_dedup rows mismatch", stderr)
		}
	})

	t.Run("missing_step_dedup_table_count_mismatch_fails", func(t *testing.T) {
		report := makeSweepReport(
			false,
			[]any{
				makeSweepStepResult("logs", 50000, false),
				makeSweepStepResult("logs", 60000, false),
			},
			[]any{
				makeDedupTable("logs", "otel_logs_dedup", 60000, 60000),
			},
			110000,
			110000,
		)
		stdout, stderr, err := runCheck(t, report, bqfakeEnv)
		assertExitCode(t, "missing_step_table", err, 1, stdout, stderr)
		if !strings.Contains(stderr, "*_dedup table count mismatch: got 1, want 2") {
			t.Fatalf("stderr = %q, want *_dedup table count mismatch: got 1, want 2", stderr)
		}
	})

	t.Run("aggregate_totals_mismatch_fails", func(t *testing.T) {
		report := makeSweepReport(
			false,
			[]any{
				makeSweepStepResult("logs", 50000, false),
				makeSweepStepResult("logs", 60000, false),
			},
			[]any{
				makeDedupTable("logs", "otel_logs_dedup", 50000, 50000),
				makeDedupTable("logs", "otel_logs_dedup", 60000, 60000),
			},
			60000,
			60000,
		)
		stdout, stderr, err := runCheck(t, report, bqfakeEnv)
		assertExitCode(t, "aggregate_totals_mismatch", err, 1, stdout, stderr)
		if !strings.Contains(stderr, "bq_reconciliation.expected_admitted_rows=60000 != 110000") ||
			!strings.Contains(stderr, "bq_reconciliation.observed_dedup_rows=60000 != 110000") {
			t.Fatalf("stderr = %q, want expected_admitted_rows and observed_dedup_rows mismatches", stderr)
		}
	})

	t.Run("step_zero_cannot_borrow_sibling_step_verification_for_replay", func(t *testing.T) {
		step0 := makeSweepStepResult("logs", 50000, true)
		step0Telem := step0["telemetry"].(map[string]any)
		step0Telem["acknowledged_rows"] = 50500
		step0Telem["replayed_rows"] = 500
		step0Telem["retries"] = 2

		step1 := makeSweepStepResult("logs", 50000, true)

		report := makeSweepReport(
			true,
			[]any{step0, step1},
			[]any{
				makeDedupTable("logs", "otel_logs_dedup", 1, 1),
				makeDedupTable("logs", "otel_logs_dedup", 50000, 50000),
			},
			50001,
			50001,
		)
		stdout, stderr, err := runCheck(t, report, liveEnv)
		assertExitCode(t, "step_zero_borrow_sibling", err, 1, stdout, stderr)
		if !strings.Contains(stderr, "telemetry.replayed_rows=500, want 0") {
			t.Fatalf("stderr = %q, want step 0 unverified replay failure", stderr)
		}
		if !strings.Contains(stderr, "step 0") {
			t.Fatalf("stderr = %q, want step 0 reconciliation mismatch", stderr)
		}
	})

	t.Run("per_result_failed_reconciliation_does_not_fallback_to_top_level", func(t *testing.T) {
		step0 := makeSweepStepResult("logs", 50000, true)
		step0Telem := step0["telemetry"].(map[string]any)
		step0Telem["acknowledged_rows"] = 50500
		step0Telem["replayed_rows"] = 500
		step0Telem["retries"] = 2
		step0["bq_reconciliation"] = map[string]any{
			"enabled": true,
			"passed":  false,
			"tables": []any{
				makeDedupTable("logs", "otel_logs_dedup", 50000, 50000),
			},
		}

		report := makeSweepReport(
			true,
			[]any{step0},
			[]any{
				makeDedupTable("logs", "otel_logs_dedup", 50000, 50000),
			},
			50000,
			50000,
		)
		stdout, stderr, err := runCheck(t, report, liveEnv)
		assertExitCode(t, "per_result_failed_rec", err, 1, stdout, stderr)
		if !strings.Contains(stderr, "telemetry.replayed_rows=500, want 0") {
			t.Fatalf("stderr = %q, want telemetry.replayed_rows=500, want 0", stderr)
		}
		if !strings.Contains(stderr, "bq_reconciliation.passed=False, want true") {
			t.Fatalf("stderr = %q, want per-result bq_reconciliation.passed=False failure", stderr)
		}
	})

	t.Run("partial_multi_signal_sweep_asymmetric_step_counts_fails", func(t *testing.T) {
		report := makeSweepReport(
			false,
			[]any{
				makeSweepStepResult("traces", 50000, false),
				makeSweepStepResult("logs", 50000, false),
				makeSweepStepResult("metrics", 50000, false),
				makeSweepStepResult("traces", 50000, false),
			},
			[]any{
				makeDedupTable("traces", "otel_spans_dedup", 50000, 50000),
				makeDedupTable("logs", "otel_logs_dedup", 50000, 50000),
				makeDedupTable("metrics", "otel_metrics_dedup", 50000, 50000),
				makeDedupTable("traces", "otel_spans_dedup", 50000, 50000),
			},
			200000,
			200000,
		)
		report["config"].(map[string]any)["signals"] = []string{"traces", "logs", "metrics"}
		env := map[string]string{
			"SOAK_TARGET":                    "bqfake",
			"SOAK_EXPECTED_SIGNALS":          "traces,logs,metrics",
			"SOAK_REQUIRE_EXTENDED_METRICS":  "1",
			"SOAK_REQUIRE_BQ_RECONCILIATION": "1",
		}
		stdout, stderr, err := runCheck(t, report, env)
		assertExitCode(t, "asymmetric_step_counts", err, 1, stdout, stderr)
		if !strings.Contains(stderr, "asymmetric per-signal sweep step counts") {
			t.Fatalf("stderr = %q, want asymmetric per-signal sweep step counts failure", stderr)
		}
	})

	t.Run("valid_multi_signal_two_step_sweep_passes", func(t *testing.T) {
		report := makeSweepReport(
			false,
			[]any{
				makeSweepStepResult("traces", 50000, false),
				makeSweepStepResult("logs", 50000, false),
				makeSweepStepResult("metrics", 50000, false),
				makeSweepStepResult("traces", 60000, false),
				makeSweepStepResult("logs", 60000, false),
				makeSweepStepResult("metrics", 60000, false),
			},
			[]any{
				makeDedupTable("traces", "otel_spans_dedup", 50000, 50000),
				makeDedupTable("logs", "otel_logs_dedup", 50000, 50000),
				makeDedupTable("metrics", "otel_metrics_dedup", 50000, 50000),
				makeDedupTable("traces", "otel_spans_dedup", 60000, 60000),
				makeDedupTable("logs", "otel_logs_dedup", 60000, 60000),
				makeDedupTable("metrics", "otel_metrics_dedup", 60000, 60000),
			},
			330000,
			330000,
		)
		report["config"].(map[string]any)["signals"] = []string{"traces", "logs", "metrics"}
		env := map[string]string{
			"SOAK_TARGET":                    "bqfake",
			"SOAK_EXPECTED_SIGNALS":          "traces,logs,metrics",
			"SOAK_REQUIRE_EXTENDED_METRICS":  "1",
			"SOAK_REQUIRE_BQ_RECONCILIATION": "1",
		}
		stdout, stderr, err := runCheck(t, report, env)
		if err != nil {
			t.Fatalf("valid multi-signal two-step sweep failed: err=%v stdout=%q stderr=%q", err, stdout, stderr)
		}
	})

	t.Run("unconfigured_signal_in_results_fails", func(t *testing.T) {
		report := makeSweepReport(
			false,
			[]any{
				makeSweepStepResult("logs", 50000, false),
				makeSweepStepResult("traces", 50000, false),
			},
			[]any{
				makeDedupTable("logs", "otel_logs_dedup", 50000, 50000),
				makeDedupTable("traces", "otel_spans_dedup", 50000, 50000),
			},
			100000,
			100000,
		)
		stdout, stderr, err := runCheck(t, report, bqfakeEnv)
		assertExitCode(t, "unconfigured_signal", err, 1, stdout, stderr)
		if !strings.Contains(stderr, "unexpected unconfigured signal 'traces'") {
			t.Fatalf("stderr = %q, want unexpected unconfigured signal 'traces'", stderr)
		}
	})

	t.Run("valid_per_result_bq_reconciliation_passes_in_live_and_bqfake", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			live bool
			env  map[string]string
		}{
			{name: "live", live: true, env: liveEnv},
			{name: "bqfake", live: false, env: bqfakeEnv},
		} {
			t.Run(tc.name, func(t *testing.T) {
				step0 := makeSweepStepResult("logs", 50000, tc.live)
				step0["bq_reconciliation"] = map[string]any{
					"enabled":                   true,
					"passed":                    true,
					"expected_admitted_rows":    50000,
					"observed_dedup_rows":       50000,
					"expected_quarantined_rows": 0,
					"observed_quarantined_rows": 0,
					"unresolved_results":        0,
					"tables": []any{
						makeDedupTable("logs", "otel_logs_dedup", 50000, 50000),
						map[string]any{
							"signal":        "quarantine",
							"table":         "otel_quarantine",
							"expected_rows": 0,
							"observed_rows": 0,
							"passed":        true,
						},
					},
				}
				report := makeSweepReport(
					tc.live,
					[]any{step0},
					[]any{makeDedupTable("logs", "otel_logs_dedup", 50000, 50000)},
					50000,
					50000,
				)
				stdout, stderr, err := runCheck(t, report, tc.env)
				if err != nil {
					t.Fatalf("valid per-result bq_reconciliation (%s) failed: err=%v stdout=%q stderr=%q", tc.name, err, stdout, stderr)
				}
			})
		}
	})

	t.Run("zero_replay_per_result_failed_bq_reconciliation_fails_in_live_and_bqfake", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			live bool
			env  map[string]string
		}{
			{name: "live", live: true, env: liveEnv},
			{name: "bqfake", live: false, env: bqfakeEnv},
		} {
			t.Run(tc.name, func(t *testing.T) {
				step0 := makeSweepStepResult("logs", 50000, tc.live)
				step0["bq_reconciliation"] = map[string]any{
					"enabled":            true,
					"passed":             false,
					"failures":           []string{"otel_logs_dedup count mismatch"},
					"unresolved_results": 0,
					"tables": []any{
						map[string]any{
							"signal":            "logs",
							"table":             "otel_logs_dedup",
							"expected_rows":     50000,
							"observed_rows":     1,
							"sampled_checksums": 32,
							"matched_checksums": 1,
							"passed":            false,
						},
					},
				}
				report := makeSweepReport(
					tc.live,
					[]any{step0},
					[]any{makeDedupTable("logs", "otel_logs_dedup", 50000, 50000)},
					50000,
					50000,
				)
				stdout, stderr, err := runCheck(t, report, tc.env)
				assertExitCode(t, "zero_replay_per_result_failed_"+tc.name, err, 1, stdout, stderr)
				if !strings.Contains(stderr, "logs (results[0]): bq_reconciliation.passed=False") {
					t.Fatalf("stderr = %q, want per-result bq_reconciliation.passed=False", stderr)
				}
			})
		}
	})

	t.Run("per_result_bq_reconciliation_without_top_level_triggers_gate", func(t *testing.T) {
		step0 := makeSweepStepResult("logs", 50000, false)
		step0["bq_reconciliation"] = map[string]any{
			"enabled":            true,
			"passed":             true,
			"unresolved_results": 0,
			"tables":             []any{makeDedupTable("logs", "otel_logs_dedup", 50000, 50000)},
		}
		report := makeSweepReport(false, []any{step0}, nil, 50000, 50000)
		report["config"].(map[string]any)["reconcile_bq"] = false
		delete(report, "bq_reconciliation")
		env := map[string]string{
			"SOAK_TARGET":                    "bqfake",
			"SOAK_EXPECTED_SIGNALS":          "logs",
			"SOAK_REQUIRE_EXTENDED_METRICS":  "1",
			"SOAK_REQUIRE_BQ_RECONCILIATION": "0",
		}
		stdout, stderr, err := runCheck(t, report, env)
		assertExitCode(t, "per_result_without_top_level", err, 1, stdout, stderr)
		if !strings.Contains(stderr, "missing or invalid bq_reconciliation object") {
			t.Fatalf("stderr = %q, want missing or invalid bq_reconciliation object", stderr)
		}
	})

	t.Run("per_result_bq_reconciliation_disabled_or_nonzero_unresolved_fails", func(t *testing.T) {
		step0 := makeSweepStepResult("logs", 50000, true)
		step0Telem := step0["telemetry"].(map[string]any)
		step0Telem["acknowledged_rows"] = 50500
		step0Telem["replayed_rows"] = 500
		step0Telem["retries"] = 2
		step0["bq_reconciliation"] = map[string]any{
			"enabled":            false,
			"passed":             true,
			"unresolved_results": 2,
			"tables":             []any{makeDedupTable("logs", "otel_logs_dedup", 50000, 50000)},
		}
		report := makeSweepReport(
			true,
			[]any{step0},
			[]any{makeDedupTable("logs", "otel_logs_dedup", 50000, 50000)},
			50000,
			50000,
		)
		stdout, stderr, err := runCheck(t, report, liveEnv)
		assertExitCode(t, "per_result_disabled_unresolved", err, 1, stdout, stderr)
		if !strings.Contains(stderr, "bq_reconciliation.enabled=False, want true") ||
			!strings.Contains(stderr, "bq_reconciliation.unresolved_results=2, want 0") ||
			!strings.Contains(stderr, "telemetry.replayed_rows=500, want 0") {
			t.Fatalf("stderr = %q, want enabled=False, unresolved_results=2, and unverified replay failures", stderr)
		}
	})

	t.Run("stray_dedup_signal_and_observed_quarantined_rows_mismatch_fails", func(t *testing.T) {
		report := makeSweepReport(
			false,
			[]any{makeSweepStepResult("logs", 50000, false)},
			[]any{
				makeDedupTable("logs", "otel_logs_dedup", 50000, 50000),
				makeDedupTable("metrics", "otel_metrics_dedup", 50000, 50000),
			},
			50000,
			50000,
		)
		report["bq_reconciliation"].(map[string]any)["observed_quarantined_rows"] = 7
		stdout, stderr, err := runCheck(t, report, bqfakeEnv)
		assertExitCode(t, "stray_dedup_and_quarantine", err, 1, stdout, stderr)
		if !strings.Contains(stderr, "unexpected *_dedup table entry for unsubmitted signal 'metrics'") {
			t.Fatalf("stderr = %q, want unexpected *_dedup table entry for unsubmitted signal 'metrics'", stderr)
		}
		if !strings.Contains(stderr, "bq_reconciliation.observed_quarantined_rows=7 != 0") {
			t.Fatalf("stderr = %q, want bq_reconciliation.observed_quarantined_rows=7 != 0", stderr)
		}
	})

	t.Run("expected_admitted_rows_matches_total_submitted_with_quarantined_rows", func(t *testing.T) {
		step0 := makeSweepStepResult("logs", 50000, false)
		step0["telemetry"].(map[string]any)["quarantined_rows"] = 5
		report := makeSweepReport(
			false,
			[]any{step0},
			[]any{
				makeDedupTable("logs", "otel_logs_dedup", 49995, 49995),
				map[string]any{
					"signal":        "quarantine",
					"table":         "otel_quarantine",
					"expected_rows": 5,
					"observed_rows": 5,
					"passed":        true,
				},
			},
			49995,
			49995,
		)
		rec := report["bq_reconciliation"].(map[string]any)
		rec["expected_quarantined_rows"] = 5
		rec["observed_quarantined_rows"] = 5
		rec["sampled_checksum_count"] = 32
		rec["matched_checksum_count"] = 32
		stdout, stderr, err := runCheck(t, report, bqfakeEnv)
		assertExitCode(t, "expected_admitted_mismatch_with_quarantine", err, 1, stdout, stderr)
		if !strings.Contains(stderr, "bq_reconciliation.expected_admitted_rows=49995 != 50000") {
			t.Fatalf("stderr = %q, want expected_admitted_rows=49995 != 50000", stderr)
		}
		if strings.Contains(stderr, "bq_reconciliation.observed_dedup_rows=") {
			t.Fatalf("stderr = %q, did not expect observed_dedup_rows mismatch for 49995", stderr)
		}
	})
}

func TestRunCollectorSoakFlagValueSkippingAndRebuildGuard(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX bash and python3 required")
	}
	requirePOSIXTool(t, "bash")
	requirePOSIXTool(t, "python3")

	repoRoot := testsupport.RepoRoot(t)
	scriptPath := filepath.Join(repoRoot, filepath.FromSlash(soakScriptRelPath))

	makeStubEnv := func(t *testing.T, extraEnv map[string]string) ([]string, string, string) {
		t.Helper()
		tmp := t.TempDir()
		logPath := filepath.Join(tmp, "go_calls.log")
		fakeBin := filepath.Join(tmp, "custom-otelcol-bq")
		if err := os.WriteFile(fakeBin, []byte("#!/usr/bin/env bash\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		goStub := filepath.Join(tmp, "go")
		stubScript := "#!/usr/bin/env bash\nset -euo pipefail\nprintf '%s\\0' \"$@\" >> \"${GO_STUB_LOG}\"\n"
		if err := os.WriteFile(goStub, []byte(stubScript), 0o755); err != nil {
			t.Fatal(err)
		}
		envMap := map[string]string{
			"PATH":              tmp + string(os.PathListSeparator) + os.Getenv("PATH"),
			"COLLECTOR_BIN":     fakeBin,
			"REBUILD_COLLECTOR": "0",
			"GO_STUB_LOG":       logPath,
		}
		for k, v := range extraEnv {
			envMap[k] = v
		}
		env := make([]string, 0, len(envMap))
		for k, v := range envMap {
			env = append(env, k+"="+v)
		}
		return env, logPath, fakeBin
	}

	t.Run("flag_value_equal_to_json_out_not_falsely_rejected", func(t *testing.T) {
		jsonOut := filepath.Join(t.TempDir(), "report.json")
		env, logPath, _ := makeStubEnv(t, map[string]string{
			"SOAK_JSON_OUT": jsonOut,
		})
		stdout, stderr, err := runBoundedSoakBash(t, env, scriptPath, "-offload-dir", "-json-out")
		if err != nil {
			t.Fatalf("run_collector_soak.sh failed unexpectedly: err=%v stdout=%q stderr=%q", err, stdout, stderr)
		}
		raw, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatalf("ReadFile(logPath): %v", err)
		}
		args := strings.Split(strings.TrimSuffix(string(raw), "\x00"), "\x00")
		joined := strings.Join(args, " ")
		if !strings.Contains(joined, "-offload-dir -json-out") {
			t.Fatalf("forwarded args = %q, want '-offload-dir -json-out'", joined)
		}
	})

	t.Run("flag_values_equal_to_duration_and_signals_not_falsely_rejected", func(t *testing.T) {
		env, logPath, _ := makeStubEnv(t, map[string]string{
			"SOAK_JOB_TIMEOUT_MINUTES": "30",
			"SOAK_DURATION":            "65s",
			"SOAK_SIGNALS":             "logs",
		})
		stdout, stderr, err := runBoundedSoakBash(
			t, env, scriptPath,
			"-offload-dir", "-duration",
			"-dataset", "-signals",
			"-location", "-stream-pool-sweep",
		)
		if err != nil {
			t.Fatalf("run_collector_soak.sh failed unexpectedly: err=%v stdout=%q stderr=%q", err, stdout, stderr)
		}
		raw, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatalf("ReadFile(logPath): %v", err)
		}
		args := strings.Split(strings.TrimSuffix(string(raw), "\x00"), "\x00")
		joined := strings.Join(args, " ")
		if !strings.Contains(joined, "-offload-dir -duration") ||
			!strings.Contains(joined, "-dataset -signals") ||
			!strings.Contains(joined, "-location -stream-pool-sweep") {
			t.Fatalf("forwarded args = %q, missing expected flag values", joined)
		}
	})

	t.Run("tokens_after_double_dash_not_rejected", func(t *testing.T) {
		jsonOut := filepath.Join(t.TempDir(), "report.json")
		env, _, _ := makeStubEnv(t, map[string]string{
			"SOAK_JSON_OUT":            jsonOut,
			"SOAK_JOB_TIMEOUT_MINUTES": "30",
			"SOAK_DURATION":            "65s",
			"SOAK_SIGNALS":             "logs",
		})
		stdout, stderr, err := runBoundedSoakBash(
			t, env, scriptPath,
			"--", "-json-out", "-duration=10m", "-signals=logs", "-stream-pool-sweep=1,2",
		)
		if err != nil {
			t.Fatalf("tokens after -- failed unexpectedly: err=%v stdout=%q stderr=%q", err, stdout, stderr)
		}
	})

	t.Run("real_conflicts_still_rejected", func(t *testing.T) {
		jsonOut := filepath.Join(t.TempDir(), "report.json")
		envJSON, _, _ := makeStubEnv(t, map[string]string{
			"SOAK_JSON_OUT": jsonOut,
		})
		stdout, stderr, err := runBoundedSoakBash(t, envJSON, scriptPath, "-json-out", "/tmp/other.json")
		assertExitCode(t, "real_json_out_conflict", err, 2, stdout, stderr)
		if !strings.Contains(stderr, "SOAK_JSON_OUT") {
			t.Fatalf("stderr = %q, want SOAK_JSON_OUT conflict message", stderr)
		}

		envTimeout, _, _ := makeStubEnv(t, map[string]string{
			"SOAK_JOB_TIMEOUT_MINUTES": "30",
			"SOAK_DURATION":            "65s",
			"SOAK_SIGNALS":             "logs",
		})
		stdout, stderr, err = runBoundedSoakBash(t, envTimeout, scriptPath, "-duration=10m")
		assertExitCode(t, "real_duration_conflict", err, 2, stdout, stderr)
		if !strings.Contains(stderr, "SOAK_JOB_TIMEOUT_MINUTES") {
			t.Fatalf("stderr = %q, want SOAK_JOB_TIMEOUT_MINUTES conflict message", stderr)
		}
	})

	t.Run("custom_collector_bin_with_rebuild_collector_1_fails_fast", func(t *testing.T) {
		env, logPath, fakeBin := makeStubEnv(t, map[string]string{
			"REBUILD_COLLECTOR": "1",
		})
		stdout, stderr, err := runBoundedSoakBash(t, env, scriptPath)
		assertExitCode(t, "custom_collector_bin_rebuild_1", err, 2, stdout, stderr)
		if !strings.Contains(stderr, "REBUILD_COLLECTOR=1") || !strings.Contains(stderr, fakeBin) {
			t.Fatalf("stderr = %q, want REBUILD_COLLECTOR=1 and %q", stderr, fakeBin)
		}
		if _, statErr := os.Stat(logPath); !os.IsNotExist(statErr) {
			t.Fatalf("expected go stub not to run on REBUILD_COLLECTOR=1 + custom COLLECTOR_BIN, stat err=%v", statErr)
		}
	})

	t.Run("custom_collector_bin_with_rebuild_collector_0_succeeds", func(t *testing.T) {
		env, _, fakeBin := makeStubEnv(t, map[string]string{
			"REBUILD_COLLECTOR": "0",
		})
		stdout, stderr, err := runBoundedSoakBash(t, env, scriptPath)
		if err != nil {
			t.Fatalf("custom COLLECTOR_BIN with REBUILD_COLLECTOR=0 failed: err=%v stdout=%q stderr=%q", err, stdout, stderr)
		}
		if !strings.Contains(stderr, "Using custom Collector binary: "+fakeBin) {
			t.Fatalf("stderr = %q, want custom binary message for %q", stderr, fakeBin)
		}
	})
}
