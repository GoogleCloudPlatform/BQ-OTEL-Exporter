// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/testbench"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

const (
	soakScriptRelPath      = "scripts/run_collector_soak.sh"
	soakThresholdRelPath   = "scripts/check_soak_thresholds.sh"
	soakWorkflowRelPath    = ".github/workflows/collector-soak.yml"
	soakReportArtifactName = "soak-report.json"
)

func requirePOSIXTool(t *testing.T, name string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skipf("shell script test requires POSIX %s environment", name)
	}
	if _, err := exec.LookPath(name); err != nil {
		t.Skipf("%s not found in PATH: %v", name, err)
	}
}

func TestRunCollectorSoakScriptContract(t *testing.T) {
	requirePOSIXTool(t, "bash")

	repoRoot := testsupport.RepoRoot(t)
	scriptPath := filepath.Join(repoRoot, filepath.FromSlash(soakScriptRelPath))
	thresholdPath := filepath.Join(repoRoot, filepath.FromSlash(soakThresholdRelPath))

	for _, sh := range []string{scriptPath, thresholdPath} {
		cmd := exec.Command("bash", "-n", sh)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("bash -n %s failed: %v\n%s", sh, err, out)
		}
	}

	// Build a hermetic stub `go` binary in a temp directory that records every
	// invocation's arguments without building a Collector or running a 65s soak.
	makeStubEnv := func(t *testing.T, extraEnv map[string]string) ([]string, string) {
		t.Helper()
		tmp := t.TempDir()
		logPath := filepath.Join(tmp, "go_calls.log")
		fakeBin := filepath.Join(tmp, "otelcol-bq")
		if err := os.WriteFile(fakeBin, []byte("#!/usr/bin/env bash\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		goStub := filepath.Join(tmp, "go")
		stubScript := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
printf 'CALL:' >> %q
for arg in "$@"; do
  printf ' %%s' "$arg" >> %q
done
printf '\n' >> %q
`, logPath, logPath, logPath)
		if err := os.WriteFile(goStub, []byte(stubScript), 0o755); err != nil {
			t.Fatal(err)
		}

		envMap := map[string]string{
			"PATH":              tmp + string(os.PathListSeparator) + os.Getenv("PATH"),
			"COLLECTOR_BIN":     fakeBin,
			"REBUILD_COLLECTOR": "0",
		}
		for k, v := range extraEnv {
			envMap[k] = v
		}
		var env []string
		for k, v := range envMap {
			env = append(env, k+"="+v)
		}
		return env, logPath
	}

	t.Run("zero_env_defaults_preserve_backward_compatible_bqfake_logs_soak", func(t *testing.T) {
		env, logPath := makeStubEnv(t, nil)
		cmd := exec.Command("bash", scriptPath)
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("default run_collector_soak.sh failed: %v\n%s", err, out)
		}
		gotBytes, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatalf("reading stub log: %v", err)
		}
		got := string(gotBytes)
		for _, want := range []string{
			"run ./cmd/bq-otel-testbench",
			"-mode=collector",
			"-collector-config=example/otel-collector-high-volume-logs.yaml",
			"-workload-profile=access-logs",
			"-resource-attrs=16",
			"-signals=logs",
			"-soak",
			"-duration=65s",
			"-max-procs=4",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("default invocation missing %q in:\n%s", want, got)
			}
		}
		for _, forbidden := range []string{"-collector-allow-live", "-project=", "-dataset=", "-ephemeral-dataset"} {
			if strings.Contains(got, forbidden) {
				t.Errorf("default bqfake invocation unexpectedly passed %q:\n%s", forbidden, got)
			}
		}
	})

	t.Run("multisignal_bqfake_selects_multisignal_config_and_genai_profile", func(t *testing.T) {
		jsonOut := filepath.Join(t.TempDir(), "soak.json")
		env, logPath := makeStubEnv(t, map[string]string{
			"SOAK_SIGNALS":  "traces,logs,metrics",
			"SOAK_DURATION": "90s",
			"SOAK_JSON_OUT": jsonOut,
		})
		cmd := exec.Command("bash", scriptPath)
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("multisignal run_collector_soak.sh failed: %v\n%s", err, out)
		}
		gotBytes, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		got := string(gotBytes)
		for _, want := range []string{
			"-collector-config=example/otel-collector-config.yml",
			"-workload-profile=genai-mixed",
			"-signals=traces,logs,metrics",
			"-duration=90s",
			"-json-out=" + jsonOut,
		} {
			if !strings.Contains(got, want) {
				t.Errorf("multisignal invocation missing %q in:\n%s", want, got)
			}
		}
		if strings.Contains(got, "-resource-attrs=") {
			t.Errorf("genai-mixed invocation unexpectedly passed -resource-attrs:\n%s", got)
		}
	})

	t.Run("live_mode_passes_collector_allow_live_and_dataset_flags", func(t *testing.T) {
		env, logPath := makeStubEnv(t, map[string]string{
			"SOAK_TARGET":  "live",
			"SOAK_SIGNALS": "traces,logs,metrics",
			"BQ_PROJECT":   "my-live-proj",
			"BQ_DATASET":   "my_soak_ds",
			"BQ_LOCATION":  "EU",
		})
		cmd := exec.Command("bash", scriptPath)
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("live run_collector_soak.sh failed: %v\n%s", err, out)
		}
		gotBytes, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		got := string(gotBytes)
		for _, want := range []string{
			"-collector-allow-live",
			"-project=my-live-proj",
			"-dataset=my_soak_ds",
			"-location=EU",
			"-signals=traces,logs,metrics",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("live invocation missing %q in:\n%s", want, got)
			}
		}
	})

	t.Run("live_mode_with_ephemeral_dataset_omits_dataset_flag", func(t *testing.T) {
		env, logPath := makeStubEnv(t, map[string]string{
			"SOAK_TARGET":            "live",
			"SOAK_SIGNALS":           "traces,logs,metrics",
			"BQ_PROJECT":             "my-live-proj",
			"SOAK_EPHEMERAL_DATASET": "1",
		})
		cmd := exec.Command("bash", scriptPath)
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("live ephemeral run_collector_soak.sh failed: %v\n%s", err, out)
		}
		gotBytes, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		got := string(gotBytes)
		for _, want := range []string{"-collector-allow-live", "-project=my-live-proj", "-ephemeral-dataset", "-location=US"} {
			if !strings.Contains(got, want) {
				t.Errorf("live ephemeral invocation missing %q in:\n%s", want, got)
			}
		}
		if strings.Contains(got, "-dataset=") {
			t.Errorf("live ephemeral invocation unexpectedly passed -dataset:\n%s", got)
		}
	})

	t.Run("invalid_env_combinations_fail_closed_before_running_go", func(t *testing.T) {
		cases := []struct {
			name    string
			env     map[string]string
			wantSub string
		}{
			{
				name:    "unknown_target",
				env:     map[string]string{"SOAK_TARGET": "staging"},
				wantSub: "unsupported SOAK_TARGET",
			},
			{
				name:    "live_missing_project",
				env:     map[string]string{"SOAK_TARGET": "live", "BQ_DATASET": "ds"},
				wantSub: "BQ_PROJECT must be set",
			},
			{
				name:    "live_missing_dataset_without_ephemeral",
				env:     map[string]string{"SOAK_TARGET": "live", "BQ_PROJECT": "proj"},
				wantSub: "BQ_DATASET must be set",
			},
			{
				name:    "live_both_dataset_and_ephemeral",
				env:     map[string]string{"SOAK_TARGET": "live", "BQ_PROJECT": "proj", "BQ_DATASET": "ds", "SOAK_EPHEMERAL_DATASET": "1"},
				wantSub: "BQ_DATASET must not be set when SOAK_EPHEMERAL_DATASET=1",
			},
			{
				name:    "access_logs_profile_with_multisignal",
				env:     map[string]string{"SOAK_WORKLOAD_PROFILE": "access-logs", "SOAK_SIGNALS": "traces,logs,metrics"},
				wantSub: `only supports SOAK_SIGNALS="logs"`,
			},
			{
				name:    "unsupported_signal",
				env:     map[string]string{"SOAK_SIGNALS": "traces,profiles"},
				wantSub: "unsupported signal",
			},
			{
				name:    "duplicate_signals",
				env:     map[string]string{"SOAK_SIGNALS": "logs,logs"},
				wantSub: "duplicate signal",
			},
			{
				name:    "verify_thresholds_without_json_out",
				env:     map[string]string{"SOAK_VERIFY_THRESHOLDS": "1"},
				wantSub: "SOAK_JSON_OUT must be set",
			},
			{
				name:    "verify_thresholds_whitespace_json_out",
				env:     map[string]string{"SOAK_VERIFY_THRESHOLDS": "1", "SOAK_JSON_OUT": "   "},
				wantSub: "SOAK_JSON_OUT must be set",
			},
			{
				name:    "invalid_verify_thresholds_value",
				env:     map[string]string{"SOAK_VERIFY_THRESHOLDS": "true"},
				wantSub: "SOAK_VERIFY_THRESHOLDS must be",
			},
			{
				name:    "invalid_ephemeral_dataset_value",
				env:     map[string]string{"SOAK_EPHEMERAL_DATASET": "true"},
				wantSub: "SOAK_EPHEMERAL_DATASET must be",
			},
			{
				name:    "invalid_require_extended_metrics_value",
				env:     map[string]string{"SOAK_REQUIRE_EXTENDED_METRICS": "yes"},
				wantSub: "SOAK_REQUIRE_EXTENDED_METRICS must be",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				env, logPath := makeStubEnv(t, tc.env)
				cmd := exec.Command("bash", scriptPath)
				cmd.Env = env
				out, err := cmd.CombinedOutput()
				if err == nil {
					t.Fatalf("expected %s to fail closed, succeeded with output:\n%s", tc.name, out)
				}
				if !strings.Contains(string(out), tc.wantSub) {
					t.Errorf("%s output = %q, want substring %q", tc.name, string(out), tc.wantSub)
				}
				if logData, readErr := os.ReadFile(logPath); readErr == nil && len(logData) > 0 {
					t.Errorf("%s failed validation too late; stub go was already invoked:\n%s", tc.name, string(logData))
				}
			})
		}
	})
}

func TestCheckSoakThresholdsContract(t *testing.T) {
	requirePOSIXTool(t, "bash")
	requirePOSIXTool(t, "python3")

	repoRoot := testsupport.RepoRoot(t)
	checker := filepath.Join(repoRoot, filepath.FromSlash(soakThresholdRelPath))

	// Build real testbench.BenchmarkReport structs so JSON serialization stays
	// locked to the live bq-otel-testbench schema.
	makeRealReport := func(live bool) testbench.BenchmarkReport {
		mkSignal := func(sig string) testbench.SignalResult {
			res := testbench.SignalResult{
				Signal:           sig,
				Mode:             testbench.ModeCollector,
				WorkloadProfile:  testbench.WorkloadProfileGenAIMixed,
				ElapsedSeconds:   900.0,
				BatchesAttempted: 100,
				BatchesSucceeded: 100,
				BatchesFailed:    0,
				RecordsAttempted: 50000,
				RecordsSubmitted: 50000,
				DeliveredRows:    50000,
				Memory: testbench.MemorySummary{
					HeapAllocBytes: 64 * 1024 * 1024,
					HeapAllocMB:    64.0,
					SysMB:          151.0,
					PeakRSSMB:      180.0,
				},
				Telemetry: testbench.TelemetrySnapshot{
					AcknowledgedRows: 50000,
					RejectedRows:     0,
					QuarantinedRows:  0,
				},
			}
			if !live {
				res.Reconciled = true
				res.UniqueDeliveryVerified = true
				res.MatchedRows = 50000
			}
			return res
		}
		return testbench.BenchmarkReport{
			Config: testbench.RunnerConfig{
				Mode:               testbench.ModeCollector,
				CollectorAllowLive: live,
				Signals:            []string{"traces", "logs", "metrics"},
			},
			Results: []testbench.SignalResult{
				mkSignal("traces"),
				mkSignal("logs"),
				mkSignal("metrics"),
			},
		}
	}

	marshalToMap := func(t *testing.T, rep testbench.BenchmarkReport) map[string]any {
		t.Helper()
		raw, err := json.Marshal(rep)
		if err != nil {
			t.Fatalf("json.Marshal(BenchmarkReport): %v", err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("json.Unmarshal: %v", err)
		}
		return m
	}

	runCheckerRaw := func(t *testing.T, raw []byte, extraEnv map[string]string) (string, error) {
		t.Helper()
		p := filepath.Join(t.TempDir(), "report.json")
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("bash", checker, p)
		env := append([]string{}, os.Environ()...)
		for k, v := range extraEnv {
			env = append(env, k+"="+v)
		}
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		return string(out), err
	}

	runCheckerMap := func(t *testing.T, m map[string]any, extraEnv map[string]string) (string, error) {
		t.Helper()
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return runCheckerRaw(t, raw, extraEnv)
	}

	t.Run("real_live_collector_report_passes_without_bqfake_reconciled_fields", func(t *testing.T) {
		raw, err := json.Marshal(makeRealReport(true))
		if err != nil {
			t.Fatal(err)
		}
		out, err := runCheckerRaw(t, raw, map[string]string{
			"SOAK_TARGET":           "live",
			"SOAK_EXPECTED_SIGNALS": "traces,logs,metrics",
		})
		if err != nil {
			t.Fatalf("real live BenchmarkReport unexpectedly failed: %v\n%s", err, out)
		}
	})

	t.Run("real_bqfake_collector_report_passes_with_reconciliation_and_prometheus_zero", func(t *testing.T) {
		promPath := filepath.Join(t.TempDir(), "metrics.prom")
		promBody := "# TYPE otelcol_exporter_bigquery_unresolved_results gauge\n" +
			`otelcol_exporter_bigquery_unresolved_results{signal="traces"} 0` + "\n" +
			`otelcol_exporter_bigquery_unresolved_results{signal="logs"} 0` + "\n" +
			`otelcol_exporter_bigquery_unresolved_results{signal="metrics"} 0` + "\n"
		if err := os.WriteFile(promPath, []byte(promBody), 0o600); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(makeRealReport(false))
		if err != nil {
			t.Fatal(err)
		}
		out, err := runCheckerRaw(t, raw, map[string]string{
			"SOAK_TARGET":                  "bqfake",
			"SOAK_EXPECTED_SIGNALS":        "traces,logs,metrics",
			"SOAK_PROMETHEUS_METRICS_FILE": promPath,
		})
		if err != nil {
			t.Fatalf("real bqfake BenchmarkReport unexpectedly failed: %v\n%s", err, out)
		}
	})

	t.Run("extended_metrics_pass_when_present_and_within_bars", func(t *testing.T) {
		m := marshalToMap(t, makeRealReport(true))
		for _, item := range m["results"].([]any) {
			res := item.(map[string]any)
			mem := res["memory"].(map[string]any)
			mem["rss_start_mb"] = 150.0
			mem["rss_slope_mb_per_hr"] = 1.2
			mem["rss_drift_pct"] = 0.67
			mem["goroutine_delta"] = 0
			mem["fd_delta"] = 0
			res["telemetry"].(map[string]any)["unresolved_results"] = 0
		}
		out, err := runCheckerMap(t, m, map[string]string{
			"SOAK_TARGET":                   "live",
			"SOAK_EXPECTED_SIGNALS":         "traces,logs,metrics",
			"SOAK_REQUIRE_EXTENDED_METRICS": "1",
			"SOAK_MAX_RSS_SLOPE_MIB_PER_HR": "5.0",
			"SOAK_MAX_RSS_DRIFT_PCT":        "5.0",
		})
		if err != nil {
			t.Fatalf("valid extended metrics report unexpectedly failed: %v\n%s", err, out)
		}
	})

	for _, tc := range []struct {
		name     string
		live     bool
		mutate   func(map[string]any)
		extraEnv map[string]string
		wantSub  string
	}{
		{
			name: "missing_expected_signal",
			live: true,
			mutate: func(r map[string]any) {
				r["results"] = r["results"].([]any)[:2]
			},
			extraEnv: map[string]string{"SOAK_EXPECTED_SIGNALS": "traces,logs,metrics"},
			wantSub:  "missing expected signal 'metrics'",
		},
		{
			name: "live_acknowledged_rows_shortfall",
			live: true,
			mutate: func(r map[string]any) {
				r["results"].([]any)[0].(map[string]any)["telemetry"].(map[string]any)["acknowledged_rows"] = 49999
			},
			extraEnv: map[string]string{"SOAK_TARGET": "live"},
			wantSub:  "telemetry.acknowledged_rows=49999 < records_submitted=50000",
		},
		{
			name: "live_delivered_rows_shortfall",
			live: true,
			mutate: func(r map[string]any) {
				r["results"].([]any)[1].(map[string]any)["delivered_rows"] = 49990
			},
			extraEnv: map[string]string{"SOAK_TARGET": "live"},
			wantSub:  "delivered_rows=49990 < records_submitted=50000",
		},
		{
			name:     "target_mode_mismatch_rejected",
			live:     false,
			mutate:   func(map[string]any) {},
			extraEnv: map[string]string{"SOAK_TARGET": "live"},
			wantSub:  "soak report config mismatch",
		},
		{
			name: "bqfake_unreconciled_rejected",
			live: false,
			mutate: func(r map[string]any) {
				r["results"].([]any)[1].(map[string]any)["reconciled"] = false
			},
			wantSub: "reconciled=False",
		},
		{
			name: "nonzero_missing_rows",
			live: false,
			mutate: func(r map[string]any) {
				r["results"].([]any)[0].(map[string]any)["missing_rows"] = 1
			},
			wantSub: "missing_rows=1",
		},
		{
			name: "incomplete_drain",
			live: true,
			mutate: func(r map[string]any) {
				r["results"].([]any)[2].(map[string]any)["incomplete_drain"] = true
			},
			wantSub: "incomplete_drain=true",
		},
		{
			name: "peak_rss_unavailable",
			live: true,
			mutate: func(r map[string]any) {
				r["results"].([]any)[1].(map[string]any)["memory"].(map[string]any)["peak_rss_unavailable"] = true
			},
			wantSub: "peak_rss_unavailable=true",
		},
		{
			name:     "require_extended_metrics_fails_closed_when_absent",
			live:     true,
			mutate:   func(map[string]any) {},
			extraEnv: map[string]string{"SOAK_REQUIRE_EXTENDED_METRICS": "1"},
			wantSub:  "RSS slope check requested but report lacks",
		},
		{
			name:     "explicit_rss_slope_env_fails_closed_when_absent",
			live:     true,
			mutate:   func(map[string]any) {},
			extraEnv: map[string]string{"SOAK_MAX_RSS_SLOPE_MIB_PER_HR": "5.0"},
			wantSub:  "RSS slope check requested but report lacks",
		},
		{
			name: "rss_slope_exceeds_5_mib_per_hr",
			live: true,
			mutate: func(r map[string]any) {
				r["results"].([]any)[0].(map[string]any)["memory"].(map[string]any)["rss_slope_mb_per_hr"] = 5.5
			},
			wantSub: "rss_slope_mb_per_hr=5.5",
		},
		{
			name: "rss_drift_exceeds_5_pct",
			live: true,
			mutate: func(r map[string]any) {
				r["results"].([]any)[0].(map[string]any)["memory"].(map[string]any)["rss_drift_pct"] = 5.2
			},
			wantSub: "rss_drift_pct=5.2",
		},
		{
			name: "invalid_zero_rss_start_mb_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				r["results"].([]any)[0].(map[string]any)["memory"].(map[string]any)["rss_start_mb"] = 0
			},
			wantSub: "rss_start_mb=0",
		},
		{
			name: "goroutine_leak_delta",
			live: true,
			mutate: func(r map[string]any) {
				r["results"].([]any)[0].(map[string]any)["memory"].(map[string]any)["goroutine_delta"] = 3
			},
			wantSub: "goroutine_delta=3",
		},
		{
			name: "fd_leak_delta",
			live: true,
			mutate: func(r map[string]any) {
				r["results"].([]any)[0].(map[string]any)["memory"].(map[string]any)["fd_delta"] = 2
			},
			wantSub: "fd_delta=2",
		},
		{
			name: "nonzero_unresolved_results_in_json",
			live: true,
			mutate: func(r map[string]any) {
				r["results"].([]any)[2].(map[string]any)["telemetry"].(map[string]any)["unresolved_results"] = 1
			},
			wantSub: "telemetry.unresolved_results=1",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := marshalToMap(t, makeRealReport(tc.live))
			tc.mutate(m)
			out, err := runCheckerMap(t, m, tc.extraEnv)
			if err == nil {
				t.Fatalf("expected %s to fail closed, succeeded with:\n%s", tc.name, out)
			}
			if !strings.Contains(out, tc.wantSub) {
				t.Errorf("%s output = %q, want substring %q", tc.name, out, tc.wantSub)
			}
		})
	}

	t.Run("empty_prometheus_metrics_file_fails_closed", func(t *testing.T) {
		promPath := filepath.Join(t.TempDir(), "empty.prom")
		if err := os.WriteFile(promPath, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(makeRealReport(true))
		if err != nil {
			t.Fatal(err)
		}
		out, err := runCheckerRaw(t, raw, map[string]string{
			"SOAK_PROMETHEUS_METRICS_FILE": promPath,
		})
		if err == nil {
			t.Fatalf("expected empty prometheus metrics file to fail closed, got:\n%s", out)
		}
		if !strings.Contains(out, "contained no otelcol_exporter_bigquery_unresolved_results sample") {
			t.Errorf("output = %q, want missing sample error", out)
		}
	})

	t.Run("nonzero_unresolved_results_in_prometheus_scrape_rejected", func(t *testing.T) {
		promPath := filepath.Join(t.TempDir(), "metrics.prom")
		if err := os.WriteFile(promPath, []byte(`otelcol_exporter_bigquery_unresolved_results{signal="logs"} 2`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(makeRealReport(true))
		if err != nil {
			t.Fatal(err)
		}
		out, err := runCheckerRaw(t, raw, map[string]string{
			"SOAK_PROMETHEUS_METRICS_FILE": promPath,
		})
		if err == nil {
			t.Fatalf("expected nonzero prometheus unresolved_results to fail closed, got:\n%s", out)
		}
		if !strings.Contains(out, "otelcol_exporter_bigquery_unresolved_results=2") {
			t.Errorf("output = %q, want unresolved_results diagnostic", out)
		}
	})
}

func checkCollectorSoakWorkflowContract(raw string) []string {
	var wf struct {
		On struct {
			Schedule []struct {
				Cron string `yaml:"cron"`
			} `yaml:"schedule"`
			WorkflowDispatch struct {
				Inputs map[string]struct {
					Type    string `yaml:"type"`
					Default any    `yaml:"default"`
				} `yaml:"inputs"`
			} `yaml:"workflow_dispatch"`
		} `yaml:"on"`
		Permissions map[string]string `yaml:"permissions"`
		Jobs        map[string]struct {
			RunsOn          string            `yaml:"runs-on"`
			TimeoutMinutes  int               `yaml:"timeout-minutes"`
			ContinueOnError bool              `yaml:"continue-on-error"`
			Permissions     map[string]string `yaml:"permissions"`
			Steps           []struct {
				Name            string            `yaml:"name"`
				If              string            `yaml:"if"`
				Uses            string            `yaml:"uses"`
				ContinueOnError bool              `yaml:"continue-on-error"`
				With            map[string]any    `yaml:"with"`
				Env             map[string]string `yaml:"env"`
				Run             string            `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(raw), &wf); err != nil {
		return []string{fmt.Sprintf("unmarshaling %s: %v", soakWorkflowRelPath, err)}
	}
	var problems []string
	if len(wf.On.Schedule) == 0 || strings.TrimSpace(wf.On.Schedule[0].Cron) == "" {
		problems = append(problems, "missing on.schedule cron trigger")
	}
	failInput, ok := wf.On.WorkflowDispatch.Inputs["fail_if_unconfigured"]
	if !ok || failInput.Type != "boolean" || failInput.Default != true {
		problems = append(problems, "workflow_dispatch must define boolean input fail_if_unconfigured defaulting to true")
	}
	if wf.Permissions["contents"] != "read" || wf.Permissions["id-token"] != "write" || len(wf.Permissions) != 2 {
		problems = append(problems, fmt.Sprintf("top-level permissions = %v, want exactly {contents: read, id-token: write}", wf.Permissions))
	}
	job, ok := wf.Jobs["collector-soak"]
	if !ok {
		return append(problems, "missing collector-soak job")
	}
	if job.ContinueOnError {
		problems = append(problems, "collector-soak job must not set continue-on-error: true")
	}
	if job.TimeoutMinutes < 90 {
		problems = append(problems, fmt.Sprintf("collector-soak timeout-minutes = %d, want >= 90 for 3-signal 15m soak plus build/drain headroom", job.TimeoutMinutes))
	}

	fullSHARef := regexp.MustCompile(`^[^@\s]+@[0-9a-f]{40}$`)
	var sawCheckout, sawAuth, sawRunSoak, sawUpload bool
	for i, step := range job.Steps {
		if step.ContinueOnError {
			problems = append(problems, fmt.Sprintf("step %d (%s) must not set continue-on-error: true", i, step.Name))
		}
		if strings.Contains(step.Run, "${{") {
			problems = append(problems, fmt.Sprintf("step %d (%s) interpolates ${{ directly into run:", i, step.Name))
		}
		if uses := strings.TrimSpace(step.Uses); uses != "" {
			if !fullSHARef.MatchString(uses) {
				problems = append(problems, fmt.Sprintf("step %d uses %q which is not pinned to a full 40-char commit SHA", i, uses))
			}
			switch {
			case strings.HasPrefix(uses, "actions/checkout@"):
				sawCheckout = true
				if pc, ok := step.With["persist-credentials"]; !ok || pc != false {
					problems = append(problems, fmt.Sprintf("step %d actions/checkout must set persist-credentials: false", i))
				}
			case strings.HasPrefix(uses, "google-github-actions/auth@"):
				sawAuth = true
				prov, _ := step.With["workload_identity_provider"].(string)
				sa, _ := step.With["service_account"].(string)
				if !strings.Contains(prov, "vars.GCP_SOAK_WORKLOAD_IDENTITY_PROVIDER") || !strings.Contains(sa, "vars.GCP_SOAK_SERVICE_ACCOUNT") {
					problems = append(problems, "auth step must support dedicated vars.GCP_SOAK_WORKLOAD_IDENTITY_PROVIDER and vars.GCP_SOAK_SERVICE_ACCOUNT")
				}
			case strings.HasPrefix(uses, "actions/upload-artifact@"):
				sawUpload = true
				if p, _ := step.With["path"].(string); p != soakReportArtifactName {
					problems = append(problems, fmt.Sprintf("upload-artifact path = %q, want %q", p, soakReportArtifactName))
				}
				if !strings.Contains(step.If, "!cancelled()") {
					problems = append(problems, fmt.Sprintf("upload-artifact if = %q, want !cancelled() guard", step.If))
				}
			}
		}
		if strings.Contains(step.Run, "./scripts/run_collector_soak.sh") {
			sawRunSoak = true
			if step.Env["SOAK_TARGET"] != "live" {
				problems = append(problems, fmt.Sprintf("soak run step SOAK_TARGET = %q, want live", step.Env["SOAK_TARGET"]))
			}
			if !strings.Contains(step.Env["SOAK_SIGNALS"], "traces,logs,metrics") {
				problems = append(problems, fmt.Sprintf("soak run step SOAK_SIGNALS = %q, want traces,logs,metrics default", step.Env["SOAK_SIGNALS"]))
			}
			if step.Env["SOAK_VERIFY_THRESHOLDS"] != "1" {
				problems = append(problems, "soak run step must set SOAK_VERIFY_THRESHOLDS: \"1\"")
			}
			if step.Env["SOAK_JSON_OUT"] != soakReportArtifactName {
				problems = append(problems, fmt.Sprintf("soak run step SOAK_JSON_OUT = %q, want %q", step.Env["SOAK_JSON_OUT"], soakReportArtifactName))
			}
		}
	}
	if !sawCheckout {
		problems = append(problems, "collector-soak job missing actions/checkout step")
	}
	if !sawAuth {
		problems = append(problems, "collector-soak job missing google-github-actions/auth WIF step")
	}
	if !sawRunSoak {
		problems = append(problems, "collector-soak job missing ./scripts/run_collector_soak.sh invocation")
	}
	if !sawUpload {
		problems = append(problems, "collector-soak job missing actions/upload-artifact step")
	}
	return problems
}

func TestCollectorSoakWorkflowSupplyChainContract(t *testing.T) {
	raw := testsupport.ReadRepoText(t, soakWorkflowRelPath)
	for _, p := range checkCollectorSoakWorkflowContract(raw) {
		t.Error(p)
	}

	for _, tc := range []struct {
		name     string
		mutate   func(string) string
		wantSubs string
	}{
		{
			name: "unpinned_action_tag_rejected",
			mutate: func(s string) string {
				return strings.Replace(s, "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", "actions/checkout@v7", 1)
			},
			wantSubs: "not pinned to a full 40-char commit SHA",
		},
		{
			name: "template_interpolation_in_run_rejected",
			mutate: func(s string) string {
				return strings.Replace(s, "./scripts/run_collector_soak.sh", "echo ${{ inputs.duration }} && ./scripts/run_collector_soak.sh", 1)
			},
			wantSubs: "interpolates ${{ directly into run:",
		},
		{
			name: "contents_write_permission_rejected",
			mutate: func(s string) string {
				return strings.Replace(s, "contents: read", "contents: write", 1)
			},
			wantSubs: "top-level permissions",
		},
		{
			name: "missing_persist_credentials_false_rejected",
			mutate: func(s string) string {
				return strings.Replace(s, "persist-credentials: false", "persist-credentials: true", 1)
			},
			wantSubs: "persist-credentials: false",
		},
		{
			name: "disabled_threshold_verification_rejected",
			mutate: func(s string) string {
				return strings.Replace(s, `SOAK_VERIFY_THRESHOLDS: "1"`, `SOAK_VERIFY_THRESHOLDS: "0"`, 1)
			},
			wantSubs: "SOAK_VERIFY_THRESHOLDS",
		},
		{
			name: "step_continue_on_error_rejected",
			mutate: func(s string) string {
				return strings.Replace(s, "- name: Run multi-signal live Collector soak and verify pass bars", "- name: Run multi-signal live Collector soak and verify pass bars\n        continue-on-error: true", 1)
			},
			wantSubs: "must not set continue-on-error: true",
		},
		{
			name: "upload_without_not_cancelled_guard_rejected",
			mutate: func(s string) string {
				return strings.Replace(s, "!cancelled() && ", "always() && ", 1)
			},
			wantSubs: "want !cancelled() guard",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mutated := tc.mutate(raw)
			if mutated == raw {
				t.Fatalf("mutation %s did not change %s", tc.name, soakWorkflowRelPath)
			}
			problems := checkCollectorSoakWorkflowContract(mutated)
			if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, tc.wantSubs) }) {
				t.Fatalf("expected problem containing %q, got %v", tc.wantSubs, problems)
			}
		})
	}
}
