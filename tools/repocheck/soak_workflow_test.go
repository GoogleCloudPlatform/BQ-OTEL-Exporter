// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/cli/testbench"
	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

const (
	soakScriptRelPath      = "scripts/run_collector_soak.sh"
	soakThresholdRelPath   = "scripts/check_soak_thresholds.sh"
	soakWorkflowRelPath    = ".github/workflows/collector-soak.yml"
	soakReportArtifactName = "soak-report.json"
	soakBashTimeout        = 30 * time.Second
)

func runBoundedSoakBash(t *testing.T, env []string, args ...string) (string, string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), soakBashTimeout)
	defer cancel()
	cmd := newBoundedBashCommand(ctx, args...)
	if env != nil {
		cmd.Env = env
	} else {
		cmd.Env = cleanBashEnv()
	}
	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf
	err := cmd.Run()
	combined := stdoutBuf.String() + stderrBuf.String()
	failIfBoundedCommandTimedOut(ctx, t, "bash "+strings.Join(args, " "), err, []byte(combined))
	return stdoutBuf.String(), stderrBuf.String(), err
}

func assertExitCode(t *testing.T, label string, err error, wantCode int, stdout, stderr string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s unexpectedly succeeded (want exit code %d); stdout=%q stderr=%q", label, wantCode, stdout, stderr)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != wantCode {
		t.Errorf("%s exit error = %v, want exit code %d\nstdout:\n%s\nstderr:\n%s", label, err, wantCode, stdout, stderr)
	}
}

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
	requirePOSIXTool(t, "python3")

	repoRoot := testsupport.RepoRoot(t)
	scriptPath := filepath.Join(repoRoot, filepath.FromSlash(soakScriptRelPath))
	thresholdPath := filepath.Join(repoRoot, filepath.FromSlash(soakThresholdRelPath))

	for _, sh := range []string{scriptPath, thresholdPath} {
		if stdout, stderr, err := runBoundedSoakBash(t, cleanBashEnv(), "-n", sh); err != nil {
			t.Fatalf("bash -n %s failed: %v\nstdout:\n%s\nstderr:\n%s", sh, err, stdout, stderr)
		}
	}

	// Build a hermetic stub `go` binary in a temp directory that records
	// NUL-delimited argv without building a Collector or running a soak.
	makeStubEnv := func(t *testing.T, extraEnv map[string]string) ([]string, string) {
		t.Helper()
		tmp := t.TempDir()
		logPath := filepath.Join(tmp, "go_calls.log")
		fakeBin := filepath.Join(tmp, "otelcol-bq")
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
		var env []string
		for k, v := range envMap {
			env = append(env, k+"="+v)
		}
		return env, logPath
	}

	readLoggedArgs := func(t *testing.T, logPath string) []string {
		t.Helper()
		raw, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatalf("reading stub log %s: %v", logPath, err)
		}
		if len(raw) == 0 {
			return nil
		}
		return strings.Split(strings.TrimSuffix(string(raw), "\x00"), "\x00")
	}

	verifyGoTestbenchCallArgs := func(args []string, wantJSONOut string, wantExtraArgs ...string) error {
		if len(args) < 2 || args[0] != "run" || args[1] != "./cmd/bq-otel-testbench" {
			return fmt.Errorf("args = %q, want prefix [\"run\" \"./cmd/bq-otel-testbench\"]", args)
		}
		rest := args[2:]
		if !slices.Contains(rest, "-mode=collector") {
			return fmt.Errorf("args = %q, missing separate -mode=collector argument", args)
		}
		if wantJSONOut != "" && !slices.Contains(rest, "-json-out="+wantJSONOut) {
			return fmt.Errorf("args = %q, missing separate %q argument", args, "-json-out="+wantJSONOut)
		}
		for _, wantArg := range wantExtraArgs {
			if !slices.Contains(rest, wantArg) {
				return fmt.Errorf("args = %q, missing separate forwarded flag %q", args, wantArg)
			}
		}
		return nil
	}

	// hasGoFlag matches single- and double-dash Go flag forms
	// (-name, --name, -name=..., --name=...).
	hasGoFlag := func(args []string, name string) bool {
		for _, arg := range args {
			flagPart, _, _ := strings.Cut(arg, "=")
			trimmed, ok := strings.CutPrefix(flagPart, "-")
			if !ok {
				continue
			}
			trimmed = strings.TrimPrefix(trimmed, "-")
			if trimmed == name {
				return true
			}
		}
		return false
	}

	verifyGenAIMixedArgs := func(args []string, jsonOut string) error {
		if err := verifyGoTestbenchCallArgs(args, jsonOut); err != nil {
			return fmt.Errorf("multisignal invocation invalid argv: %w", err)
		}
		for _, want := range []string{
			"-collector-config=example/otel-collector-config.yml",
			"-workload-profile=genai-mixed",
			"-signals=traces,logs,metrics",
			"-duration=90s",
			"-json-out=" + jsonOut,
		} {
			if !slices.Contains(args[2:], want) {
				return fmt.Errorf("multisignal invocation missing %q in %q", want, args)
			}
		}
		if hasGoFlag(args[2:], "resource-attrs") {
			return fmt.Errorf("genai-mixed invocation unexpectedly passed resource-attrs in %q", args)
		}
		return nil
	}

	verifyLiveEphemeralArgs := func(args []string) error {
		if err := verifyGoTestbenchCallArgs(args, ""); err != nil {
			return fmt.Errorf("live ephemeral invocation invalid argv: %w", err)
		}
		for _, want := range []string{
			"-collector-allow-live",
			"-project=my-live-proj",
			"-ephemeral-dataset",
			"-location=US",
		} {
			if !slices.Contains(args[2:], want) {
				return fmt.Errorf("live ephemeral invocation missing %q in %q", want, args)
			}
		}
		if hasGoFlag(args[2:], "dataset") {
			return fmt.Errorf("live ephemeral invocation unexpectedly passed dataset in %q", args)
		}
		return nil
	}

	t.Run("zero_env_defaults_preserve_backward_compatible_bqfake_logs_soak", func(t *testing.T) {
		env, logPath := makeStubEnv(t, nil)
		if stdout, stderr, err := runBoundedSoakBash(t, env, scriptPath); err != nil {
			t.Fatalf("default run_collector_soak.sh failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		args := readLoggedArgs(t, logPath)
		if err := verifyGoTestbenchCallArgs(args, ""); err != nil {
			t.Fatalf("default invocation invalid argv: %v", err)
		}
		for _, want := range []string{
			"-mode=collector",
			"-collector-config=example/otel-collector-high-volume-logs.yaml",
			"-workload-profile=access-logs",
			"-resource-attrs=16",
			"-signals=logs",
			"-soak",
			"-duration=65s",
			"-max-procs=4",
		} {
			if !slices.Contains(args[2:], want) {
				t.Errorf("default invocation missing %q in %q", want, args)
			}
		}
		for _, forbidden := range []string{"collector-allow-live", "project", "dataset", "ephemeral-dataset"} {
			if hasGoFlag(args[2:], forbidden) {
				t.Errorf("default bqfake invocation unexpectedly passed -%s in %q", forbidden, args)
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
		if stdout, stderr, err := runBoundedSoakBash(t, env, scriptPath); err != nil {
			t.Fatalf("multisignal run_collector_soak.sh failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		args := readLoggedArgs(t, logPath)
		if err := verifyGenAIMixedArgs(args, jsonOut); err != nil {
			t.Error(err)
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
		if stdout, stderr, err := runBoundedSoakBash(t, env, scriptPath); err != nil {
			t.Fatalf("live run_collector_soak.sh failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		args := readLoggedArgs(t, logPath)
		if err := verifyGoTestbenchCallArgs(args, ""); err != nil {
			t.Fatalf("live invocation invalid argv: %v", err)
		}
		for _, want := range []string{
			"-collector-allow-live",
			"-project=my-live-proj",
			"-dataset=my_soak_ds",
			"-location=EU",
			"-signals=traces,logs,metrics",
		} {
			if !slices.Contains(args[2:], want) {
				t.Errorf("live invocation missing %q in %q", want, args)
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
		if stdout, stderr, err := runBoundedSoakBash(t, env, scriptPath); err != nil {
			t.Fatalf("live ephemeral run_collector_soak.sh failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		args := readLoggedArgs(t, logPath)
		if err := verifyLiveEphemeralArgs(args); err != nil {
			t.Error(err)
		}
	})

	t.Run("forbidden_double_dash_flags_fail_closed", func(t *testing.T) {
		rawScriptBytes, err := os.ReadFile(scriptPath)
		if err != nil {
			t.Fatal(err)
		}
		rawScript := string(rawScriptBytes)

		t.Run("ephemeral_double_dash_dataset_equals", func(t *testing.T) {
			const target = `LIVE_ARGS+=("-ephemeral-dataset")`
			const mutated = `LIVE_ARGS+=("-ephemeral-dataset" "--dataset=default_ds")`
			if !strings.Contains(rawScript, target) {
				t.Fatalf("%s missing %q", soakScriptRelPath, target)
			}
			tmp := t.TempDir()
			mutatedPath := filepath.Join(tmp, "run_collector_soak.sh")
			if err := os.WriteFile(mutatedPath, []byte(strings.Replace(rawScript, target, mutated, 1)), 0o755); err != nil {
				t.Fatal(err)
			}
			env, logPath := makeStubEnv(t, map[string]string{
				"SOAK_TARGET":            "live",
				"SOAK_SIGNALS":           "traces,logs,metrics",
				"BQ_PROJECT":             "my-live-proj",
				"SOAK_EPHEMERAL_DATASET": "1",
			})
			if stdout, stderr, runErr := runBoundedSoakBash(t, env, mutatedPath); runErr != nil {
				t.Fatalf("mutated wrapper failed: %v\nstdout:\n%s\nstderr:\n%s", runErr, stdout, stderr)
			}
			args := readLoggedArgs(t, logPath)
			if err := verifyLiveEphemeralArgs(args); err == nil {
				t.Fatalf("verifyLiveEphemeralArgs(%q) = nil, want error for --dataset=default_ds", args)
			}
		})

		t.Run("ephemeral_double_dash_dataset_separate", func(t *testing.T) {
			const target = `LIVE_ARGS+=("-ephemeral-dataset")`
			const mutated = `LIVE_ARGS+=("-ephemeral-dataset" "--dataset" "default_ds")`
			if !strings.Contains(rawScript, target) {
				t.Fatalf("%s missing %q", soakScriptRelPath, target)
			}
			tmp := t.TempDir()
			mutatedPath := filepath.Join(tmp, "run_collector_soak.sh")
			if err := os.WriteFile(mutatedPath, []byte(strings.Replace(rawScript, target, mutated, 1)), 0o755); err != nil {
				t.Fatal(err)
			}
			env, logPath := makeStubEnv(t, map[string]string{
				"SOAK_TARGET":            "live",
				"SOAK_SIGNALS":           "traces,logs,metrics",
				"BQ_PROJECT":             "my-live-proj",
				"SOAK_EPHEMERAL_DATASET": "1",
			})
			if stdout, stderr, runErr := runBoundedSoakBash(t, env, mutatedPath); runErr != nil {
				t.Fatalf("mutated wrapper failed: %v\nstdout:\n%s\nstderr:\n%s", runErr, stdout, stderr)
			}
			args := readLoggedArgs(t, logPath)
			if err := verifyLiveEphemeralArgs(args); err == nil {
				t.Fatalf("verifyLiveEphemeralArgs(%q) = nil, want error for --dataset default_ds", args)
			}
		})

		t.Run("genai_mixed_double_dash_resource_attrs_equals", func(t *testing.T) {
			const target = `if [[ "${SOAK_WORKLOAD_PROFILE}" == "access-logs" || -n "${RESOURCE_ATTRS:-}" ]]; then`
			const replacement = "TESTBENCH_ARGS+=(--resource-attrs=16)\n" + target
			if !strings.Contains(rawScript, target) {
				t.Fatalf("%s missing %q", soakScriptRelPath, target)
			}
			tmp := t.TempDir()
			mutatedPath := filepath.Join(tmp, "run_collector_soak.sh")
			if err := os.WriteFile(mutatedPath, []byte(strings.Replace(rawScript, target, replacement, 1)), 0o755); err != nil {
				t.Fatal(err)
			}
			jsonOut := filepath.Join(tmp, "soak.json")
			env, logPath := makeStubEnv(t, map[string]string{
				"SOAK_SIGNALS":  "traces,logs,metrics",
				"SOAK_DURATION": "90s",
				"SOAK_JSON_OUT": jsonOut,
			})
			if stdout, stderr, runErr := runBoundedSoakBash(t, env, mutatedPath); runErr != nil {
				t.Fatalf("mutated wrapper failed: %v\nstdout:\n%s\nstderr:\n%s", runErr, stdout, stderr)
			}
			args := readLoggedArgs(t, logPath)
			if err := verifyGenAIMixedArgs(args, jsonOut); err == nil {
				t.Fatalf("verifyGenAIMixedArgs(%q, %q) = nil, want error for --resource-attrs=16", args, jsonOut)
			}
		})

		t.Run("genai_mixed_double_dash_resource_attrs_separate", func(t *testing.T) {
			const target = `if [[ "${SOAK_WORKLOAD_PROFILE}" == "access-logs" || -n "${RESOURCE_ATTRS:-}" ]]; then`
			const replacement = "TESTBENCH_ARGS+=(--resource-attrs 16)\n" + target
			if !strings.Contains(rawScript, target) {
				t.Fatalf("%s missing %q", soakScriptRelPath, target)
			}
			tmp := t.TempDir()
			mutatedPath := filepath.Join(tmp, "run_collector_soak.sh")
			if err := os.WriteFile(mutatedPath, []byte(strings.Replace(rawScript, target, replacement, 1)), 0o755); err != nil {
				t.Fatal(err)
			}
			jsonOut := filepath.Join(tmp, "soak.json")
			env, logPath := makeStubEnv(t, map[string]string{
				"SOAK_SIGNALS":  "traces,logs,metrics",
				"SOAK_DURATION": "90s",
				"SOAK_JSON_OUT": jsonOut,
			})
			if stdout, stderr, runErr := runBoundedSoakBash(t, env, mutatedPath); runErr != nil {
				t.Fatalf("mutated wrapper failed: %v\nstdout:\n%s\nstderr:\n%s", runErr, stdout, stderr)
			}
			args := readLoggedArgs(t, logPath)
			if err := verifyGenAIMixedArgs(args, jsonOut); err == nil {
				t.Fatalf("verifyGenAIMixedArgs(%q, %q) = nil, want error for --resource-attrs 16", args, jsonOut)
			}
		})

		t.Run("flag_matcher_handles_single_double_dash_and_rejects_unrelated", func(t *testing.T) {
			for _, flagArg := range []string{"-dataset", "--dataset", "-dataset=default_ds", "--dataset=default_ds"} {
				if !hasGoFlag([]string{flagArg}, "dataset") {
					t.Errorf("hasGoFlag([%q], \"dataset\") = false, want true", flagArg)
				}
			}
			for _, flagArg := range []string{"-resource-attrs", "--resource-attrs", "-resource-attrs=16", "--resource-attrs=16"} {
				if !hasGoFlag([]string{flagArg}, "resource-attrs") {
					t.Errorf("hasGoFlag([%q], \"resource-attrs\") = false, want true", flagArg)
				}
			}
			for _, nonMatch := range []string{"-ephemeral-dataset", "-json-out=/tmp/--dataset=default_ds.json", "---dataset=default_ds", "dataset=default_ds"} {
				if hasGoFlag([]string{nonMatch}, "dataset") {
					t.Errorf("hasGoFlag([%q], \"dataset\") = true, want false", nonMatch)
				}
			}
		})
	})

	t.Run("invalid_env_combinations_fail_closed_before_running_go", func(t *testing.T) {
		cases := []struct {
			name               string
			env                map[string]string
			useSentinelJSONOut bool
			wantSub            string
			wantExactStderr    bool
		}{
			{
				name:               "unknown_target",
				env:                map[string]string{"SOAK_TARGET": "staging"},
				useSentinelJSONOut: true,
				wantSub:            "unsupported SOAK_TARGET",
			},
			{
				name:               "unknown_target_with_verify",
				env:                map[string]string{"SOAK_TARGET": "staging", "SOAK_VERIFY_THRESHOLDS": "1"},
				useSentinelJSONOut: true,
				wantSub:            "unsupported SOAK_TARGET",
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
				name:               "invalid_verify_thresholds_value",
				env:                map[string]string{"SOAK_VERIFY_THRESHOLDS": "true"},
				useSentinelJSONOut: true,
				wantSub:            "SOAK_VERIFY_THRESHOLDS must be",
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
			{
				name:    "require_extended_metrics_without_verify_thresholds",
				env:     map[string]string{"SOAK_REQUIRE_EXTENDED_METRICS": "1"},
				wantSub: "SOAK_REQUIRE_EXTENDED_METRICS=1 requires SOAK_VERIFY_THRESHOLDS=1",
			},
			{
				name:               "require_extended_metrics_with_verify_thresholds_zero",
				env:                map[string]string{"SOAK_REQUIRE_EXTENDED_METRICS": "1", "SOAK_VERIFY_THRESHOLDS": "0"},
				useSentinelJSONOut: true,
				wantSub:            "SOAK_REQUIRE_EXTENDED_METRICS=1 requires SOAK_VERIFY_THRESHOLDS=1",
			},
			{
				name:    "invalid_require_goroutine_delta_value",
				env:     map[string]string{"SOAK_REQUIRE_GOROUTINE_DELTA": "yes"},
				wantSub: "SOAK_REQUIRE_GOROUTINE_DELTA must be",
			},
			{
				name:    "empty_require_goroutine_delta_value",
				env:     map[string]string{"SOAK_REQUIRE_GOROUTINE_DELTA": ""},
				wantSub: "SOAK_REQUIRE_GOROUTINE_DELTA must be",
			},
			{
				name:    "require_goroutine_delta_without_verify_thresholds",
				env:     map[string]string{"SOAK_REQUIRE_GOROUTINE_DELTA": "1"},
				wantSub: "SOAK_REQUIRE_GOROUTINE_DELTA=1 requires SOAK_VERIFY_THRESHOLDS=1",
			},
			{
				name:               "require_goroutine_delta_with_verify_thresholds_zero",
				env:                map[string]string{"SOAK_REQUIRE_GOROUTINE_DELTA": "1", "SOAK_VERIFY_THRESHOLDS": "0"},
				useSentinelJSONOut: true,
				wantSub:            "SOAK_REQUIRE_GOROUTINE_DELTA=1 requires SOAK_VERIFY_THRESHOLDS=1",
			},
			{
				name:    "ephemeral_dataset_rejected_off_live",
				env:     map[string]string{"SOAK_TARGET": "bqfake", "SOAK_EPHEMERAL_DATASET": "1"},
				wantSub: "SOAK_EPHEMERAL_DATASET=1 requires SOAK_TARGET=live",
			},
			{
				name:    "duration_below_60s",
				env:     map[string]string{"SOAK_DURATION": "59s"},
				wantSub: "must be finite and >= 60s",
			},
			{
				name:    "duration_zero",
				env:     map[string]string{"SOAK_DURATION": "0s"},
				wantSub: "must be finite and >= 60s",
			},
			{
				name:    "duration_negative",
				env:     map[string]string{"SOAK_DURATION": "-60s"},
				wantSub: "invalid SOAK_DURATION",
			},
			{
				name:    "duration_unsupported_unit",
				env:     map[string]string{"SOAK_DURATION": "1d"},
				wantSub: "invalid SOAK_DURATION",
			},
			{
				name:    "duration_whitespace",
				env:     map[string]string{"SOAK_DURATION": " 15m "},
				wantSub: "invalid SOAK_DURATION",
			},
			{
				name:               "duration_unicode_digits",
				env:                map[string]string{"SOAK_DURATION": "٦٠m", "SOAK_VERIFY_THRESHOLDS": "1"},
				useSentinelJSONOut: true,
				wantSub:            "must be a positive Go duration >= 60s",
			},
			{
				name:               "duration_unicode_digits_with_job_timeout",
				env:                map[string]string{"SOAK_DURATION": "٦٠m", "SOAK_JOB_TIMEOUT_MINUTES": "90", "SOAK_VERIFY_THRESHOLDS": "1"},
				useSentinelJSONOut: true,
				wantSub:            "must be a positive Go duration >= 60s",
			},
			{
				name:    "duration_microseconds_unicode_digits",
				env:     map[string]string{"SOAK_DURATION": "٦٠µs"},
				wantSub: "must be a positive Go duration >= 60s",
			},
			{
				name:    "duration_microseconds_valid_length_unicode_digits",
				env:     map[string]string{"SOAK_DURATION": "٦٠٠٠٠٠٠٠µs"},
				wantSub: "must be a positive Go duration >= 60s",
			},
			{
				name:    "duration_microseconds_valid_length_unicode_digits_with_job_timeout",
				env:     map[string]string{"SOAK_DURATION": "٦٠٠٠٠٠٠٠µs", "SOAK_JOB_TIMEOUT_MINUTES": "90"},
				wantSub: "must be a positive Go duration >= 60s",
			},
			{
				name:    "duration_mixed_ascii_unicode_digits",
				env:     map[string]string{"SOAK_DURATION": "1m١s"},
				wantSub: "must be a positive Go duration >= 60s",
			},
			{
				name:    "duration_mixed_ascii_unicode_digits_with_job_timeout",
				env:     map[string]string{"SOAK_DURATION": "1m١s", "SOAK_JOB_TIMEOUT_MINUTES": "90"},
				wantSub: "must be a positive Go duration >= 60s",
			},
			{
				name:    "job_timeout_unicode_digits",
				env:     map[string]string{"SOAK_DURATION": "60s", "SOAK_JOB_TIMEOUT_MINUTES": "٩٠"},
				wantSub: "must be a positive number of minutes",
			},
			{
				name:               "verify_thresholds_whitespace_expected_signals_spaces",
				env:                map[string]string{"SOAK_VERIFY_THRESHOLDS": "1", "SOAK_EXPECTED_SIGNALS": "   "},
				useSentinelJSONOut: true,
				wantSub:            "soak threshold config error: SOAK_EXPECTED_SIGNALS must list at least one signal, got '   '",
				wantExactStderr:    true,
			},
			{
				name:               "verify_thresholds_whitespace_expected_signals_tab",
				env:                map[string]string{"SOAK_VERIFY_THRESHOLDS": "1", "SOAK_EXPECTED_SIGNALS": "\t"},
				useSentinelJSONOut: true,
				wantSub:            `soak threshold config error: SOAK_EXPECTED_SIGNALS must list at least one signal, got '\t'`,
				wantExactStderr:    true,
			},
			{
				name:               "verify_thresholds_commas_only_expected_signals",
				env:                map[string]string{"SOAK_VERIFY_THRESHOLDS": "1", "SOAK_EXPECTED_SIGNALS": " , "},
				useSentinelJSONOut: true,
				wantSub:            "soak threshold config error: SOAK_EXPECTED_SIGNALS must list at least one signal, got ' , '",
				wantExactStderr:    true,
			},
			{
				name:               "verify_thresholds_duplicate_expected_signals",
				env:                map[string]string{"SOAK_VERIFY_THRESHOLDS": "1", "SOAK_EXPECTED_SIGNALS": "traces,logs,traces"},
				useSentinelJSONOut: true,
				wantSub:            "soak threshold config error: duplicate signal 'traces' in SOAK_EXPECTED_SIGNALS",
				wantExactStderr:    true,
			},
			{
				name:               "verify_thresholds_duplicate_expected_signals_after_blank_segment",
				env:                map[string]string{"SOAK_VERIFY_THRESHOLDS": "1", "SOAK_EXPECTED_SIGNALS": "logs,,logs"},
				useSentinelJSONOut: true,
				wantSub:            "soak threshold config error: duplicate signal 'logs' in SOAK_EXPECTED_SIGNALS",
				wantExactStderr:    true,
			},
			{
				name:               "verify_thresholds_duplicate_expected_signals_with_whitespace",
				env:                map[string]string{"SOAK_VERIFY_THRESHOLDS": "1", "SOAK_EXPECTED_SIGNALS": " traces , logs , traces "},
				useSentinelJSONOut: true,
				wantSub:            "soak threshold config error: duplicate signal 'traces' in SOAK_EXPECTED_SIGNALS",
				wantExactStderr:    true,
			},
			{
				name:               "verify_thresholds_duplicate_expected_signals_across_newline",
				env:                map[string]string{"SOAK_VERIFY_THRESHOLDS": "1", "SOAK_EXPECTED_SIGNALS": "traces,\nlogs,\ntraces"},
				useSentinelJSONOut: true,
				wantSub:            "soak threshold config error: duplicate signal 'traces' in SOAK_EXPECTED_SIGNALS",
				wantExactStderr:    true,
			},
			{
				name:               "verify_thresholds_duplicate_expected_signals_newline_only",
				env:                map[string]string{"SOAK_VERIFY_THRESHOLDS": "1", "SOAK_EXPECTED_SIGNALS": "logs,\nlogs"},
				useSentinelJSONOut: true,
				wantSub:            "soak threshold config error: duplicate signal 'logs' in SOAK_EXPECTED_SIGNALS",
				wantExactStderr:    true,
			},
			{
				name:               "verify_thresholds_duplicate_expected_signals_at_later_index",
				env:                map[string]string{"SOAK_VERIFY_THRESHOLDS": "1", "SOAK_EXPECTED_SIGNALS": "traces,logs,logs"},
				useSentinelJSONOut: true,
				wantSub:            "soak threshold config error: duplicate signal 'logs' in SOAK_EXPECTED_SIGNALS",
				wantExactStderr:    true,
			},
			{
				name:               "verify_thresholds_duplicate_expected_signals_wildcard",
				env:                map[string]string{"SOAK_VERIFY_THRESHOLDS": "1", "SOAK_EXPECTED_SIGNALS": "*,*"},
				useSentinelJSONOut: true,
				wantSub:            "soak threshold config error: duplicate signal '*' in SOAK_EXPECTED_SIGNALS",
				wantExactStderr:    true,
			},
			{
				name:               "verify_thresholds_duplicate_expected_signals_nbsp",
				env:                map[string]string{"SOAK_VERIFY_THRESHOLDS": "1", "SOAK_EXPECTED_SIGNALS": "traces,\u00a0traces"},
				useSentinelJSONOut: true,
				wantSub:            "soak threshold config error: duplicate signal 'traces' in SOAK_EXPECTED_SIGNALS",
				wantExactStderr:    true,
			},
			{
				name:               "verify_thresholds_duplicate_expected_signals_control_char_inside_label",
				env:                map[string]string{"SOAK_VERIFY_THRESHOLDS": "1", "SOAK_EXPECTED_SIGNALS": "lo\ngs,lo\ngs"},
				useSentinelJSONOut: true,
				wantSub:            `soak threshold config error: duplicate signal 'lo\ngs' in SOAK_EXPECTED_SIGNALS`,
				wantExactStderr:    true,
			},
			{
				name:               "verify_thresholds_control_char_only_expected_signals",
				env:                map[string]string{"SOAK_VERIFY_THRESHOLDS": "1", "SOAK_EXPECTED_SIGNALS": "\x1c"},
				useSentinelJSONOut: true,
				wantSub:            `soak threshold config error: SOAK_EXPECTED_SIGNALS must list at least one signal, got '\x1c'`,
				wantExactStderr:    true,
			},
			{
				name:               "verify_thresholds_nbsp_only_expected_signals",
				env:                map[string]string{"SOAK_VERIFY_THRESHOLDS": "1", "SOAK_EXPECTED_SIGNALS": "\u00a0"},
				useSentinelJSONOut: true,
				wantSub:            `soak threshold config error: SOAK_EXPECTED_SIGNALS must list at least one signal, got '\xa0'`,
				wantExactStderr:    true,
			},
			{
				name:    "whitespace_json_out_without_verify",
				env:     map[string]string{"SOAK_JSON_OUT": "   "},
				wantSub: "SOAK_JSON_OUT must not be whitespace-only",
			},
			{
				name: "job_budget_exceeded_30m_x_3_signals",
				env: map[string]string{
					"SOAK_SIGNALS":             "traces,logs,metrics",
					"SOAK_DURATION":            "30m",
					"SOAK_JOB_TIMEOUT_MINUTES": "90",
				},
				wantSub: "exceeding the 4500s measurement budget",
			},
			{
				name: "job_budget_exceeded_25m_x_3_signals",
				env: map[string]string{
					"SOAK_SIGNALS":             "traces,logs,metrics",
					"SOAK_DURATION":            "25m",
					"SOAK_JOB_TIMEOUT_MINUTES": "90",
				},
				wantSub: "exceeding the 4500s measurement budget",
			},
			{
				name: "job_budget_timeout_not_above_headroom",
				env: map[string]string{
					"SOAK_DURATION":            "60s",
					"SOAK_JOB_TIMEOUT_MINUTES": "15",
				},
				wantSub: "must exceed 15m setup/build/drain headroom",
			},
		}
		const sentinelContent = "{\"sentinel\":\"preserved\"}\n"
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				caseEnv := make(map[string]string, len(tc.env)+1)
				for k, v := range tc.env {
					caseEnv[k] = v
				}
				var sentinelPath string
				if tc.useSentinelJSONOut {
					sentinelPath = filepath.Join(t.TempDir(), "sentinel-soak.json")
					if err := os.WriteFile(sentinelPath, []byte(sentinelContent), 0o600); err != nil {
						t.Fatal(err)
					}
					caseEnv["SOAK_JSON_OUT"] = sentinelPath
				}
				env, logPath := makeStubEnv(t, caseEnv)
				stdout, stderr, err := runBoundedSoakBash(t, env, scriptPath)
				assertExitCode(t, tc.name, err, 2, stdout, stderr)
				if stdout != "" {
					t.Errorf("%s stdout = %q, want empty stdout", tc.name, stdout)
				}
				if tc.wantExactStderr {
					wantStderr := tc.wantSub + "\n"
					if stderr != wantStderr {
						t.Errorf("%s stderr = %q, want exact %q", tc.name, stderr, wantStderr)
					}
				} else if !strings.Contains(stderr, tc.wantSub) {
					t.Errorf("%s stderr = %q, want substring %q", tc.name, stderr, tc.wantSub)
				}
				if logData, readErr := os.ReadFile(logPath); readErr == nil && len(logData) > 0 {
					t.Errorf("%s failed validation too late; stub go was already invoked:\n%s", tc.name, string(logData))
				}
				if sentinelPath != "" {
					gotSentinel, readErr := os.ReadFile(sentinelPath)
					if readErr != nil {
						t.Fatalf("%s sentinel report missing after preflight failure: %v", tc.name, readErr)
					}
					if string(gotSentinel) != sentinelContent {
						t.Errorf("%s sentinel report modified: got %q, want %q", tc.name, string(gotSentinel), sentinelContent)
					}
				}
			})
		}
	})

	t.Run("ascii_microseconds_duration_accepted", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			env  map[string]string
		}{
			{
				name: "without_job_timeout",
				env:  map[string]string{"SOAK_DURATION": "60000000µs"},
			},
			{
				name: "with_job_timeout",
				env:  map[string]string{"SOAK_DURATION": "60000000µs", "SOAK_JOB_TIMEOUT_MINUTES": "90"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				env, logPath := makeStubEnv(t, tc.env)
				if stdout, stderr, err := runBoundedSoakBash(t, env, scriptPath); err != nil {
					t.Fatalf("expected ASCII microseconds duration to pass, got %v:\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
				}
				args := readLoggedArgs(t, logPath)
				if !slices.Contains(args, "-duration=60000000µs") {
					t.Errorf("stub go log missing -duration=60000000µs: %q", args)
				}
			})
		}
	})

	t.Run("compliant_job_budget_durations_accepted", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			signals  string
			duration string
		}{
			{name: "15m_x_3_signals", signals: "traces,logs,metrics", duration: "15m"},
			{name: "20m_x_3_signals", signals: "traces,logs,metrics", duration: "20m"},
			{name: "60m_x_1_signal", signals: "logs", duration: "60m"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				env, logPath := makeStubEnv(t, map[string]string{
					"SOAK_SIGNALS":             tc.signals,
					"SOAK_DURATION":            tc.duration,
					"SOAK_JOB_TIMEOUT_MINUTES": "90",
				})
				if stdout, stderr, err := runBoundedSoakBash(t, env, scriptPath); err != nil {
					t.Fatalf("compliant %s failed: %v\nstdout:\n%s\nstderr:\n%s", tc.name, err, stdout, stderr)
				}
				args := readLoggedArgs(t, logPath)
				if !slices.Contains(args, "-duration="+tc.duration) {
					t.Errorf("stub go log missing -duration=%s: %q", tc.duration, args)
				}
			})
		}
	})

	t.Run("verify_thresholds_end_to_end_fails_on_bad_report", func(t *testing.T) {
		requirePOSIXTool(t, "python3")
		tmp := t.TempDir()
		jsonOut := filepath.Join(tmp, "soak.json")
		fakeBin := filepath.Join(tmp, "otelcol-bq")
		if err := os.WriteFile(fakeBin, []byte("#!/usr/bin/env bash\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		badReport := `{"config":{"mode":"collector","collector_allow_live":false,"soak":true,"duration":65000000000,"signals":["logs"]},"results":[{"signal":"logs","elapsed_seconds":65.0,"batches_failed":1,"records_submitted":100,"delivered_rows":99,"reconciled":true,"unique_delivery_verified":true,"matched_rows":99,"memory":{"peak_rss_mb":50.0,"sys_mb":40.0},"telemetry":{"acknowledged_rows":99,"rejected_rows":0,"quarantined_rows":0}}]}`
		goStub := filepath.Join(tmp, "go")
		stubScript := fmt.Sprintf("#!/usr/bin/env bash\nset -euo pipefail\nprintf '%%s' %q > %q\n", badReport, jsonOut)
		if err := os.WriteFile(goStub, []byte(stubScript), 0o755); err != nil {
			t.Fatal(err)
		}
		env := []string{
			"PATH=" + tmp + string(os.PathListSeparator) + os.Getenv("PATH"),
			"COLLECTOR_BIN=" + fakeBin,
			"REBUILD_COLLECTOR=0",
			"SOAK_JSON_OUT=" + jsonOut,
			"SOAK_VERIFY_THRESHOLDS=1",
		}
		stdout, stderr, err := runBoundedSoakBash(t, env, scriptPath)
		assertExitCode(t, "verify_thresholds_end_to_end_fails_on_bad_report", err, 1, stdout, stderr)
		if stdout != "" {
			t.Errorf("stdout = %q, want empty stdout", stdout)
		}
		if !strings.Contains(stderr, "batches_failed=1") {
			t.Errorf("stderr = %q, want batches_failed=1 failure", stderr)
		}
	})

	t.Run("verify_thresholds_end_to_end_passes_on_good_report", func(t *testing.T) {
		requirePOSIXTool(t, "python3")
		tmp := t.TempDir()
		jsonOut := filepath.Join(tmp, "soak.json")
		fakeBin := filepath.Join(tmp, "otelcol-bq")
		if err := os.WriteFile(fakeBin, []byte("#!/usr/bin/env bash\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		goodReport := `{"config":{"mode":"collector","collector_allow_live":false,"soak":true,"duration":65000000000,"signals":["logs"]},"results":[{"signal":"logs","elapsed_seconds":65.0,"batches_failed":0,"records_submitted":100,"delivered_rows":100,"reconciled":true,"unique_delivery_verified":true,"matched_rows":100,"memory":{"peak_rss_mb":50.0,"sys_mb":40.0},"telemetry":{"acknowledged_rows":100,"rejected_rows":0,"quarantined_rows":0}}]}`
		goStub := filepath.Join(tmp, "go")
		stubScript := fmt.Sprintf("#!/usr/bin/env bash\nset -euo pipefail\nprintf '%%s' %q > %q\n", goodReport, jsonOut)
		if err := os.WriteFile(goStub, []byte(stubScript), 0o755); err != nil {
			t.Fatal(err)
		}
		env := []string{
			"PATH=" + tmp + string(os.PathListSeparator) + os.Getenv("PATH"),
			"COLLECTOR_BIN=" + fakeBin,
			"REBUILD_COLLECTOR=0",
			"SOAK_JSON_OUT=" + jsonOut,
			"SOAK_VERIFY_THRESHOLDS=1",
		}
		stdout, stderr, err := runBoundedSoakBash(t, env, scriptPath)
		if err != nil {
			t.Fatalf("expected SOAK_VERIFY_THRESHOLDS=1 to pass on good report, got %v:\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		if !strings.Contains(stdout, "Soak threshold verification PASSED") {
			t.Errorf("stdout = %q, want PASSED summary", stdout)
		}
	})

	runStubVerifyThresholds := func(t *testing.T, soakSignals, expectedSignals string, wantPass bool, wantSub string) {
		t.Helper()
		const goodReport = `{"config":{"mode":"collector","collector_allow_live":false,"soak":true,"duration":65000000000,"signals":["logs"]},"results":[{"signal":"logs","elapsed_seconds":65.0,"batches_failed":0,"records_submitted":100,"delivered_rows":100,"reconciled":true,"unique_delivery_verified":true,"matched_rows":100,"memory":{"peak_rss_mb":50.0,"sys_mb":40.0},"telemetry":{"acknowledged_rows":100,"rejected_rows":0,"quarantined_rows":0}}]}`
		tmp := t.TempDir()
		jsonOut := filepath.Join(tmp, "soak.json")
		logPath := filepath.Join(tmp, "go_calls.log")
		fakeBin := filepath.Join(tmp, "otelcol-bq")
		if err := os.WriteFile(fakeBin, []byte("#!/usr/bin/env bash\nexit 0\n"), 0o755); err != nil {
			t.Fatalf("os.WriteFile(%q) failed: %v", fakeBin, err)
		}
		goStub := filepath.Join(tmp, "go")
		stubScript := fmt.Sprintf("#!/usr/bin/env bash\nset -euo pipefail\nprintf '%%s\\0' \"$@\" >> %q\nprintf '%%s' %q > %q\n", logPath, goodReport, jsonOut)
		if err := os.WriteFile(goStub, []byte(stubScript), 0o755); err != nil {
			t.Fatalf("os.WriteFile(%q) failed: %v", goStub, err)
		}
		env := []string{
			"PATH=" + tmp + string(os.PathListSeparator) + os.Getenv("PATH"),
			"COLLECTOR_BIN=" + fakeBin,
			"REBUILD_COLLECTOR=0",
			"SOAK_JSON_OUT=" + jsonOut,
			"SOAK_VERIFY_THRESHOLDS=1",
			"SOAK_EXPECTED_SIGNALS=" + expectedSignals,
		}
		if soakSignals != "" {
			env = append(env, "SOAK_SIGNALS="+soakSignals)
		}
		stdout, stderr, err := runBoundedSoakBash(t, env, scriptPath)
		if wantPass {
			if err != nil {
				t.Fatalf("run_collector_soak.sh(SOAK_EXPECTED_SIGNALS=%q) got err = %v, want nil:\nstdout:\n%s\nstderr:\n%s", expectedSignals, err, stdout, stderr)
			}
			if !strings.Contains(stdout, wantSub) {
				t.Errorf("run_collector_soak.sh(SOAK_EXPECTED_SIGNALS=%q) got stdout = %q, want substring %q", expectedSignals, stdout, wantSub)
			}
		} else {
			label := fmt.Sprintf("run_collector_soak.sh(SOAK_EXPECTED_SIGNALS=%q)", expectedSignals)
			assertExitCode(t, label, err, 1, stdout, stderr)
			if stdout != "" {
				t.Errorf("%s got stdout = %q, want empty stdout", label, stdout)
			}
			if strings.Contains(stderr, "duplicate signal") {
				t.Fatalf("%s got stderr = %q, must not reject non-duplicate signal as duplicate", label, stderr)
			}
			if !strings.Contains(stderr, wantSub) {
				t.Errorf("%s got stderr = %q, want substring %q", label, stderr, wantSub)
			}
		}
		if args := readLoggedArgs(t, logPath); len(args) == 0 {
			t.Errorf("readLoggedArgs(%q) for SOAK_EXPECTED_SIGNALS=%q got %v, want non-empty stub go argv", logPath, expectedSignals, args)
		}
	}

	t.Run("verify_thresholds_expected_signals_wildcard_not_treated_as_duplicate", func(t *testing.T) {
		requirePOSIXTool(t, "python3")
		for _, tc := range []struct {
			name            string
			expectedSignals string
			wantPass        bool
			wantSub         string
		}{
			{
				name:            "logs_then_wildcard",
				expectedSignals: "logs,*",
				wantSub:         "missing expected signal '*'",
			},
			{
				name:            "wildcard_then_logs",
				expectedSignals: "*,logs",
				wantSub:         "missing expected signal '*'",
			},
			{
				name:            "leading_newline_logs",
				expectedSignals: "\nlogs",
				wantPass:        true,
				wantSub:         "Soak threshold verification PASSED",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				runStubVerifyThresholds(t, "", tc.expectedSignals, tc.wantPass, tc.wantSub)
			})
		}
	})

	t.Run("verify_thresholds_expected_signals_blank_entries_and_empty_fallback", func(t *testing.T) {
		requirePOSIXTool(t, "python3")
		for _, tc := range []struct {
			name            string
			soakSignals     string
			expectedSignals string
			wantPass        bool
			wantSub         string
		}{
			{
				name:            "blank_comma_entries_around_logs",
				expectedSignals: ",logs,,",
				wantPass:        true,
				wantSub:         "Soak threshold verification PASSED",
			},
			{
				name:            "blank_middle_entry_continues_past_empty_segment",
				expectedSignals: "logs,,missing",
				wantSub:         "missing expected signal 'missing'",
			},
			{
				name:            "empty_expected_signals_matches_default_soak_signals",
				expectedSignals: "",
				wantPass:        true,
				wantSub:         "Soak threshold verification PASSED",
			},
			{
				name:            "empty_expected_signals_falls_back_to_soak_signals",
				soakSignals:     "traces,logs",
				expectedSignals: "",
				wantSub:         "missing expected signal 'traces'",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				runStubVerifyThresholds(t, tc.soakSignals, tc.expectedSignals, tc.wantPass, tc.wantSub)
			})
		}
	})

	t.Run("conflicting_json_out_args_rejected_before_running_go", func(t *testing.T) {
		goodReport := `{"config":{"mode":"collector","collector_allow_live":false,"soak":true,"duration":65000000000,"signals":["logs"]},"results":[{"signal":"logs","elapsed_seconds":65.0,"batches_failed":0,"records_submitted":100,"delivered_rows":100,"reconciled":true,"unique_delivery_verified":true,"matched_rows":100,"memory":{"peak_rss_mb":50.0,"sys_mb":40.0},"telemetry":{"acknowledged_rows":100,"rejected_rows":0,"quarantined_rows":0}}]}`
		cases := []struct {
			name   string
			verify string
			args   []string
		}{
			{name: "single_dash_separate_verify", verify: "1", args: []string{"-json-out", "/tmp/other.json"}},
			{name: "double_dash_separate_verify", verify: "1", args: []string{"--json-out", "/tmp/other.json"}},
			{name: "single_dash_equals_verify", verify: "1", args: []string{"-json-out=/tmp/other.json"}},
			{name: "double_dash_equals_verify", verify: "1", args: []string{"--json-out=/tmp/other.json"}},
			{name: "after_other_flag_verify", verify: "1", args: []string{"-rate=100", "-json-out=/tmp/other.json"}},
			{name: "after_double_dash_flag_value_single_dash", verify: "1", args: []string{"-location", "--", "-json-out=/tmp/other.json"}},
			{name: "after_double_dash_flag_value_double_dash", verify: "1", args: []string{"--location", "--", "--json-out=/tmp/other.json"}},
			{name: "single_dash_equals_soak_json_out_only", verify: "0", args: []string{"-json-out=/tmp/other.json"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				jsonOut := filepath.Join(t.TempDir(), "stale-good.json")
				if err := os.WriteFile(jsonOut, []byte(goodReport), 0o600); err != nil {
					t.Fatal(err)
				}
				env, logPath := makeStubEnv(t, map[string]string{
					"SOAK_JSON_OUT":          jsonOut,
					"SOAK_VERIFY_THRESHOLDS": tc.verify,
				})
				cmdArgs := append([]string{scriptPath}, tc.args...)
				stdout, stderr, err := runBoundedSoakBash(t, env, cmdArgs...)
				assertExitCode(t, tc.name, err, 2, stdout, stderr)
				if stdout != "" {
					t.Errorf("%s stdout = %q, want empty stdout", tc.name, stdout)
				}
				if !strings.Contains(stderr, "SOAK_JSON_OUT") {
					t.Errorf("%s stderr = %q, want SOAK_JSON_OUT diagnostic", tc.name, stderr)
				}
				if logData, readErr := os.ReadFile(logPath); readErr == nil && len(logData) > 0 {
					t.Errorf("%s rejected -json-out too late; stub go was already invoked:\n%s", tc.name, string(logData))
				}
				gotReport, readErr := os.ReadFile(jsonOut)
				if readErr != nil {
					t.Fatalf("%s existing report %s removed on preflight failure: %v", tc.name, jsonOut, readErr)
				}
				if string(gotReport) != goodReport {
					t.Errorf("%s existing report modified on preflight failure", tc.name)
				}
			})
		}
	})

	t.Run("caller_json_out_arg_forwarded_when_soak_json_out_unset", func(t *testing.T) {
		customOut := filepath.Join(t.TempDir(), "custom.json")
		env, logPath := makeStubEnv(t, nil)
		if stdout, stderr, err := runBoundedSoakBash(t, env, scriptPath, "-json-out="+customOut); err != nil {
			t.Fatalf("expected caller -json-out to succeed when SOAK_JSON_OUT is unset, got %v:\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		args := readLoggedArgs(t, logPath)
		if err := verifyGoTestbenchCallArgs(args, customOut, "-json-out="+customOut); err != nil {
			t.Errorf("stub go invocation invalid argv: %v", err)
		}
	})

	t.Run("require_extended_metrics_with_verify_thresholds_enforced_end_to_end", func(t *testing.T) {
		requirePOSIXTool(t, "python3")
		tmp := t.TempDir()
		jsonOut := filepath.Join(tmp, "soak.json")
		fakeBin := filepath.Join(tmp, "otelcol-bq")
		if err := os.WriteFile(fakeBin, []byte("#!/usr/bin/env bash\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		reportWithoutExtended := `{"config":{"mode":"collector","collector_allow_live":false,"soak":true,"duration":65000000000,"signals":["logs"]},"results":[{"signal":"logs","elapsed_seconds":65.0,"batches_failed":0,"records_submitted":100,"delivered_rows":100,"reconciled":true,"unique_delivery_verified":true,"matched_rows":100,"memory":{"peak_rss_mb":50.0,"sys_mb":40.0},"telemetry":{"acknowledged_rows":100,"rejected_rows":0,"quarantined_rows":0}}]}`
		goStub := filepath.Join(tmp, "go")
		stubScript := fmt.Sprintf("#!/usr/bin/env bash\nset -euo pipefail\nprintf '%%s' %q > %q\n", reportWithoutExtended, jsonOut)
		if err := os.WriteFile(goStub, []byte(stubScript), 0o755); err != nil {
			t.Fatal(err)
		}
		env := []string{
			"PATH=" + tmp + string(os.PathListSeparator) + os.Getenv("PATH"),
			"COLLECTOR_BIN=" + fakeBin,
			"REBUILD_COLLECTOR=0",
			"SOAK_JSON_OUT=" + jsonOut,
			"SOAK_VERIFY_THRESHOLDS=1",
			"SOAK_REQUIRE_EXTENDED_METRICS=1",
		}
		stdout, stderr, err := runBoundedSoakBash(t, env, scriptPath)
		assertExitCode(t, "require_extended_metrics_with_verify_thresholds", err, 1, stdout, stderr)
		if stdout != "" {
			t.Errorf("stdout = %q, want empty stdout", stdout)
		}
		if !strings.Contains(stderr, "RSS slope check requested") {
			t.Errorf("stderr = %q, want missing extended metrics failure", stderr)
		}

		reportWithExtended := `{"config":{"mode":"collector","collector_allow_live":false,"soak":true,"duration":65000000000,"signals":["logs"]},"results":[{"signal":"logs","elapsed_seconds":65.0,"batches_failed":0,"records_submitted":100,"delivered_rows":100,"reconciled":true,"unique_delivery_verified":true,"matched_rows":100,"memory":{"peak_rss_mb":50.0,"sys_mb":40.0,"rss_slope_mb_per_hr":1.0,"rss_drift_pct":0.5,"goroutine_delta":0,"fd_delta":0},"telemetry":{"acknowledged_rows":100,"rejected_rows":0,"quarantined_rows":0,"unresolved_results":0}}]}`
		stubScriptPass := fmt.Sprintf("#!/usr/bin/env bash\nset -euo pipefail\nprintf '%%s' %q > %q\n", reportWithExtended, jsonOut)
		if err := os.WriteFile(goStub, []byte(stubScriptPass), 0o755); err != nil {
			t.Fatal(err)
		}
		stdoutPass, stderrPass, errPass := runBoundedSoakBash(t, env, scriptPath)
		if errPass != nil {
			t.Fatalf("expected report with extended metrics to pass, got %v:\nstdout:\n%s\nstderr:\n%s", errPass, stdoutPass, stderrPass)
		}
		if !strings.Contains(stdoutPass, "Soak threshold verification PASSED") {
			t.Errorf("stdout = %q, want PASSED summary", stdoutPass)
		}
	})

	t.Run("conflicting_budget_args_rejected_before_running_go", func(t *testing.T) {
		cases := []struct {
			name string
			args []string
		}{
			{name: "single_dash_duration_equals", args: []string{"-duration=60m"}},
			{name: "double_dash_duration_equals", args: []string{"--duration=60m"}},
			{name: "single_dash_duration_separate", args: []string{"-duration", "60m"}},
			{name: "double_dash_duration_separate", args: []string{"--duration", "60m"}},
			{name: "single_dash_signals_equals", args: []string{"-signals=traces,logs,metrics"}},
			{name: "double_dash_signals_separate", args: []string{"--signals", "traces,logs,metrics"}},
			{name: "single_dash_sweep_equals", args: []string{"-stream-pool-sweep=1,2,4,8"}},
			{name: "double_dash_sweep_separate", args: []string{"--stream-pool-sweep", "1,2,4,8"}},
			{name: "after_double_dash_flag_value", args: []string{"-location", "--", "-duration=60m"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				env, logPath := makeStubEnv(t, map[string]string{
					"SOAK_SIGNALS":             "logs",
					"SOAK_DURATION":            "15m",
					"SOAK_JOB_TIMEOUT_MINUTES": "90",
				})
				cmdArgs := append([]string{scriptPath}, tc.args...)
				stdout, stderr, err := runBoundedSoakBash(t, env, cmdArgs...)
				assertExitCode(t, tc.name, err, 2, stdout, stderr)
				if stdout != "" {
					t.Errorf("%s stdout = %q, want empty stdout", tc.name, stdout)
				}
				if !strings.Contains(stderr, "SOAK_JOB_TIMEOUT_MINUTES") {
					t.Errorf("%s stderr = %q, want SOAK_JOB_TIMEOUT_MINUTES diagnostic", tc.name, stderr)
				}
				if logData, readErr := os.ReadFile(logPath); readErr == nil && len(logData) > 0 {
					t.Errorf("%s rejected conflicting arg too late; stub go was already invoked:\n%s", tc.name, string(logData))
				}
			})
		}
	})

	t.Run("stale_soak_json_out_removed_before_go_run_prevents_false_pass_on_help", func(t *testing.T) {
		tmp := t.TempDir()
		jsonOut := filepath.Join(tmp, "soak.json")
		staleGoodReport := `{"config":{"mode":"collector","collector_allow_live":false,"soak":true,"duration":65000000000,"signals":["logs"]},"results":[{"signal":"logs","elapsed_seconds":65.0,"batches_failed":0,"records_submitted":100,"delivered_rows":100,"reconciled":true,"unique_delivery_verified":true,"matched_rows":100,"memory":{"peak_rss_mb":50.0,"sys_mb":40.0},"telemetry":{"acknowledged_rows":100,"rejected_rows":0,"quarantined_rows":0}}]}`
		if err := os.WriteFile(jsonOut, []byte(staleGoodReport), 0o600); err != nil {
			t.Fatal(err)
		}
		// Stub `go` exits 0 without writing jsonOut, simulating `bq-otel-testbench --help`.
		env, logPath := makeStubEnv(t, map[string]string{
			"SOAK_JSON_OUT":          jsonOut,
			"SOAK_VERIFY_THRESHOLDS": "1",
		})
		stdout, stderr, err := runBoundedSoakBash(t, env, scriptPath, "--help")
		assertExitCode(t, "stale_soak_json_out_removed_before_go_run_prevents_false_pass_on_help", err, 1, stdout, stderr)
		if stdout != "" {
			t.Errorf("stdout = %q, want empty stdout", stdout)
		}
		if !strings.Contains(stderr, "soak report file not found") {
			t.Errorf("stderr = %q, want missing soak report file error", stderr)
		}
		args := readLoggedArgs(t, logPath)
		if err := verifyGoTestbenchCallArgs(args, jsonOut, "--help"); err != nil {
			t.Errorf("expected stub go to preserve argv boundaries with --help: %v", err)
		}
	})

	t.Run("verify_thresholds_end_to_end_fails_with_exit_1_on_empty_or_missing_results", func(t *testing.T) {
		requirePOSIXTool(t, "python3")
		reportCases := []struct {
			name        string
			writeReport bool
			reportJSON  string
			wantStderr  func(jsonOut string) string
		}{
			{
				name:        "empty_results_array",
				writeReport: true,
				reportJSON:  `{"config":{"mode":"collector","collector_allow_live":false,"soak":true,"duration":65000000000,"signals":["logs"]},"results":[]}`,
				wantStderr:  func(string) string { return "soak report has no results\n" },
			},
			{
				name:        "null_results",
				writeReport: true,
				reportJSON:  `{"config":{"mode":"collector","collector_allow_live":false,"soak":true,"duration":65000000000,"signals":["logs"]},"results":null}`,
				wantStderr:  func(string) string { return "soak report has no results\n" },
			},
			{
				name:        "missing_results_key",
				writeReport: true,
				reportJSON:  `{"config":{"mode":"collector","collector_allow_live":false,"soak":true,"duration":65000000000,"signals":["logs"]}}`,
				wantStderr:  func(string) string { return "soak report has no results\n" },
			},
			{
				name:        "missing_report_file",
				writeReport: false,
				wantStderr:  func(jsonOut string) string { return fmt.Sprintf("error: soak report file not found: %s\n", jsonOut) },
			},
		}
		stdoutCases := []struct {
			name       string
			stubStdout string
		}{
			{name: "silent_testbench_stub", stubStdout: ""},
			{name: "testbench_stub_writes_stdout", stubStdout: "testbench markdown summary\n"},
		}
		for _, rc := range reportCases {
			for _, sc := range stdoutCases {
				caseName := rc.name + "/" + sc.name
				t.Run(caseName, func(t *testing.T) {
					tmp := t.TempDir()
					jsonOut := filepath.Join(tmp, "soak.json")
					fakeBin := filepath.Join(tmp, "otelcol-bq")
					if err := os.WriteFile(fakeBin, []byte("#!/usr/bin/env bash\nexit 0\n"), 0o755); err != nil {
						t.Fatal(err)
					}
					goStub := filepath.Join(tmp, "go")
					var stubBuilder strings.Builder
					stubBuilder.WriteString("#!/usr/bin/env bash\nset -euo pipefail\n")
					fmt.Fprintf(&stubBuilder, "printf '%%s' %s\n", posixSingleQuote(sc.stubStdout))
					if rc.writeReport {
						fmt.Fprintf(&stubBuilder, "printf '%%s' %s > %s\n", posixSingleQuote(rc.reportJSON), posixSingleQuote(jsonOut))
					}
					if err := os.WriteFile(goStub, []byte(stubBuilder.String()), 0o755); err != nil {
						t.Fatal(err)
					}
					env := cleanBashEnv(
						"PATH="+tmp+string(os.PathListSeparator)+os.Getenv("PATH"),
						"COLLECTOR_BIN="+fakeBin,
						"REBUILD_COLLECTOR=0",
						"SOAK_JSON_OUT="+jsonOut,
						"SOAK_VERIFY_THRESHOLDS=1",
					)
					stdout, stderr, err := runBoundedSoakBash(t, env, scriptPath)
					assertExitCode(t, caseName, err, 1, stdout, stderr)
					if stdout != sc.stubStdout {
						t.Errorf("%s stdout = %q, want %q", caseName, stdout, sc.stubStdout)
					}
					wantStderr := fmt.Sprintf("Using custom Collector binary: %s\n%s", fakeBin, rc.wantStderr(jsonOut))
					if stderr != wantStderr {
						t.Errorf("%s stderr = %q, want exact %q", caseName, stderr, wantStderr)
					}
				})
			}
		}
	})

	t.Run("unverified_run_preserves_existing_soak_json_out_on_help_and_bad_flag", func(t *testing.T) {
		const keptReport = `{"config":{"mode":"collector","collector_allow_live":false,"soak":true,"duration":65000000000,"signals":["logs"]},"results":[{"signal":"logs","elapsed_seconds":65.0,"batches_failed":0,"records_submitted":100,"delivered_rows":100,"reconciled":true,"unique_delivery_verified":true,"matched_rows":100,"memory":{"peak_rss_mb":50.0,"sys_mb":40.0},"telemetry":{"acknowledged_rows":100,"rejected_rows":0,"quarantined_rows":0}}]}`
		for _, tc := range []struct {
			name         string
			verifyEnv    string
			setVerifyEnv bool
			stubExitCode int
			args         []string
		}{
			{
				name:         "unset_verify_help",
				setVerifyEnv: false,
				stubExitCode: 0,
				args:         []string{"--help"},
			},
			{
				name:         "zero_verify_help",
				verifyEnv:    "0",
				setVerifyEnv: true,
				stubExitCode: 0,
				args:         []string{"--help"},
			},
			{
				name:         "zero_verify_bad_format_flag",
				verifyEnv:    "0",
				setVerifyEnv: true,
				stubExitCode: 1,
				args:         []string{"-format=bogus"},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tmp := t.TempDir()
				jsonOut := filepath.Join(tmp, "kept-soak.json")
				if err := os.WriteFile(jsonOut, []byte(keptReport), 0o600); err != nil {
					t.Fatal(err)
				}
				fakeBin := filepath.Join(tmp, "otelcol-bq")
				if err := os.WriteFile(fakeBin, []byte("#!/usr/bin/env bash\nexit 0\n"), 0o755); err != nil {
					t.Fatal(err)
				}
				logPath := filepath.Join(tmp, "go_calls.log")
				goStub := filepath.Join(tmp, "go")
				stubScript := fmt.Sprintf(
					"#!/usr/bin/env bash\nset -euo pipefail\nprintf '%%s\\0' \"$@\" >> \"${GO_STUB_LOG}\"\nfor arg in \"$@\"; do\n  if [[ \"$arg\" == \"${GO_STUB_WANT_ARG}\" ]]; then\n    exit %d\n  fi\ndone\nexit 99\n",
					tc.stubExitCode,
				)
				if err := os.WriteFile(goStub, []byte(stubScript), 0o755); err != nil {
					t.Fatal(err)
				}
				env := []string{
					"PATH=" + tmp + string(os.PathListSeparator) + os.Getenv("PATH"),
					"COLLECTOR_BIN=" + fakeBin,
					"REBUILD_COLLECTOR=0",
					"SOAK_JSON_OUT=" + jsonOut,
					"GO_STUB_LOG=" + logPath,
					"GO_STUB_WANT_ARG=" + tc.args[0],
				}
				if tc.setVerifyEnv {
					env = append(env, "SOAK_VERIFY_THRESHOLDS="+tc.verifyEnv)
				}
				cmdArgs := append([]string{scriptPath}, tc.args...)
				stdout, stderr, err := runBoundedSoakBash(t, env, cmdArgs...)
				if tc.stubExitCode == 0 && err != nil {
					t.Fatalf("%s unexpectedly failed: %v\nstdout:\n%s\nstderr:\n%s", tc.name, err, stdout, stderr)
				}
				if tc.stubExitCode != 0 {
					assertExitCode(t, tc.name, err, tc.stubExitCode, stdout, stderr)
				}
				args := readLoggedArgs(t, logPath)
				if verifyErr := verifyGoTestbenchCallArgs(args, jsonOut, tc.args...); verifyErr != nil {
					t.Errorf("%s %v", tc.name, verifyErr)
				}
				gotBytes, readErr := os.ReadFile(jsonOut)
				if readErr != nil {
					t.Fatalf("%s existing SOAK_JSON_OUT deleted when verification was off: %v", tc.name, readErr)
				}
				if string(gotBytes) != keptReport {
					t.Errorf("%s existing SOAK_JSON_OUT modified: got %q, want %q", tc.name, string(gotBytes), keptReport)
				}
			})
		}
	})

	t.Run("mutated_joined_testbench_args_fails_closed", func(t *testing.T) {
		rawScriptBytes, err := os.ReadFile(scriptPath)
		if err != nil {
			t.Fatal(err)
		}
		const targetCall = `go run ./cmd/bq-otel-testbench "${TESTBENCH_ARGS[@]}" ${1+"$@"}`
		const mutatedCall = `go run ./cmd/bq-otel-testbench "${TESTBENCH_ARGS[*]}" ${1+"$@"}`
		rawScript := string(rawScriptBytes)
		if !strings.Contains(rawScript, targetCall) {
			t.Fatalf("%s missing expected invocation %q", soakScriptRelPath, targetCall)
		}
		mutatedScript := strings.Replace(rawScript, targetCall, mutatedCall, 1)

		tmp := t.TempDir()
		mutatedPath := filepath.Join(tmp, "run_collector_soak.sh")
		if err := os.WriteFile(mutatedPath, []byte(mutatedScript), 0o755); err != nil {
			t.Fatal(err)
		}
		jsonOut := filepath.Join(tmp, "soak.json")
		env, logPath := makeStubEnv(t, map[string]string{
			"SOAK_JSON_OUT": jsonOut,
		})
		if stdout, stderr, runErr := runBoundedSoakBash(t, env, mutatedPath, "--help"); runErr != nil {
			t.Fatalf("mutated wrapper failed before stub: %v\nstdout:\n%s\nstderr:\n%s", runErr, stdout, stderr)
		}
		args := readLoggedArgs(t, logPath)
		if verifyErr := verifyGoTestbenchCallArgs(args, jsonOut, "--help"); verifyErr == nil {
			t.Fatalf("verifyGoTestbenchCallArgs(%q, %q, \"--help\") = nil, want error for joined TESTBENCH_ARGS[*]", args, jsonOut)
		}
	})

	t.Run("default_soak_runs_and_validates_duration_without_python3_in_path", func(t *testing.T) {
		binDir := t.TempDir()
		for _, tool := range []string{"bash", "dirname"} {
			p, err := exec.LookPath(tool)
			if err != nil {
				t.Skipf("%s not found in PATH: %v", tool, err)
			}
			if err := os.Symlink(p, filepath.Join(binDir, tool)); err != nil {
				t.Fatal(err)
			}
		}
		logPath := filepath.Join(binDir, "go_calls.log")
		fakeBin := filepath.Join(binDir, "otelcol-bq")
		if err := os.WriteFile(fakeBin, []byte("#!/usr/bin/env bash\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		goStub := filepath.Join(binDir, "go")
		stubScript := "#!/usr/bin/env bash\nset -euo pipefail\nprintf '%s\\0' \"$@\" >> \"${GO_STUB_LOG}\"\n"
		if err := os.WriteFile(goStub, []byte(stubScript), 0o755); err != nil {
			t.Fatal(err)
		}
		baseEnv := []string{
			"PATH=" + binDir,
			"COLLECTOR_BIN=" + fakeBin,
			"REBUILD_COLLECTOR=0",
			"GO_STUB_LOG=" + logPath,
		}
		if stdout, stderr, err := runBoundedSoakBash(t, baseEnv, scriptPath); err != nil {
			t.Fatalf("expected default run_collector_soak.sh to succeed without python3 in PATH, got %v:\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		args := readLoggedArgs(t, logPath)
		if err := verifyGoTestbenchCallArgs(args, "", "-duration=65s"); err != nil {
			t.Errorf("stub go invocation invalid argv: %v", err)
		}

		for _, badDur := range []string{"59s", "0m", "-60s", "1d"} {
			badLog := filepath.Join(t.TempDir(), "bad_go.log")
			badStubDir := t.TempDir()
			for _, tool := range []string{"bash", "dirname"} {
				p, _ := exec.LookPath(tool)
				if err := os.Symlink(p, filepath.Join(badStubDir, tool)); err != nil {
					t.Fatal(err)
				}
			}
			badGo := filepath.Join(badStubDir, "go")
			if err := os.WriteFile(badGo, []byte(fmt.Sprintf("#!/usr/bin/env bash\nprintf 'RAN' >> %q\n", badLog)), 0o755); err != nil {
				t.Fatal(err)
			}
			badEnv := []string{
				"PATH=" + badStubDir,
				"COLLECTOR_BIN=" + fakeBin,
				"REBUILD_COLLECTOR=0",
				"SOAK_DURATION=" + badDur,
			}
			stdout, stderr, err := runBoundedSoakBash(t, badEnv, scriptPath)
			assertExitCode(t, "SOAK_DURATION="+badDur, err, 2, stdout, stderr)
			if stdout != "" {
				t.Errorf("SOAK_DURATION=%q stdout = %q, want empty stdout", badDur, stdout)
			}
			if !strings.Contains(stderr, "SOAK_DURATION") {
				t.Errorf("SOAK_DURATION=%q stderr = %q, want SOAK_DURATION diagnostic", badDur, stderr)
			}
			if data, readErr := os.ReadFile(badLog); readErr == nil && len(data) > 0 {
				t.Errorf("SOAK_DURATION=%q invoked go before failing validation", badDur)
			}
		}

		// When SOAK_VERIFY_THRESHOLDS=1 is requested without python3, fail fast upfront before running go.
		noPyVerifyLog := filepath.Join(t.TempDir(), "verify_go.log")
		noPyVerifyDir := t.TempDir()
		for _, tool := range []string{"bash", "dirname"} {
			p, _ := exec.LookPath(tool)
			if err := os.Symlink(p, filepath.Join(noPyVerifyDir, tool)); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(noPyVerifyDir, "go"), []byte(fmt.Sprintf("#!/usr/bin/env bash\nprintf 'RAN' >> %q\n", noPyVerifyLog)), 0o755); err != nil {
			t.Fatal(err)
		}
		noPyVerifyEnv := []string{
			"PATH=" + noPyVerifyDir,
			"COLLECTOR_BIN=" + fakeBin,
			"REBUILD_COLLECTOR=0",
			"SOAK_VERIFY_THRESHOLDS=1",
			"SOAK_JSON_OUT=" + filepath.Join(t.TempDir(), "soak.json"),
		}
		stdoutVerify, stderrVerify, errVerify := runBoundedSoakBash(t, noPyVerifyEnv, scriptPath)
		assertExitCode(t, "SOAK_VERIFY_THRESHOLDS=1_no_python3", errVerify, 2, stdoutVerify, stderrVerify)
		if stdoutVerify != "" {
			t.Errorf("stdout = %q, want empty stdout", stdoutVerify)
		}
		const wantNoPyStderr = "error: python3 is required when SOAK_VERIFY_THRESHOLDS=1\n"
		if stderrVerify != wantNoPyStderr {
			t.Errorf("stderr = %q, want exact %q", stderrVerify, wantNoPyStderr)
		}
		if data, readErr := os.ReadFile(noPyVerifyLog); readErr == nil && len(data) > 0 {
			t.Errorf("SOAK_VERIFY_THRESHOLDS=1 without python3 invoked go before failing preflight")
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
				Soak:               true,
				Duration:           900 * time.Second,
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

	runCheckerRaw := func(t *testing.T, raw []byte, extraEnv map[string]string) (string, string, error) {
		t.Helper()
		p := filepath.Join(t.TempDir(), "report.json")
		if err := os.WriteFile(p, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		extra := make([]string, 0, len(extraEnv))
		for k, v := range extraEnv {
			extra = append(extra, k+"="+v)
		}
		slices.Sort(extra)
		return runBoundedSoakBash(t, cleanBashEnv(extra...), checker, p)
	}

	runCheckerMap := func(t *testing.T, m map[string]any, extraEnv map[string]string) (string, string, error) {
		t.Helper()
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return runCheckerRaw(t, raw, extraEnv)
	}

	t.Run("standalone_full_report_passes_without_expected_signals_env", func(t *testing.T) {
		raw, err := json.Marshal(makeRealReport(true))
		if err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runCheckerRaw(t, raw, nil)
		if err != nil {
			t.Fatalf("standalone full report unexpectedly failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		if stderr != "" {
			t.Errorf("stderr = %q, want empty stderr", stderr)
		}
	})

	t.Run("standalone_empty_expected_signals_passes", func(t *testing.T) {
		raw, err := json.Marshal(makeRealReport(true))
		if err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runCheckerRaw(t, raw, map[string]string{"SOAK_EXPECTED_SIGNALS": ""})
		if err != nil {
			t.Fatalf("empty SOAK_EXPECTED_SIGNALS unexpectedly failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		if stderr != "" {
			t.Errorf("stderr = %q, want empty stderr", stderr)
		}
	})

	t.Run("standalone_expected_signals_skips_blank_comma_entries", func(t *testing.T) {
		raw, err := json.Marshal(makeRealReport(true))
		if err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runCheckerRaw(t, raw, map[string]string{"SOAK_EXPECTED_SIGNALS": ",logs,,traces,"})
		if err != nil {
			t.Fatalf("blank-entry SOAK_EXPECTED_SIGNALS unexpectedly failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		if stderr != "" {
			t.Errorf("stderr = %q, want empty stderr", stderr)
		}
	})

	t.Run("standalone_expected_signals_checks_entries_after_blank_segment", func(t *testing.T) {
		raw, err := json.Marshal(makeRealReport(true))
		if err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runCheckerRaw(t, raw, map[string]string{"SOAK_EXPECTED_SIGNALS": ",logs,,missing,"})
		assertExitCode(t, "standalone_expected_signals_checks_entries_after_blank_segment", err, 1, stdout, stderr)
		if stdout != "" {
			t.Errorf("stdout = %q, want empty stdout", stdout)
		}
		const wantSub = "missing expected signal 'missing'"
		if !strings.Contains(stderr, wantSub) {
			t.Errorf("stderr = %q, want substring %q", stderr, wantSub)
		}
	})

	t.Run("standalone_config_signals_trimmed_whitespace_passes", func(t *testing.T) {
		m := marshalToMap(t, makeRealReport(true))
		m["config"].(map[string]any)["signals"] = []any{" traces ", "logs", "metrics"}
		stdout, stderr, err := runCheckerMap(t, m, nil)
		if err != nil {
			t.Fatalf("whitespace-padded config.signals unexpectedly failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		if stderr != "" {
			t.Errorf("stderr = %q, want empty stderr", stderr)
		}
	})

	t.Run("standalone_partial_report_missing_configured_signals_fails_closed", func(t *testing.T) {
		m := marshalToMap(t, makeRealReport(true))
		m["results"] = m["results"].([]any)[:1] // only traces; config.signals still lists traces, logs, metrics
		stdout, stderr, err := runCheckerMap(t, m, nil)
		assertExitCode(t, "standalone_partial_report_missing_configured_signals_fails_closed", err, 1, stdout, stderr)
		if stdout != "" {
			t.Errorf("stdout = %q, want empty stdout", stdout)
		}
		for _, want := range []string{"missing configured signal 'logs'", "missing configured signal 'metrics'"} {
			if !strings.Contains(stderr, want) {
				t.Errorf("stderr = %q, want substring %q", stderr, want)
			}
		}
	})

	t.Run("config_signals_enforced_even_when_expected_signals_is_narrower", func(t *testing.T) {
		m := marshalToMap(t, makeRealReport(true))
		m["results"] = m["results"].([]any)[:1] // only traces
		stdout, stderr, err := runCheckerMap(t, m, map[string]string{"SOAK_EXPECTED_SIGNALS": "traces"})
		assertExitCode(t, "config_signals_enforced_even_when_expected_signals_is_narrower", err, 1, stdout, stderr)
		if stdout != "" {
			t.Errorf("stdout = %q, want empty stdout", stdout)
		}
		for _, want := range []string{"missing configured signal 'logs'", "missing configured signal 'metrics'"} {
			if !strings.Contains(stderr, want) {
				t.Errorf("stderr = %q, want substring %q", stderr, want)
			}
		}
	})

	t.Run("expected_signals_enforced_even_when_config_signals_is_narrower", func(t *testing.T) {
		m := marshalToMap(t, makeRealReport(true))
		m["config"].(map[string]any)["signals"] = []any{"traces", "logs"}
		m["results"] = m["results"].([]any)[:2]
		stdout, stderr, err := runCheckerMap(t, m, map[string]string{"SOAK_EXPECTED_SIGNALS": "traces,logs,metrics"})
		assertExitCode(t, "expected_signals_enforced_even_when_config_signals_is_narrower", err, 1, stdout, stderr)
		if stdout != "" {
			t.Errorf("stdout = %q, want empty stdout", stdout)
		}
		if !strings.Contains(stderr, "missing expected signal 'metrics'") {
			t.Errorf("stderr = %q, want missing expected signal 'metrics'", stderr)
		}
		if strings.Contains(stderr, "missing configured signal") {
			t.Errorf("stderr = %q, unexpectedly reported missing configured signal", stderr)
		}
	})

	t.Run("standalone_missing_report_file_fails_with_exit_1", func(t *testing.T) {
		missingPath := filepath.Join(t.TempDir(), "does-not-exist.json")
		stdout, stderr, err := runBoundedSoakBash(t, cleanBashEnv(), checker, missingPath)
		assertExitCode(t, "standalone_missing_report_file_fails_with_exit_1", err, 1, stdout, stderr)
		if stdout != "" {
			t.Errorf("stdout = %q, want empty stdout", stdout)
		}
		wantStderr := fmt.Sprintf("error: soak report file not found: %s\n", missingPath)
		if stderr != wantStderr {
			t.Errorf("stderr = %q, want exact %q", stderr, wantStderr)
		}
	})

	t.Run("standalone_wrong_arg_count_fails_with_exit_2_usage", func(t *testing.T) {
		raw, err := json.Marshal(makeRealReport(true))
		if err != nil {
			t.Fatal(err)
		}
		tmp := t.TempDir()
		p1 := filepath.Join(tmp, "report1.json")
		p2 := filepath.Join(tmp, "report2.json")
		for _, p := range []string{p1, p2} {
			if err := os.WriteFile(p, raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		wantStderr := fmt.Sprintf("usage: %s <soak-report.json>\n", checker)
		for _, tc := range []struct {
			name string
			args []string
		}{
			{name: "zero_args", args: []string{checker}},
			{name: "two_args", args: []string{checker, p1, p2}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				stdout, stderr, runErr := runBoundedSoakBash(t, cleanBashEnv(), tc.args...)
				assertExitCode(t, tc.name, runErr, 2, stdout, stderr)
				if stdout != "" {
					t.Errorf("%s stdout = %q, want empty stdout", tc.name, stdout)
				}
				if stderr != wantStderr {
					t.Errorf("%s stderr = %q, want exact %q", tc.name, stderr, wantStderr)
				}
			})
		}
	})

	t.Run("isolated_from_ambient_bash_env_and_soak_vars", func(t *testing.T) {
		noisyEnv := filepath.Join(t.TempDir(), "noisy_bash_env.sh")
		if err := os.WriteFile(noisyEnv, []byte("echo 'ambient bash_env stdout'\necho 'ambient bash_env stderr' >&2\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("BASH_ENV", noisyEnv)
		t.Setenv("SOAK_TARGET", "bogus")
		t.Setenv("SOAK_EXPECTED_SIGNALS", "nonexistent")

		raw, err := json.Marshal(makeRealReport(true))
		if err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runCheckerRaw(t, raw, nil)
		if err != nil {
			t.Fatalf("passing report failed under polluted ambient env: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		if stderr != "" {
			t.Errorf("passing report stderr = %q, want empty stderr", stderr)
		}
		const wantPassStdout = "Soak threshold verification PASSED (live) for signals: logs,metrics,traces\n"
		if stdout != wantPassStdout {
			t.Errorf("passing report stdout = %q, want exact %q", stdout, wantPassStdout)
		}

		missingPath := filepath.Join(t.TempDir(), "missing.json")
		stdoutMiss, stderrMiss, errMiss := runBoundedSoakBash(t, cleanBashEnv(), checker, missingPath)
		assertExitCode(t, "missing_report_under_polluted_env", errMiss, 1, stdoutMiss, stderrMiss)
		if stdoutMiss != "" {
			t.Errorf("missing report stdout = %q, want empty stdout", stdoutMiss)
		}
		wantMissStderr := fmt.Sprintf("error: soak report file not found: %s\n", missingPath)
		if stderrMiss != wantMissStderr {
			t.Errorf("missing report stderr = %q, want exact %q", stderrMiss, wantMissStderr)
		}

		stdoutUsage, stderrUsage, errUsage := runBoundedSoakBash(t, nil, checker)
		assertExitCode(t, "usage_under_polluted_env", errUsage, 2, stdoutUsage, stderrUsage)
		if stdoutUsage != "" {
			t.Errorf("usage stdout = %q, want empty stdout", stdoutUsage)
		}
		wantUsageStderr := fmt.Sprintf("usage: %s <soak-report.json>\n", checker)
		if stderrUsage != wantUsageStderr {
			t.Errorf("usage stderr = %q, want exact %q", stderrUsage, wantUsageStderr)
		}
	})

	t.Run("single_process_mode_high_sys_mb_not_treated_as_end_rss", func(t *testing.T) {
		m := marshalToMap(t, makeRealReport(true))
		m["config"].(map[string]any)["mode"] = "live"
		mem := m["results"].([]any)[0].(map[string]any)["memory"].(map[string]any)
		mem["rss_start_mb"] = 50.0
		mem["sys_mb"] = 500.0
		stdout, stderr, err := runCheckerMap(t, m, nil)
		if err != nil {
			t.Fatalf("expected single-process mode to ignore Go MemStats.Sys as end RSS, got %v:\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		if stderr != "" {
			t.Errorf("stderr = %q, want empty stderr", stderr)
		}
		// Negative control: identical memory fields in collector mode fall back to sys_mb and fail default 5% drift / 5 MiB/hr bars.
		m["config"].(map[string]any)["mode"] = "collector"
		stdoutCollector, stderrCollector, errCollector := runCheckerMap(t, m, nil)
		assertExitCode(t, "single_process_mode_collector_negative_control", errCollector, 1, stdoutCollector, stderrCollector)
		if stdoutCollector != "" {
			t.Errorf("collector negative control stdout = %q, want empty stdout", stdoutCollector)
		}
		if !strings.Contains(stderrCollector, "derived RSS") {
			t.Errorf("collector negative control stderr = %q, want derived RSS failure", stderrCollector)
		}
	})

	t.Run("collector_invalid_rss_end_mb_does_not_emit_secondary_sys_mb_fallback_failure", func(t *testing.T) {
		m := marshalToMap(t, makeRealReport(true))
		mem := m["results"].([]any)[0].(map[string]any)["memory"].(map[string]any)
		mem["rss_start_mb"] = 50.0
		mem["rss_end_mb"] = 0
		mem["sys_mb"] = 500.0
		stdout, stderr, err := runCheckerMap(t, m, nil)
		assertExitCode(t, "collector_invalid_rss_end_mb", err, 1, stdout, stderr)
		if stdout != "" {
			t.Errorf("stdout = %q, want empty stdout", stdout)
		}
		if !strings.Contains(stderr, "rss_end_mb=0, want positive finite number") {
			t.Errorf("stderr = %q, want rss_end_mb=0 diagnostic", stderr)
		}
		if strings.Contains(stderr, "derived RSS") {
			t.Errorf("stderr = %q, unexpectedly fell back to sys_mb after explicit invalid rss_end_mb", stderr)
		}
	})

	t.Run("bqfake_fault_simulation_report_with_bounded_replays_passes", func(t *testing.T) {
		m := marshalToMap(t, makeRealReport(false))
		m["config"].(map[string]any)["simulate_throttle_every"] = 10
		res := m["results"].([]any)[0].(map[string]any)
		res["batch_size"] = 500
		res["observed_uncertain_commit_faults"] = 1
		res["observed_uncertain_commit_rows"] = 500
		telem := res["telemetry"].(map[string]any)
		telem["retries"] = 1
		telem["replayed_rows"] = 500
		telem["acknowledged_rows"] = 50500
		stdout, stderr, err := runCheckerMap(t, m, map[string]string{"SOAK_TARGET": "bqfake"})
		if err != nil {
			t.Fatalf("expected bounded bqfake fault-simulation replay report to pass, got %v:\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		if stderr != "" {
			t.Errorf("stderr = %q, want empty stderr", stderr)
		}
	})

	t.Run("bqfake_delayed_ack_fault_simulation_report_within_retry_batch_bound_passes", func(t *testing.T) {
		m := marshalToMap(t, makeRealReport(false))
		m["config"].(map[string]any)["simulate_ack_delay"] = int64(50 * time.Millisecond)
		res := m["results"].([]any)[0].(map[string]any)
		res["batch_size"] = 500
		res["observed_delayed_ack_faults"] = 2
		telem := res["telemetry"].(map[string]any)
		telem["retries"] = 2
		telem["replayed_rows"] = 1000
		telem["acknowledged_rows"] = 51000
		stdout, stderr, err := runCheckerMap(t, m, map[string]string{"SOAK_TARGET": "bqfake"})
		if err != nil {
			t.Fatalf("expected delayed-ack fault-simulation report within retries*batch_size bound to pass, got %v:\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		if stderr != "" {
			t.Errorf("stderr = %q, want empty stderr", stderr)
		}
	})

	t.Run("real_live_collector_report_passes_without_bqfake_reconciled_fields", func(t *testing.T) {
		raw, err := json.Marshal(makeRealReport(true))
		if err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runCheckerRaw(t, raw, map[string]string{
			"SOAK_TARGET":           "live",
			"SOAK_EXPECTED_SIGNALS": "traces,logs,metrics",
		})
		if err != nil {
			t.Fatalf("real live BenchmarkReport unexpectedly failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		if stderr != "" {
			t.Errorf("stderr = %q, want empty stderr", stderr)
		}
	})

	t.Run("real_bqfake_collector_report_passes_with_realistic_prometheus_scrape_without_unresolved_series", func(t *testing.T) {
		// Healthy timeout-free runs omit otelcol_exporter_bigquery_unresolved_results
		// because RecordUnresolvedResults skips delta=0; always-emitted exporter
		// series (acknowledged_rows_total / inflight_requests) validate the scrape.
		promPath := filepath.Join(t.TempDir(), "metrics.prom")
		promBody := "# TYPE otelcol_exporter_bigquery_acknowledged_rows_total counter\n" +
			"otelcol_exporter_bigquery_acknowledged_rows_total 150000\n" +
			"# TYPE otelcol_exporter_bigquery_inflight_requests gauge\n" +
			"otelcol_exporter_bigquery_inflight_requests 0\n"
		if err := os.WriteFile(promPath, []byte(promBody), 0o600); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(makeRealReport(false))
		if err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runCheckerRaw(t, raw, map[string]string{
			"SOAK_TARGET":                  "bqfake",
			"SOAK_EXPECTED_SIGNALS":        "traces,logs,metrics",
			"SOAK_PROMETHEUS_METRICS_FILE": promPath,
		})
		if err != nil {
			t.Fatalf("real bqfake BenchmarkReport unexpectedly failed on healthy scrape: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		if stderr != "" {
			t.Errorf("stderr = %q, want empty stderr", stderr)
		}
	})

	t.Run("real_bqfake_collector_report_passes_with_explicit_zero_unresolved_series", func(t *testing.T) {
		promPath := filepath.Join(t.TempDir(), "metrics_zero.prom")
		promBody := "# TYPE otelcol_exporter_bigquery_inflight_requests gauge\n" +
			"otelcol_exporter_bigquery_inflight_requests 0\n" +
			"# TYPE otelcol_exporter_bigquery_unresolved_results gauge\n" +
			"otelcol_exporter_bigquery_unresolved_results 0\n"
		if err := os.WriteFile(promPath, []byte(promBody), 0o600); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(makeRealReport(false))
		if err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runCheckerRaw(t, raw, map[string]string{
			"SOAK_TARGET":                  "bqfake",
			"SOAK_EXPECTED_SIGNALS":        "traces,logs,metrics",
			"SOAK_PROMETHEUS_METRICS_FILE": promPath,
		})
		if err != nil {
			t.Fatalf("real bqfake BenchmarkReport unexpectedly failed with explicit zero unresolved_results: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		if stderr != "" {
			t.Errorf("stderr = %q, want empty stderr", stderr)
		}
	})

	t.Run("explicit_rss_slope_and_drift_not_overridden_by_short_run_sys_mb_delta", func(t *testing.T) {
		m := marshalToMap(t, makeRealReport(true))
		m["config"].(map[string]any)["duration"] = int64(65 * time.Second)
		res := m["results"].([]any)[0].(map[string]any)
		res["elapsed_seconds"] = 65.0
		mem := res["memory"].(map[string]any)
		mem["rss_start_mb"] = 100.0
		mem["sys_mb"] = 110.0 // naive 65s delta would derive ~553 MiB/hr & 10% drift
		mem["rss_slope_mb_per_hr"] = 1.5
		mem["rss_drift_pct"] = 1.0
		stdout, stderr, err := runCheckerMap(t, m, map[string]string{
			"SOAK_TARGET":                   "live",
			"SOAK_MAX_RSS_SLOPE_MIB_PER_HR": "5.0",
			"SOAK_MAX_RSS_DRIFT_PCT":        "5.0",
		})
		// Only results[0] has slope/drift; expect failure only on results[1]/[2] lacking evidence, not results[0] derived slope.
		assertExitCode(t, "explicit_rss_slope_and_drift_not_overridden", err, 1, stdout, stderr)
		if stdout != "" {
			t.Errorf("stdout = %q, want empty stdout", stdout)
		}
		if strings.Contains(stderr, "derived RSS slope") || strings.Contains(stderr, "derived RSS drift") {
			t.Fatalf("explicit rss_slope_mb_per_hr/rss_drift_pct was overridden by derived delta:\n%s", stderr)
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
		stdout, stderr, err := runCheckerMap(t, m, map[string]string{
			"SOAK_TARGET":                   "live",
			"SOAK_EXPECTED_SIGNALS":         "traces,logs,metrics",
			"SOAK_REQUIRE_EXTENDED_METRICS": "1",
			"SOAK_MAX_RSS_SLOPE_MIB_PER_HR": "5.0",
			"SOAK_MAX_RSS_DRIFT_PCT":        "5.0",
		})
		if err != nil {
			t.Fatalf("valid extended metrics report unexpectedly failed: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		if stderr != "" {
			t.Errorf("stderr = %q, want empty stderr", stderr)
		}
	})

	t.Run("extended_metrics_real_pointer_zeroes_pass_via_json_marshal", func(t *testing.T) {
		rep := makeRealReport(true)
		for i := range rep.Results {
			start, end, slope, drift := 150.0, 150.0, 0.0, 0.0
			gDelta, fdDelta := 0, 0
			unresolved := int64(0)
			rep.Results[i].Memory.RSSStartMB = &start
			rep.Results[i].Memory.RSSEndMB = &end
			rep.Results[i].Memory.RSSSlopeMBPerHr = &slope
			rep.Results[i].Memory.RSSDriftPct = &drift
			rep.Results[i].Memory.GoroutineDelta = &gDelta
			rep.Results[i].Memory.FDDelta = &fdDelta
			rep.Results[i].Telemetry.UnresolvedResults = &unresolved
		}
		raw, err := json.Marshal(rep)
		if err != nil {
			t.Fatalf("json.Marshal(rep): %v", err)
		}
		stdout, stderr, runErr := runCheckerRaw(t, raw, map[string]string{
			"SOAK_TARGET":                   "live",
			"SOAK_EXPECTED_SIGNALS":         "traces,logs,metrics",
			"SOAK_REQUIRE_EXTENDED_METRICS": "1",
			"SOAK_MAX_RSS_SLOPE_MIB_PER_HR": "5.0",
			"SOAK_MAX_RSS_DRIFT_PCT":        "5.0",
		})
		if runErr != nil {
			t.Fatalf("real pointer-zero BenchmarkReport unexpectedly failed: %v\nstdout:\n%s\nstderr:\n%s", runErr, stdout, stderr)
		}
		if stderr != "" {
			t.Errorf("stderr = %q, want empty stderr", stderr)
		}
	})

	t.Run("require_goroutine_delta_zero_allows_omitted_but_rejects_nonzero_and_enforces_other_extended_metrics", func(t *testing.T) {
		makeCollectorNoGoroutine := func() map[string]any {
			m := marshalToMap(t, makeRealReport(true))
			for _, item := range m["results"].([]any) {
				res := item.(map[string]any)
				mem := res["memory"].(map[string]any)
				mem["rss_start_mb"] = 150.0
				mem["rss_end_mb"] = 150.0
				mem["rss_slope_mb_per_hr"] = 0.0
				mem["rss_drift_pct"] = 0.0
				mem["fd_delta"] = 0
				res["telemetry"].(map[string]any)["unresolved_results"] = 0
			}
			return m
		}
		env := map[string]string{
			"SOAK_TARGET":                   "live",
			"SOAK_EXPECTED_SIGNALS":         "traces,logs,metrics",
			"SOAK_REQUIRE_EXTENDED_METRICS": "1",
			"SOAK_MAX_RSS_SLOPE_MIB_PER_HR": "5.0",
			"SOAK_MAX_RSS_DRIFT_PCT":        "5.0",
			"SOAK_REQUIRE_GOROUTINE_DELTA":  "0",
		}
		if stdout, stderr, err := runCheckerMap(t, makeCollectorNoGoroutine(), env); err != nil || stderr != "" {
			t.Fatalf("expected pass with SOAK_REQUIRE_GOROUTINE_DELTA=0 and omitted goroutine_delta, got err=%v stdout=%q stderr=%q", err, stdout, stderr)
		}
		// Still fails closed if goroutine_delta is present and non-zero.
		withLeak := makeCollectorNoGoroutine()
		withLeak["results"].([]any)[0].(map[string]any)["memory"].(map[string]any)["goroutine_delta"] = 2
		stdout, stderr, err := runCheckerMap(t, withLeak, env)
		assertExitCode(t, "nonzero_goroutine_delta_with_opt_out", err, 1, stdout, stderr)
		if !strings.Contains(stderr, "goroutine_delta=2") {
			t.Errorf("stderr = %q, want goroutine_delta=2", stderr)
		}
		// Still fails closed if fd_delta is missing.
		noFD := makeCollectorNoGoroutine()
		delete(noFD["results"].([]any)[1].(map[string]any)["memory"].(map[string]any), "fd_delta")
		stdout, stderr, err = runCheckerMap(t, noFD, env)
		assertExitCode(t, "missing_fd_delta_with_goroutine_opt_out", err, 1, stdout, stderr)
		if !strings.Contains(stderr, "report lacks fd_delta") {
			t.Errorf("stderr = %q, want report lacks fd_delta", stderr)
		}
		// Default (unset SOAK_REQUIRE_GOROUTINE_DELTA) with SOAK_REQUIRE_EXTENDED_METRICS=1 still fails closed on omitted goroutine_delta.
		strictEnv := map[string]string{
			"SOAK_TARGET":                   "live",
			"SOAK_REQUIRE_EXTENDED_METRICS": "1",
		}
		stdout, stderr, err = runCheckerMap(t, makeCollectorNoGoroutine(), strictEnv)
		assertExitCode(t, "default_require_goroutine_delta_fails_closed", err, 1, stdout, stderr)
		if !strings.Contains(stderr, "report lacks goroutine_delta") {
			t.Errorf("stderr = %q, want report lacks goroutine_delta", stderr)
		}
		// Explicit SOAK_REQUIRE_GOROUTINE_DELTA=1 fails closed even when SOAK_REQUIRE_EXTENDED_METRICS=0.
		explicitGEnv := map[string]string{
			"SOAK_TARGET":                   "live",
			"SOAK_REQUIRE_EXTENDED_METRICS": "0",
			"SOAK_REQUIRE_GOROUTINE_DELTA":  "1",
		}
		stdout, stderr, err = runCheckerMap(t, makeCollectorNoGoroutine(), explicitGEnv)
		assertExitCode(t, "explicit_require_goroutine_delta_one_fails_closed", err, 1, stdout, stderr)
		if !strings.Contains(stderr, "SOAK_REQUIRE_GOROUTINE_DELTA=1 but report lacks goroutine_delta") {
			t.Errorf("stderr = %q, want SOAK_REQUIRE_GOROUTINE_DELTA=1 error", stderr)
		}
		// Invalid SOAK_REQUIRE_GOROUTINE_DELTA exits 2.
		for _, badVal := range []string{"", "yes", "true"} {
			badEnv := map[string]string{
				"SOAK_TARGET":                  "live",
				"SOAK_REQUIRE_GOROUTINE_DELTA": badVal,
			}
			stdout, stderr, err = runCheckerMap(t, makeCollectorNoGoroutine(), badEnv)
			assertExitCode(t, "invalid_require_goroutine_delta_"+badVal, err, 2, stdout, stderr)
			if !strings.Contains(stderr, "SOAK_REQUIRE_GOROUTINE_DELTA must be '0' or '1'") {
				t.Errorf("badVal=%q stderr = %q, want config error", badVal, stderr)
			}
		}
	})

	t.Run("negative_fd_and_goroutine_deltas_pass_while_positive_and_non_int_fail", func(t *testing.T) {
		makeExtended := func(fdVal, goroutineVal any) map[string]any {
			m := marshalToMap(t, makeRealReport(true))
			for _, item := range m["results"].([]any) {
				res := item.(map[string]any)
				mem := res["memory"].(map[string]any)
				mem["rss_start_mb"] = 150.0
				mem["rss_end_mb"] = 149.0
				mem["rss_slope_mb_per_hr"] = -1.0
				mem["rss_drift_pct"] = -0.67
				mem["fd_delta"] = fdVal
				mem["goroutine_delta"] = goroutineVal
				res["telemetry"].(map[string]any)["unresolved_results"] = 0
			}
			return m
		}
		env := map[string]string{
			"SOAK_TARGET":                   "live",
			"SOAK_EXPECTED_SIGNALS":         "traces,logs,metrics",
			"SOAK_REQUIRE_EXTENDED_METRICS": "1",
			"SOAK_MAX_RSS_SLOPE_MIB_PER_HR": "5.0",
			"SOAK_MAX_RSS_DRIFT_PCT":        "5.0",
		}
		if stdout, stderr, err := runCheckerMap(t, makeExtended(-2, -4), env); err != nil || stderr != "" {
			t.Fatalf("negative reclaimed deltas unexpectedly failed: err=%v stdout=%q stderr=%q", err, stdout, stderr)
		}
		for _, tc := range []struct {
			name    string
			fdVal   any
			gVal    any
			wantSub string
		}{
			{name: "positive_fd_delta", fdVal: 1, gVal: 0, wantSub: "fd_delta=1, want <= 0"},
			{name: "positive_goroutine_delta", fdVal: 0, gVal: 1, wantSub: "goroutine_delta=1, want <= 0"},
			{name: "bool_fd_delta", fdVal: false, gVal: 0, wantSub: "fd_delta=False, want <= 0"},
			{name: "float_fd_delta", fdVal: -0.5, gVal: 0, wantSub: "fd_delta=-0.5, want <= 0"},
			{name: "string_fd_delta", fdVal: "0", gVal: 0, wantSub: "fd_delta='0', want <= 0"},
			{name: "bool_goroutine_delta", fdVal: 0, gVal: false, wantSub: "goroutine_delta=False, want <= 0"},
			{name: "float_goroutine_delta", fdVal: 0, gVal: -0.5, wantSub: "goroutine_delta=-0.5, want <= 0"},
			{name: "string_goroutine_delta", fdVal: 0, gVal: "0", wantSub: "goroutine_delta='0', want <= 0"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				stdout, stderr, err := runCheckerMap(t, makeExtended(tc.fdVal, tc.gVal), env)
				assertExitCode(t, tc.name, err, 1, stdout, stderr)
				if !strings.Contains(stderr, tc.wantSub) {
					t.Errorf("%s stderr = %q, want substring %q", tc.name, stderr, tc.wantSub)
				}
			})
		}
		t.Run("missing_unresolved_results_single_field", func(t *testing.T) {
			m := makeExtended(0, 0)
			delete(m["results"].([]any)[1].(map[string]any)["telemetry"].(map[string]any), "unresolved_results")
			stdout, stderr, err := runCheckerMap(t, m, env)
			assertExitCode(t, "missing_unresolved_results_single_field", err, 1, stdout, stderr)
			if !strings.Contains(stderr, "unresolved_results") {
				t.Errorf("stderr = %q, want unresolved_results failure", stderr)
			}
		})
		t.Run("negative_unresolved_results_rejected", func(t *testing.T) {
			m := makeExtended(0, 0)
			m["results"].([]any)[0].(map[string]any)["telemetry"].(map[string]any)["unresolved_results"] = -1
			stdout, stderr, err := runCheckerMap(t, m, env)
			assertExitCode(t, "negative_unresolved_results_rejected", err, 1, stdout, stderr)
			if !strings.Contains(stderr, "unresolved_results=-1") {
				t.Errorf("stderr = %q, want unresolved_results=-1 failure", stderr)
			}
		})
	})

	for _, tc := range []struct {
		name            string
		live            bool
		mutate          func(map[string]any)
		extraEnv        map[string]string
		wantExitCode    int
		wantSub         string
		wantExactStderr bool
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
		{
			name: "null_config_mode_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				r["config"].(map[string]any)["mode"] = nil
			},
			wantSub: "invalid config.mode=None",
		},
		{
			name: "null_signal_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				r["results"].([]any)[0].(map[string]any)["signal"] = nil
			},
			wantSub: "invalid signal=None",
		},
		{
			name: "non_bool_incomplete_drain_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				r["results"].([]any)[0].(map[string]any)["incomplete_drain"] = "false"
			},
			wantSub: "invalid incomplete_drain='false'",
		},
		{
			name: "non_bool_peak_rss_unavailable_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				r["results"].([]any)[0].(map[string]any)["memory"].(map[string]any)["peak_rss_unavailable"] = "false"
			},
			wantSub: "invalid memory.peak_rss_unavailable='false'",
		},
		{
			name: "unknown_config_mode_fails_closed",
			live: false,
			mutate: func(r map[string]any) {
				r["config"].(map[string]any)["mode"] = "bogus_mode"
			},
			wantSub: "invalid config.mode='bogus_mode'",
		},
		{
			name: "null_memory_rss_slope_shadowing_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				res := r["results"].([]any)[0].(map[string]any)
				res["rss_slope_mb_per_hr"] = 25.0
				res["memory"].(map[string]any)["rss_slope_mb_per_hr"] = nil
			},
			wantSub: "rss_slope_mb_per_hr=None",
		},
		{
			name: "null_memory_goroutine_delta_shadowing_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				res := r["results"].([]any)[0].(map[string]any)
				res["goroutine_delta"] = 50
				res["memory"].(map[string]any)["goroutine_delta"] = nil
			},
			wantSub: "goroutine_delta=None",
		},
		{
			name: "non_bool_reconciled_in_live_mode_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				res := r["results"].([]any)[0].(map[string]any)
				res["reconciled"] = "true"
				res["matched_rows"] = 10
			},
			wantSub: "invalid reconciled='true'",
		},
		{
			name: "null_acknowledged_rows_in_bqfake_fails_closed",
			live: false,
			mutate: func(r map[string]any) {
				r["results"].([]any)[0].(map[string]any)["telemetry"].(map[string]any)["acknowledged_rows"] = nil
			},
			wantSub: "invalid telemetry.acknowledged_rows=None",
		},
		{
			name: "invalid_elapsed_seconds_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				r["results"].([]any)[0].(map[string]any)["elapsed_seconds"] = nil
			},
			wantSub: "invalid elapsed_seconds=None",
		},
		{
			name: "single_process_mode_does_not_derive_rss_from_sys_mb",
			live: true,
			mutate: func(r map[string]any) {
				r["config"].(map[string]any)["mode"] = "live"
				results := r["results"].([]any)
				// Populate valid RSS slope/drift on logs and metrics so only traces
				// exercises the single-process sys_mb exclusion.
				for _, idx := range []int{1, 2} {
					m := results[idx].(map[string]any)["memory"].(map[string]any)
					m["rss_slope_mb_per_hr"] = 1.0
					m["rss_drift_pct"] = 0.5
				}
				mem := results[0].(map[string]any)["memory"].(map[string]any)
				mem["rss_start_mb"] = 50.0
				// Keep sys_mb close to rss_start_mb so deriving RSS from sys_mb would
				// falsely compute a passing slope (0.4 MiB/hr < 5.0) and exit 0.
				mem["sys_mb"] = 50.1
			},
			extraEnv: map[string]string{"SOAK_MAX_RSS_SLOPE_MIB_PER_HR": "5.0"},
			wantSub:  "traces: RSS slope check requested but report lacks rss_slope_mb_per_hr",
		},
		{
			name: "collector_mode_derives_rss_slope_from_sys_mb",
			live: true,
			mutate: func(r map[string]any) {
				results := r["results"].([]any)
				for _, idx := range []int{1, 2} {
					m := results[idx].(map[string]any)["memory"].(map[string]any)
					m["rss_slope_mb_per_hr"] = 1.0
					m["rss_drift_pct"] = 0.5
				}
				mem := results[0].(map[string]any)["memory"].(map[string]any)
				mem["rss_start_mb"] = 50.0
				mem["sys_mb"] = 500.0
			},
			wantSub: "traces: derived RSS slope",
		},
		{
			name: "config_signals_omitted_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				delete(r["config"].(map[string]any), "signals")
			},
			wantSub: "missing config.signals",
		},
		{
			name: "config_signals_null_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				r["config"].(map[string]any)["signals"] = nil
			},
			wantSub: "invalid config.signals=None",
		},
		{
			name: "config_signals_non_list_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				r["config"].(map[string]any)["signals"] = "traces"
			},
			wantSub: "invalid config.signals='traces'",
		},
		{
			name: "config_signals_empty_list_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				r["config"].(map[string]any)["signals"] = []any{}
			},
			wantSub: "invalid config.signals=[]",
		},
		{
			name: "config_signals_empty_string_entry_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				r["config"].(map[string]any)["signals"] = []any{"traces", "", "metrics"}
			},
			wantSub: "invalid config.signals[1]=''",
		},
		{
			name: "config_signals_whitespace_entry_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				r["config"].(map[string]any)["signals"] = []any{"traces", "   ", "metrics"}
			},
			wantSub: "invalid config.signals[1]='   '",
		},
		{
			name: "config_signals_non_string_entry_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				r["config"].(map[string]any)["signals"] = []any{"traces", 123, "metrics"}
			},
			wantSub: "invalid config.signals[1]=123",
		},
		{
			name: "config_signals_duplicate_entry_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				r["config"].(map[string]any)["signals"] = []any{"traces", " traces ", "logs", "metrics"}
			},
			wantSub: "duplicate signal 'traces' in config.signals",
		},
		{
			name:            "expected_signals_commas_only_fails_closed",
			live:            true,
			mutate:          func(map[string]any) {},
			extraEnv:        map[string]string{"SOAK_EXPECTED_SIGNALS": " , , "},
			wantExitCode:    2,
			wantSub:         "soak threshold config error: SOAK_EXPECTED_SIGNALS must list at least one signal, got ' , , '",
			wantExactStderr: true,
		},
		{
			name:            "expected_signals_spaces_only_fails_closed",
			live:            true,
			mutate:          func(map[string]any) {},
			extraEnv:        map[string]string{"SOAK_EXPECTED_SIGNALS": "   "},
			wantExitCode:    2,
			wantSub:         "soak threshold config error: SOAK_EXPECTED_SIGNALS must list at least one signal, got '   '",
			wantExactStderr: true,
		},
		{
			name:            "expected_signals_tab_only_fails_closed",
			live:            true,
			mutate:          func(map[string]any) {},
			extraEnv:        map[string]string{"SOAK_EXPECTED_SIGNALS": "\t"},
			wantExitCode:    2,
			wantSub:         `soak threshold config error: SOAK_EXPECTED_SIGNALS must list at least one signal, got '\t'`,
			wantExactStderr: true,
		},
		{
			name:            "expected_signals_control_char_only_fails_closed",
			live:            true,
			mutate:          func(map[string]any) {},
			extraEnv:        map[string]string{"SOAK_EXPECTED_SIGNALS": "\x1c"},
			wantExitCode:    2,
			wantSub:         `soak threshold config error: SOAK_EXPECTED_SIGNALS must list at least one signal, got '\x1c'`,
			wantExactStderr: true,
		},
		{
			name:            "expected_signals_nbsp_only_fails_closed",
			live:            true,
			mutate:          func(map[string]any) {},
			extraEnv:        map[string]string{"SOAK_EXPECTED_SIGNALS": "\u00a0"},
			wantExitCode:    2,
			wantSub:         `soak threshold config error: SOAK_EXPECTED_SIGNALS must list at least one signal, got '\xa0'`,
			wantExactStderr: true,
		},
		{
			name:            "expected_signals_duplicate_entry_fails_closed",
			live:            true,
			mutate:          func(map[string]any) {},
			extraEnv:        map[string]string{"SOAK_EXPECTED_SIGNALS": "traces,logs,traces"},
			wantExitCode:    2,
			wantSub:         "soak threshold config error: duplicate signal 'traces' in SOAK_EXPECTED_SIGNALS",
			wantExactStderr: true,
		},
		{
			name:            "expected_signals_duplicate_after_blank_segment_fails_closed",
			live:            true,
			mutate:          func(map[string]any) {},
			extraEnv:        map[string]string{"SOAK_EXPECTED_SIGNALS": "logs,,logs"},
			wantExitCode:    2,
			wantSub:         "soak threshold config error: duplicate signal 'logs' in SOAK_EXPECTED_SIGNALS",
			wantExactStderr: true,
		},
		{
			name:            "expected_signals_duplicate_control_char_inside_label_fails_closed",
			live:            true,
			mutate:          func(map[string]any) {},
			extraEnv:        map[string]string{"SOAK_EXPECTED_SIGNALS": "lo\ngs,lo\ngs"},
			wantExitCode:    2,
			wantSub:         `soak threshold config error: duplicate signal 'lo\ngs' in SOAK_EXPECTED_SIGNALS`,
			wantExactStderr: true,
		},
		{
			name:            "invalid_soak_target_fails_with_exit_2",
			live:            true,
			mutate:          func(map[string]any) {},
			extraEnv:        map[string]string{"SOAK_TARGET": "staging"},
			wantExitCode:    2,
			wantSub:         "soak threshold config error: SOAK_TARGET must be 'bqfake' or 'live', got 'staging'",
			wantExactStderr: true,
		},
		{
			name:            "invalid_require_extended_metrics_fails_with_exit_2",
			live:            true,
			mutate:          func(map[string]any) {},
			extraEnv:        map[string]string{"SOAK_REQUIRE_EXTENDED_METRICS": "yes"},
			wantExitCode:    2,
			wantSub:         "soak threshold config error: SOAK_REQUIRE_EXTENDED_METRICS must be '0' or '1', got 'yes'",
			wantExactStderr: true,
		},
		{
			name: "empty_results_fails_closed_with_exit_1",
			live: true,
			mutate: func(r map[string]any) {
				r["results"] = []any{}
			},
			wantExitCode:    1,
			wantSub:         "soak report has no results",
			wantExactStderr: true,
		},
		{
			name: "missing_results_fails_closed_with_exit_1",
			live: true,
			mutate: func(r map[string]any) {
				delete(r, "results")
			},
			wantExitCode:    1,
			wantSub:         "soak report has no results",
			wantExactStderr: true,
		},
		{
			name: "bqfake_acknowledged_rows_shortfall_fails_closed",
			live: false,
			mutate: func(r map[string]any) {
				r["results"].([]any)[0].(map[string]any)["telemetry"].(map[string]any)["acknowledged_rows"] = 49999
			},
			extraEnv: map[string]string{"SOAK_TARGET": "bqfake"},
			wantSub:  "telemetry.acknowledged_rows=49999 < records_submitted=50000",
		},
		{
			name: "strict_acknowledged_rows_excess_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				r["results"].([]any)[0].(map[string]any)["telemetry"].(map[string]any)["acknowledged_rows"] = 50001
			},
			wantSub: "telemetry.acknowledged_rows=50001 != records_submitted=50000",
		},
		{
			name: "strict_delivered_rows_excess_fails_closed",
			live: false,
			mutate: func(r map[string]any) {
				r["results"].([]any)[0].(map[string]any)["delivered_rows"] = 50001
			},
			wantSub: "delivered_rows=50001 != records_submitted=50000",
		},
		{
			name: "strict_nonzero_replayed_rows_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				r["results"].([]any)[0].(map[string]any)["telemetry"].(map[string]any)["replayed_rows"] = 1
			},
			wantSub: "telemetry.replayed_rows=1, want 0",
		},
		{
			name: "fault_sim_acknowledged_rows_exceeding_delivered_plus_replayed_fails_closed",
			live: false,
			mutate: func(r map[string]any) {
				r["config"].(map[string]any)["simulate_throttle_every"] = 10
				res := r["results"].([]any)[0].(map[string]any)
				res["batch_size"] = 500
				res["observed_uncertain_commit_faults"] = 1
				res["observed_uncertain_commit_rows"] = 500
				telem := res["telemetry"].(map[string]any)
				telem["retries"] = 1
				telem["replayed_rows"] = 500
				telem["acknowledged_rows"] = 50501
			},
			wantSub: "telemetry.acknowledged_rows=50501 > delivered_rows + telemetry.replayed_rows (50500)",
		},
		{
			name: "fault_sim_replayed_rows_exceeding_bound_fails_closed",
			live: false,
			mutate: func(r map[string]any) {
				r["config"].(map[string]any)["simulate_throttle_every"] = 10
				res := r["results"].([]any)[0].(map[string]any)
				res["batch_size"] = 500
				res["observed_uncertain_commit_faults"] = 1
				res["observed_uncertain_commit_rows"] = 100
				telem := res["telemetry"].(map[string]any)
				telem["retries"] = 1
				telem["replayed_rows"] = 200
				telem["acknowledged_rows"] = 50200
			},
			wantSub: "telemetry.replayed_rows=200 exceeds allowed fault-simulation bound 100",
		},
		{
			name: "delayed_ack_fault_sim_replayed_rows_exceeding_retry_batch_bound_fails_closed",
			live: false,
			mutate: func(r map[string]any) {
				r["config"].(map[string]any)["simulate_ack_delay"] = int64(50 * time.Millisecond)
				res := r["results"].([]any)[0].(map[string]any)
				res["batch_size"] = 500
				res["observed_delayed_ack_faults"] = 2
				telem := res["telemetry"].(map[string]any)
				telem["retries"] = 2
				telem["replayed_rows"] = 1001
				telem["acknowledged_rows"] = 51001
			},
			wantSub: "telemetry.replayed_rows=1001 exceeds allowed fault-simulation bound 1000",
		},
		{
			name: "delayed_ack_config_without_observed_delayed_faults_rejects_replays",
			live: false,
			mutate: func(r map[string]any) {
				r["config"].(map[string]any)["simulate_ack_delay"] = int64(50 * time.Millisecond)
				res := r["results"].([]any)[0].(map[string]any)
				res["batch_size"] = 500
				telem := res["telemetry"].(map[string]any)
				telem["retries"] = 2
				telem["replayed_rows"] = 500
				telem["acknowledged_rows"] = 50500
			},
			wantSub: "telemetry.replayed_rows=500 exceeds allowed fault-simulation bound 0",
		},
		{
			name: "allow_partial_failures_true_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				r["config"].(map[string]any)["allow_partial_failures"] = true
			},
			wantSub: "invalid config.allow_partial_failures=True",
		},
		{
			name: "live_fault_sim_config_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				r["config"].(map[string]any)["simulate_throttle_every"] = 10
			},
			wantSub: "only supported in bqfake mode",
		},
		{
			name: "interrupted_65s_soak_at_3s_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				r["config"].(map[string]any)["duration"] = int64(65 * time.Second)
				r["config"].(map[string]any)["signals"] = []any{"logs"}
				res := r["results"].([]any)[1].(map[string]any)
				res["elapsed_seconds"] = 3.0
				r["results"] = []any{res}
			},
			wantSub: "interrupted/incomplete soak",
		},
		{
			name: "missing_config_soak_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				delete(r["config"].(map[string]any), "soak")
			},
			wantSub: "missing config.soak",
		},
		{
			name: "false_config_soak_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				r["config"].(map[string]any)["soak"] = false
			},
			wantSub: "invalid config.soak=False",
		},
		{
			name: "non_bool_config_soak_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				r["config"].(map[string]any)["soak"] = "true"
			},
			wantSub: "invalid config.soak='true'",
		},
		{
			name: "missing_config_duration_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				delete(r["config"].(map[string]any), "duration")
			},
			wantSub: "missing config.duration",
		},
		{
			name: "short_config_duration_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				r["config"].(map[string]any)["duration"] = int64(59 * time.Second)
			},
			wantSub: "invalid config.duration",
		},
		{
			name: "string_config_duration_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				r["config"].(map[string]any)["duration"] = "15m"
			},
			wantSub: "invalid config.duration='15m'",
		},
		{
			name: "missing_elapsed_seconds_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				delete(r["results"].([]any)[0].(map[string]any), "elapsed_seconds")
			},
			wantSub: "missing elapsed_seconds",
		},
		{
			name: "missing_batches_failed_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				delete(r["results"].([]any)[0].(map[string]any), "batches_failed")
			},
			wantSub: "batches_failed=None",
		},
		{
			name: "missing_rejected_rows_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				delete(r["results"].([]any)[0].(map[string]any)["telemetry"].(map[string]any), "rejected_rows")
			},
			wantSub: "telemetry.rejected_rows=None",
		},
		{
			name: "missing_quarantined_rows_fails_closed",
			live: true,
			mutate: func(r map[string]any) {
				delete(r["results"].([]any)[0].(map[string]any)["telemetry"].(map[string]any), "quarantined_rows")
			},
			wantSub: "telemetry.quarantined_rows=None",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := marshalToMap(t, makeRealReport(tc.live))
			tc.mutate(m)
			wantCode := tc.wantExitCode
			if wantCode == 0 {
				wantCode = 1
			}
			stdout, stderr, err := runCheckerMap(t, m, tc.extraEnv)
			assertExitCode(t, tc.name, err, wantCode, stdout, stderr)
			if stdout != "" {
				t.Errorf("%s stdout = %q, want empty stdout", tc.name, stdout)
			}
			if tc.wantExactStderr {
				wantStderr := tc.wantSub + "\n"
				if stderr != wantStderr {
					t.Errorf("%s stderr = %q, want exact %q", tc.name, stderr, wantStderr)
				}
			} else if !strings.Contains(stderr, tc.wantSub) {
				t.Errorf("%s stderr = %q, want substring %q", tc.name, stderr, tc.wantSub)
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
		stdout, stderr, err := runCheckerRaw(t, raw, map[string]string{
			"SOAK_PROMETHEUS_METRICS_FILE": promPath,
		})
		assertExitCode(t, "empty_prometheus_metrics_file", err, 1, stdout, stderr)
		if stdout != "" {
			t.Errorf("stdout = %q, want empty stdout", stdout)
		}
		if !strings.Contains(stderr, "contained no exporter series") {
			t.Errorf("stderr = %q, want missing exporter series error", stderr)
		}
	})

	t.Run("unrelated_prometheus_metrics_file_fails_closed", func(t *testing.T) {
		promPath := filepath.Join(t.TempDir(), "unrelated.prom")
		if err := os.WriteFile(promPath, []byte("go_goroutines 42\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(makeRealReport(true))
		if err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runCheckerRaw(t, raw, map[string]string{
			"SOAK_PROMETHEUS_METRICS_FILE": promPath,
		})
		assertExitCode(t, "unrelated_prometheus_metrics_file", err, 1, stdout, stderr)
		if stdout != "" {
			t.Errorf("stdout = %q, want empty stdout", stdout)
		}
		if !strings.Contains(stderr, "contained no exporter series") {
			t.Errorf("stderr = %q, want missing exporter series error", stderr)
		}
	})

	t.Run("nonzero_unresolved_results_in_prometheus_scrape_rejected", func(t *testing.T) {
		promPath := filepath.Join(t.TempDir(), "metrics.prom")
		promBody := "otelcol_exporter_bigquery_acknowledged_rows_total 50000\n" +
			"otelcol_exporter_bigquery_inflight_requests 0\n" +
			"otelcol_exporter_bigquery_unresolved_results 2\n"
		if err := os.WriteFile(promPath, []byte(promBody), 0o600); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(makeRealReport(true))
		if err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runCheckerRaw(t, raw, map[string]string{
			"SOAK_PROMETHEUS_METRICS_FILE": promPath,
		})
		assertExitCode(t, "nonzero_unresolved_results_in_prometheus_scrape", err, 1, stdout, stderr)
		if stdout != "" {
			t.Errorf("stdout = %q, want empty stdout", stdout)
		}
		if !strings.Contains(stderr, "otelcol_exporter_bigquery_unresolved_results=2") {
			t.Errorf("stderr = %q, want unresolved_results diagnostic", stderr)
		}
	})

	t.Run("prometheus_quoted_brace_label_nonzero_unresolved_rejected", func(t *testing.T) {
		promPath := filepath.Join(t.TempDir(), "metrics.prom")
		promBody := "otelcol_exporter_bigquery_acknowledged_rows_total{service_instance_id=\"node-{1}\"} 50000\n" +
			"otelcol_exporter_bigquery_unresolved_results{service_instance_id=\"node-{1}\"} 2\n"
		if err := os.WriteFile(promPath, []byte(promBody), 0o600); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(makeRealReport(true))
		if err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runCheckerRaw(t, raw, map[string]string{
			"SOAK_PROMETHEUS_METRICS_FILE": promPath,
		})
		assertExitCode(t, "prometheus_quoted_brace_label_nonzero_unresolved", err, 1, stdout, stderr)
		if stdout != "" {
			t.Errorf("stdout = %q, want empty stdout", stdout)
		}
		if !strings.Contains(stderr, "otelcol_exporter_bigquery_unresolved_results=2") {
			t.Errorf("stderr = %q, want unresolved_results diagnostic", stderr)
		}
	})

	t.Run("prometheus_quoted_brace_label_zero_unresolved_with_timestamp_accepted", func(t *testing.T) {
		promPath := filepath.Join(t.TempDir(), "metrics.prom")
		promBody := "otelcol_exporter_bigquery_acknowledged_rows_total{service_instance_id=\"node-{1}\"} 50000 1734000000000\n" +
			"otelcol_exporter_bigquery_unresolved_results{service_instance_id=\"node-{1}\"} 0 1734000000000\n"
		if err := os.WriteFile(promPath, []byte(promBody), 0o600); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(makeRealReport(true))
		if err != nil {
			t.Fatal(err)
		}
		stdout, stderr, err := runCheckerRaw(t, raw, map[string]string{
			"SOAK_PROMETHEUS_METRICS_FILE": promPath,
		})
		if err != nil {
			t.Fatalf("expected valid quoted-brace zero unresolved_results to pass, got %v:\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
		}
		if stderr != "" {
			t.Errorf("stderr = %q, want empty stderr", stderr)
		}
	})

	for _, tc := range []struct {
		name string
		line string
	}{
		{name: "truncated_eof", line: "otelcol_exporter_bigquery_unresolved_results"},
		{name: "unclosed_brace", line: `otelcol_exporter_bigquery_unresolved_results{unclosed="foo" 2`},
		{name: "bad_trailing_timestamp", line: "otelcol_exporter_bigquery_unresolved_results 0 bad_ts"},
	} {
		t.Run("prometheus_malformed_unresolved_"+tc.name, func(t *testing.T) {
			promPath := filepath.Join(t.TempDir(), "metrics.prom")
			promBody := "otelcol_exporter_bigquery_acknowledged_rows_total 50000\n" + tc.line + "\n"
			if err := os.WriteFile(promPath, []byte(promBody), 0o600); err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(makeRealReport(true))
			if err != nil {
				t.Fatal(err)
			}
			stdout, stderr, err := runCheckerRaw(t, raw, map[string]string{
				"SOAK_PROMETHEUS_METRICS_FILE": promPath,
			})
			assertExitCode(t, tc.name, err, 1, stdout, stderr)
			if stdout != "" {
				t.Errorf("stdout = %q, want empty stdout", stdout)
			}
			if !strings.Contains(stderr, "invalid otelcol_exporter_bigquery_unresolved_results sample") {
				t.Errorf("stderr = %q, want invalid sample diagnostic", stderr)
			}
		})
	}

	t.Run("blank_or_whitespace_threshold_env_fails_closed_when_extended_off", func(t *testing.T) {
		raw, err := json.Marshal(makeRealReport(true))
		if err != nil {
			t.Fatal(err)
		}
		for _, envName := range []string{
			"SOAK_MAX_RSS_SLOPE_MIB_PER_HR",
			"SOAK_MAX_RSS_DRIFT_PCT",
			"SOAK_MAX_PEAK_RSS_MIB",
			"SOAK_PROMETHEUS_METRICS_FILE",
		} {
			for _, blankVal := range []struct {
				label string
				val   string
			}{
				{label: "empty", val: ""},
				{label: "spaces", val: "   "},
				{label: "tab", val: "\t"},
			} {
				for _, extMode := range []struct {
					label string
					set   bool
					val   string
				}{
					{label: "ext_unset", set: false},
					{label: "ext_zero", set: true, val: "0"},
				} {
					name := fmt.Sprintf("%s_%s_%s", envName, blankVal.label, extMode.label)
					t.Run(name, func(t *testing.T) {
						extraEnv := map[string]string{envName: blankVal.val}
						if extMode.set {
							extraEnv["SOAK_REQUIRE_EXTENDED_METRICS"] = extMode.val
						}
						stdout, stderr, runErr := runCheckerRaw(t, raw, extraEnv)
						assertExitCode(t, name, runErr, 2, stdout, stderr)
						if stdout != "" {
							t.Errorf("%s stdout = %q, want empty stdout", name, stdout)
						}
						wantStderr := "soak threshold config error: " + envName + " must not be blank when set\n"
						if stderr != wantStderr {
							t.Errorf("%s stderr = %q, want exact %q", name, stderr, wantStderr)
						}
					})
				}
			}
		}
	})
}

func checkCollectorSoakWorkflowContract(raw string) []string {
	var rawMap struct {
		On map[string]any `yaml:"on"`
	}
	if err := yaml.Unmarshal([]byte(raw), &rawMap); err != nil {
		return []string{fmt.Sprintf("unmarshaling %s triggers: %v", soakWorkflowRelPath, err)}
	}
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
		Concurrency struct {
			Group            string `yaml:"group"`
			CancelInProgress *bool  `yaml:"cancel-in-progress"`
		} `yaml:"concurrency"`
		Jobs map[string]struct {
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
	for trig := range rawMap.On {
		if trig != "schedule" && trig != "workflow_dispatch" {
			problems = append(problems, fmt.Sprintf("unexpected on.%s trigger (only schedule and workflow_dispatch are allowed)", trig))
		}
	}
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
	if strings.TrimSpace(wf.Concurrency.Group) == "" || wf.Concurrency.CancelInProgress == nil || *wf.Concurrency.CancelInProgress {
		problems = append(problems, "workflow must define top-level concurrency group with cancel-in-progress: false")
	}
	job, ok := wf.Jobs["collector-soak"]
	if !ok {
		return append(problems, "missing collector-soak job")
	}
	if len(job.Permissions) > 0 {
		problems = append(problems, fmt.Sprintf("collector-soak job must not override top-level permissions (got %v)", job.Permissions))
	}
	if job.ContinueOnError {
		problems = append(problems, "collector-soak job must not set continue-on-error: true")
	}
	if job.TimeoutMinutes < 90 {
		problems = append(problems, fmt.Sprintf("collector-soak timeout-minutes = %d, want >= 90 for 3-signal 15m soak plus build/drain headroom", job.TimeoutMinutes))
	}

	fullSHARef := regexp.MustCompile(`^[^@\s]+@[0-9a-f]{40}$`)
	var sawCheckConfig, sawCheckout, sawAuth, sawRunSoak, sawUpload bool
	for i, step := range job.Steps {
		if step.ContinueOnError {
			problems = append(problems, fmt.Sprintf("step %d (%s) must not set continue-on-error: true", i, step.Name))
		}
		if strings.Contains(step.Run, "${{") {
			problems = append(problems, fmt.Sprintf("step %d (%s) interpolates ${{ directly into run:", i, step.Name))
		}
		for envKey, envVal := range step.Env {
			if strings.Contains(envVal, "vars.GCP_WORKLOAD_IDENTITY_PROVIDER") || strings.Contains(envVal, "vars.GCP_SERVICE_ACCOUNT") {
				problems = append(problems, fmt.Sprintf("step %d (%s) env %s must not fall back to live-integration.yml WIF variables", i, step.Name, envKey))
			}
		}
		if strings.Contains(step.Run, "SOAK_JOB_TIMEOUT_MINUTES") && strings.Contains(step.Run, "SOAK_DURATION") {
			sawCheckConfig = true
			if step.Env["SOAK_JOB_TIMEOUT_MINUTES"] != "90" {
				problems = append(problems, fmt.Sprintf("check-config step SOAK_JOB_TIMEOUT_MINUTES = %q, want \"90\"", step.Env["SOAK_JOB_TIMEOUT_MINUTES"]))
			}
			if !strings.Contains(step.Env["SOAK_DURATION"], "inputs.duration") {
				problems = append(problems, fmt.Sprintf("check-config step SOAK_DURATION = %q, want inputs.duration wiring", step.Env["SOAK_DURATION"]))
			}
			if !strings.Contains(step.Env["SOAK_SIGNALS"], "inputs.signals") {
				problems = append(problems, fmt.Sprintf("check-config step SOAK_SIGNALS = %q, want inputs.signals wiring", step.Env["SOAK_SIGNALS"]))
			}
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
				if strings.TrimSpace(prov) != "${{ vars.GCP_SOAK_WORKLOAD_IDENTITY_PROVIDER }}" ||
					strings.TrimSpace(sa) != "${{ vars.GCP_SOAK_SERVICE_ACCOUNT }}" {
					problems = append(problems, "auth step must require dedicated vars.GCP_SOAK_WORKLOAD_IDENTITY_PROVIDER and vars.GCP_SOAK_SERVICE_ACCOUNT without fallback")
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
			if step.Env["SOAK_REQUIRE_EXTENDED_METRICS"] != "1" {
				problems = append(problems, fmt.Sprintf("soak run step SOAK_REQUIRE_EXTENDED_METRICS = %q, want \"1\"", step.Env["SOAK_REQUIRE_EXTENDED_METRICS"]))
			}
			if step.Env["SOAK_MAX_RSS_SLOPE_MIB_PER_HR"] != "5.0" {
				problems = append(problems, fmt.Sprintf("soak run step SOAK_MAX_RSS_SLOPE_MIB_PER_HR = %q, want \"5.0\"", step.Env["SOAK_MAX_RSS_SLOPE_MIB_PER_HR"]))
			}
			if step.Env["SOAK_MAX_RSS_DRIFT_PCT"] != "5.0" {
				problems = append(problems, fmt.Sprintf("soak run step SOAK_MAX_RSS_DRIFT_PCT = %q, want \"5.0\"", step.Env["SOAK_MAX_RSS_DRIFT_PCT"]))
			}
			if step.Env["SOAK_REQUIRE_GOROUTINE_DELTA"] != "0" {
				problems = append(problems, fmt.Sprintf("soak run step SOAK_REQUIRE_GOROUTINE_DELTA = %q, want \"0\"", step.Env["SOAK_REQUIRE_GOROUTINE_DELTA"]))
			}
			if step.Env["SOAK_JSON_OUT"] != soakReportArtifactName {
				problems = append(problems, fmt.Sprintf("soak run step SOAK_JSON_OUT = %q, want %q", step.Env["SOAK_JSON_OUT"], soakReportArtifactName))
			}
			if step.Env["SOAK_JOB_TIMEOUT_MINUTES"] != "90" {
				problems = append(problems, fmt.Sprintf("soak run step SOAK_JOB_TIMEOUT_MINUTES = %q, want \"90\"", step.Env["SOAK_JOB_TIMEOUT_MINUTES"]))
			}
		}
	}
	if !sawCheckConfig {
		problems = append(problems, "collector-soak job missing upfront SOAK_DURATION/SOAK_SIGNALS budget check in check-config")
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
		{
			name: "live_integration_wif_fallback_rejected",
			mutate: func(s string) string {
				return strings.Replace(
					s,
					"workload_identity_provider: ${{ vars.GCP_SOAK_WORKLOAD_IDENTITY_PROVIDER }}",
					"workload_identity_provider: ${{ vars.GCP_SOAK_WORKLOAD_IDENTITY_PROVIDER || vars.GCP_WORKLOAD_IDENTITY_PROVIDER }}",
					1,
				)
			},
			wantSubs: "without fallback",
		},
		{
			name: "pull_request_target_trigger_rejected",
			mutate: func(s string) string {
				return strings.Replace(s, "on:\n  schedule:", "on:\n  pull_request_target: {}\n  schedule:", 1)
			},
			wantSubs: "unexpected on.pull_request_target trigger",
		},
		{
			name: "job_permissions_override_rejected",
			mutate: func(s string) string {
				return strings.Replace(s, "    runs-on: ubuntu-latest", "    runs-on: ubuntu-latest\n    permissions:\n      contents: write", 1)
			},
			wantSubs: "must not override top-level permissions",
		},
		{
			name: "concurrency_cancel_in_progress_true_rejected",
			mutate: func(s string) string {
				return strings.Replace(s, "cancel-in-progress: false", "cancel-in-progress: true", 1)
			},
			wantSubs: "cancel-in-progress: false",
		},
		{
			name: "missing_job_timeout_minutes_env_on_soak_step_rejected",
			mutate: func(s string) string {
				return strings.Replace(s, "          SOAK_JOB_TIMEOUT_MINUTES: \"90\"\n          SOAK_JSON_OUT:", "          SOAK_JSON_OUT:", 1)
			},
			wantSubs: "SOAK_JOB_TIMEOUT_MINUTES",
		},
		{
			name: "disabled_extended_metrics_rejected",
			mutate: func(s string) string {
				return strings.Replace(s, `SOAK_REQUIRE_EXTENDED_METRICS: "1"`, `SOAK_REQUIRE_EXTENDED_METRICS: "0"`, 1)
			},
			wantSubs: "SOAK_REQUIRE_EXTENDED_METRICS",
		},
		{
			name: "relaxed_rss_slope_rejected",
			mutate: func(s string) string {
				return strings.Replace(s, `SOAK_MAX_RSS_SLOPE_MIB_PER_HR: "5.0"`, `SOAK_MAX_RSS_SLOPE_MIB_PER_HR: "10.0"`, 1)
			},
			wantSubs: "SOAK_MAX_RSS_SLOPE_MIB_PER_HR",
		},
		{
			name: "relaxed_rss_drift_rejected",
			mutate: func(s string) string {
				return strings.Replace(s, `SOAK_MAX_RSS_DRIFT_PCT: "5.0"`, `SOAK_MAX_RSS_DRIFT_PCT: "10.0"`, 1)
			},
			wantSubs: "SOAK_MAX_RSS_DRIFT_PCT",
		},
		{
			name: "missing_require_goroutine_delta_env_rejected",
			mutate: func(s string) string {
				return strings.Replace(s, "          SOAK_REQUIRE_GOROUTINE_DELTA: \"0\"\n", "", 1)
			},
			wantSubs: "SOAK_REQUIRE_GOROUTINE_DELTA",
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

func TestCollectorSoakWorkflowCheckConfigBudgetContract(t *testing.T) {
	requirePOSIXTool(t, "bash")
	requirePOSIXTool(t, "python3")

	raw := testsupport.ReadRepoText(t, soakWorkflowRelPath)
	var wf struct {
		Jobs map[string]struct {
			Steps []struct {
				ID  string            `yaml:"id"`
				Env map[string]string `yaml:"env"`
				Run string            `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(raw), &wf); err != nil {
		t.Fatalf("unmarshaling %s: %v", soakWorkflowRelPath, err)
	}
	job := wf.Jobs["collector-soak"]
	var checkScript string
	var timeoutEnv string
	for _, step := range job.Steps {
		if step.ID == "check-config" {
			checkScript = step.Run
			timeoutEnv = step.Env["SOAK_JOB_TIMEOUT_MINUTES"]
			break
		}
	}
	if checkScript == "" {
		t.Fatalf("missing check-config step in %s", soakWorkflowRelPath)
	}

	runCheckWithScript := func(t *testing.T, script, duration, signals, timeoutOverride string) (string, string, string, error) {
		t.Helper()
		tmp := t.TempDir()
		scriptFile := filepath.Join(tmp, "check_config.sh")
		if err := os.WriteFile(scriptFile, []byte("set -euo pipefail\n"+script), 0o700); err != nil {
			t.Fatal(err)
		}
		ghOut := filepath.Join(tmp, "github_output")
		effectiveTimeout := timeoutEnv
		if timeoutOverride != "" {
			effectiveTimeout = timeoutOverride
		}
		env := cleanBashEnv(
			"BQ_PROJECT=proj",
			"WIF_PROVIDER=prov",
			"WIF_SERVICE_ACCOUNT=sa@proj.iam.gserviceaccount.com",
			"GITHUB_EVENT_NAME=workflow_dispatch",
			"FAIL_IF_UNCONFIGURED=true",
			"GITHUB_OUTPUT="+ghOut,
			"SOAK_DURATION="+duration,
			"SOAK_SIGNALS="+signals,
			"SOAK_JOB_TIMEOUT_MINUTES="+effectiveTimeout,
		)
		stdout, stderr, err := runBoundedSoakBash(t, env, scriptFile)
		ghBytes, _ := os.ReadFile(ghOut)
		return stdout, stderr, string(ghBytes), err
	}
	runCheck := func(t *testing.T, duration, signals, timeoutOverride string) (string, string, string, error) {
		t.Helper()
		return runCheckWithScript(t, checkScript, duration, signals, timeoutOverride)
	}

	for _, tc := range []struct {
		name     string
		duration string
		signals  string
		timeout  string
		wantOK   bool
		wantSub  string
	}{
		{name: "default_15m_x_3_signals", duration: "15m", signals: "traces,logs,metrics", wantOK: true},
		{name: "20m_x_3_signals_fits_90m_budget", duration: "20m", signals: "traces,logs,metrics", wantOK: true},
		{name: "60m_x_1_signal_fits_90m_budget", duration: "60m", signals: "logs", wantOK: true},
		{name: "30m_x_2_signals_fits_90m_budget", duration: "30m", signals: "traces,logs", wantOK: true},
		{name: "ascii_microseconds_positive_control", duration: "60000000µs", signals: "logs", wantOK: true},
		{name: "30m_x_3_signals_rejected", duration: "30m", signals: "traces,logs,metrics", wantOK: false, wantSub: "exceeding the 4500s measurement budget"},
		{name: "25m_x_3_signals_rejected", duration: "25m", signals: "traces,logs,metrics", wantOK: false, wantSub: "exceeding the 4500s measurement budget"},
		{name: "59s_rejected", duration: "59s", signals: "logs", wantOK: false, wantSub: "must be finite and >= 60s"},
		{name: "invalid_duration_rejected", duration: "bogus", signals: "logs", wantOK: false, wantSub: "must be a positive Go duration >= 60s"},
		{name: "whitespace_duration_rejected", duration: " 15m ", signals: "logs", wantOK: false, wantSub: "must be a Go duration >= 60s with no whitespace"},
		{name: "unicode_digits_duration_rejected", duration: "٦٠m", signals: "logs", wantOK: false, wantSub: "must be a positive Go duration >= 60s"},
		{name: "unicode_digits_microseconds_rejected", duration: "٦٠µs", signals: "logs", wantOK: false, wantSub: "must be a positive Go duration >= 60s"},
		{name: "unicode_digits_valid_length_microseconds_rejected", duration: "٦٠٠٠٠٠٠٠µs", signals: "logs", wantOK: false, wantSub: "must be a positive Go duration >= 60s"},
		{name: "mixed_ascii_unicode_duration_rejected", duration: "1m١s", signals: "logs", wantOK: false, wantSub: "must be a positive Go duration >= 60s"},
		{name: "unicode_digits_timeout_rejected", duration: "15m", signals: "logs", timeout: "٩٠", wantOK: false, wantSub: "must be a positive number of minutes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stdout, stderr, ghOut, err := runCheck(t, tc.duration, tc.signals, tc.timeout)
			if tc.wantOK {
				if err != nil {
					t.Fatalf("expected %s to pass, got %v:\nstdout:\n%s\nstderr:\n%s", tc.name, err, stdout, stderr)
				}
				if checkErr := verifyGitHubOutputConfiguredTrue(ghOut); checkErr != nil {
					t.Errorf("%s: verifyGitHubOutputConfiguredTrue(%q) = %v, want nil", tc.name, ghOut, checkErr)
				}
				return
			}
			assertExitCode(t, tc.name, err, 2, stdout, stderr)
			if stdout != "" {
				t.Errorf("%s stdout = %q, want empty stdout (GITHUB_OUTPUT=%q)", tc.name, stdout, ghOut)
			}
			if !strings.Contains(stderr, tc.wantSub) {
				t.Errorf("%s stderr = %q, want substring %q", tc.name, stderr, tc.wantSub)
			}
		})
	}

	t.Run("isolated_from_ambient_bash_env_and_soak_vars", func(t *testing.T) {
		noisyEnv := filepath.Join(t.TempDir(), "noisy_bash_env.sh")
		if err := os.WriteFile(noisyEnv, []byte("echo 'ambient bash_env stdout'\necho 'ambient bash_env stderr' >&2\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		t.Setenv("BASH_ENV", noisyEnv)
		t.Setenv("SOAK_TARGET", "bogus")
		t.Setenv("SOAK_DURATION", "1s")

		stdoutPass, stderrPass, ghOutPass, errPass := runCheck(t, "15m", "traces,logs,metrics", "")
		if errPass != nil {
			t.Fatalf("passing check-config failed under polluted ambient env: %v\nstdout:\n%s\nstderr:\n%s", errPass, stdoutPass, stderrPass)
		}
		if stdoutPass != "" {
			t.Errorf("passing check-config stdout = %q, want empty stdout", stdoutPass)
		}
		if stderrPass != "" {
			t.Errorf("passing check-config stderr = %q, want empty stderr", stderrPass)
		}
		if checkErr := verifyGitHubOutputConfiguredTrue(ghOutPass); checkErr != nil {
			t.Errorf("verifyGitHubOutputConfiguredTrue(%q) = %v, want nil", ghOutPass, checkErr)
		}

		stdoutFail, stderrFail, ghOutFail, errFail := runCheck(t, "59s", "logs", "")
		assertExitCode(t, "59s_rejected_under_polluted_env", errFail, 2, stdoutFail, stderrFail)
		if stdoutFail != "" {
			t.Errorf("59s_rejected stdout = %q, want empty stdout (GITHUB_OUTPUT=%q)", stdoutFail, ghOutFail)
		}
		if strings.Contains(stderrFail, "ambient bash_env") {
			t.Errorf("59s_rejected stderr leaked BASH_ENV output: %q", stderrFail)
		}
		if !strings.Contains(stderrFail, "must be finite and >= 60s") {
			t.Errorf("59s_rejected stderr = %q, want duration floor diagnostic", stderrFail)
		}
	})

	t.Run("rejects_mutated_github_output_contract", func(t *testing.T) {
		const targetLine = `echo "configured=true" >> "$GITHUB_OUTPUT"`
		if !strings.Contains(checkScript, targetLine) {
			t.Fatalf("check-config script missing expected line %q", targetLine)
		}
		for _, tc := range []struct {
			name        string
			replacement string
			wantAccept  bool
		}{
			{
				name:        "unconfigured_true_rejected",
				replacement: `echo "unconfigured=true" >> "$GITHUB_OUTPUT"`,
				wantAccept:  false,
			},
			{
				name:        "configured_false_and_true_rejected",
				replacement: "echo \"configured=false\" >> \"$GITHUB_OUTPUT\"\n  echo \"configured=true\" >> \"$GITHUB_OUTPUT\"",
				wantAccept:  false,
			},
			{
				name:        "duplicate_configured_true_rejected",
				replacement: "echo \"configured=true\" >> \"$GITHUB_OUTPUT\"\n  echo \"configured=true\" >> \"$GITHUB_OUTPUT\"",
				wantAccept:  false,
			},
			{
				name:        "crlf_configured_true_rejected",
				replacement: `printf 'configured=true\r\n' >> "$GITHUB_OUTPUT"`,
				wantAccept:  false,
			},
			{
				name:        "lone_cr_before_configured_true_rejected",
				replacement: "printf 'note=x\\r' >> \"$GITHUB_OUTPUT\"\n  echo \"configured=true\" >> \"$GITHUB_OUTPUT\"",
				wantAccept:  false,
			},
			{
				name:        "trailing_comment_configured_true_rejected",
				replacement: `echo "configured=true # note" >> "$GITHUB_OUTPUT"`,
				wantAccept:  false,
			},
			{
				name:        "right_edge_suffix_configured_truex_rejected",
				replacement: `echo "configured=truex" >> "$GITHUB_OUTPUT"`,
				wantAccept:  false,
			},
			{
				name:        "case_insensitive_configured_false_and_true_rejected",
				replacement: "echo \"Configured=false\" >> \"$GITHUB_OUTPUT\"\n  echo \"configured=true\" >> \"$GITHUB_OUTPUT\"",
				wantAccept:  false,
			},
			{
				name:        "heredoc_configured_false_rejected",
				replacement: "printf 'configured<<EOF\\nfalse\\nEOF\\n' >> \"$GITHUB_OUTPUT\"",
				wantAccept:  false,
			},
			{
				name:        "heredoc_precedence_over_equals_rejected",
				replacement: "printf 'note<<configured=true\\nnote=hello\\nconfigured=true\\n' >> \"$GITHUB_OUTPUT\"",
				wantAccept:  false,
			},
			{
				name:        "empty_key_equals_rejected",
				replacement: "echo \"=ignored\" >> \"$GITHUB_OUTPUT\"\n  echo \"configured=true\" >> \"$GITHUB_OUTPUT\"",
				wantAccept:  false,
			},
			{
				name:        "empty_key_heredoc_rejected",
				replacement: "printf '<<EOF\\nhello\\nEOF\\n' >> \"$GITHUB_OUTPUT\"\n  echo \"configured=true\" >> \"$GITHUB_OUTPUT\"",
				wantAccept:  false,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mutated := strings.Replace(checkScript, targetLine, tc.replacement, 1)
				if mutated == checkScript {
					t.Fatalf("mutation %s did not change checkScript", tc.name)
				}
				stdout, stderr, ghOut, err := runCheckWithScript(t, mutated, "15m", "logs", "")
				if err != nil {
					t.Fatalf("mutated check-config script failed unexpectedly: %v\nstdout:\n%s\nstderr:\n%s", err, stdout, stderr)
				}
				checkErr := verifyGitHubOutputConfiguredTrue(ghOut)
				if tc.wantAccept && checkErr != nil {
					t.Fatalf("verifyGitHubOutputConfiguredTrue(%q) = %v, want nil", ghOut, checkErr)
				}
				if !tc.wantAccept && checkErr == nil {
					t.Fatalf("verifyGitHubOutputConfiguredTrue(%q) = nil, want error", ghOut)
				}
			})
		}
	})
}

func verifyGitHubOutputConfiguredTrue(ghOut string) error {
	if strings.ContainsRune(ghOut, '\r') {
		return fmt.Errorf("unexpected carriage return in GITHUB_OUTPUT %q", ghOut)
	}
	lines := strings.Split(ghOut, "\n")
	configuredAssignments := 0

	for i := 0; i < len(lines); i++ {
		line := lines[i]
		if line == "" {
			continue
		}
		eqIdx := strings.IndexByte(line, '=')
		hdIdx := strings.Index(line, "<<")
		var key, val string
		switch {
		case hdIdx >= 0 && (eqIdx < 0 || hdIdx < eqIdx):
			key = line[:hdIdx]
			if key == "" {
				return fmt.Errorf("empty output key in GITHUB_OUTPUT line %q", line)
			}
			delim := line[hdIdx+2:]
			if delim == "" {
				return fmt.Errorf("empty heredoc delimiter in GITHUB_OUTPUT line %q", line)
			}
			var body []string
			closed := false
			for i++; i < len(lines); i++ {
				if lines[i] == delim {
					closed = true
					break
				}
				body = append(body, lines[i])
			}
			if !closed {
				return fmt.Errorf("unterminated heredoc %q for key %q in GITHUB_OUTPUT %q", delim, key, ghOut)
			}
			val = strings.Join(body, "\n")
		case eqIdx >= 0:
			key = line[:eqIdx]
			if key == "" {
				return fmt.Errorf("empty output key in GITHUB_OUTPUT line %q", line)
			}
			val = line[eqIdx+1:]
		default:
			return fmt.Errorf("malformed GITHUB_OUTPUT line %q in %q", line, ghOut)
		}

		if strings.EqualFold(key, "configured") {
			configuredAssignments++
			if val != "true" {
				return fmt.Errorf("configured output = %q, want %q in %q", val, "true", ghOut)
			}
		}
	}
	if configuredAssignments != 1 {
		return fmt.Errorf("configured output assignment count = %d, want 1 in %q", configuredAssignments, ghOut)
	}
	return nil
}

func TestSoakFaultScheduleReconcileAndRunbook(t *testing.T) {
	t.Run("runbook_deploy_soak_readme_conformance", func(t *testing.T) {
		runbook := testsupport.ReadRepoText(t, "deploy/soak/README.md")
		requiredSnippets := []string{
			"72-hour",
			"GCE",
			"GKE",
			"-fault-schedule",
			"-reconcile-bq",
			"otel_spans_dedup",
			"otel_logs_dedup",
			"otel_metrics_dedup",
			"otel_quarantine",
			"unresolved_results",
			"5%",
			"sending_queue",
			"file_storage",
			"scripts/run_collector_soak.sh",
			"scripts/check_soak_thresholds.sh",
			"docs/benchmarks/v1.0.0-soak-certification.md",
		}
		for _, want := range requiredSnippets {
			if !strings.Contains(runbook, want) {
				t.Errorf("deploy/soak/README.md missing required snippet %q", want)
			}
		}
		// Keep every preset name and verbatim rule string locked to code.
		for name, rules := range testbench.FaultSchedulePresets() {
			if !strings.Contains(runbook, "`"+name+"`") {
				t.Errorf("deploy/soak/README.md missing preset name %q", name)
			}
			if !strings.Contains(runbook, "`"+rules+"`") {
				t.Errorf("deploy/soak/README.md missing verbatim rules for preset %q: want %q", name, rules)
			}
		}
		// Verify every relative markdown link in deploy/soak/README.md resolves on disk.
		linkRe := regexp.MustCompile(`\[[^\]]+\]\(([^)\s]+)`)
		soakDir := filepath.Join(testsupport.RepoRoot(t), "deploy", "soak")
		for _, m := range linkRe.FindAllStringSubmatch(runbook, -1) {
			target := m[1]
			if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") || strings.HasPrefix(target, "#") {
				continue
			}
			targetPath, _, _ := strings.Cut(target, "#")
			resolved := filepath.Join(soakDir, filepath.FromSlash(targetPath))
			if _, err := os.Stat(resolved); err != nil {
				t.Errorf("deploy/soak/README.md broken relative link %q (resolved %q): %v", target, resolved, err)
			}
		}
	})

	t.Run("run_collector_soak_opt_in_fault_and_reconcile_env", func(t *testing.T) {
		scriptText := testsupport.ReadRepoText(t, "scripts/run_collector_soak.sh")
		for _, want := range []string{"SOAK_FAULT_SCHEDULE", "SOAK_RECONCILE_BQ", "-fault-schedule=", "-reconcile-bq"} {
			if !strings.Contains(scriptText, want) {
				t.Errorf("scripts/run_collector_soak.sh missing %q", want)
			}
		}
		if runtime.GOOS == "windows" {
			t.Skip("POSIX bash required")
		}
		if _, err := exec.LookPath("bash"); err != nil {
			t.Skip("bash not found")
		}
		root := testsupport.RepoRoot(t)
		scriptPath := filepath.Join(root, "scripts", "run_collector_soak.sh")
		cmd := newBoundedBashCommand(t.Context(), scriptPath)
		cmd.Env = append(os.Environ(),
			"SOAK_RECONCILE_BQ=maybe",
		)
		out, err := cmd.CombinedOutput()
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
			t.Fatalf("invalid SOAK_RECONCILE_BQ err=%v out=%s, want exit 2", err, string(out))
		}

		// Fail fast before launching soak if SOAK_REQUIRE_BQ_RECONCILIATION=1 is
		// requested without enabling SOAK_RECONCILE_BQ=1 or -reconcile-bq.
		cmdReq := newBoundedBashCommand(t.Context(), scriptPath)
		cmdReq.Env = append(os.Environ(),
			"SOAK_RECONCILE_BQ=",
			"SOAK_FAULT_SCHEDULE=",
			"SOAK_VERIFY_THRESHOLDS=1",
			"SOAK_JSON_OUT="+filepath.Join(t.TempDir(), "soak.json"),
			"SOAK_REQUIRE_BQ_RECONCILIATION=1",
		)
		outReq, errReq := cmdReq.CombinedOutput()
		var exitErrReq *exec.ExitError
		if !errors.As(errReq, &exitErrReq) || exitErrReq.ExitCode() != 2 || !strings.Contains(string(outReq), "SOAK_REQUIRE_BQ_RECONCILIATION=1") {
			t.Fatalf("SOAK_REQUIRE_BQ_RECONCILIATION=1 without SOAK_RECONCILE_BQ=1 err=%v out=%s, want exit 2", errReq, string(outReq))
		}

		// Last-flag-wins parity with Go flag.Bool: -reconcile-bq=true followed by -reconcile-bq=false
		// (or =0 / =f / =F / =False / =FALSE) must reset _extra_reconcile_bq=0 and fail fast.
		// Arguments after "--", after "-", after a positional argument, or consumed as a value-taking
		// flag's argument must NOT be parsed as -reconcile-bq.
		for _, flagPair := range [][]string{
			{"-reconcile-bq=true", "-reconcile-bq=false"},
			{"-reconcile-bq", "-reconcile-bq=0"},
			{"--reconcile-bq=True", "--reconcile-bq=FALSE"},
			{"-reconcile-bq=T", "-reconcile-bq=f"},
			{"-reconcile-bq=1", "-reconcile-bq=F"},
			{"-reconcile-bq=TRUE", "-reconcile-bq=False"},
			{"--", "-reconcile-bq=true"},
			{"-", "-reconcile-bq=true"},
			{"positional-arg", "-reconcile-bq=true"},
			{"-fault-schedule", "-reconcile-bq"},
		} {
			args := append([]string{scriptPath}, flagPair...)
			cmdDisable := newBoundedBashCommand(t.Context(), args...)
			cmdDisable.Env = append(os.Environ(),
				"SOAK_RECONCILE_BQ=",
				"SOAK_FAULT_SCHEDULE=",
				"SOAK_VERIFY_THRESHOLDS=1",
				"SOAK_JSON_OUT="+filepath.Join(t.TempDir(), "soak.json"),
				"SOAK_REQUIRE_BQ_RECONCILIATION=1",
			)
			outDis, errDis := cmdDisable.CombinedOutput()
			var exitErrDis *exec.ExitError
			if !errors.As(errDis, &exitErrDis) || exitErrDis.ExitCode() != 2 || !strings.Contains(string(outDis), "SOAK_REQUIRE_BQ_RECONCILIATION=1") {
				t.Fatalf("flags %v expected SOAK_REQUIRE_BQ_RECONCILIATION fail-fast exit 2, got err=%v out=%s", flagPair, errDis, string(outDis))
			}
		}

		// Go strconv.ParseBool true casing after an earlier false flag re-enables _extra_reconcile_bq=1
		// so the SOAK_REQUIRE_BQ_RECONCILIATION preflight passes and reaches the SOAK_JSON_OUT check.
		// Likewise, a -reconcile-bq=false after "--" or "-" must NOT disable an earlier -reconcile-bq=true.
		for _, flagPair := range [][]string{
			{"-reconcile-bq=false", "-reconcile-bq=TRUE"},
			{"--reconcile-bq=0", "--reconcile-bq=True"},
			{"-reconcile-bq=False", "-reconcile-bq=t"},
			{"-reconcile-bq=F", "-reconcile-bq=T"},
			{"-reconcile-bq=true", "--", "-reconcile-bq=false"},
			{"-reconcile-bq=true", "-", "-reconcile-bq=false"},
		} {
			args := append([]string{scriptPath}, flagPair...)
			cmdEnable := newBoundedBashCommand(t.Context(), args...)
			cmdEnable.Env = append(os.Environ(),
				"SOAK_RECONCILE_BQ=",
				"SOAK_FAULT_SCHEDULE=",
				"SOAK_VERIFY_THRESHOLDS=1",
				"SOAK_JSON_OUT=",
				"SOAK_REQUIRE_BQ_RECONCILIATION=1",
			)
			outEn, errEn := cmdEnable.CombinedOutput()
			var exitErrEn *exec.ExitError
			if !errors.As(errEn, &exitErrEn) || exitErrEn.ExitCode() != 2 || !strings.Contains(string(outEn), "SOAK_JSON_OUT must be set") {
				t.Fatalf("flags %v expected SOAK_REQUIRE_BQ_RECONCILIATION to pass and reach SOAK_JSON_OUT exit 2, got err=%v out=%s", flagPair, errEn, string(outEn))
			}
		}
	})

	t.Run("check_soak_thresholds_bq_reconciliation_gate", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX bash and python3 required")
		}
		if _, err := exec.LookPath("bash"); err != nil {
			t.Skip("bash not found")
		}
		if _, err := exec.LookPath("python3"); err != nil {
			t.Skip("python3 not found")
		}
		root := testsupport.RepoRoot(t)
		checkerPath := filepath.Join(root, "scripts", "check_soak_thresholds.sh")

		runCheck := func(t *testing.T, report map[string]any, extraEnv map[string]string) (string, string, error) {
			t.Helper()
			p := filepath.Join(t.TempDir(), "report.json")
			raw, err := json.Marshal(report)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, raw, 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := newBoundedBashCommand(t.Context(), checkerPath, p)
			env := os.Environ()
			for k, v := range extraEnv {
				env = append(env, k+"="+v)
			}
			cmd.Env = env
			var stdout, stderr bytes.Buffer
			cmd.Stdout = &stdout
			cmd.Stderr = &stderr
			err = cmd.Run()
			return stdout.String(), stderr.String(), err
		}

		baseLiveReport := func(reconcile map[string]any) map[string]any {
			cfg := map[string]any{
				"mode":                 "collector",
				"collector_allow_live": true,
				"soak":                 true,
				"duration":             int64(72 * time.Hour),
				"fault_schedule":       "72h-ga-live",
				"reconcile_bq":         true,
				"signals":              []string{"traces", "logs", "metrics"},
			}
			results := make([]any, 0, 3)
			for _, sig := range []string{"traces", "logs", "metrics"} {
				results = append(results, map[string]any{
					"signal":                sig,
					"mode":                  "collector",
					"elapsed_seconds":       72 * 3600.0,
					"batches_attempted":     1000,
					"batches_succeeded":     1000,
					"batches_failed":        0,
					"records_submitted":     50000,
					"delivered_rows":        50000,
					"missing_rows":          0,
					"unexpected_rows":       0,
					"achieved_rows_per_sec": 500.0,
					"incomplete_drain":      false,
					"latency":               map[string]any{"samples": 1000, "p99_ms": 25.0},
					"memory": map[string]any{
						"sys_mb":              151.0,
						"peak_rss_mb":         180.0,
						"rss_start_mb":        150.0,
						"rss_end_mb":          151.0,
						"rss_slope_mb_per_hr": 0.02,
						"rss_drift_pct":       0.67,
						"fd_delta":            0,
						"goroutine_delta":     0,
					},
					"telemetry": map[string]any{
						"acknowledged_rows":  50000,
						"rejected_rows":      0,
						"quarantined_rows":   0,
						"retries":            12,
						"replayed_rows":      0,
						"unresolved_results": 0,
					},
				})
			}
			rep := map[string]any{
				"config":  cfg,
				"results": results,
			}
			if reconcile != nil {
				rep["bq_reconciliation"] = reconcile
			}
			return rep
		}

		env := map[string]string{
			"SOAK_TARGET":                    "live",
			"SOAK_EXPECTED_SIGNALS":          "traces,logs,metrics",
			"SOAK_REQUIRE_EXTENDED_METRICS":  "1",
			"SOAK_REQUIRE_BQ_RECONCILIATION": "1",
		}
		goodTables := []any{
			map[string]any{"signal": "traces", "table": "otel_spans_dedup", "expected_rows": 50000, "observed_rows": 50000, "sampled_checksums": 32, "matched_checksums": 32, "passed": true},
			map[string]any{"signal": "logs", "table": "otel_logs_dedup", "expected_rows": 50000, "observed_rows": 50000, "sampled_checksums": 32, "matched_checksums": 32, "passed": true},
			map[string]any{"signal": "metrics", "table": "otel_metrics_dedup", "expected_rows": 50000, "observed_rows": 50000, "sampled_checksums": 32, "matched_checksums": 32, "passed": true},
			map[string]any{"signal": "quarantine", "table": "otel_quarantine", "expected_rows": 0, "observed_rows": 0, "passed": true},
		}
		goodRec := map[string]any{
			"enabled":                   true,
			"passed":                    true,
			"source":                    "bigquery",
			"expected_admitted_rows":    150000,
			"observed_dedup_rows":       150000,
			"expected_quarantined_rows": 0,
			"observed_quarantined_rows": 0,
			"sampled_checksum_count":    96,
			"matched_checksum_count":    96,
			"unresolved_results":        0,
			"tables":                    goodTables,
		}
		if stdout, stderr, err := runCheck(t, baseLiveReport(goodRec), env); err != nil {
			t.Fatalf("passing bq_reconciliation failed: err=%v stdout=%q stderr=%q", err, stdout, stderr)
		}

		// Live at-least-once replay with retries must pass when bq_reconciliation
		// proves 100% dedup row count + checksum parity.
		replayReport := baseLiveReport(goodRec)
		replayResults := replayReport["results"].([]any)
		firstRes := replayResults[0].(map[string]any)
		firstRes["batch_size"] = 500
		firstRes["workers"] = 4
		firstTelem := firstRes["telemetry"].(map[string]any)
		firstTelem["acknowledged_rows"] = 51000
		firstTelem["replayed_rows"] = 1000
		firstTelem["retries"] = 3
		if stdout, stderr, err := runCheck(t, replayReport, env); err != nil {
			t.Fatalf("verified live replay with bq_reconciliation failed: err=%v stdout=%q stderr=%q", err, stdout, stderr)
		}

		// Live rolling restart SIGTERM flush unobserved acks pass ONLY when
		// restarts_completed > 0, bq_reconciliation verifies 100% completeness,
		// and acknowledged_rows + restart_unobserved_acks == records_submitted.
		restartUnobsReport := baseLiveReport(goodRec)
		ruResults := restartUnobsReport["results"].([]any)
		ruFirst := ruResults[0].(map[string]any)
		ruFirst["restart_unobserved_acks"] = 250
		ruFirst["fault_schedule_summary"] = map[string]any{
			"schedule":           "72h-ga-live",
			"restarts_completed": 1,
			"total_injected":     1,
		}
		ruTelem := ruFirst["telemetry"].(map[string]any)
		ruTelem["acknowledged_rows"] = 49750
		if stdout, stderr, err := runCheck(t, restartUnobsReport, env); err != nil {
			t.Fatalf("verified restart_unobserved_acks failed: err=%v stdout=%q stderr=%q", err, stdout, stderr)
		}

		// Unverified restart_unobserved_acks (no restarts_completed) must fail closed.
		unverifiedRestartReport := baseLiveReport(goodRec)
		urResults := unverifiedRestartReport["results"].([]any)
		urFirst := urResults[0].(map[string]any)
		urFirst["restart_unobserved_acks"] = 250
		urTelem := urFirst["telemetry"].(map[string]any)
		urTelem["acknowledged_rows"] = 49750
		if _, stderr, err := runCheck(t, unverifiedRestartReport, env); err == nil || !strings.Contains(stderr, "restart_unobserved_acks") {
			t.Fatalf("unverified restart_unobserved_acks expected failure, got err=%v stderr=%q", err, stderr)
		}

		// Zero sampled checksums must fail closed.
		zeroSamplesRec := map[string]any{
			"enabled":                   true,
			"passed":                    true,
			"source":                    "bigquery",
			"expected_admitted_rows":    150000,
			"observed_dedup_rows":       150000,
			"expected_quarantined_rows": 0,
			"observed_quarantined_rows": 0,
			"sampled_checksum_count":    0,
			"matched_checksum_count":    0,
			"unresolved_results":        0,
			"tables": []any{
				map[string]any{"signal": "traces", "table": "otel_spans_dedup", "expected_rows": 50000, "observed_rows": 50000, "sampled_checksums": 0, "matched_checksums": 0, "passed": true},
				map[string]any{"signal": "logs", "table": "otel_logs_dedup", "expected_rows": 50000, "observed_rows": 50000, "sampled_checksums": 0, "matched_checksums": 0, "passed": true},
				map[string]any{"signal": "metrics", "table": "otel_metrics_dedup", "expected_rows": 50000, "observed_rows": 50000, "sampled_checksums": 0, "matched_checksums": 0, "passed": true},
			},
		}
		if _, stderr, err := runCheck(t, baseLiveReport(zeroSamplesRec), env); err == nil || !strings.Contains(stderr, "sampled_checksum") {
			t.Fatalf("zero sampled checksums expected failure, got err=%v stderr=%q", err, stderr)
		}

		// Missing signal *_dedup table entry must fail closed.
		missingSigRec := map[string]any{
			"enabled":                   true,
			"passed":                    true,
			"source":                    "bigquery",
			"expected_admitted_rows":    100000,
			"observed_dedup_rows":       100000,
			"expected_quarantined_rows": 0,
			"observed_quarantined_rows": 0,
			"sampled_checksum_count":    64,
			"matched_checksum_count":    64,
			"unresolved_results":        0,
			"tables":                    goodTables[:2], // missing metrics
		}
		if _, stderr, err := runCheck(t, baseLiveReport(missingSigRec), env); err == nil || !strings.Contains(stderr, "missing *_dedup") {
			t.Fatalf("missing signal *_dedup entry expected failure, got err=%v stderr=%q", err, stderr)
		}

		// Missing unresolved_results in bq_reconciliation must fail closed (not default to 0).
		missingUnresRec := map[string]any{
			"enabled":                   true,
			"passed":                    true,
			"source":                    "bigquery",
			"expected_admitted_rows":    150000,
			"observed_dedup_rows":       150000,
			"expected_quarantined_rows": 0,
			"observed_quarantined_rows": 0,
			"sampled_checksum_count":    96,
			"matched_checksum_count":    96,
			"tables":                    goodTables,
		}
		if _, stderr, err := runCheck(t, baseLiveReport(missingUnresRec), env); err == nil || !strings.Contains(stderr, "unresolved_results") {
			t.Fatalf("missing unresolved_results expected failure, got err=%v stderr=%q", err, stderr)
		}

		badRec := map[string]any{
			"enabled":                   true,
			"passed":                    false,
			"source":                    "bigquery",
			"expected_admitted_rows":    150000,
			"observed_dedup_rows":       149999,
			"expected_quarantined_rows": 0,
			"observed_quarantined_rows": 0,
			"sampled_checksum_count":    96,
			"matched_checksum_count":    95,
			"unresolved_results":        0,
			"tables":                    goodTables,
			"failures":                  []string{"otel_spans_dedup count mismatch"},
		}
		if _, stderr, err := runCheck(t, baseLiveReport(badRec), env); err == nil || !strings.Contains(stderr, "bq_reconciliation") {
			t.Fatalf("failed bq_reconciliation expected failure mentioning bq_reconciliation, got err=%v stderr=%q", err, stderr)
		}

		if _, stderr, err := runCheck(t, baseLiveReport(nil), env); err == nil || !strings.Contains(stderr, "bq_reconciliation") {
			t.Fatalf("missing required bq_reconciliation expected failure, got err=%v stderr=%q", err, stderr)
		}

		// Non-zero quarantined rows without an otel_quarantine table entry must fail closed.
		missingQuarantineRec := map[string]any{
			"enabled":                   true,
			"passed":                    true,
			"source":                    "bigquery",
			"expected_admitted_rows":    150000,
			"observed_dedup_rows":       150000,
			"expected_quarantined_rows": 5,
			"observed_quarantined_rows": 5,
			"sampled_checksum_count":    96,
			"matched_checksum_count":    96,
			"unresolved_results":        0,
			"tables":                    goodTables[:3], // omits otel_quarantine
		}
		if _, stderr, err := runCheck(t, baseLiveReport(missingQuarantineRec), env); err == nil || !strings.Contains(stderr, "otel_quarantine") {
			t.Fatalf("missing otel_quarantine entry when quarantined_rows > 0 expected failure, got err=%v stderr=%q", err, stderr)
		}

		// A *_dedup table whose name happens to contain "quarantine" must NOT
		// satisfy the otel_quarantine table requirement.
		dedupNamedQuarantineRec := map[string]any{
			"enabled":                   true,
			"passed":                    true,
			"source":                    "bigquery",
			"expected_admitted_rows":    150000,
			"observed_dedup_rows":       150000,
			"expected_quarantined_rows": 5,
			"observed_quarantined_rows": 5,
			"sampled_checksum_count":    96,
			"matched_checksum_count":    96,
			"unresolved_results":        0,
			"tables": []any{
				goodTables[0],
				goodTables[1],
				goodTables[2],
				map[string]any{"signal": "logs", "table": "otel_quarantine_dedup", "expected_rows": 50000, "observed_rows": 50000, "sampled_checksums": 32, "matched_checksums": 32, "passed": true},
			},
		}
		if _, stderr, err := runCheck(t, baseLiveReport(dedupNamedQuarantineRec), env); err == nil || !strings.Contains(stderr, "missing otel_quarantine") {
			t.Fatalf("*_dedup table named quarantine expected failure, got err=%v stderr=%q", err, stderr)
		}

		// An otel_quarantine table entry with mismatched row counts (0 vs 5) must fail closed.
		wrongQuarantineCountRec := map[string]any{
			"enabled":                   true,
			"passed":                    true,
			"source":                    "bigquery",
			"expected_admitted_rows":    150000,
			"observed_dedup_rows":       150000,
			"expected_quarantined_rows": 5,
			"observed_quarantined_rows": 5,
			"sampled_checksum_count":    96,
			"matched_checksum_count":    96,
			"unresolved_results":        0,
			"tables": []any{
				goodTables[0],
				goodTables[1],
				goodTables[2],
				map[string]any{"signal": "quarantine", "table": "otel_quarantine", "expected_rows": 0, "observed_rows": 0, "passed": true},
			},
		}
		if _, stderr, err := runCheck(t, baseLiveReport(wrongQuarantineCountRec), env); err == nil || !strings.Contains(stderr, "otel_quarantine rows mismatch") {
			t.Fatalf("mismatched otel_quarantine rows expected failure, got err=%v stderr=%q", err, stderr)
		}

		// Even when want_quar == 0, a non-zero otel_quarantine table entry must fail closed.
		unexpectedQuarantineRowsRec := map[string]any{
			"enabled":                   true,
			"passed":                    true,
			"source":                    "bigquery",
			"expected_admitted_rows":    150000,
			"observed_dedup_rows":       150000,
			"expected_quarantined_rows": 0,
			"observed_quarantined_rows": 0,
			"sampled_checksum_count":    96,
			"matched_checksum_count":    96,
			"unresolved_results":        0,
			"tables": []any{
				goodTables[0],
				goodTables[1],
				goodTables[2],
				map[string]any{"signal": "quarantine", "table": "otel_quarantine", "expected_rows": 3, "observed_rows": 3, "passed": true},
			},
		}
		if _, stderr, err := runCheck(t, baseLiveReport(unexpectedQuarantineRowsRec), env); err == nil || !strings.Contains(stderr, "otel_quarantine rows mismatch") {
			t.Fatalf("unexpected non-zero otel_quarantine rows when want_quar==0 expected failure, got err=%v stderr=%q", err, stderr)
		}
	})
}

func TestSoakScriptValueFlagParityWithTestbenchCLI(t *testing.T) {
	t.Parallel()

	root := testsupport.RepoRoot(t)
	mainPath := filepath.Join(root, "cmd", "bq-otel-testbench", "main.go")
	fset := token.NewFileSet()
	fileAST, err := parser.ParseFile(fset, mainPath, nil, 0)
	if err != nil {
		t.Fatalf("parse %s: %v", mainPath, err)
	}

	cliValueFlags := make(map[string]bool)
	cliBoolFlags := make(map[string]bool)
	ast.Inspect(fileAST, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		ident, ok := sel.X.(*ast.Ident)
		if !ok || ident.Name != "fs" {
			return true
		}
		method := sel.Sel.Name
		switch method {
		case "SetOutput", "Parse", "NArg", "Args", "Visit", "VisitAll", "Lookup",
			"NFlag", "Name", "Output", "Init", "Set", "Usage", "PrintDefaults",
			"ErrorHandling", "Parsed":
			return true
		case "BoolVar":
			if len(call.Args) < 2 {
				t.Errorf("unexpected fs.%s call with %d args in %s", method, len(call.Args), mainPath)
				return true
			}
			lit, ok := call.Args[1].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				t.Errorf("non-literal flag name in fs.%s in %s", method, mainPath)
				return true
			}
			cliBoolFlags[strings.Trim(lit.Value, `"`)] = true
		case "StringVar", "IntVar", "Int64Var", "UintVar", "Uint64Var",
			"Float64Var", "DurationVar", "TextVar":
			if len(call.Args) < 2 {
				t.Errorf("unexpected fs.%s call with %d args in %s", method, len(call.Args), mainPath)
				return true
			}
			lit, ok := call.Args[1].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				t.Errorf("non-literal flag name in fs.%s in %s", method, mainPath)
				return true
			}
			cliValueFlags[strings.Trim(lit.Value, `"`)] = true
		default:
			t.Errorf("unrecognized fs.%s call in %s (add explicit parity handling for non-*Var flag registrations)", method, mainPath)
		}
		return true
	})
	if len(cliValueFlags) == 0 {
		t.Fatalf("discovered 0 fs.*Var value flags in %s", mainPath)
	}

	scriptText := testsupport.ReadRepoText(t, soakScriptRelPath)
	parts := strings.Split(scriptText, `case "${_arg}" in`)
	var rawCase string
	for _, part := range parts[1:] {
		idx := strings.Index(part, "_skip_next_arg=1")
		if idx < 0 {
			continue
		}
		rawCase = part[:idx]
		break
	}
	if rawCase == "" {
		t.Fatalf("could not locate _skip_next_arg=1 case block in %s", soakScriptRelPath)
	}
	rawCase = strings.ReplaceAll(rawCase, "\\\n", "")
	rawCase = strings.TrimSpace(rawCase)
	rawCase = strings.TrimSuffix(rawCase, ")")

	shellSingle := make(map[string]bool)
	shellDouble := make(map[string]bool)
	for _, tok := range strings.Split(rawCase, "|") {
		tok = strings.TrimSpace(tok)
		switch {
		case strings.HasPrefix(tok, "--"):
			shellDouble[strings.TrimPrefix(tok, "--")] = true
		case strings.HasPrefix(tok, "-"):
			shellSingle[strings.TrimPrefix(tok, "-")] = true
		default:
			t.Fatalf("unexpected token %q in %s _skip_next_arg=1 list", tok, soakScriptRelPath)
		}
	}

	for name := range cliValueFlags {
		if !shellSingle[name] || !shellDouble[name] {
			t.Errorf("%s _skip_next_arg=1 missing value flag -%s / --%s declared in %s", soakScriptRelPath, name, name, mainPath)
		}
	}
	for name := range cliBoolFlags {
		if shellSingle[name] || shellDouble[name] {
			t.Errorf("%s _skip_next_arg=1 must NOT include boolean flag %q", soakScriptRelPath, name)
		}
	}
	for name := range shellSingle {
		if !cliValueFlags[name] {
			t.Errorf("%s _skip_next_arg=1 has unknown/non-value single-dash flag -%s", soakScriptRelPath, name)
		}
	}
	for name := range shellDouble {
		if !cliValueFlags[name] {
			t.Errorf("%s _skip_next_arg=1 has unknown/non-value double-dash flag --%s", soakScriptRelPath, name)
		}
	}
}
