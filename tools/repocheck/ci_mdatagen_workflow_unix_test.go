// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"context"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

const ciMdatagenCmdTimeout = 30 * time.Second

// ciMdatagenExtraWatchedFiles lists hand-maintained files checked alongside the
// outputs written dynamically by `make mdatagen`.
var ciMdatagenExtraWatchedFiles = []string{
	"metadata.yaml",
	"generated_package_test.go",
}

type ciMdatagenSpec struct {
	outputs    []string
	v1Contents map[string]string
}

func newFakeMdatagenBinDir(tb testing.TB) string {
	tb.Helper()
	binDir := tb.TempDir()
	const fakeGo = `#!/bin/sh
set -eu
case "${1:-}" in
  mod|get) exit 0 ;;
  build)
    out=""
    while [ "$#" -gt 0 ]; do
      if [ "$1" = "-o" ] && [ "$#" -ge 2 ]; then out="$2"; break; fi
      shift
    done
    test -n "$out"
    cat > "$out" <<'EOF'
#!/bin/sh
set -eu
if [ "${FAKE_MDATAGEN_FAIL:-0}" = "1" ]; then echo "invalid metadata.yaml" >&2; exit 1; fi
test -f "${1:-metadata.yaml}"
mkdir -p internal/metadata
stamp="${FAKE_MDATAGEN_STAMP:-v1}"
printf 'package metadata // %s\n' "$stamp" > internal/metadata/generated_status.go
printf 'package bigqueryexporter // %s\n' "$stamp" > generated_component_test.go
printf '# documentation %s\n' "$stamp" > documentation.md
EOF
    chmod 0755 "$out"
    ;;
  *) echo "unexpected fake go invocation: $*" >&2; exit 2 ;;
esac
`
	if err := os.WriteFile(filepath.Join(binDir, "go"), []byte(fakeGo), 0o755); err != nil {
		tb.Fatalf("writing fake go shim: %v", err)
	}
	return binDir
}

func ciMdatagenEnv(binDir string, extra ...string) []string {
	args := append([]string{
		"PATH=" + binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
	}, extra...)
	return cleanBashEnv(args...)
}

func runMdatagenCmd(tb testing.TB, dir string, env []string, label, name string, args ...string) ([]byte, error) {
	tb.Helper()
	ctx, cancel := context.WithTimeout(tb.Context(), ciMdatagenCmdTimeout)
	defer cancel()
	cmd := newBoundedCommand(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	failIfBoundedCommandTimedOut(ctx, tb, label, err, out)
	return out, err
}

func setupMdatagenTempRepo(tb testing.TB, makefile, binDir string, extraCommitted map[string]string) string {
	tb.Helper()
	dir := tb.TempDir()
	files := map[string]string{
		"Makefile":                       makefile,
		"go.mod":                         "module example.com/test\n\ngo 1.27\n",
		"doc.go":                         "package bigqueryexporter\n",
		"metadata.yaml":                  "type: bigquery\n",
		"generated_package_test.go":      "package bigqueryexporter\n",
		"internal/metadata/telemetry.go": "package metadata\n",
	}
	maps.Copy(files, extraCommitted)
	for rel, content := range files {
		dst := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			tb.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(dst, []byte(content), 0o600); err != nil {
			tb.Fatalf("write %s: %v", rel, err)
		}
	}
	env := ciMdatagenEnv(binDir)
	for _, gitArgs := range [][]string{
		{"init", "-q"},
		{"config", "user.name", "test"},
		{"config", "user.email", "test@example.com"},
		{"config", "commit.gpgsign", "false"},
		{"add", "-A"},
		{"commit", "-q", "-m", "init"},
	} {
		if out, err := runMdatagenCmd(tb, dir, env, "git "+gitArgs[0], "git", gitArgs...); err != nil {
			tb.Fatalf("git %v: %v\n%s", gitArgs, err, out)
		}
	}
	return dir
}

// discoverMdatagenOutputs runs the real Makefile's mdatagen target in a clean
// temporary git repository and returns every repository path it writes.
func discoverMdatagenOutputs(tb testing.TB, makefile, binDir string) (ciMdatagenSpec, error) {
	tb.Helper()
	dir := setupMdatagenTempRepo(tb, makefile, binDir, nil)
	env := ciMdatagenEnv(binDir, "FAKE_MDATAGEN_STAMP=v1")
	if out, err := runMdatagenCmd(tb, dir, env, "make mdatagen (discover)", "make", "mdatagen"); err != nil {
		return ciMdatagenSpec{}, fmt.Errorf("make mdatagen failed during output discovery: %w\n%s", err, out)
	}
	out, err := runMdatagenCmd(tb, dir, env, "git status (discover)", "git", "status", "--porcelain", "-uall", "-z")
	if err != nil {
		return ciMdatagenSpec{}, fmt.Errorf("git status during discovery: %w\n%s", err, out)
	}
	var outputs []string
	for entry := range strings.SplitSeq(string(out), "\x00") {
		if len(entry) > 3 {
			outputs = append(outputs, filepath.ToSlash(entry[3:]))
		}
	}
	slices.Sort(outputs)
	outputs = slices.Compact(outputs)
	if len(outputs) == 0 {
		return ciMdatagenSpec{}, fmt.Errorf("make mdatagen wrote no repository files")
	}
	v1 := make(map[string]string, len(outputs))
	for _, rel := range outputs {
		raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
		if err != nil {
			return ciMdatagenSpec{}, fmt.Errorf("reading discovered output %s: %w", rel, err)
		}
		v1[rel] = string(raw)
	}
	return ciMdatagenSpec{outputs: outputs, v1Contents: v1}, nil
}

func runCIMdatagenStepScript(tb testing.TB, repoDir, binDir, runScript, effShell string, extraEnv ...string) ([]byte, error) {
	tb.Helper()
	scriptPath := filepath.Join(tb.TempDir(), "step.sh")
	if err := os.WriteFile(scriptPath, []byte(runScript+"\n"), 0o600); err != nil {
		tb.Fatalf("writing step script: %v", err)
	}
	bashArgs := []string{"--noprofile", "--norc", "-e", scriptPath}
	if effShell == "bash" {
		bashArgs = []string{"--noprofile", "--norc", "-eo", "pipefail", scriptPath}
	}
	ctx, cancel := context.WithTimeout(tb.Context(), ciMdatagenCmdTimeout)
	defer cancel()
	cmd := newBoundedBashCommand(ctx, bashArgs...)
	cmd.Dir = repoDir
	cmd.Env = ciMdatagenEnv(binDir, extraEnv...)
	out, err := cmd.CombinedOutput()
	failIfBoundedCommandTimedOut(ctx, tb, "ci mdatagen step", err, out)
	return out, err
}

func verifyCIMdatagenStepBehavior(tb testing.TB, runScript, effShell, makefile, binDir string, spec ciMdatagenSpec) error {
	tb.Helper()

	cleanDir := setupMdatagenTempRepo(tb, makefile, binDir, spec.v1Contents)
	if out, err := runCIMdatagenStepScript(tb, cleanDir, binDir, runScript, effShell, "FAKE_MDATAGEN_STAMP=v1"); err != nil {
		return fmt.Errorf("clean: step failed on clean repository: %w\n%s", err, out)
	}

	failDir := setupMdatagenTempRepo(tb, makefile, binDir, spec.v1Contents)
	if out, err := runCIMdatagenStepScript(tb, failDir, binDir, runScript, effShell, "FAKE_MDATAGEN_FAIL=1"); err == nil {
		return fmt.Errorf("mdatagen_fails: step exited 0 when mdatagen failed\n%s", out)
	}

	for _, rel := range spec.outputs {
		stale := maps.Clone(spec.v1Contents)
		stale[rel] = spec.v1Contents[rel] + "\n// stale\n"
		if out, err := runCIMdatagenStepScript(tb, setupMdatagenTempRepo(tb, makefile, binDir, stale), binDir, runScript, effShell, "FAKE_MDATAGEN_STAMP=v1"); err == nil {
			return fmt.Errorf("stale:%s: step exited 0 when %s was out of date\n%s", rel, rel, out)
		}

		untracked := maps.Clone(spec.v1Contents)
		delete(untracked, rel)
		if out, err := runCIMdatagenStepScript(tb, setupMdatagenTempRepo(tb, makefile, binDir, untracked), binDir, runScript, effShell, "FAKE_MDATAGEN_STAMP=v1"); err == nil {
			return fmt.Errorf("untracked:%s: step exited 0 when %s was never committed\n%s", rel, rel, out)
		}
	}

	for _, rel := range ciMdatagenExtraWatchedFiles {
		modDir := setupMdatagenTempRepo(tb, makefile, binDir, spec.v1Contents)
		dst := filepath.Join(modDir, filepath.FromSlash(rel))
		orig, err := os.ReadFile(dst)
		if err != nil {
			return fmt.Errorf("reading %s: %w", rel, err)
		}
		if err := os.WriteFile(dst, append(orig, []byte("\n# modified\n")...), 0o600); err != nil {
			return fmt.Errorf("modifying %s: %w", rel, err)
		}
		if out, err := runCIMdatagenStepScript(tb, modDir, binDir, runScript, effShell, "FAKE_MDATAGEN_STAMP=v1"); err == nil {
			return fmt.Errorf("modified:%s: step exited 0 when %s had uncommitted edits\n%s", rel, rel, out)
		}
	}

	delDir := setupMdatagenTempRepo(tb, makefile, binDir, spec.v1Contents)
	if err := os.Remove(filepath.Join(delDir, "generated_package_test.go")); err != nil {
		return fmt.Errorf("removing generated_package_test.go: %w", err)
	}
	if out, err := runCIMdatagenStepScript(tb, delDir, binDir, runScript, effShell, "FAKE_MDATAGEN_STAMP=v1"); err == nil {
		return fmt.Errorf("deleted:generated_package_test.go: step exited 0 when tracked file was deleted\n%s", out)
	}
	return nil
}

func TestCIMdatagenVerifyWorkflowBehavior(t *testing.T) {
	t.Parallel()

	ciYAML := testsupport.ReadRepoText(t, ".github/workflows/ci.yml")
	makefile := testsupport.ReadRepoText(t, "Makefile")
	runScript, effShell, err := extractCIMdatagenVerifyRun(ciYAML)
	if err != nil {
		t.Fatalf("extractCIMdatagenVerifyRun(ci.yml): %v", err)
	}

	binDir := newFakeMdatagenBinDir(t)
	spec, err := discoverMdatagenOutputs(t, makefile, binDir)
	if err != nil {
		t.Fatalf("discoverMdatagenOutputs: %v", err)
	}
	wantOutputs := []string{"documentation.md", "generated_component_test.go", "internal/metadata/generated_status.go"}
	if !slices.Equal(spec.outputs, wantOutputs) {
		t.Fatalf("Makefile mdatagen outputs = %v, want %v", spec.outputs, wantOutputs)
	}
	if err := verifyCIMdatagenStepBehavior(t, runScript, effShell, makefile, binDir, spec); err != nil {
		t.Fatalf("ci.yml %q step failed behavioral verification: %v", ciMdatagenVerifyStepName, err)
	}
}

func TestVerifyCIMdatagenStepBehaviorGuards(t *testing.T) {
	t.Parallel()

	ciYAML := testsupport.ReadRepoText(t, ".github/workflows/ci.yml")
	makefile := testsupport.ReadRepoText(t, "Makefile")
	_, liveShell, err := extractCIMdatagenVerifyRun(ciYAML)
	if err != nil {
		t.Fatalf("extractCIMdatagenVerifyRun(ci.yml): %v", err)
	}

	binDir := newFakeMdatagenBinDir(t)
	liveSpec, err := discoverMdatagenOutputs(t, makefile, binDir)
	if err != nil {
		t.Fatalf("discoverMdatagenOutputs: %v", err)
	}

	const (
		allPaths    = "metadata.yaml internal/metadata generated_component_test.go generated_package_test.go documentation.md"
		baselineRun = "make mdatagen\n" +
			"git diff --exit-code -- " + allPaths + "\n" +
			"uncommitted=$(git status --porcelain -- " + allPaths + ")\n" +
			"if [ -n \"$uncommitted\" ]; then exit 1; fi\n"
	)

	pipeRun := mustReplace(t, baselineRun, "make mdatagen\n", "make mdatagen | cat\n", 1)

	for _, tc := range []struct {
		name, shell, runScript, makefile, want string
	}{
		{"pre_fix_omits_generated_component_test", liveShell, mustReplace(t, baselineRun, "generated_component_test.go ", "", 2), "", "stale:generated_component_test.go"},
		{"omits_component_test_from_status_only", liveShell, "make mdatagen\ngit diff --exit-code -- " + allPaths + "\nuncommitted=$(git status --porcelain -- metadata.yaml internal/metadata generated_package_test.go documentation.md)\nif [ -n \"$uncommitted\" ]; then exit 1; fi\n", "", "untracked:generated_component_test.go"},
		{"make_mdatagen_lhs_of_and_and", liveShell, mustReplace(t, baselineRun, "make mdatagen\n", "make mdatagen && ", 1), "", "mdatagen_fails"},
		{"set_plus_ex", liveShell, "set +ex\n" + baselineRun, "", "mdatagen_fails"},
		{"shopt_uo_errexit", liveShell, "shopt -uo errexit\n" + baselineRun, "", "mdatagen_fails"},
		{"make_mdatagen_or_true", liveShell, mustReplace(t, baselineRun, "make mdatagen", "make mdatagen || true", 1), "", "mdatagen_fails"},
		{"git_status_untracked_no", liveShell, mustReplace(t, baselineRun, "git status --porcelain --", "git status --porcelain -uno --", 1), "", "untracked:"},
		{"git_diff_cached_only", liveShell, "make mdatagen\ngit diff --cached --exit-code -- " + allPaths + "\n", "", "stale:"},
		{"git_status_piped_grep_or_true", liveShell, "make mdatagen\ngit diff --exit-code -- " + allPaths + "\nuncommitted=$(git status --porcelain -- " + allPaths + " | grep '^ M' || true)\nif [ -n \"$uncommitted\" ]; then exit 1; fi\n", "", "untracked:"},
		{"inverted_test_minus_z", liveShell, mustReplace(t, baselineRun, `[ -n "$uncommitted" ]`, `[ -z "$uncommitted" ]`, 1), "", "clean:"},
		{"early_exit_zero", liveShell, "exit 0\n" + baselineRun, "", "mdatagen_fails"},
		{"conditional_if_guard", liveShell, "if [ -n \"${RUN_MDATAGEN:-}\" ]; then\n" + baselineRun + "\nfi\n", "", "mdatagen_fails"},
		{"omits_metadata_yaml", liveShell, mustReplace(t, baselineRun, "metadata.yaml ", "", 2), "", "modified:metadata.yaml"},
		{"omits_generated_package_test", liveShell, mustReplace(t, baselineRun, "generated_package_test.go ", "", 2), "", "modified:generated_package_test.go"},
		{"makefile_dash_prefix_ignores_error", liveShell, baselineRun, mustReplace(t, makefile, "\t@tmp=", "\t-@tmp=", 1), "mdatagen_fails"},
		{"makefile_adds_uncovered_output", liveShell, baselineRun, mustReplace(t, makefile, "cp \"$$stage/documentation.md\" documentation.md", "cp \"$$stage/documentation.md\" documentation.md && cp -- \"$$stage/documentation.md\" extra_generated.md", 1), "extra_generated.md"},
		// Explicitly pass empty shell ("") rather than liveShell so this
		// negative control keeps exercising GitHub Actions' default non-pipefail
		// bash invocation even if ci.yml later opts into shell: bash.
		{"pipe_masks_mdatagen_under_default_shell", "", pipeRun, "", "mdatagen_fails"},
		{"ignores_deleted_generated_package_test", liveShell, "make mdatagen\ngit diff --diff-filter=M --exit-code -- " + allPaths + "\nuncommitted=$(git status --porcelain -- " + allPaths + " | grep -v '^ D' || true)\nif [ -n \"$uncommitted\" ]; then exit 1; fi\n", "", "deleted:generated_package_test.go"},
	} {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			t.Parallel()
			mf, spec := makefile, liveSpec
			if tc.makefile != "" {
				mf = tc.makefile
				var discErr error
				spec, discErr = discoverMdatagenOutputs(t, mf, binDir)
				if discErr != nil {
					t.Fatalf("discoverMdatagenOutputs: %v", discErr)
				}
			}
			if err := verifyCIMdatagenStepBehavior(t, tc.runScript, tc.shell, mf, binDir, spec); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("verifyCIMdatagenStepBehavior(%s) = %v, want substring %q", tc.name, err, tc.want)
			}
		})
	}

	for _, tc := range []struct{ name, shell, runScript string }{
		{"baseline_run_default_shell", "", baselineRun},
		{"quoted_cmd_subst_and_single_line_then_exit", liveShell, "make mdatagen\ngit diff --exit-code -- " + allPaths + "\nuncommitted=\"$(git status --porcelain -- " + allPaths + ")\"\nif [ -n \"$uncommitted\" ]; then exit 1; fi\n"},
		{"test_z_inline_status", liveShell, "make mdatagen\ntest -z \"$(git status --porcelain -- " + allPaths + ")\"\n"},
		{"whole_tree_diff_and_status", liveShell, "make -s mdatagen\ngit --no-pager diff --exit-code\ntest -z \"$(git status --porcelain)\"\n"},
		{"paths_in_shell_array", liveShell, "paths=(" + allPaths + ")\nmake mdatagen\nif ! git diff --exit-code -- \"${paths[@]}\"; then exit 1; fi\ntest -z \"$(git status --porcelain -- \"${paths[@]}\")\"\n"},
		{"shell_bash_enables_pipefail", "bash", pipeRun},
	} {
		t.Run("accept_"+tc.name, func(t *testing.T) {
			t.Parallel()
			if err := verifyCIMdatagenStepBehavior(t, tc.runScript, tc.shell, makefile, binDir, liveSpec); err != nil {
				t.Fatalf("verifyCIMdatagenStepBehavior(%s) unexpectedly failed: %v", tc.name, err)
			}
		})
	}
}
