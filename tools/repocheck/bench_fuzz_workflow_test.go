// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/internal/testsupport"
)

const (
	benchFuzzWorkflowPath      = ".github/workflows/bench-fuzz.yml"
	benchFuzzArtifactName      = "bench-head"
	benchFuzzArtifactPath      = "${{ runner.temp }}/bench-head.txt"
	benchFuzzArtifactRetention = 30
	uploadArtifactPinnedUsesRE = `^actions/upload-artifact@[0-9a-f]{40}$`
)

var uploadArtifactPinnedRE = regexp.MustCompile(uploadArtifactPinnedUsesRE)

// normalizeWorkflowCondition strips optional ${{ ... }} framing and collapses
// whitespace so equivalent GitHub Actions if: expressions compare cleanly.
func normalizeWorkflowCondition(v any) (string, bool) {
	s, ok := v.(string)
	if !ok {
		return "", false
	}
	s = strings.TrimSpace(s)
	if inner, hasPrefix := strings.CutPrefix(s, "${{"); hasPrefix {
		inner, hasSuffix := strings.CutSuffix(inner, "}}")
		if !hasSuffix {
			return "", false
		}
		s = strings.TrimSpace(inner)
	}
	return strings.Join(strings.Fields(s), " "), true
}

func isScheduleOrPushMainCondition(v any, benchStepID string) bool {
	norm, ok := normalizeWorkflowCondition(v)
	if !ok || benchStepID == "" {
		return false
	}
	compact := strings.ReplaceAll(norm, " ", "")
	// Require !cancelled() (never always()) AND steps.<benchStepID>.outcome == 'success'
	// so bench-head.txt is uploaded when a later step (such as the routing gate)
	// fails, is never uploaded as a 0-byte/partial file when Run microbenchmarks
	// fails, and never triggers spurious if-no-files-found errors when checkout
	// or Go setup fails.
	wantOutcome := "steps." + benchStepID + ".outcome=='success'"
	prefixA := "!cancelled()&&" + wantOutcome + "&&("
	prefixB := wantOutcome + "&&!cancelled()&&("
	var inner string
	switch {
	case strings.HasPrefix(compact, prefixA) && strings.HasSuffix(compact, ")"):
		inner = compact[len(prefixA) : len(compact)-1]
	case strings.HasPrefix(compact, prefixB) && strings.HasSuffix(compact, ")"):
		inner = compact[len(prefixB) : len(compact)-1]
	default:
		return false
	}
	switch inner {
	case `github.event_name=='schedule'||(github.event_name=='push'&&github.ref=='refs/heads/main')`,
		`(github.event_name=='push'&&github.ref=='refs/heads/main')||github.event_name=='schedule'`,
		`github.event_name=='schedule'||(github.ref=='refs/heads/main'&&github.event_name=='push')`,
		`(github.ref=='refs/heads/main'&&github.event_name=='push')||github.event_name=='schedule'`:
		return true
	default:
		return false
	}
}

type benchFuzzRunDefaults struct {
	Run struct {
		Shell string `yaml:"shell"`
	} `yaml:"run"`
}

func checkBenchFuzzRunDefaults(scope string, defaults benchFuzzRunDefaults) error {
	if shell := strings.TrimSpace(defaults.Run.Shell); shell != "" && shell != "bash" {
		return fmt.Errorf("%s %s defaults.run.shell = %q, want empty (default bash) or \"bash\"", benchFuzzWorkflowPath, scope, defaults.Run.Shell)
	}
	return nil
}

// checkBenchFuzzBenchArtifactUpload verifies that .github/workflows/bench-fuzz.yml
// retains minimal read-only permissions, does not override defaults.run.shell
// away from bash, writes ${RUNNER_TEMP}/bench-head.txt in jobs.bench with
// active top-level pipefail protection (so tee cannot mask benchmark failures),
// and uploads that file via a SHA-pinned actions/upload-artifact step strictly
// on schedule and push-to-main runs with 30-day retention and
// if-no-files-found: error.
func checkBenchFuzzBenchArtifactUpload(raw string) error {
	var wf struct {
		On          any                  `yaml:"on"`
		Permissions map[string]string    `yaml:"permissions"`
		Defaults    benchFuzzRunDefaults `yaml:"defaults"`
		Jobs        map[string]struct {
			Defaults benchFuzzRunDefaults `yaml:"defaults"`
			Steps    []ciWorkflowStep     `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(raw), &wf); err != nil {
		return fmt.Errorf("unmarshaling %s: %w", benchFuzzWorkflowPath, err)
	}
	if !workflowOnHasTrigger(wf.On, "schedule") || !workflowOnHasTrigger(wf.On, "push") {
		return fmt.Errorf("%s must trigger on both schedule and push", benchFuzzWorkflowPath)
	}
	if len(wf.Permissions) != 1 || wf.Permissions["contents"] != "read" {
		return fmt.Errorf("%s permissions = %v, want strictly contents: read", benchFuzzWorkflowPath, wf.Permissions)
	}
	if err := checkBenchFuzzRunDefaults("workflow", wf.Defaults); err != nil {
		return err
	}
	benchJob, ok := wf.Jobs["bench"]
	if !ok {
		return fmt.Errorf("%s is missing jobs.bench", benchFuzzWorkflowPath)
	}
	if err := checkBenchFuzzRunDefaults("jobs.bench", benchJob.Defaults); err != nil {
		return err
	}

	var fuzzUploadUses string
	if fuzzJob, hasFuzz := wf.Jobs["fuzz"]; hasFuzz {
		for _, s := range fuzzJob.Steps {
			if strings.HasPrefix(s.Uses, "actions/upload-artifact@") {
				fuzzUploadUses = strings.TrimSpace(s.Uses)
				break
			}
		}
	}

	runBenchIdx := -1
	uploadIdx := -1
	var uploadStep ciWorkflowStep
	for i, step := range benchJob.Steps {
		if isRunBenchStepRun(step.Run) {
			if runBenchIdx >= 0 {
				return fmt.Errorf("%s jobs.bench defines multiple benchmark steps writing ${RUNNER_TEMP}/bench-head.txt", benchFuzzWorkflowPath)
			}
			runBenchIdx = i
		}
		if strings.HasPrefix(step.Uses, "actions/upload-artifact@") {
			if uploadIdx >= 0 {
				return fmt.Errorf("%s jobs.bench defines multiple actions/upload-artifact steps", benchFuzzWorkflowPath)
			}
			uploadIdx = i
			uploadStep = step
		}
	}
	if runBenchIdx < 0 {
		return fmt.Errorf("%s jobs.bench missing benchmark step writing ${RUNNER_TEMP}/bench-head.txt", benchFuzzWorkflowPath)
	}
	benchStep := benchJob.Steps[runBenchIdx]
	benchStepID := strings.TrimSpace(benchStep.ID)
	if benchStepID == "" {
		return fmt.Errorf("%s jobs.bench benchmark step must set id so upload-artifact can gate on its outcome", benchFuzzWorkflowPath)
	}
	if err := checkRunBenchStepPipefail(benchStep); err != nil {
		return fmt.Errorf("%s jobs.bench benchmark step: %w", benchFuzzWorkflowPath, err)
	}
	if uploadIdx < 0 {
		return fmt.Errorf("%s jobs.bench missing actions/upload-artifact step for %s", benchFuzzWorkflowPath, benchFuzzArtifactPath)
	}
	if uploadIdx <= runBenchIdx {
		return fmt.Errorf("%s jobs.bench upload-artifact step[%d] must run after benchmark step[%d]", benchFuzzWorkflowPath, uploadIdx, runBenchIdx)
	}
	uses := strings.TrimSpace(uploadStep.Uses)
	if !uploadArtifactPinnedRE.MatchString(uses) {
		return fmt.Errorf("%s jobs.bench upload-artifact uses %q, want full 40-char SHA pin", benchFuzzWorkflowPath, uploadStep.Uses)
	}
	if fuzzUploadUses != "" && uses != fuzzUploadUses {
		return fmt.Errorf("%s jobs.bench upload-artifact uses %q, want same pin as jobs.fuzz (%q)", benchFuzzWorkflowPath, uses, fuzzUploadUses)
	}
	if !isScheduleOrPushMainCondition(uploadStep.If, benchStepID) {
		return fmt.Errorf("%s jobs.bench upload-artifact if = %v, want !cancelled() && steps.%s.outcome == 'success' && schedule or push-to-main guard", benchFuzzWorkflowPath, uploadStep.If, benchStepID)
	}
	if continueOnErrorSet(uploadStep.ContinueOnError) {
		return fmt.Errorf("%s jobs.bench upload-artifact must not set continue-on-error", benchFuzzWorkflowPath)
	}
	name, ok := uploadStep.With["name"].(string)
	name = strings.TrimSpace(name)
	if !ok || name == "" || strings.Contains(name, "${{") {
		return fmt.Errorf("%s jobs.bench upload-artifact with.name = %v, want static non-empty name without expression interpolation", benchFuzzWorkflowPath, uploadStep.With["name"])
	}
	if name != benchFuzzArtifactName {
		return fmt.Errorf("%s jobs.bench upload-artifact with.name = %q, want %q", benchFuzzWorkflowPath, name, benchFuzzArtifactName)
	}
	uploadPath, ok := uploadStep.With["path"].(string)
	if !ok || strings.TrimSpace(uploadPath) != benchFuzzArtifactPath {
		return fmt.Errorf("%s jobs.bench upload-artifact with.path = %v, want %q", benchFuzzWorkflowPath, uploadStep.With["path"], benchFuzzArtifactPath)
	}
	retention, ok := uploadStep.With["retention-days"].(int)
	if !ok || retention != benchFuzzArtifactRetention {
		return fmt.Errorf("%s jobs.bench upload-artifact with.retention-days = %v (%T), want integer %d", benchFuzzWorkflowPath, uploadStep.With["retention-days"], uploadStep.With["retention-days"], benchFuzzArtifactRetention)
	}
	ifNoFiles, ok := uploadStep.With["if-no-files-found"].(string)
	if !ok || strings.TrimSpace(ifNoFiles) != "error" {
		return fmt.Errorf("%s jobs.bench upload-artifact with.if-no-files-found = %v, want \"error\"", benchFuzzWorkflowPath, uploadStep.With["if-no-files-found"])
	}
	return nil
}

func isUploadArtifactStepNode(step *yaml.Node) bool {
	step = resolveYAMLAliasReadOnly(step)
	uses, ok := yamlMapLookup(step, "uses")
	return ok && uses != nil && strings.HasPrefix(uses.Value, "actions/upload-artifact@")
}

func isRunBenchStepRun(run string) bool {
	return strings.Contains(run, `tee "${RUNNER_TEMP}/bench-head.txt"`) ||
		strings.Contains(run, `> "${RUNNER_TEMP}/bench-head.txt"`)
}

func isRunBenchStepNode(step *yaml.Node) bool {
	step = resolveYAMLAliasReadOnly(step)
	run, ok := yamlMapLookup(step, "run")
	return ok && run != nil && isRunBenchStepRun(run.Value)
}

func isActiveSetPipefailCommand(cmd string) bool {
	if idx := strings.Index(cmd, " #"); idx >= 0 {
		cmd = strings.TrimSpace(cmd[:idx])
	}
	if strings.ContainsAny(cmd, ";|&()") {
		return false
	}
	fields := strings.Fields(cmd)
	if len(fields) < 3 || fields[0] != "set" {
		return false
	}
	enables := false
	for i := 1; i < len(fields); i++ {
		tok := fields[i]
		if tok == "--" || tok == "-" {
			break
		}
		if strings.HasPrefix(tok, "+") {
			return false
		}
		if strings.HasPrefix(tok, "-") && len(tok) >= 2 && tok[len(tok)-1] == 'o' {
			if i+1 < len(fields) && fields[i+1] == "pipefail" {
				enables = true
				i++
			}
		}
	}
	return enables
}

func checkRunBenchStepPipefail(step ciWorkflowStep) error {
	if shell := strings.TrimSpace(step.Shell); shell != "" && shell != "bash" {
		return fmt.Errorf("shell = %q, want empty (default bash) or \"bash\"", step.Shell)
	}
	if continueOnErrorSet(step.ContinueOnError) {
		return errors.New("must not set continue-on-error")
	}
	cmds := benchFuzzLogicalShellCommands(step.Run)
	// Require pipefail to be enabled as the first top-level statement so it
	// cannot be buried inside a PR-only if branch, function, or heredoc.
	pipefailActive := len(cmds) > 0 && isActiveSetPipefailCommand(cmds[0])
	sawBenchWrite := false
	for _, cmd := range cmds {
		if shellDisablePipefailRE.MatchString(cmd) {
			return fmt.Errorf("must not disable pipefail: %s", cmd)
		}
		if shellDisableErrRE.MatchString(cmd) {
			return fmt.Errorf("must not disable errexit: %s", cmd)
		}
		if isRunBenchStepRun(cmd) {
			if shellOrOpRE.MatchString(cmd) {
				return fmt.Errorf("must not suppress benchmark failure with ||: %s", cmd)
			}
			if strings.Contains(cmd, "|") && !pipefailActive {
				return errors.New(`missing active "set -o pipefail" before piped benchmark command`)
			}
			sawBenchWrite = true
		}
	}
	if !sawBenchWrite {
		return errors.New("missing active benchmark command writing ${RUNNER_TEMP}/bench-head.txt")
	}
	return nil
}

func yamlReplaceStepRunChecked(t *testing.T, step *yaml.Node, old, replacement string) {
	t.Helper()
	runNode := yamlMustMapValue(t, step, "run")
	if !strings.Contains(runNode.Value, old) {
		t.Fatalf("step run does not contain %q", old)
	}
	next := strings.ReplaceAll(runNode.Value, old, replacement)
	if next == runNode.Value {
		t.Fatalf("replacing %q with %q produced a no-op mutation", old, replacement)
	}
	runNode.Value = next
}

func TestBenchFuzzWorkflowUploadsScheduledAndMainBenchmarks(t *testing.T) {
	raw := testsupport.ReadRepoText(t, benchFuzzWorkflowPath)
	if err := checkBenchFuzzBenchArtifactUpload(raw); err != nil {
		t.Fatal(err)
	}

	onBench := func(mutate func(t *testing.T, jobNode *yaml.Node)) string {
		return mutateCIJobYAML(t, raw, "bench", mutate)
	}
	onUpload := func(mutate func(t *testing.T, step *yaml.Node)) string {
		return onBench(func(t *testing.T, jobNode *yaml.Node) {
			_, step, _ := yamlFindJobStep(t, jobNode, "bench", isUploadArtifactStepNode)
			mutate(t, step)
		})
	}

	mutants := []struct {
		name string
		wf   string
		want string
	}{
		{
			name: "missing_upload_step",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				steps, _, idx := yamlFindJobStep(t, jobNode, "bench", isUploadArtifactStepNode)
				steps.Content = slices.Delete(steps.Content, idx, idx+1)
			}),
			want: "missing actions/upload-artifact step",
		},
		{
			name: "upload_before_benchmarks",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				steps, step, idx := yamlFindJobStep(t, jobNode, "bench", isUploadArtifactStepNode)
				steps.Content = slices.Delete(steps.Content, idx, idx+1)
				steps.Content = slices.Insert(steps.Content, 0, step)
			}),
			want: "must run after benchmark step",
		},
		{
			name: "floating_action_tag",
			wf: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "uses", "!!str", "actions/upload-artifact@v7")
			}),
			want: "want full 40-char SHA pin",
		},
		{
			name: "mismatched_sha_vs_fuzz",
			wf: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "uses", "!!str", "actions/upload-artifact@0000000000000000000000000000000000000000")
			}),
			want: "want same pin as jobs.fuzz",
		},
		{
			name: "missing_if_condition",
			wf: onUpload(func(_ *testing.T, step *yaml.Node) {
				yamlDeleteMapKey(step, "if")
			}),
			want: "want !cancelled() && steps.run-benchmarks.outcome == 'success' && schedule or push-to-main guard",
		},
		{
			name: "missing_benchmark_step_id",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRunBenchStepNode)
				yamlDeleteMapKey(step, "id")
			}),
			want: "benchmark step must set id",
		},
		{
			name: "run_benchmarks_missing_pipefail",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRunBenchStepNode)
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value = strings.Replace(runNode.Value, "set -o pipefail\n", "", 1)
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_commented_pipefail",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRunBenchStepNode)
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value = strings.Replace(runNode.Value, "set -o pipefail", "# set -o pipefail", 1)
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_set_e_only",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRunBenchStepNode)
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value = strings.Replace(runNode.Value, "set -o pipefail", "set -e", 1)
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_disables_pipefail",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRunBenchStepNode)
				yamlReplaceStepRunChecked(t, step, "set -o pipefail\n", "set -o pipefail\nset +o pipefail\n")
			}),
			want: "must not disable pipefail",
		},
		{
			name: "run_benchmarks_continue_on_error",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRunBenchStepNode)
				yamlSetMapScalarChecked(t, step, "continue-on-error", "!!bool", "true")
			}),
			want: "must not set continue-on-error",
		},
		{
			name: "run_benchmarks_or_true",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRunBenchStepNode)
				yamlReplaceStepRunChecked(t, step, `tee "${RUNNER_TEMP}/bench-head.txt"`, `tee "${RUNNER_TEMP}/bench-head.txt" || true`)
			}),
			want: "must not suppress benchmark failure with ||",
		},
		{
			name: "run_benchmarks_set_plus_e",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRunBenchStepNode)
				yamlReplaceStepRunChecked(t, step, "set -o pipefail\n", "set -o pipefail\nset +e\n")
			}),
			want: "must not disable errexit",
		},
		{
			name: "run_benchmarks_set_plus_o_errexit",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRunBenchStepNode)
				yamlReplaceStepRunChecked(t, step, "set -o pipefail\n", "set -o pipefail\nset +o errexit\n")
			}),
			want: "must not disable errexit",
		},
		{
			name: "run_benchmarks_set_plus_ue",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRunBenchStepNode)
				yamlReplaceStepRunChecked(t, step, "set -o pipefail\n", "set -o pipefail\nset +ue\n")
			}),
			want: "must not disable errexit",
		},
		{
			name: "run_benchmarks_set_plus_eo_pipefail",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRunBenchStepNode)
				yamlReplaceStepRunChecked(t, step, "set -o pipefail\n", "set -o pipefail\nset +eo pipefail\n")
			}),
			want: "must not disable pipefail",
		},
		{
			name: "run_benchmarks_set_plus_euo_pipefail",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRunBenchStepNode)
				yamlReplaceStepRunChecked(t, step, "set -o pipefail\n", "set -o pipefail\nset +euo pipefail\n")
			}),
			want: "must not disable pipefail",
		},
		{
			name: "run_benchmarks_shopt_uo_pipefail",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRunBenchStepNode)
				yamlReplaceStepRunChecked(t, step, "set -o pipefail\n", "set -o pipefail\nshopt -uo pipefail\n")
			}),
			want: "must not disable pipefail",
		},
		{
			name: "run_benchmarks_shopt_u_o_pipefail",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRunBenchStepNode)
				yamlReplaceStepRunChecked(t, step, "set -o pipefail\n", "set -o pipefail\nshopt -u -o pipefail\n")
			}),
			want: "must not disable pipefail",
		},
		{
			name: "run_benchmarks_commented_out_bench_command",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRunBenchStepNode)
				yamlReplaceStepRunChecked(t, step, "go test -run='^$' -bench=.", "# go test -run='^$' -bench=.")
			}),
			want: "missing active benchmark command writing ${RUNNER_TEMP}/bench-head.txt",
		},
		{
			name: "run_benchmarks_pipe_stderr_without_pipefail",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRunBenchStepNode)
				yamlReplaceStepRunChecked(t, step, "set -o pipefail\n", "")
				yamlReplaceStepRunChecked(t, step, "| tee", "|& tee")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_tight_pipe_without_pipefail",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRunBenchStepNode)
				yamlReplaceStepRunChecked(t, step, "set -o pipefail\n", "")
				yamlReplaceStepRunChecked(t, step, "| tee", "|tee")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_double_space_pipe_without_pipefail",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRunBenchStepNode)
				yamlReplaceStepRunChecked(t, step, "set -o pipefail\n", "")
				yamlReplaceStepRunChecked(t, step, "| tee", "|  tee")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_tab_pipe_without_pipefail",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRunBenchStepNode)
				yamlReplaceStepRunChecked(t, step, "set -o pipefail\n", "")
				yamlReplaceStepRunChecked(t, step, "| tee", "|\ttee")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_multiline_pipe_without_pipefail",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRunBenchStepNode)
				yamlReplaceStepRunChecked(t, step, "set -o pipefail\n", "")
				yamlReplaceStepRunChecked(t, step, "| tee", "|\n  tee")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_pipefail_only_in_pr_if_branch",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRunBenchStepNode)
				yamlReplaceStepRunChecked(t, step, "set -o pipefail\n", "")
				yamlReplaceStepRunChecked(t, step, "COUNT=6", "set -o pipefail\n  COUNT=6")
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "workflow_defaults_run_shell_sh",
			wf: mutateWorkflowRootYAML(t, raw, func(t *testing.T, root *yaml.Node) {
				yamlSetJobDefaultRunScalarChecked(t, root, "shell", "!!str", "sh")
			}),
			want: "workflow defaults.run.shell",
		},
		{
			name: "job_defaults_run_shell_custom_bash",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				yamlSetJobDefaultRunScalarChecked(t, jobNode, "shell", "!!str", "bash {0}")
			}),
			want: "jobs.bench defaults.run.shell",
		},
		{
			name: "run_benchmarks_pipefail_in_subshell",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRunBenchStepNode)
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value = strings.Replace(runNode.Value, "set -o pipefail", "(set -o pipefail)", 1)
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_pipefail_after_tee",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRunBenchStepNode)
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value = strings.Replace(runNode.Value, "set -o pipefail\n", "", 1) + "\nset -o pipefail\n"
			}),
			want: `missing active "set -o pipefail"`,
		},
		{
			name: "run_benchmarks_non_bash_shell",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRunBenchStepNode)
				yamlSetMapScalarChecked(t, step, "shell", "!!str", "sh")
			}),
			want: `want empty (default bash) or "bash"`,
		},
		{
			name: "allows_pull_request",
			wf: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "!cancelled() && steps.run-benchmarks.outcome == 'success' && (github.event_name == 'schedule' || github.event_name == 'pull_request')")
			}),
			want: "want !cancelled() && steps.run-benchmarks.outcome == 'success' && schedule or push-to-main guard",
		},
		{
			name: "push_without_main_ref",
			wf: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "!cancelled() && steps.run-benchmarks.outcome == 'success' && (github.event_name == 'schedule' || github.event_name == 'push')")
			}),
			want: "want !cancelled() && steps.run-benchmarks.outcome == 'success' && schedule or push-to-main guard",
		},
		{
			name: "drops_schedule",
			wf: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "!cancelled() && steps.run-benchmarks.outcome == 'success' && (github.event_name == 'push' && github.ref == 'refs/heads/main')")
			}),
			want: "want !cancelled() && steps.run-benchmarks.outcome == 'success' && schedule or push-to-main guard",
		},
		{
			name: "always_condition",
			wf: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "always()")
			}),
			want: "want !cancelled() && steps.run-benchmarks.outcome == 'success' && schedule or push-to-main guard",
		},
		{
			name: "uses_always_instead_of_not_cancelled",
			wf: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "${{ always() && steps.run-benchmarks.outcome == 'success' && (github.event_name == 'schedule' || (github.event_name == 'push' && github.ref == 'refs/heads/main')) }}")
			}),
			want: "want !cancelled() && steps.run-benchmarks.outcome == 'success' && schedule or push-to-main guard",
		},
		{
			name: "drops_benchmark_outcome_guard",
			wf: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "${{ !cancelled() && (github.event_name == 'schedule' || (github.event_name == 'push' && github.ref == 'refs/heads/main')) }}")
			}),
			want: "want !cancelled() && steps.run-benchmarks.outcome == 'success' && schedule or push-to-main guard",
		},
		{
			name: "wrong_benchmark_outcome_step_id",
			wf: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "${{ !cancelled() && steps.other-step.outcome == 'success' && (github.event_name == 'schedule' || (github.event_name == 'push' && github.ref == 'refs/heads/main')) }}")
			}),
			want: "want !cancelled() && steps.run-benchmarks.outcome == 'success' && schedule or push-to-main guard",
		},
		{
			name: "skips_on_gate_failure",
			wf: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "github.event_name == 'schedule' || (github.event_name == 'push' && github.ref == 'refs/heads/main')")
			}),
			want: "want !cancelled() && steps.run-benchmarks.outcome == 'success' && schedule or push-to-main guard",
		},
		{
			name: "continue_on_error",
			wf: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "continue-on-error", "!!bool", "true")
			}),
			want: "must not set continue-on-error",
		},
		{
			name: "shell_env_runner_temp_path",
			wf: onUpload(func(t *testing.T, step *yaml.Node) {
				with := yamlMustMapValue(t, step, "with")
				yamlSetMapScalarChecked(t, with, "path", "!!str", "${RUNNER_TEMP}/bench-head.txt")
			}),
			want: `want "${{ runner.temp }}/bench-head.txt"`,
		},
		{
			name: "interpolated_artifact_name",
			wf: onUpload(func(t *testing.T, step *yaml.Node) {
				with := yamlMustMapValue(t, step, "with")
				yamlSetMapScalarChecked(t, with, "name", "!!str", "bench-${{ github.head_ref }}")
			}),
			want: "without expression interpolation",
		},
		{
			name: "retention_days_wrong",
			wf: onUpload(func(t *testing.T, step *yaml.Node) {
				with := yamlMustMapValue(t, step, "with")
				yamlSetMapScalarChecked(t, with, "retention-days", "!!int", "7")
			}),
			want: "want integer 30",
		},
		{
			name: "retention_days_string",
			wf: onUpload(func(t *testing.T, step *yaml.Node) {
				with := yamlMustMapValue(t, step, "with")
				yamlSetMapScalarChecked(t, with, "retention-days", "!!str", "30")
			}),
			want: "want integer 30",
		},
		{
			name: "if_no_files_found_warn",
			wf: onUpload(func(t *testing.T, step *yaml.Node) {
				with := yamlMustMapValue(t, step, "with")
				yamlSetMapScalarChecked(t, with, "if-no-files-found", "!!str", "warn")
			}),
			want: `want "error"`,
		},
		{
			name: "write_permissions",
			wf: mutateWorkflowRootYAML(t, raw, func(t *testing.T, root *yaml.Node) {
				perms := yamlMustMapValue(t, root, "permissions")
				yamlSetMapScalarChecked(t, perms, "contents", "!!str", "write")
			}),
			want: "want strictly contents: read",
		},
	}

	for _, tc := range mutants {
		t.Run("rejects_"+tc.name, func(t *testing.T) {
			if tc.wf == raw {
				t.Fatalf("mutant %q produced no change to workflow YAML", tc.name)
			}
			err := checkBenchFuzzBenchArtifactUpload(tc.wf)
			if err == nil {
				t.Fatalf("checkBenchFuzzBenchArtifactUpload accepted mutant %q", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("mutant %q error = %q, want substring %q", tc.name, err.Error(), tc.want)
			}
		})
	}

	variants := []struct {
		name string
		wf   string
	}{
		{
			name: "if_without_expression_braces",
			wf: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "!cancelled() && steps.run-benchmarks.outcome == 'success' && (github.event_name == 'schedule' || (github.event_name == 'push' && github.ref == 'refs/heads/main'))")
			}),
		},
		{
			name: "if_reversed_operands",
			wf: onUpload(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "steps.run-benchmarks.outcome == 'success' && !cancelled() && ((github.event_name == 'push' && github.ref == 'refs/heads/main') || github.event_name == 'schedule')")
			}),
		},
		{
			name: "run_benchmarks_set_euo_pipefail",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRunBenchStepNode)
				yamlReplaceStepRunChecked(t, step, "set -o pipefail", "set -euo pipefail")
			}),
		},
		{
			name: "job_defaults_run_shell_bash",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				yamlSetJobDefaultRunScalarChecked(t, jobNode, "shell", "!!str", "bash")
			}),
		},
	}
	for _, tc := range variants {
		t.Run("accepts_"+tc.name, func(t *testing.T) {
			if tc.wf == raw {
				t.Fatalf("variant %q produced no change to workflow YAML", tc.name)
			}
			if err := checkBenchFuzzBenchArtifactUpload(tc.wf); err != nil {
				t.Fatalf("checkBenchFuzzBenchArtifactUpload rejected variant %q: %v", tc.name, err)
			}
		})
	}

	// Ensure a malformed YAML fails closed.
	if err := checkBenchFuzzBenchArtifactUpload(":::invalid"); err == nil || errors.Is(err, nil) {
		t.Fatal("expected error for malformed YAML")
	}
}

const (
	benchFuzzRoutingGateStepName = "Enforce routing-disabled benchmark budget"
	benchFuzzRoutingGateCSVPath  = "${RUNNER_TEMP}/bench-routing-gate.csv"
	benchstatPinnedVersionRE     = `^v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?$`
)

var (
	benchstatVersionRE     = regexp.MustCompile(benchstatPinnedVersionRE)
	plainDecimalRE         = regexp.MustCompile(`^(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$`)
	plainPosIntRE          = regexp.MustCompile(`^[1-9][0-9]*$`)
	zeroDecimalRE          = regexp.MustCompile(`^0(?:\.0+)?$`)
	shellOrOpRE            = regexp.MustCompile(`\|\|`)
	shellExitZeroRE        = regexp.MustCompile(`(^|[;&|(\s])exit\s+0($|[;&|)\s])`)
	shellDisableErrRE      = regexp.MustCompile(`(^|[;&|(\s])(?:set\s+(?:[^#\n]*\s)?(?:\+[A-Za-z]*e[A-Za-z]*($|[;&|)\s#])|\+[A-Za-z]*o\s+errexit($|[;&|)\s#]))|shopt\s+(?:[^#\n]*\s)?(?:-uo|-ou|-u\s+-o|-o\s+-u)\s+(?:[^#\n]*\s)?errexit($|[;&|)\s#]))`)
	shellDisablePipefailRE = regexp.MustCompile(`(^|[;&|(\s])(?:set\s+(?:[^#\n]*\s)?\+[A-Za-z]*o\s+pipefail($|[;&|)\s#])|shopt\s+(?:[^#\n]*\s)?(?:-uo|-ou|-u\s+-o|-o\s+-u)\s+(?:[^#\n]*\s)?pipefail($|[;&|)\s#]))`)
	// benchgateKnownFlags mirrors the exact 11 flags registered in
	// tools/internal/benchgate/main.go:parseFlags.
	benchgateKnownFlags = map[string]bool{
		"input":            true,
		"base-col":         true,
		"cand-col":         true,
		"min-samples":      true,
		"max-ns-pct":       true,
		"timing-warn-only": true,
		"max-extra-allocs": true,
		"min-benchmarks":   true,
		"require-prefix":   true,
		"require-signals":  true,
		"summary":          true,
	}
	benchgateAllowedSignals = map[string]bool{
		"traces":  true,
		"logs":    true,
		"metrics": true,
	}
)

// benchFuzzLogicalShellCommands strips full-line comments and joins
// backslash-continued and trailing-pipe-continued lines into logical shell
// statements for structural command inspection.
func benchFuzzLogicalShellCommands(script string) []string {
	rawLines := strings.Split(strings.ReplaceAll(script, "\r\n", "\n"), "\n")
	var (
		cmds           []string
		cur            strings.Builder
		continuingPipe bool
	)
	for _, line := range rawLines {
		trimmed := strings.TrimSpace(line)
		if (cur.Len() == 0 || continuingPipe) && (trimmed == "" || strings.HasPrefix(trimmed, "#")) {
			continue
		}
		continuingPipe = false
		if strings.HasSuffix(trimmed, `\`) {
			cur.WriteString(strings.TrimSpace(strings.TrimSuffix(trimmed, `\`)))
			cur.WriteByte(' ')
			continue
		}
		if strings.HasSuffix(trimmed, "|&") || (strings.HasSuffix(trimmed, "|") && !strings.HasSuffix(trimmed, "||")) {
			cur.WriteString(trimmed)
			cur.WriteByte(' ')
			continuingPipe = true
			continue
		}
		cur.WriteString(trimmed)
		cmds = append(cmds, strings.TrimSpace(cur.String()))
		cur.Reset()
	}
	if cur.Len() > 0 {
		cmds = append(cmds, strings.TrimSpace(cur.String()))
	}
	return cmds
}

// splitBenchgateCommandWords performs quote-aware shell word splitting so
// quoted spaces inside flag values (such as -require-signals="traces, ,logs,metrics")
// stay attached to their flag instead of splitting into spurious tokens.
func splitBenchgateCommandWords(cmd string) ([]string, error) {
	var (
		words    []string
		cur      strings.Builder
		inSingle bool
		inDouble bool
		inWord   bool
	)
	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		switch {
		case inSingle:
			if ch == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(ch)
			}
		case inDouble:
			if ch == '"' {
				inDouble = false
			} else {
				cur.WriteByte(ch)
			}
		case ch == '\'':
			inSingle = true
			inWord = true
		case ch == '"':
			inDouble = true
			inWord = true
		case ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r':
			if inWord {
				words = append(words, cur.String())
				cur.Reset()
				inWord = false
			}
		default:
			cur.WriteByte(ch)
			inWord = true
		}
	}
	if inSingle || inDouble {
		return nil, fmt.Errorf("unterminated quote in benchgate command: %s", cmd)
	}
	if inWord {
		words = append(words, cur.String())
	}
	return words, nil
}

func checkBenchgateCommandFlags(cmd string) error {
	// Reject any command chaining/redirection/subshell bypass on the gate line.
	for _, bad := range []string{"||", "&&", ";", "|", "`", "$("} {
		if strings.Contains(cmd, bad) {
			return fmt.Errorf("benchgate command must not chain or suppress exit status with %q: %s", bad, cmd)
		}
	}
	fields, err := splitBenchgateCommandWords(cmd)
	if err != nil {
		return err
	}
	if len(fields) < 4 || fields[0] != "go" || fields[1] != "run" || fields[2] != "./tools/internal/benchgate" {
		return fmt.Errorf("unexpected benchgate invocation %q", cmd)
	}
	seen := make(map[string]string, len(fields))
	for i := 3; i < len(fields); i++ {
		tok := fields[i]
		if tok == "-" || tok == "--" {
			return fmt.Errorf("unexpected flag terminator %q in benchgate command", tok)
		}
		if !strings.HasPrefix(tok, "-") {
			return fmt.Errorf("unexpected positional token %q in benchgate command", tok)
		}
		if strings.HasPrefix(tok, "---") {
			return fmt.Errorf("bad flag syntax %q in benchgate command", tok)
		}
		flagTok := strings.TrimPrefix(strings.TrimPrefix(tok, "-"), "-")
		name, val, hasEq := strings.Cut(flagTok, "=")
		if name == "" {
			return fmt.Errorf("bad flag syntax %q in benchgate command", tok)
		}
		if !benchgateKnownFlags[name] {
			return fmt.Errorf("unknown benchgate flag -%s in benchgate command", name)
		}
		if name == "timing-warn-only" && !hasEq {
			return errors.New("benchgate flag -timing-warn-only must use explicit =true or =false syntax")
		}
		if !hasEq {
			if i+1 >= len(fields) {
				return fmt.Errorf("flag -%s missing value in benchgate command", name)
			}
			i++
			val = fields[i]
		}
		if prev, dup := seen[name]; dup {
			return fmt.Errorf("duplicate benchgate flag -%s (previous=%q, next=%q)", name, prev, val)
		}
		seen[name] = val
	}

	inputPath, ok := seen["input"]
	if !ok {
		return errors.New("benchgate command missing -input")
	}
	if inputPath != benchFuzzRoutingGateCSVPath {
		return fmt.Errorf("benchgate -input=%q, want %q", inputPath, benchFuzzRoutingGateCSVPath)
	}
	if summaryPath, hasSummary := seen["summary"]; hasSummary && strings.TrimSpace(summaryPath) == "" {
		return errors.New("benchgate -summary must not be empty when set")
	}

	maxNsRaw, ok := seen["max-ns-pct"]
	if !ok {
		return errors.New("benchgate command missing -max-ns-pct")
	}
	if !plainDecimalRE.MatchString(maxNsRaw) {
		return fmt.Errorf("benchgate -max-ns-pct=%q must be a plain decimal without scientific notation or leading zeros", maxNsRaw)
	}
	maxNs, err := strconv.ParseFloat(maxNsRaw, 64)
	if err != nil || maxNs <= 0 || maxNs > 2.0 {
		return fmt.Errorf("benchgate -max-ns-pct=%q must be in (0, 2.0]", maxNsRaw)
	}

	maxAllocRaw, ok := seen["max-extra-allocs"]
	if !ok {
		return errors.New("benchgate command missing -max-extra-allocs")
	}
	if !zeroDecimalRE.MatchString(maxAllocRaw) {
		return fmt.Errorf("benchgate -max-extra-allocs=%q must be strictly 0 without leading zeros", maxAllocRaw)
	}

	minBenchRaw, ok := seen["min-benchmarks"]
	if !ok {
		return errors.New("benchgate command missing -min-benchmarks")
	}
	if !plainPosIntRE.MatchString(minBenchRaw) {
		return fmt.Errorf("benchgate -min-benchmarks=%q must be a positive base-10 integer", minBenchRaw)
	}
	minBench, err := strconv.Atoi(minBenchRaw)
	if err != nil || minBench < 3 {
		return fmt.Errorf("benchgate -min-benchmarks=%d, want >= 3", minBench)
	}

	minSamplesRaw, ok := seen["min-samples"]
	if !ok {
		return errors.New("benchgate command missing -min-samples")
	}
	if !plainPosIntRE.MatchString(minSamplesRaw) {
		return fmt.Errorf("benchgate -min-samples=%q must be a positive base-10 integer", minSamplesRaw)
	}
	minSamples, err := strconv.Atoi(minSamplesRaw)
	if err != nil || minSamples < 6 {
		return fmt.Errorf("benchgate -min-samples=%d, want >= 6", minSamples)
	}

	if got := seen["base-col"]; got != "direct" {
		return fmt.Errorf("benchgate -base-col=%q, want \"direct\"", got)
	}
	if got := seen["cand-col"]; got != "routing_disabled" {
		return fmt.Errorf("benchgate -cand-col=%q, want \"routing_disabled\"", got)
	}
	if got := seen["require-prefix"]; got != "SingleDestinationRoutingDisabled" {
		return fmt.Errorf("benchgate -require-prefix=%q, want \"SingleDestinationRoutingDisabled\"", got)
	}
	timingWarnOnlyRaw, ok := seen["timing-warn-only"]
	if !ok {
		return errors.New(`benchgate command missing -timing-warn-only (want "true" or "false")`)
	}
	if timingWarnOnlyRaw != "true" && timingWarnOnlyRaw != "false" {
		return fmt.Errorf(`benchgate -timing-warn-only=%q, want "true" or "false"`, timingWarnOnlyRaw)
	}
	reqSignalsRaw, ok := seen["require-signals"]
	if !ok {
		return errors.New("benchgate command missing -require-signals")
	}
	reqSignals := make(map[string]bool, 3)
	for _, rawSig := range strings.Split(reqSignalsRaw, ",") {
		sig := strings.TrimSpace(rawSig)
		if sig == "" {
			return fmt.Errorf("benchgate -require-signals=%q contains an empty entry", reqSignalsRaw)
		}
		if !benchgateAllowedSignals[sig] {
			return fmt.Errorf("benchgate -require-signals=%q contains unknown signal %q", reqSignalsRaw, sig)
		}
		if reqSignals[sig] {
			return fmt.Errorf("benchgate -require-signals=%q contains duplicate signal %q", reqSignalsRaw, sig)
		}
		reqSignals[sig] = true
	}
	for _, wantSig := range []string{"traces", "logs", "metrics"} {
		if !reqSignals[wantSig] {
			return fmt.Errorf("benchgate -require-signals=%q missing required signal %q", reqSignalsRaw, wantSig)
		}
	}
	return nil
}

// checkBenchFuzzRoutingBenchmarkGate verifies that .github/workflows/bench-fuzz.yml
// pins benchstat to an explicit version (never @latest), runs jobs.bench
// unconditionally and fail-closed, alternates ABBA mode order across 6 samples
// of BenchmarkSingleDestinationRoutingDisabled, and runs tools/internal/benchgate
// with fail-closed 0 extra allocs/op and a < 2.0% sec/op threshold (warn-only
// when -timing-warn-only=true, blocking when -timing-warn-only=false).
func checkBenchFuzzRoutingBenchmarkGate(raw string) error {
	var wf struct {
		Defaults benchFuzzRunDefaults `yaml:"defaults"`
		Jobs     map[string]struct {
			If              any                  `yaml:"if"`
			ContinueOnError any                  `yaml:"continue-on-error"`
			Defaults        benchFuzzRunDefaults `yaml:"defaults"`
			Env             map[string]string    `yaml:"env"`
			Steps           []ciWorkflowStep     `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(raw), &wf); err != nil {
		return fmt.Errorf("unmarshaling %s: %w", benchFuzzWorkflowPath, err)
	}
	if err := checkBenchFuzzRunDefaults("workflow", wf.Defaults); err != nil {
		return err
	}
	benchJob, ok := wf.Jobs["bench"]
	if !ok {
		return fmt.Errorf("%s is missing jobs.bench", benchFuzzWorkflowPath)
	}
	if err := checkBenchFuzzRunDefaults("jobs.bench", benchJob.Defaults); err != nil {
		return err
	}
	if benchJob.If != nil {
		norm, ok := normalizeWorkflowCondition(benchJob.If)
		if !ok || norm != "success()" {
			return fmt.Errorf("%s jobs.bench must run unconditionally, got if=%v", benchFuzzWorkflowPath, benchJob.If)
		}
	}
	if continueOnErrorSet(benchJob.ContinueOnError) {
		return fmt.Errorf("%s jobs.bench must not set continue-on-error", benchFuzzWorkflowPath)
	}
	benchstatVer := strings.TrimSpace(benchJob.Env["BENCHSTAT_VERSION"])
	if !benchstatVersionRE.MatchString(benchstatVer) {
		return fmt.Errorf("%s jobs.bench env.BENCHSTAT_VERSION = %q, want pinned semver/pseudo-version matching %s", benchFuzzWorkflowPath, benchstatVer, benchstatPinnedVersionRE)
	}

	gateIdx := -1
	var gateStep ciWorkflowStep
	for i, step := range benchJob.Steps {
		if strings.Contains(step.Run, "benchstat@latest") {
			return fmt.Errorf("%s jobs.bench step %q must pin benchstat instead of @latest", benchFuzzWorkflowPath, step.Name)
		}
		if strings.TrimSpace(step.Name) == benchFuzzRoutingGateStepName {
			if gateIdx >= 0 {
				return fmt.Errorf("%s jobs.bench defines multiple %q steps", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName)
			}
			gateIdx = i
			gateStep = step
		}
	}
	if gateIdx < 0 {
		return fmt.Errorf("%s jobs.bench missing %q step", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName)
	}
	if gateStep.If != nil {
		norm, ok := normalizeWorkflowCondition(gateStep.If)
		if !ok || norm != "success()" {
			return fmt.Errorf("%s jobs.bench %q must run unconditionally, got if=%v", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName, gateStep.If)
		}
	}
	if continueOnErrorSet(gateStep.ContinueOnError) {
		return fmt.Errorf("%s jobs.bench %q must not set continue-on-error", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName)
	}
	if strings.TrimSpace(gateStep.Shell) != "bash" {
		return fmt.Errorf("%s jobs.bench %q shell = %q, want \"bash\"", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName, gateStep.Shell)
	}
	if strings.Contains(gateStep.Run, "${{") {
		return fmt.Errorf("%s jobs.bench %q must not interpolate ${{ expressions in run shell", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName)
	}

	cmds := benchFuzzLogicalShellCommands(gateStep.Run)
	var (
		hasStrictMode = len(cmds) > 0 && cmds[0] == "set -euo pipefail"
		hasSixPasses  bool
		hasABBAOrder  bool
		hasBenchCmd   bool
		hasBenchstat  bool
		benchgateCmds []string
	)
	for _, cmd := range cmds {
		if shellOrOpRE.MatchString(cmd) {
			return fmt.Errorf("%s jobs.bench %q must not suppress errors with ||: %s", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName, cmd)
		}
		if shellExitZeroRE.MatchString(cmd) {
			return fmt.Errorf("%s jobs.bench %q must not short-circuit with exit 0: %s", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName, cmd)
		}
		if shellDisablePipefailRE.MatchString(cmd) {
			return fmt.Errorf("%s jobs.bench %q must not disable pipefail: %s", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName, cmd)
		}
		if shellDisableErrRE.MatchString(cmd) {
			return fmt.Errorf("%s jobs.bench %q must not disable errexit: %s", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName, cmd)
		}
		if strings.Contains(cmd, "for pass in 1 2 3 4 5 6;") {
			hasSixPasses = true
		}
		if strings.Contains(cmd, "modes=(routing_disabled direct)") {
			hasABBAOrder = true
		}
		if strings.Contains(cmd, "go test ") &&
			strings.Contains(cmd, "BenchmarkSingleDestinationRoutingDisabled") &&
			strings.Contains(cmd, "-benchmem") &&
			strings.Contains(cmd, "mode=${mode}") {
			hasBenchCmd = true
		}
		if strings.Contains(cmd, `golang.org/x/perf/cmd/benchstat@${BENCHSTAT_VERSION}`) &&
			strings.Contains(cmd, "-col /mode") &&
			strings.Contains(cmd, "-filter '.name:SingleDestinationRoutingDisabled'") &&
			strings.Contains(cmd, "-format csv") &&
			strings.Contains(cmd, `> "`+benchFuzzRoutingGateCSVPath+`"`) {
			hasBenchstat = true
		}
		if strings.HasPrefix(cmd, "go run ./tools/internal/benchgate") || strings.Contains(cmd, "tools/internal/benchgate") {
			benchgateCmds = append(benchgateCmds, cmd)
		}
	}
	if !hasStrictMode {
		return fmt.Errorf("%s jobs.bench %q missing active \"set -euo pipefail\"", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName)
	}
	if !hasSixPasses {
		return fmt.Errorf("%s jobs.bench %q must collect 6 benchmark passes for benchstat", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName)
	}
	if !hasABBAOrder {
		return fmt.Errorf("%s jobs.bench %q must alternate ABBA mode order (direct->routing_disabled and routing_disabled->direct)", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName)
	}
	if !hasBenchCmd {
		return fmt.Errorf("%s jobs.bench %q missing go test -benchmem command for BenchmarkSingleDestinationRoutingDisabled", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName)
	}
	if !hasBenchstat {
		return fmt.Errorf("%s jobs.bench %q missing pinned benchstat -col /mode -format csv command", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName)
	}
	if len(benchgateCmds) != 1 {
		return fmt.Errorf("%s jobs.bench %q has %d benchgate invocations, want exactly 1", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName, len(benchgateCmds))
	}
	if err := checkBenchgateCommandFlags(benchgateCmds[0]); err != nil {
		return fmt.Errorf("%s jobs.bench %q: %w", benchFuzzWorkflowPath, benchFuzzRoutingGateStepName, err)
	}
	return nil
}

func isRoutingGateStepNode(step *yaml.Node) bool {
	step = resolveYAMLAliasReadOnly(step)
	name, ok := yamlMapLookup(step, "name")
	return ok && name != nil && strings.TrimSpace(name.Value) == benchFuzzRoutingGateStepName
}

func TestBenchFuzzWorkflowEnforcesRoutingBenchmarkGate(t *testing.T) {
	raw := testsupport.ReadRepoText(t, benchFuzzWorkflowPath)
	if err := checkBenchFuzzRoutingBenchmarkGate(raw); err != nil {
		t.Fatal(err)
	}

	onBench := func(mutate func(t *testing.T, jobNode *yaml.Node)) string {
		return mutateCIJobYAML(t, raw, "bench", mutate)
	}
	onGate := func(mutate func(t *testing.T, step *yaml.Node)) string {
		return onBench(func(t *testing.T, jobNode *yaml.Node) {
			_, step, _ := yamlFindJobStep(t, jobNode, "bench", isRoutingGateStepNode)
			mutate(t, step)
		})
	}

	mutants := []struct {
		name string
		wf   string
		want string
	}{
		{
			name: "missing_gate_step",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				steps, _, idx := yamlFindJobStep(t, jobNode, "bench", isRoutingGateStepNode)
				steps.Content = slices.Delete(steps.Content, idx, idx+1)
			}),
			want: "missing",
		},
		{
			name: "job_continue_on_error",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				yamlSetMapScalarChecked(t, jobNode, "continue-on-error", "!!bool", "true")
			}),
			want: "jobs.bench must not set continue-on-error",
		},
		{
			name: "job_if_false",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				yamlSetMapScalarChecked(t, jobNode, "if", "!!bool", "false")
			}),
			want: "jobs.bench must run unconditionally",
		},
		{
			name: "unpinned_benchstat_version_latest",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				env := yamlMustMapValue(t, jobNode, "env")
				yamlSetMapScalarChecked(t, env, "BENCHSTAT_VERSION", "!!str", "latest")
			}),
			want: "want pinned semver/pseudo-version",
		},
		{
			name: "inline_benchstat_at_latest",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value = strings.ReplaceAll(runNode.Value, "benchstat@${BENCHSTAT_VERSION}", "benchstat@latest")
			}),
			want: "must pin benchstat instead of @latest",
		},
		{
			name: "gate_continue_on_error",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "continue-on-error", "!!bool", "true")
			}),
			want: "must not set continue-on-error",
		},
		{
			name: "gate_conditional_on_pull_request",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				yamlSetMapScalarChecked(t, step, "if", "!!str", "github.event_name == 'pull_request'")
			}),
			want: "must run unconditionally",
		},
		{
			name: "gate_missing_bash_shell",
			wf: onGate(func(_ *testing.T, step *yaml.Node) {
				yamlDeleteMapKey(step, "shell")
			}),
			want: `want "bash"`,
		},
		{
			name: "gate_interpolates_expression",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value += "\necho ${{ github.ref }}\n"
			}),
			want: "must not interpolate",
		},
		{
			name: "gate_appends_or_true",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value = strings.ReplaceAll(
					runNode.Value,
					`-summary="${GITHUB_STEP_SUMMARY}"`,
					`-summary="${GITHUB_STEP_SUMMARY}" || true`,
				)
			}),
			want: "must not suppress errors with ||",
		},
		{
			name: "gate_short_circuits_exit_0",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value = "set -euo pipefail\nexit 0\n" + runNode.Value
			}),
			want: "must not short-circuit with exit 0",
		},
		{
			name: "gate_weakens_ns_budget",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value = strings.ReplaceAll(runNode.Value, "-max-ns-pct=2.0", "-max-ns-pct=5.0")
			}),
			want: "must be in (0, 2.0]",
		},
		{
			name: "gate_duplicate_max_ns_pct_override",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value = strings.ReplaceAll(runNode.Value, "-max-ns-pct=2.0", "-max-ns-pct=2.0 -max-ns-pct=50")
			}),
			want: "duplicate benchgate flag -max-ns-pct",
		},
		{
			name: "gate_scientific_notation_max_ns_pct",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value = strings.ReplaceAll(runNode.Value, "-max-ns-pct=2.0", "-max-ns-pct=2.0e3")
			}),
			want: "without scientific notation",
		},
		{
			name: "gate_leading_zero_max_extra_allocs",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value = strings.ReplaceAll(runNode.Value, "-max-extra-allocs=0", "-max-extra-allocs=010")
			}),
			want: "must be strictly 0 without leading zeros",
		},
		{
			name: "gate_weakens_alloc_budget",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value = strings.ReplaceAll(runNode.Value, "-max-extra-allocs=0", "-max-extra-allocs=1")
			}),
			want: "must be strictly 0",
		},
		{
			name: "gate_weakens_min_samples",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value = strings.ReplaceAll(runNode.Value, "-min-samples=6", "-min-samples=3")
			}),
			want: "benchgate -min-samples=3, want >= 6",
		},
		{
			name: "gate_inverts_base_and_cand_cols",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value = strings.ReplaceAll(runNode.Value, "-base-col=direct", "-base-col=routing_disabled")
			}),
			want: `benchgate -base-col="routing_disabled", want "direct"`,
		},
		{
			name: "gate_drops_six_samples",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value = strings.ReplaceAll(runNode.Value, "for pass in 1 2 3 4 5 6;", "for pass in 1 2;")
			}),
			want: "must collect 6 benchmark passes",
		},
		{
			name: "gate_drops_abba_alternation",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value = strings.ReplaceAll(runNode.Value, "modes=(routing_disabled direct)", "modes=(direct routing_disabled)")
			}),
			want: "must alternate ABBA mode order",
		},
		{
			name: "gate_drops_timing_warn_only",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value = strings.ReplaceAll(runNode.Value, "  -timing-warn-only=true \\\n", "")
			}),
			want: "missing -timing-warn-only",
		},
		{
			name: "gate_space_separated_timing_warn_only_true",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value = strings.ReplaceAll(runNode.Value, "-timing-warn-only=true", "-timing-warn-only true")
			}),
			want: "must use explicit =true or =false syntax",
		},
		{
			name: "gate_space_separated_timing_warn_only_false",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value = strings.ReplaceAll(runNode.Value, "-timing-warn-only=true", "-timing-warn-only false")
			}),
			want: "must use explicit =true or =false syntax",
		},
		{
			name: "gate_bare_timing_warn_only",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value = strings.ReplaceAll(runNode.Value, "-timing-warn-only=true", "-timing-warn-only")
			}),
			want: "must use explicit =true or =false syntax",
		},
		{
			name: "gate_invalid_timing_warn_only_value",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value = strings.ReplaceAll(runNode.Value, "-timing-warn-only=true", "-timing-warn-only=maybe")
			}),
			want: `benchgate -timing-warn-only="maybe", want "true" or "false"`,
		},
		{
			name: "gate_drops_required_signal",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value = strings.ReplaceAll(runNode.Value, "-require-signals=traces,logs,metrics", "-require-signals=traces,logs")
			}),
			want: `missing required signal "metrics"`,
		},
		{
			name: "gate_duplicate_required_signal",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value = strings.ReplaceAll(runNode.Value, "-require-signals=traces,logs,metrics", "-require-signals=traces,logs,metrics,traces")
			}),
			want: `contains duplicate signal "traces"`,
		},
		{
			name: "gate_empty_required_signal_middle",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value = strings.ReplaceAll(runNode.Value, "-require-signals=traces,logs,metrics", "-require-signals=traces,,logs,metrics")
			}),
			want: "contains an empty entry",
		},
		{
			name: "gate_empty_required_signal_trailing",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				runNode := yamlMustMapValue(t, step, "run")
				runNode.Value = strings.ReplaceAll(runNode.Value, "-require-signals=traces,logs,metrics", "-require-signals=traces,logs,metrics,")
			}),
			want: "contains an empty entry",
		},
		{
			name: "gate_whitespace_required_signal",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "-require-signals=traces,logs,metrics", `-require-signals="traces, ,logs,metrics"`)
			}),
			want: "contains an empty entry",
		},
		{
			name: "gate_unknown_required_signal",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "-require-signals=traces,logs,metrics", "-require-signals=traces,logs,metrics,bogus")
			}),
			want: `contains unknown signal "bogus"`,
		},
		{
			name: "gate_disables_pipefail",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nset +o pipefail\n")
			}),
			want: "must not disable pipefail",
		},
		{
			name: "gate_set_plus_eo_pipefail",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nset +eo pipefail\n")
			}),
			want: "must not disable pipefail",
		},
		{
			name: "gate_shopt_uo_pipefail",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nshopt -uo pipefail\n")
			}),
			want: "must not disable pipefail",
		},
		{
			name: "gate_set_plus_o_errexit",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "set -euo pipefail\n", "set -euo pipefail\nset +o errexit\n")
			}),
			want: "must not disable errexit",
		},
		{
			name: "gate_double_dash_terminator",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary="${GITHUB_STEP_SUMMARY}" -- extra_pos`)
			}),
			want: `unexpected flag terminator "--"`,
		},
		{
			name: "gate_bare_dash_token",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary="${GITHUB_STEP_SUMMARY}" - extra_pos`)
			}),
			want: `unexpected flag terminator "-"`,
		},
		{
			name: "gate_triple_dash_flag",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary="${GITHUB_STEP_SUMMARY}" ---bogus=1`)
			}),
			want: `bad flag syntax "---bogus=1"`,
		},
		{
			name: "gate_unknown_flag",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary-out="${GITHUB_STEP_SUMMARY}"`)
			}),
			want: "unknown benchgate flag -summary-out",
		},
		{
			name: "gate_missing_input_flag",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "  -input=\"${RUNNER_TEMP}/bench-routing-gate.csv\" \\\n", "")
			}),
			want: "benchgate command missing -input",
		},
		{
			name: "gate_wrong_input_path",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-input="${RUNNER_TEMP}/bench-routing-gate.csv"`, `-input="${RUNNER_TEMP}/other.csv"`)
			}),
			want: `benchgate -input="${RUNNER_TEMP}/other.csv", want "${RUNNER_TEMP}/bench-routing-gate.csv"`,
		},
		{
			name: "gate_empty_summary_flag",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary=""`)
			}),
			want: "benchgate -summary must not be empty when set",
		},
		{
			name: "gate_unterminated_quote",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, `-summary="${GITHUB_STEP_SUMMARY}"`, `-summary="${GITHUB_STEP_SUMMARY}`)
			}),
			want: "unterminated quote in benchgate command",
		},
		{
			name: "workflow_defaults_run_shell_sh",
			wf: mutateWorkflowRootYAML(t, raw, func(t *testing.T, root *yaml.Node) {
				yamlSetJobDefaultRunScalarChecked(t, root, "shell", "!!str", "sh")
			}),
			want: "workflow defaults.run.shell",
		},
		{
			name: "job_defaults_run_shell_sh",
			wf: onBench(func(t *testing.T, jobNode *yaml.Node) {
				yamlSetJobDefaultRunScalarChecked(t, jobNode, "shell", "!!str", "sh")
			}),
			want: "jobs.bench defaults.run.shell",
		},
	}

	for _, tc := range mutants {
		t.Run("rejects_"+tc.name, func(t *testing.T) {
			if tc.wf == raw {
				t.Fatalf("mutant %q produced no change to workflow YAML", tc.name)
			}
			err := checkBenchFuzzRoutingBenchmarkGate(tc.wf)
			if err == nil {
				t.Fatalf("checkBenchFuzzRoutingBenchmarkGate accepted mutant %q", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("mutant %q error = %q, want substring %q", tc.name, err.Error(), tc.want)
			}
		})
	}

	variants := []struct {
		name string
		wf   string
	}{
		{
			name: "timing_warn_only_false",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "-timing-warn-only=true", "-timing-warn-only=false")
			}),
		},
		{
			name: "require_signals_reordered",
			wf: onGate(func(t *testing.T, step *yaml.Node) {
				yamlReplaceStepRunChecked(t, step, "-require-signals=traces,logs,metrics", "-require-signals=metrics,traces,logs")
			}),
		},
	}
	for _, tc := range variants {
		t.Run("accepts_"+tc.name, func(t *testing.T) {
			if tc.wf == raw {
				t.Fatalf("variant %q produced no change to workflow YAML", tc.name)
			}
			if err := checkBenchFuzzRoutingBenchmarkGate(tc.wf); err != nil {
				t.Fatalf("checkBenchFuzzRoutingBenchmarkGate rejected variant %q: %v", tc.name, err)
			}
		})
	}

	if err := checkBenchFuzzRoutingBenchmarkGate(":::invalid"); err == nil {
		t.Fatal("expected error for malformed YAML")
	}
}
